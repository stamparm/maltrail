//! Sliding-window scan accumulators and the per-second sweep that runs ahead of each packet.
//!
//! Memory is bounded per key and in keys: `SCAN_MAX_KEYS` keys in total, and per key no more
//! items than it takes to cross its threshold. Keeping `SCAN_TRACK_PER_KEY` (1024) per key would
//! be pointless: nothing reads past threshold+1 - the crossing is reported once, and repeats are
//! blocked by the alerted sets - so the rest would be memory a flood could fill for nothing: 50k
//! infection keys of 1024 addresses each is ~3 GB, which on a Pi is the OOM killer. The total
//! cap is one budget shared by the port-scan and infection accumulators.

use crate::addr::Ip;
use crate::fasthash::{FastMap, FastSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Slots in the recent-UDP-senders table: 512 KB, enough for the replies of a busy network to find
/// their request within the seconds that separate them.
pub const UDP_SENT_SLOTS: usize = 1 << 16;

/// Whether the destination of a datagram had sent one itself, unasked, before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    No,
    /// Within the last minutes: this is the answer.
    Lately,
    Before,
}

/// Seconds in the unit a slot keeps its time in; a datagram counts as recent for one to two of them.
const UDP_SENT_UNIT: u64 = 128;
/// A slot's low bits: always 1, "that side spoke first", and ten of its time.
const UDP_SENT_FACTS: u64 = 0xfff;

/// Records that `src:sport` sent a datagram to `dst`, and says whether `dst:dport` had asked
/// `src` for it, and whether it had sent anything at all - in `sent`, recent UDP senders: a fingerprint of (sender, sender port, peer) per slot,
/// direct-mapped and shared by all workers (state.rs:Shared), since the request was on the other side's
/// worker. Fixed size, nothing allocated per packet; an overwritten slot only means an answer is taken for
/// a datagram of our own.
pub fn udp_exchange(sent: &[AtomicU64], src: Ip, sport: u16, dst: Ip, dport: u16, sec: u64) -> (Asked, bool) {
    let mine = sender_fingerprint(src, sport, dst);
    let theirs = sender_fingerprint(dst, dport, src);
    let mask = sent.len() - 1;
    // Bit 1 of a slot: that side spoke first. Only a datagram to one that did is an answer: without it, a
    // listed host that answered our client once made everything the client sent it afterwards "a reply".
    let seen = sent[(theirs >> 32) as usize & mask].load(Relaxed);
    let two_way = seen & !UDP_SENT_FACTS == theirs & !UDP_SENT_FACTS;
    let now = (sec / UDP_SENT_UNIT) & 0x3ff;
    let age = now.wrapping_sub(seen >> 2) & 0x3ff; // one too few is another worker's clock
    let asked = match two_way && seen & 2 != 0 {
        false => Asked::No,
        true if matches!(age, 0 | 1 | 0x3ff) => Asked::Lately,
        true => Asked::Before,
    };
    sent[(mine >> 32) as usize & mask].store(mine | u64::from(asked == Asked::No) << 1 | now << 2, Relaxed);
    (asked, two_way)
}

/// 64-bit fingerprint of "`sender` sent from `port` to `peer`", never 0 (an empty slot).
fn sender_fingerprint(sender: Ip, port: u16, peer: Ip) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = crate::fasthash::FxHasher::default();
    (sender, port, peer).hash(&mut h);
    h.finish() & !UDP_SENT_FACTS | 1
}
use std::collections::hash_map::Entry;

/// Upper bound on items tracked per key.
pub const SCAN_TRACK_PER_KEY: usize = 1024;
/// Upper bound on keys across the port-scan and infection accumulators together.
pub const SCAN_MAX_KEYS: usize = 50000;

/// The representative detail an event reports. The first inserted detail is used, so events
/// are deterministic.
#[derive(Clone, Copy, Debug)]
pub struct PortDetail {
    pub sec: u64,
    pub usec: u32,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct InfectionDetail {
    pub sec: u64,
    pub usec: u32,
    pub src_port: u16,
    pub dst_ip: Ip,
}

#[derive(Clone, Debug)]
pub struct PathDetail {
    pub sec: u64,
    pub usec: u32,
    pub src_port: u16,
    pub dst_port: u16,
}

/// The distinct items seen under one accumulator key.
///
/// Starts as a fixed inline array and only spills to a hash set past `INLINE`. The overwhelming
/// majority of `(src, dst)` pairs are ordinary traffic touching one or two ports, and allocating a
/// `HashSet` for each of them put ~13% of the SYN path in malloc/free. The detection thresholds
/// (10 for port/UDP/web scanning) are below `INLINE`, so a scan is *recognised* before the set
/// ever allocates; the spill only exists to keep counting up to `SCAN_TRACK_PER_KEY`.
enum Items<T, S> {
    Inline { len: u8, slots: [Option<T>; INLINE] },
    Spilled(std::collections::HashSet<T, S>),
}

const INLINE: usize = 12;

impl<T: std::hash::Hash + Eq + Clone, S: std::hash::BuildHasher + Default> Default for Items<T, S> {
    fn default() -> Self {
        Items::Inline { len: 0, slots: std::array::from_fn(|_| None) }
    }
}

impl<T: std::hash::Hash + Eq + Clone, S: std::hash::BuildHasher + Default> Items<T, S> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Items::Inline { len, .. } => *len as usize,
            Items::Spilled(set) => set.len(),
        }
    }

    /// Borrowed lookup, so a `Box<str>` set can be probed with a `&str` and nothing is allocated
    /// just to ask the question.
    #[inline]
    fn contains<Q>(&self, item: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        match self {
            // A linear scan over <=12 inline entries beats hashing them.
            Items::Inline { len, slots } => {
                slots[..*len as usize].iter().any(|s| s.as_ref().map(|v| v.borrow()) == Some(item))
            }
            Items::Spilled(set) => set.contains(item),
        }
    }

    /// The items in first-seen order (inline), or sorted once spilled, so output is deterministic.
    fn ordered(&self) -> Vec<&T>
    where
        T: Ord,
    {
        match self {
            Items::Inline { len, slots } => slots[..*len as usize].iter().flatten().collect(),
            Items::Spilled(set) => {
                let mut v: Vec<&T> = set.iter().collect();
                v.sort();
                v
            }
        }
    }

    /// Returns true when the item was NEW.
    fn insert(&mut self, item: T) -> bool {
        match self {
            Items::Inline { len, slots } => {
                if slots[..*len as usize].iter().any(|s| s.as_ref() == Some(&item)) {
                    return false;
                }
                if (*len as usize) < INLINE {
                    slots[*len as usize] = Some(item);
                    *len += 1;
                    return true;
                }
                let mut set: std::collections::HashSet<T, S> = std::collections::HashSet::default();
                for slot in slots.iter_mut() {
                    if let Some(v) = slot.take() {
                        set.insert(v);
                    }
                }
                let fresh = set.insert(item);
                *self = Items::Spilled(set);
                fresh
            }
            Items::Spilled(set) => set.insert(item),
        }
    }
}

/// `S` selects the hasher for the spilled form: `FxBuildHasher` for integer items (ports,
/// addresses), `SeededBuildHasher` for items an attacker chooses (URL path segments).
struct Bucket<T, D, S = crate::fasthash::FxBuildHasher> {
    items: Items<T, S>,
    detail: Option<D>,
}

impl<T: std::hash::Hash + Eq + Clone, D, S: std::hash::BuildHasher + Default> Default for Bucket<T, D, S> {
    fn default() -> Self {
        Bucket { items: Items::default(), detail: None }
    }
}

/// Insert into a bucket and report whether this insert took it PAST `threshold`.
///
/// The crossing happens exactly once per key per window (the length only ever grows by one), so
/// the caller can queue the key for the sweep instead of the sweep rescanning every key.
#[inline]
fn insert_and_crossed<T: std::hash::Hash + Eq + Clone, D, S: std::hash::BuildHasher + Default>(
    bucket: &mut Bucket<T, D, S>,
    item: T,
    threshold: usize,
) -> bool {
    // Nothing is read past the crossing (see the module doc).
    if bucket.items.len() > threshold || bucket.items.len() >= SCAN_TRACK_PER_KEY {
        return false;
    }
    if !bucket.items.insert(item) {
        return false;
    }
    bucket.items.len() == threshold + 1
}

/// Thresholds a key must EXCEED to become a sweep candidate. Held here so `track_*` can detect
/// the crossing as it happens; the values come from `settings` and never change at runtime.
/// The `A.B.` prefix of a tracked source address, without text.
///
/// The network of a source address, as `local_prefix()` and `local_prefix6()` count them.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PrefixKey {
    /// top 16 bits of an IPv4 address -> "A.B."
    V4(u16),
    /// the /48 of an IPv6 address, the usual size of a site
    V6(u64),
}

impl PrefixKey {
    #[inline]
    fn of(ip: Ip) -> PrefixKey {
        match ip {
            Ip::V4(v) => PrefixKey::V4((v >> 16) as u16),
            Ip::V6(v) => PrefixKey::V6(site6(v)),
        }
    }
}

/// The /48 of an IPv6 address.
#[inline]
pub fn site6(v: u128) -> u64 {
    (v >> 80) as u64
}

#[derive(Clone, Copy)]
pub struct Thresholds {
    pub port: usize,
    pub infection: usize,
    pub web: usize,
    pub udp: usize,
}

pub struct ScanState {
    /// `(src_ip, dst_ip) -> {dst_port}` — port scanning (SYN and stealth flags)
    port_scan: FastMap<(Ip, Ip), Bucket<u16, PortDetail>>,
    /// `(src_ip, dst_port) -> {dst_ip}` — infection scanning
    infection: FastMap<(Ip, u16), Bucket<Ip, InfectionDetail>>,
    /// `(src_ip, dst_ip) -> {first path segment}` — web scanning
    web_scan: FastMap<(Ip, Ip), Bucket<Box<str>, PathDetail, crate::fasthash::SeededBuildHasher>>,
    /// `(src_ip, dst_ip) -> {udp dst_port}` — UDP scanning
    udp_scan: FastMap<(Ip, Ip), Bucket<u16, PortDetail>>,
    /// (src, dst) -> digests of the distinct non-standard echo payloads (`heuristics::icmp`).
    icmp_tunnel: FastMap<(Ip, Ip), Bucket<u64, PortDetail>>,

    alerted_port: FastSet<(Ip, Ip)>,
    alerted_infection: FastSet<(Ip, u16)>,
    alerted_path: FastSet<(Ip, Ip)>,
    alerted_udp: FastSet<(Ip, Ip)>,
    alerted_icmp: FastSet<(Ip, Ip)>,

    // Keys that have crossed their threshold, queued as it happens.
    //
    // The sweep used to filter all four accumulators on every pass, once per second. With
    // SCAN_MAX_KEYS = 50,000 that is 200,000 hash-map entries visited and four vectors sorted
    // per second of traffic - work proportional to how much the sensor is TRACKING rather than
    // to how much it is DETECTING. Queueing the crossing makes the sweep proportional to the
    // number of alerts instead.
    ready_port: Vec<(Ip, Ip)>,
    ready_infection: Vec<(Ip, u16)>,
    ready_web: Vec<(Ip, Ip)>,
    ready_udp: Vec<(Ip, Ip)>,
    ready_icmp: Vec<(Ip, Ip)>,

    /// `_get_local_prefix()` support: how many tracked source addresses share each `A.B.`
    /// prefix, keyed NATIVELY. Rendering the address and hashing the resulting `String` showed up
    /// as ~7% of the SYN path (a `String` allocation plus SipHash per new accumulator key); the
    /// prefix of an IPv4 address is just its top 16 bits, and the text form is only needed when
    /// `local_prefix()` is actually asked for — once per second at most.
    prefix_counts: FastMap<PrefixKey, usize>,

    thresholds: Thresholds,
    /// Shared key budget across port_scan + infection.
    connect_keys: usize,
    pub window_start: u64,
}

impl Default for ScanState {
    fn default() -> ScanState {
        ScanState::new(Thresholds {
            port: crate::settings::PORT_SCANNING_THRESHOLD,
            infection: crate::settings::INFECTION_SCANNING_THRESHOLD,
            web: crate::settings::WEB_SCANNING_THRESHOLD,
            udp: crate::settings::PORT_SCANNING_THRESHOLD,
        })
    }
}

impl ScanState {
    pub fn new(thresholds: Thresholds) -> ScanState {
        ScanState {
            port_scan: FastMap::default(),
            infection: FastMap::default(),
            web_scan: FastMap::default(),
            udp_scan: FastMap::default(),
            icmp_tunnel: FastMap::default(),
            alerted_port: FastSet::default(),
            alerted_infection: FastSet::default(),
            alerted_path: FastSet::default(),
            alerted_udp: FastSet::default(),
            alerted_icmp: FastSet::default(),
            ready_port: Vec::new(),
            ready_infection: Vec::new(),
            ready_web: Vec::new(),
            ready_udp: Vec::new(),
            ready_icmp: Vec::new(),
            prefix_counts: FastMap::default(),
            thresholds,
            connect_keys: 0,
            window_start: 0,
        }
    }

    /// Count one more tracked source address towards its `A.B.` prefix (`_get_local_prefix`).
    /// Called once per NEW accumulator key, not per packet. Distinct prefixes are few, so the
    /// `get_mut` path hits almost always and nothing is allocated.
    ///
    /// An outsider connecting in to a private address says nothing about which network is ours: alone on a
    /// quiet server, the visitor's own network became "ours" and what it sent an infection here.
    #[inline]
    fn note_source(&mut self, src: Ip, dst: Ip) {
        if dst.is_local() && !src.is_local() {
            return;
        }
        *self.prefix_counts.entry(PrefixKey::of(src)).or_insert(0) += 1;
    }

    /// `_scan_track(_connect_src_dst, ..., (src, dst), dst_port, ...)`
    pub fn track_port(&mut self, src: Ip, dst: Ip, port: u16, detail: PortDetail) {
        let threshold = self.thresholds.port;
        // One hash per packet: `entry`, not `get_mut` and then `insert` on a miss.
        match self.port_scan.entry((src, dst)) {
            Entry::Occupied(mut e) => {
                let bucket = e.get_mut();
                if bucket.detail.is_none() {
                    bucket.detail = Some(detail);
                }
                if insert_and_crossed(bucket, port, threshold) {
                    self.ready_port.push((src, dst));
                } else if port < 1024
                    && bucket.items.len() == threshold + 1
                    && !bucket.items.ordered().iter().any(|p| **p < 1024)
                {
                    bucket.items.insert(port); // the first service of a scan that began with high ports
                }
            }
            Entry::Vacant(v) => {
                if self.connect_keys >= SCAN_MAX_KEYS {
                    return;
                }
                self.connect_keys += 1;
                let bucket = v.insert(Bucket::default());
                bucket.items.insert(port);
                bucket.detail = Some(detail);
                if 1 > threshold {
                    self.ready_port.push((src, dst));
                }
                self.note_source(src, dst);
            }
        }
    }

    /// `_scan_track(_connect_src_dst, ..., (src, dst_port), dst_ip, ...)`
    pub fn track_infection(&mut self, src: Ip, dst_port: u16, dst: Ip, detail: InfectionDetail) {
        let threshold = self.thresholds.infection;
        match self.infection.entry((src, dst_port)) {
            Entry::Occupied(mut e) => {
                let bucket = e.get_mut();
                if bucket.detail.is_none() {
                    bucket.detail = Some(detail);
                }
                if insert_and_crossed(bucket, dst, threshold) {
                    self.ready_infection.push((src, dst_port));
                }
            }
            Entry::Vacant(v) => {
                if self.connect_keys >= SCAN_MAX_KEYS {
                    return;
                }
                self.connect_keys += 1;
                let bucket = v.insert(Bucket::default());
                bucket.items.insert(dst);
                bucket.detail = Some(detail);
                if 1 > threshold {
                    self.ready_infection.push((src, dst_port));
                }
                self.note_source(src, dst);
            }
        }
    }

    /// `_scan_track(_path_src_dst, ..., (src, dst), first_segment, ...)`
    pub fn track_path(&mut self, src: Ip, dst: Ip, segment: &str, detail: PathDetail) {
        let threshold = self.thresholds.web;
        match self.web_scan.get_mut(&(src, dst)) {
            Some(bucket) => {
                if bucket.detail.is_none() {
                    bucket.detail = Some(detail);
                }
                // `contains` first: the segment is only turned into an owned Box<str> when it is
                // genuinely new, so a client hammering one path allocates nothing per packet.
                if bucket.items.len() <= threshold
                    && bucket.items.len() < SCAN_TRACK_PER_KEY
                    && !bucket.items.contains(segment)
                {
                    bucket.items.insert(segment.into());
                    if bucket.items.len() == threshold + 1 {
                        self.ready_web.push((src, dst));
                    }
                }
            }
            None => {
                if self.web_scan.len() >= SCAN_MAX_KEYS {
                    return;
                }
                let mut bucket = Bucket::default();
                bucket.items.insert(segment.into());
                bucket.detail = Some(detail);
                self.web_scan.insert((src, dst), bucket);
                if 1 > threshold {
                    self.ready_web.push((src, dst));
                }
            }
        }
    }

    /// `_scan_track(_udp_scan, ..., (src, dst), dst_port, ...)`
    ///
    /// A datagram to a port that has just sent to its source is an answer, and is not counted. A
    /// BitTorrent client announcing to a UDP tracker asks from a new local port each time, so the
    /// tracker's replies fan out over many of the client's ports - and on a live network every
    /// tracker it used was reported as UDP-scanning it, 471 times in three hours. `nmap -sU` and
    /// other scans hit ports that never sent anything to the scanner, so they still count.
    ///
    /// `reply`: this datagram answers one its destination just sent (`udp_exchange`) - not a probe.
    pub fn track_udp(&mut self, reply: bool, src: Ip, dst: Ip, port: u16, detail: PortDetail) {
        if reply {
            return;
        }
        let threshold = self.thresholds.udp;
        match self.udp_scan.get_mut(&(src, dst)) {
            Some(bucket) => {
                if bucket.detail.is_none() {
                    bucket.detail = Some(detail);
                }
                if insert_and_crossed(bucket, port, threshold) {
                    self.ready_udp.push((src, dst));
                }
            }
            None => {
                if self.udp_scan.len() >= SCAN_MAX_KEYS {
                    return;
                }
                let mut bucket = Bucket::default();
                bucket.items.insert(port);
                bucket.detail = Some(detail);
                self.udp_scan.insert((src, dst), bucket);
                if 1 > threshold {
                    self.ready_udp.push((src, dst));
                }
            }
        }
    }

    /// Candidates for the sweep, in a stable order so events are deterministic.
    ///
    /// Drawn from the queue of keys that crossed the threshold, minus the ones already alerted.
    /// A key that the sweep looks at but does NOT alert on (a whitelisted source, an infection
    /// candidate outside the current local prefix) stays queued, because the decision can change
    /// as the prefix evolves - that is what re-scanning every second used to provide.
    pub fn port_scan_candidates(&mut self, _threshold: usize) -> Vec<(Ip, Ip, PortDetail)> {
        let alerted = &self.alerted_port;
        self.ready_port.retain(|k| !alerted.contains(k));
        let mut out: Vec<(Ip, Ip, PortDetail)> = self
            .ready_port
            .iter()
            .filter_map(|(src, dst)| self.port_scan.get(&(*src, *dst)).and_then(|b| b.detail).map(|d| (*src, *dst, d)))
            .collect();
        out.sort_by_key(|(src, dst, _)| (*src, *dst));
        out
    }

    /// Was a port of a service among them? A torrent client dials ten ports of one address as well (many peers
    /// behind one NAT), all of them high ones. Ports past the threshold are not kept, so past it only `track_port`
    /// can tell, and does.
    pub fn tried_a_service(&self, src: Ip, dst: Ip) -> bool {
        self.port_scan.get(&(src, dst)).is_some_and(|b| b.items.ordered().iter().any(|p| **p < 1024))
    }

    pub fn infection_candidates(&mut self, _threshold: usize) -> Vec<(Ip, u16, InfectionDetail)> {
        let alerted = &self.alerted_infection;
        self.ready_infection.retain(|k| !alerted.contains(k));
        let mut out: Vec<(Ip, u16, InfectionDetail)> = self
            .ready_infection
            .iter()
            .filter_map(|(src, port)| {
                self.infection.get(&(*src, *port)).and_then(|b| b.detail).map(|d| (*src, *port, d))
            })
            .collect();
        out.sort_by_key(|(src, port, _)| (*src, *port));
        out
    }

    pub fn web_scan_candidates(&mut self, _threshold: usize) -> Vec<(Ip, Ip, PathDetail)> {
        let alerted = &self.alerted_path;
        self.ready_web.retain(|k| !alerted.contains(k));
        let mut out: Vec<(Ip, Ip, PathDetail)> = self
            .ready_web
            .iter()
            .filter_map(|(src, dst)| {
                self.web_scan.get(&(*src, *dst)).and_then(|b| b.detail.clone()).map(|d| (*src, *dst, d))
            })
            .collect();
        out.sort_by_key(|(src, dst, _)| (*src, *dst));
        out
    }

    /// The distinct first path segments a web scan requested, as the event's trail
    /// (`/admin, /wp-login.php, ...`), instead of a bare `*` (#18247). Each segment is clipped,
    /// because the scanner chooses them.
    pub fn scanned_paths(&self, src: Ip, dst: Ip) -> String {
        const CLIP: usize = 40;
        let paths: Vec<String> = self
            .web_scan
            .get(&(src, dst))
            .map(|b| b.items.ordered())
            .unwrap_or_default()
            .into_iter()
            .map(|s| match s.char_indices().nth(CLIP) {
                Some((i, _)) => format!("/{}...", &s[..i]),
                None => format!("/{s}"),
            })
            .collect();
        if paths.is_empty() {
            "*".to_string()
        } else {
            paths.join(", ")
        }
    }

    pub fn udp_scan_candidates(&mut self, _threshold: usize) -> Vec<(Ip, Ip, PortDetail)> {
        let alerted = &self.alerted_udp;
        self.ready_udp.retain(|k| !alerted.contains(k));
        let mut out: Vec<(Ip, Ip, PortDetail)> = self
            .ready_udp
            .iter()
            .filter_map(|(src, dst)| self.udp_scan.get(&(*src, *dst)).and_then(|b| b.detail).map(|d| (*src, *dst, d)))
            .collect();
        out.sort_by_key(|(src, dst, _)| (*src, *dst));
        out
    }

    pub fn mark_port_alerted(&mut self, src: Ip, dst: Ip) {
        self.alerted_port.insert((src, dst));
    }

    pub fn mark_infection_alerted(&mut self, src: Ip, port: u16) {
        self.alerted_infection.insert((src, port));
    }

    pub fn mark_path_alerted(&mut self, src: Ip, dst: Ip) {
        self.alerted_path.insert((src, dst));
    }

    pub fn mark_udp_alerted(&mut self, src: Ip, dst: Ip) {
        self.alerted_udp.insert((src, dst));
    }

    /// One echo request whose payload matched no known ping pattern; `digest` identifies the
    /// payload, so a constant one counts once however often it repeats.
    pub fn track_icmp(&mut self, src: Ip, dst: Ip, digest: u64, detail: PortDetail) {
        let threshold = crate::heuristics::icmp::ICMP_TUNNEL_THRESHOLD;
        match self.icmp_tunnel.get_mut(&(src, dst)) {
            Some(bucket) => {
                if insert_and_crossed(bucket, digest, threshold) {
                    self.ready_icmp.push((src, dst));
                }
            }
            None => {
                if self.icmp_tunnel.len() >= SCAN_MAX_KEYS {
                    return;
                }
                let mut bucket = Bucket::default();
                bucket.items.insert(digest);
                bucket.detail = Some(detail);
                self.icmp_tunnel.insert((src, dst), bucket);
            }
        }
    }

    pub fn icmp_tunnel_candidates(&mut self) -> Vec<(Ip, Ip, PortDetail)> {
        let alerted = &self.alerted_icmp;
        self.ready_icmp.retain(|k| !alerted.contains(k));
        let mut out: Vec<(Ip, Ip, PortDetail)> = self
            .ready_icmp
            .iter()
            .filter_map(|(src, dst)| {
                self.icmp_tunnel.get(&(*src, *dst)).and_then(|b| b.detail).map(|d| (*src, *dst, d))
            })
            .collect();
        out.sort_by_key(|(src, dst, _)| (*src, *dst));
        out
    }

    pub fn mark_icmp_alerted(&mut self, src: Ip, dst: Ip) {
        self.alerted_icmp.insert((src, dst));
    }

    /// The most common `A.B.` prefix among tracked source addresses (`_get_local_prefix`).
    /// O(distinct prefixes) rather than O(tracked keys). Ties break on the larger string.
    pub fn local_prefix(&self) -> Option<String> {
        // Ties break on the LARGER rendered string, so the
        // few distinct prefixes are rendered here rather than stored as text all along.
        self.prefix_counts
            .iter()
            .filter_map(|(key, count)| match key {
                PrefixKey::V4(top) => Some((*count, format!("{}.{}.", top >> 8, top & 0xff))),
                PrefixKey::V6(_) => None,
            })
            .max()
            .map(|(_, prefix)| prefix)
    }

    /// The same for IPv6: the most common /48 (`site6`). Counted apart, a dual-stack network has both.
    pub fn local_prefix6(&self) -> Option<u64> {
        self.prefix_counts
            .iter()
            .filter_map(|(key, count)| match key {
                PrefixKey::V6(site) => Some((*count, *site)),
                PrefixKey::V4(_) => None,
            })
            .max()
            .map(|(_, site)| site)
    }

    /// The sliding-window boundary clear.
    pub fn clear_window(&mut self, sec: u64) {
        self.port_scan.clear();
        self.infection.clear();
        self.web_scan.clear();
        self.udp_scan.clear();
        self.icmp_tunnel.clear();
        self.alerted_port.clear();
        self.alerted_infection.clear();
        self.alerted_path.clear();
        self.alerted_udp.clear();
        self.alerted_icmp.clear();
        self.ready_port.clear();
        self.ready_infection.clear();
        self.ready_web.clear();
        self.ready_udp.clear();
        self.ready_icmp.clear();
        self.prefix_counts.clear();
        self.connect_keys = 0;
        self.window_start = sec;
    }

    pub fn key_count(&self) -> usize {
        self.connect_keys + self.web_scan.len() + self.udp_scan.len() + self.icmp_tunnel.len()
    }

    #[cfg(test)]
    pub fn port_scan_len(&self, src: Ip, dst: Ip) -> usize {
        self.port_scan.get(&(src, dst)).map(|b| b.items.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub fn connect_key_count(&self) -> usize {
        self.connect_keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(v: u32) -> Ip {
        Ip::V4(v)
    }

    fn detail() -> PortDetail {
        PortDetail { sec: 1, usec: 0, src_port: 40000, dst_port: 80 }
    }

    #[test]
    fn per_key_and_total_caps() {
        let mut s = ScanState::default();
        for p in 0..(SCAN_TRACK_PER_KEY * 4) {
            s.track_port(ip(1), ip(2), (p % 65536) as u16, detail());
        }
        assert!(s.port_scan_len(ip(1), ip(2)) <= SCAN_TRACK_PER_KEY);
        // ...and in fact no more than it takes to cross the threshold, which still reports.
        let threshold = crate::settings::PORT_SCANNING_THRESHOLD;
        assert_eq!(s.port_scan_len(ip(1), ip(2)), threshold + 1, "items past the crossing are kept for nothing");
        assert_eq!(s.port_scan_candidates(threshold).len(), 1, "the capped key must still be reported");

        let mut s2 = ScanState::default();
        for i in 0..(SCAN_MAX_KEYS + 5000) {
            s2.track_port(ip(i as u32), ip(0xffff_ffff), 80, detail());
        }
        assert!(s2.connect_key_count() <= SCAN_MAX_KEYS);
    }

    #[test]
    fn shared_key_budget_across_both_accumulators() {
        let mut s = ScanState::default();
        for i in 0..SCAN_MAX_KEYS {
            s.track_port(ip(i as u32), ip(9), 80, detail());
        }
        // the infection accumulator must be refused too, because the key budget is shared
        s.track_infection(ip(12345), 445, ip(7), InfectionDetail { sec: 1, usec: 0, src_port: 1, dst_ip: ip(7) });
        assert_eq!(s.connect_key_count(), SCAN_MAX_KEYS);
        assert!(s.infection_candidates(0).is_empty());
    }

    #[test]
    fn candidates_respect_threshold_and_alert_marks() {
        let mut s = ScanState::default();
        for p in 0..11u16 {
            s.track_port(ip(1), ip(2), 1000 + p, detail());
        }
        assert_eq!(s.port_scan_candidates(10).len(), 1);
        s.mark_port_alerted(ip(1), ip(2));
        assert!(s.port_scan_candidates(10).is_empty());
        assert_eq!(s.port_scan_candidates(11).len(), 0);
    }

    #[test]
    fn window_clear_resets_everything() {
        let mut s = ScanState::default();
        for p in 0..11u16 {
            s.track_port(ip(1), ip(2), 1000 + p, detail());
        }
        s.mark_port_alerted(ip(1), ip(2));
        s.clear_window(100);
        assert_eq!(s.key_count(), 0);
        assert_eq!(s.window_start, 100);
        for p in 0..11u16 {
            s.track_port(ip(1), ip(2), 1000 + p, detail());
        }
        assert_eq!(s.port_scan_candidates(10).len(), 1, "alert marks must be cleared with the window");
    }

    #[test]
    fn deterministic_candidate_order() {
        let mut s = ScanState::default();
        for src in [5u32, 1, 3] {
            for p in 0..11u16 {
                s.track_port(ip(src), ip(9), 1000 + p, detail());
            }
        }
        let got: Vec<u32> = s
            .port_scan_candidates(10)
            .into_iter()
            .map(|(src, _, _)| match src {
                Ip::V4(v) => v,
                _ => 0,
            })
            .collect();
        assert_eq!(got, vec![1, 3, 5]);
    }
}
