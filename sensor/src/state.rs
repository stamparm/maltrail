//! Per-worker state. Everything a worker touches while processing a packet lives here, so
//! the packet path never takes a lock and never shares a cache line with another worker.
//!
//! Heuristic state is therefore fragmented across workers; `CAPTURE_FANOUT_MODE` decides how
//! (`source` keeps every packet of a host on one worker, `hash` keeps a flow on one worker).

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use crate::addr::Ip;
use crate::config::Config;
use crate::heuristics::dns_exhaustion::DnsExhaustion;
use crate::heuristics::dns_tunneling::DnsTunneling;
use crate::heuristics::nxdomain::NxCounters;
use crate::heuristics::scan::ScanState;
use crate::lru::LruMap;
use crate::meta::MetaStore;
use crate::metrics::WorkerMetrics;
use crate::output::EventSink;
use crate::packet::dlt::DltLearner;
use crate::settings::{self, Statics};
use crate::trails::TrailView;
use crate::whitelist::Whitelist;

/// A connection as (client, client port, server, server port) - the key a held event waits under.
pub type Conn = (Ip, u16, Ip, u16);

/// What a held event waits for, and so what the answer adds to its trail (process.rs:outcome).
#[derive(Debug, Clone)]
pub enum Await {
    /// A flagged HTTP request, with its TCP sequence number: the server's status line, "(HTTP 404)".
    Http(u32),
    /// A listed domain's DNS query: the resolver's answer, "(NXDOMAIN)" - or, with addresses, `Connect`.
    Answer,
    /// The client contacting one of the addresses its lookup returned, "(connected 1.2.3.4:443)". Held under
    /// `(client, 0, client, 0)`: the client's next connection may go to any of them, on any port.
    Connect(Box<[Ip]>),
    /// The SYN to a listed address: its SYN-ACK "(connected)" or RST "(refused)".
    Syn,
    /// Connected; the server name in the client's TLS greeting, "(connected, asked for pubsub.example.tv)".
    Hello,
}

impl Await {
    /// The trail annotation for an answer that did not come: the facts known by then, or nothing. `over`:
    /// the whole wait passed. Cut short by the sensor stopping, nobody knows if one was on its way. `seen`:
    /// connections of that client do reach this sensor (`Held::sees`), so the missing one was not made.
    pub fn timed_out(&self, over: bool, seen: bool) -> Option<String> {
        match self {
            Await::Http(_) | Await::Answer => None,
            Await::Syn => over.then(|| "no answer".to_string()),
            Await::Hello => Some("connected".to_string()),
            Await::Connect(addrs) => {
                Some(format!("resolved {}{}", addr_list(addrs), if over && seen { ", no connection" } else { "" }))
            }
        }
    }
}

/// "1.2.3.4" or "1.2.3.4 +2".
pub fn addr_list(addrs: &[Ip]) -> String {
    match addrs {
        [] => String::new(),
        [one] => one.render().as_str().to_string(),
        [first, rest @ ..] => format!("{} +{}", first.render().as_str(), rest.len()),
    }
}

pub struct Shared {
    /// Events waiting for what answers them (`Held`).
    pub held: Held,
    pub outcomes: Outcomes,
    pub names: Names,
    /// Addresses of this machine that are not private: a server watching itself (`WorkerState::ours`).
    pub own: Vec<Ip>,
    /// `ScanState::track_udp`: who recently sent UDP to whom, so a reply is not counted as a probe.
    pub udp_sent: Box<[std::sync::atomic::AtomicU64]>,
    /// Per domain, from every source.
    pub dns_exhaustion: std::sync::Mutex<DnsExhaustion>,
    /// Per name, from every resolver; and consults `dns_exhaustion`, which the queries fill.
    pub nxdomain: std::sync::Mutex<NxCounters>,
    /// The signs of each device of ours: a beacon is seen by its own worker, a failed name by the resolver's.
    pub devices: std::sync::Mutex<crate::heuristics::device::Devices>,
    /// How many devices of ours there are, for the heartbeat.
    pub seen: Seen,
    /// Failed-name (DGA) counters shared across workers so resolvers on different workers agree.
    pub failed_names: std::sync::Mutex<crate::heuristics::nxdomain::FailedNames>,
    /// The same rhythm in questions for a name that does not exist, shared for the same reason.
    pub dead_names: std::sync::Mutex<crate::heuristics::beacon::BeaconTracker>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            held: Held::default(),
            outcomes: Outcomes::default(),
            names: Names::default(),
            own: Vec::new(),
            udp_sent: (0..crate::heuristics::scan::UDP_SENT_SLOTS).map(|_| Default::default()).collect(),
            dns_exhaustion: Default::default(),
            nxdomain: Default::default(),
            devices: Default::default(),
            seen: Seen::default(),
            failed_names: Default::default(),
            dead_names: Default::default(),
        }
    }
}

/// How many devices of ours connected or asked for a name, in a day. Only the number: a bit for each address says
/// whether it was counted already, and which address set it cannot be told.
pub struct Seen {
    day: std::sync::atomic::AtomicU64,
    bits: [Box<[std::sync::atomic::AtomicU64]>; 2], // even and odd days
}

/// ponytail: 16 KB a day, exact enough up to half a million devices, more bits if anybody has more.
const SEEN_BITS: u64 = 1 << 17;

impl Default for Seen {
    fn default() -> Self {
        let day = || (0..SEEN_BITS / 64).map(|_| Default::default()).collect();
        Seen { day: Default::default(), bits: [day(), day()] }
    }
}

impl Seen {
    /// Once a connection and a question. IPv6 is left out: a device has many of these addresses, and an IPv4 one too.
    #[inline]
    pub fn note(&self, ip: Ip, own: &[Ip], sec: u64) {
        let Ip::V4(v) = ip else { return };
        if ip.is_localhost() || !(ip.is_local() || own.contains(&ip)) {
            return;
        }
        let day = sec / 86400;
        let before = self.day.load(Relaxed);
        if day > before && self.day.compare_exchange(before, day, Relaxed, Relaxed).is_ok() {
            for (parity, bits) in self.bits.iter().enumerate() {
                if day != before + 1 || parity as u64 == day % 2 {
                    bits.iter().for_each(|word| word.store(0, Relaxed));
                }
            }
        }
        let bit = (u64::from(v).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40) % SEEN_BITS;
        let word = &self.bits[(day % 2) as usize][(bit / 64) as usize];
        if word.load(Relaxed) & (1 << (bit % 64)) == 0 {
            word.fetch_or(1 << (bit % 64), Relaxed);
        }
    }

    /// Of today or the day before, whichever saw more: a day that has just begun says little.
    pub fn count(&self) -> u64 {
        let of = |bits: &[std::sync::atomic::AtomicU64]| {
            let set: u64 = bits.iter().map(|word| u64::from(word.load(Relaxed).count_ones())).sum();
            let free = (SEEN_BITS - set).max(1) as f64 / SEEN_BITS as f64;
            (-free.ln() * SEEN_BITS as f64).round() as u64 // two addresses can share a bit
        };
        of(&self.bits[0]).max(of(&self.bits[1]))
    }
}

/// A shared table's lock. A worker that panicked mid-update leaves at worst one stale entry, never a
/// reason to stop the others.
pub fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

type Waiting = crate::fasthash::FastMap<Conn, std::collections::VecDeque<(u64, Await, Vec<crate::event::Event>)>>;

/// Events held for the answer that completes them - a flagged request's status line, a listed name's DNS
/// answer and the connection after it, a SYN's SYN-ACK - by connection and in order (a response answers the
/// oldest request waiting on its connection, as HTTP/1.1 pipelining requires). SHARED by all capture
/// workers: with `source` fanout the question lands on the client's worker and its answer on the other
/// side's, so a per-worker table matched about 1 in N. The lock is taken to hold - only for a detection -
/// and to collect only while `waiting` says something is held, so the per-packet path stays lock-free.
pub struct Held {
    waiting: std::sync::atomic::AtomicUsize,
    held: std::sync::Mutex<Waiting>,
    /// Clients that a server on the internet was seen answering. A mirror port often shows a Wi-Fi device
    /// asking the DNS server and none of its connections, which go straight to the router: a phone's lookup
    /// said "no connection" whatever the phone did next.
    seen: std::sync::Mutex<LruMap<Ip, ()>>,
    /// How far a server had read when it answered a flagged request (its acknowledgement number), and until when that holds.
    answered: std::sync::Mutex<LruMap<Conn, (u32, u64)>>,
}

impl Default for Held {
    fn default() -> Self {
        Held {
            waiting: Default::default(),
            held: Default::default(),
            seen: std::sync::Mutex::new(LruMap::new(HELD_MAX)),
            answered: std::sync::Mutex::new(LruMap::new(HELD_MAX)),
        }
    }
}

impl Held {
    /// Holds `events` until `until`; hands them back when the table is full (write them now, never drop them).
    pub fn hold(
        &self,
        conn: Conn,
        until: u64,
        awaits: Await,
        mut events: Vec<crate::event::Event>,
        merge: bool,
    ) -> Option<Vec<crate::event::Event>> {
        let mut held = lock(&self.held);
        // A throttled event is in a summary anyway: it never takes the room of one that is not.
        if held.len() >= HELD_MAX / 2 || held.get(&conn).is_some_and(|queue| queue.len() >= THROTTLED_PER_CONN) {
            events.retain(|e| e.throttled.is_none());
            if events.is_empty() {
                return None;
            }
        }
        if held.len() >= HELD_MAX && !held.contains_key(&conn) {
            return Some(events);
        }
        let queue = held.entry(conn).or_default();
        // `merge`: these belong with the newest entry, the same request's (see process.rs:hold_answer).
        if merge {
            if let Some(newest) =
                queue.back_mut().filter(|e| matches!((&e.1, &awaits), (Await::Http(_), Await::Http(_))))
            {
                newest.2.append(&mut events);
                return None;
            }
        }
        queue.push_back((until, awaits, events));
        self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        None
    }

    /// The server answered a flagged request, and had read up to `ack`.
    pub fn answers(&self, conn: Conn, ack: u32, sec: u64) {
        lock(&self.answered).insert(conn, (ack, sec + RESENT_SECS));
    }

    /// Is it a request the client only sent again, as TCP does when an acknowledgement is late? The server reads
    /// it once, so it was one more attack in the log, and one nobody answered.
    pub fn resent(&self, conn: &Conn, seq: u32, sec: u64, events: &[crate::event::Event]) -> bool {
        let same = |e: &(u64, Await, Vec<crate::event::Event>)| {
            matches!(e.1, Await::Http(at) if at == seq)
                && e.2.iter().map(|e| &e.trail).eq(events.iter().map(|e| &e.trail))
        };
        if lock(&self.held).get(conn).is_some_and(|queue| queue.iter().any(same)) {
            return true;
        }
        lock(&self.answered).get(conn).is_some_and(|(ack, until)| {
            // a connection is at most this far into itself: an earlier one of the same ports is no measure
            sec <= *until && (1..=0xffff).contains(&ack.wrapping_sub(seq))
        })
    }

    /// `client` got an answer from the internet: its connections pass this sensor. Remembered for the
    /// clients of held lookups, the only ones it is asked of.
    pub fn sees(&self, client: Ip) {
        if lock(&self.held).contains_key(&(client, 0, client, 0)) {
            lock(&self.seen).insert(client, ());
        }
    }

    /// Connections something is held for.
    pub fn len(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Nothing is held: what an answer would look for cannot be there.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The oldest entry waiting on `conn` that `answers` accepts - every such entry when `all` (a SYN
    /// retransmitted after a second was logged again, and one SYN-ACK answers both).
    pub fn take(
        &self,
        conn: &Conn,
        all: bool,
        answers: impl Fn(&Await) -> bool,
    ) -> Vec<(Await, Vec<crate::event::Event>)> {
        if self.waiting.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut held = lock(&self.held);
        let Some(queue) = held.get_mut(conn) else { return Vec::new() };
        let mut out = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            if answers(&queue[i].1) {
                out.extend(queue.remove(i).map(|(_, awaits, events)| (awaits, events)));
                if !all {
                    break;
                }
            } else {
                i += 1;
            }
        }
        if queue.is_empty() {
            held.remove(conn);
            self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        }
        out
    }

    /// The entries whose wait is over as of `now` (all of them when `all`), with what is known of them.
    pub fn due(&self, now: u64, all: bool) -> Vec<(Option<String>, Vec<crate::event::Event>)> {
        if self.waiting.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut held = lock(&self.held);
        let mut seen = lock(&self.seen);
        let mut out = Vec::new();
        held.retain(|conn, queue| {
            queue.retain_mut(|(until, awaits, events)| {
                let over = *until <= now;
                // No wait is this long: the clock went back (NTP, a resumed VM). It would be held until it is there again.
                let set_back = *until > now.saturating_add(2 * CONNECT_WAIT_SECS);
                if all || over || set_back {
                    out.push((awaits.timed_out(over, seen.get(&conn.0).is_some()), std::mem::take(events)));
                    return false;
                }
                true
            });
            !queue.is_empty()
        });
        self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        // in the order they happened, not the map's: the log stays deterministic
        out.sort_by_key(|(_, events)| events.first().map(|e| (e.sec, e.usec)));
        out
    }
}

/// How long a flagged request's events wait for the response (seconds of the packet/flush clock).
pub const HTTP_HOLD_SECS: u64 = 2;
/// How long after the answer a request can still be sent again.
const RESENT_SECS: u64 = 10;

/// How long a listed name's query waits for the DNS answer, and then for the client to contact an address
/// it returned; how long a SYN to a listed address waits for its SYN-ACK or RST (SYN retries at 1 s, 3 s).
pub const ANSWER_WAIT_SECS: u64 = 3;
pub const CONNECT_WAIT_SECS: u64 = 10;
pub const SYN_WAIT_SECS: u64 = 3;

/// How long a connection to a listed address waits for the client's TLS ClientHello, and the name in it.
pub const HELLO_WAIT_SECS: u64 = 2;

/// Connections held at once. Past it the events are written at once, unannotated - never dropped, never
/// delayed further.
pub const HELD_MAX: usize = 4096;

/// Entries waiting on one connection before its throttled events are no longer held.
const THROTTLED_PER_CONN: usize = 16;

/// The answers each threat got today ("connected", "NXDOMAIN", "HTTP 200"), so that the first of each is
/// written even when its event is throttled (process.rs:write_annotated). Shared, as `Held` is.
pub struct Outcomes(std::sync::Mutex<LruMap<u64, ()>>);

impl Default for Outcomes {
    fn default() -> Self {
        Outcomes(std::sync::Mutex::new(LruMap::new(4 * HELD_MAX)))
    }
}

impl Outcomes {
    /// Records the answer `note` to `event`: true for the first of its kind today. The addresses and names in
    /// it make no other kind.
    pub fn is_new(&self, event: &crate::event::Event, note: &str) -> bool {
        use std::hash::{Hash, Hasher};
        let kind = if note.starts_with("HTTP ") { note } else { note.split([' ', ',']).next().unwrap_or(note) };
        let mut h = crate::fasthash::FxHasher::default();
        (crate::throttle::threat(event), event.sec / 86_400, kind).hash(&mut h);
        let mut outcomes = lock(&self.0);
        let key = h.finish();
        let new = outcomes.get(&key).is_none();
        if new {
            outcomes.insert(key, ());
        }
        new
    }
}

/// Entries in `Names`: ~100 bytes each, so ~400 KB.
pub const NAMES_CAP: usize = 4096;

/// `(client, address) -> name` the client resolved (DNS answer) or asked the server for (SNI), named in
/// the beaconing event (#19667). Shared: a DNS answer lands on the resolver's worker. Locked once per remembered answer and once per beaconing event, never per plain packet.
pub struct Names(std::sync::Mutex<LruMap<(Ip, Ip), Box<str>>>);

impl Default for Names {
    fn default() -> Self {
        Names(std::sync::Mutex::new(LruMap::new(NAMES_CAP)))
    }
}

impl Names {
    /// `client` reached each of `addrs` by `name`; the non-local ones are kept. One lock for a whole DNS
    /// answer, and an allocation only when the name for a pair changes.
    pub fn remember(&self, client: Ip, name: &str, addrs: impl IntoIterator<Item = Ip>) {
        let mut map = lock(&self.0);
        for addr in addrs {
            if addr.is_local() || addr.is_localhost() {
                continue;
            }
            let key = (client, addr);
            if map.get(&key).map_or(true, |n| **n != *name) {
                map.insert(key, name.into());
            }
        }
    }

    pub fn get(&self, client: Ip, addr: Ip) -> Option<Box<str>> {
        lock(&self.0).get(&(client, addr)).cloned()
    }
}

/// `_last_syn` / `_last_udp` — the whole 5-tuple plus the second, compared by value for
/// burst suppression.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowStamp {
    pub sec: u64,
    pub src: Ip,
    pub src_port: u16,
    pub dst: Ip,
    pub dst_port: u16,
}

pub struct WorkerState {
    pub id: usize,
    pub cfg: Arc<Config>,
    pub statics: &'static Statics,
    pub whitelist: Arc<Whitelist>,
    pub trails: TrailView,
    pub sink: EventSink,
    pub metrics: WorkerMetrics,
    pub dlt: DltLearner,

    // --- burst suppression ---
    pub last_syn: Option<FlowStamp>,
    pub last_logged_syn: Option<FlowStamp>,
    pub last_udp: Option<FlowStamp>,
    /// Payload hash of the packet `last_udp` describes. The 5-tuple alone cannot tell two
    /// different datagrams of one socket apart, and suppressing the second silently drops a
    /// DNS query that was never parsed - see `payload_digest` in process.rs.
    pub last_udp_payload: u64,
    /// Reused buffer for the DNS question name (`process::dns_packet`).
    pub dns_name: String,
    pub last_logged_udp: Option<FlowStamp>,
    /// `(sec, src, dst, qtype, name)` of the last DNS question that produced an event: the A and
    /// AAAA questions of one dual-stack lookup are one detection, not two (`process::dns_name`).
    pub last_dns_hit: Option<(u64, Ip, Ip, u16, String)>,

    // --- caches (core/datatype.py:LRUDict, capacity MAX_CACHE_ENTRIES) ---
    /// `_result_cache[(CACHE_TYPE.DOMAIN, query)] = False` — known-clean domains.
    pub domain_clean: LruMap<String, ()>,
    /// `_result_cache[(CACHE_TYPE.DOMAIN_WHITELISTED, query)]`
    pub domain_whitelisted: LruMap<String, u32>,
    /// `_result_cache[(CACHE_TYPE.USER_AGENT, ua)]` — `None` == cached negative.
    pub user_agent: LruMap<String, Option<String>>,
    /// `_result_cache[(CACHE_TYPE.PATH, path)]` — empty == cached negative.
    pub path_findings: LruMap<String, String>,
    /// `_result_cache[(CACHE_TYPE.POST_DATA, body)]`
    pub post_findings: LruMap<String, String>,
    /// `_result_cache[part]` — DGA entropy/consonant verdicts keyed by the bare label.
    pub dga_findings: LruMap<String, Option<String>>,
    /// `_result_cache[(CACHE_TYPE.LOCAL_PREFIX, "")]` — sticky, not part of the LRU.
    pub local_prefix_cache: Option<String>,
    pub local_prefix6_cache: Option<u64>,

    // --- heuristic accumulators ---
    /// `_connect_sec` — the last second for which the sweep ran.
    pub connect_sec: u64,
    /// The second carried by the most recent packet. Used to close throttle windows on the same
    /// clock the events are stamped with, so a replay behaves exactly like live traffic.
    pub last_sec: u64,
    pub scan: ScanState,
    pub dns_tunneling: DnsTunneling,
    /// Periodic-beacon detection (heuristics/beacon.rs).
    pub beacon: crate::heuristics::beacon::BeaconTracker,
    /// The last DNS server of ours that answered, already in `Shared::devices`.
    pub last_resolver: Option<Ip>,
    /// ClientHellos split across TCP segments or QUIC Initials (protocols/hello.rs).
    pub hello: crate::protocols::hello::Assembler,
    /// What all workers share. See `Shared`.
    pub shared: Arc<Shared>,
    /// Set only while a question that waits for its answer is examined (an HTTP request, a DNS query, a SYN):
    /// the events it emits, admitted by this worker's throttle and held together (process.rs:emit, `Held`).
    pub pending: Option<Vec<crate::event::Event>>,
    /// Set only while a client's request or ClientHello is examined: its endpoints, so `emit` can tell a
    /// malware indicator an outsider sent IN (dropped) from one leaving (process.rs:inbound_malware).
    pub client_request: Option<crate::process::Endpoints>,
    /// Sequence and acknowledgement number of the TCP segment being examined.
    pub tcp_at: (u32, u32),
    /// TCP messages split across segments, examined again once whole (protocols/stream.rs).
    pub streams: crate::protocols::stream::Streams,
    pub dedup: crate::protocols::stream::Dedup,
    /// (flow, trail) pairs the per-segment pass fired on flows with a slot; a short ring.
    pub stream_fired: Vec<u64>,

    /// `LOG_DIR/meta.sqlite` — the condensed observable store (`core/meta.py`). Per worker and
    /// unsynchronised; drained on the worker's
    /// housekeeping tick. Disabled unless `USE_CONDENSED_STORAGE` is on.
    pub meta: MetaStore,
}

impl WorkerState {
    pub fn new(
        id: usize,
        cfg: Arc<Config>,
        whitelist: Arc<Whitelist>,
        trails: TrailView,
        sink: EventSink,
    ) -> WorkerState {
        let cap = settings::MAX_CACHE_ENTRIES;
        // The domain caches are the ones that thrash (a DGA flood queries a fresh name every
        // packet); the rest keep the default size because they are keyed by far less diverse values.
        let domain_cap = cfg.domain_cache_entries;
        let meta = MetaStore::for_config(&cfg);
        WorkerState {
            id,
            cfg,
            statics: settings::statics(),
            whitelist,
            trails,
            sink,
            metrics: WorkerMetrics::default(),
            dlt: DltLearner::default(),
            last_syn: None,
            last_logged_syn: None,
            last_udp: None,
            last_udp_payload: 0,
            dns_name: String::with_capacity(256),
            last_logged_udp: None,
            last_dns_hit: None,
            // Second-sighting admission: see `LruMap::insert_if_seen_before`. These two are the
            // caches a DGA flood hammers with names it never repeats, where the insert cost the
            // sensor more than recomputing the verdict.
            domain_clean: LruMap::new(domain_cap).with_admission_filter(4096),
            domain_whitelisted: LruMap::new(domain_cap).with_admission_filter(4096),
            user_agent: LruMap::new(cap),
            path_findings: LruMap::new(cap),
            post_findings: LruMap::new(cap),
            dga_findings: LruMap::new(cap),
            local_prefix_cache: None,
            local_prefix6_cache: None,
            connect_sec: 0,
            last_sec: 0,
            scan: ScanState::default(),
            dns_tunneling: DnsTunneling::default(),
            beacon: Default::default(),
            last_resolver: None,
            hello: Default::default(),
            shared: Arc::default(),
            pending: None,
            client_request: None,
            tcp_at: (0, 0),
            streams: Default::default(),
            dedup: crate::protocols::stream::Dedup::Off,
            stream_fired: Vec::new(),
            meta,
        }
    }

    /// Adopts reloaded trails, and forgets the names found clean in the old ones: a name asked for again and
    /// again never left that cache, so a listing that arrived later was never matched. The other caches
    /// hold verdicts of regexes and of the whitelist, which a reload does not change.
    pub fn refresh_trails(&mut self) {
        if self.trails.refresh() {
            self.domain_clean.clear();
        }
    }

    /// Whitelist verdict for a domain, through the result cache.
    pub fn check_domain_whitelisted(&mut self, query: &str) -> bool {
        self.check_domain_whitelist_depth(query) != 0
    }

    /// Label count of the most specific whitelisted entry matching `query` (0 = none), cached.
    /// The depth rather than a bare verdict is what longest-match precedence needs: an
    /// exact-name trail more specific than the whitelisted ancestor that used to suppress it
    /// is allowed to fire (`process.rs`). For every verdict-only caller, non-zero is `true`.
    pub fn check_domain_whitelist_depth(&mut self, query: &str) -> u32 {
        let h = self.domain_whitelisted.hash_of(query);
        if let Some(v) = self.domain_whitelisted.get_hashed(h, query) {
            return *v;
        }
        let token = crate::whitelist::whitelist_domain_token(query);
        let result = self.whitelist.check_domain_member_depth(token);
        self.domain_whitelisted.insert_if_seen_before_hashed(h, query, result);
        result
    }

    /// `_get_local_prefix()`. The counts are maintained incrementally by `ScanState`, so this is
    /// O(distinct prefixes) instead of O(tracked source addresses) — it used to render every
    /// tracked address to a `String` once per second.
    pub fn local_prefix(&mut self) -> String {
        match self.scan.local_prefix() {
            Some(best) => {
                self.local_prefix_cache = Some(best.clone());
                best
            }
            // Fall back to the last non-empty value cached, then to '_', which no address starts with.
            None => self.local_prefix_cache.clone().unwrap_or_else(|| "_".to_string()),
        }
    }

    /// Is `ip` a host of ours: private, this machine, or in the network learned from who connects out (a site
    /// whose hosts have public addresses).
    pub fn ours(&mut self, ip: Ip) -> bool {
        self.surely_ours(ip) || self.in_learned_network(ip)
    }

    pub fn surely_ours(&self, ip: Ip) -> bool {
        ip.is_local() || self.shared.own.contains(&ip)
    }

    /// A device of this network, for the network memory. For a public IPv4 address only this machine's own is
    /// certain; IPv6 has no private space to go by, there the learned prefix says it. A quiet network can learn
    /// a visitor's, so nothing that accuses a device (`device_sign`) asks here.
    pub fn is_device(&mut self, ip: Ip) -> bool {
        !ip.is_localhost() && (self.surely_ours(ip) || matches!(ip, Ip::V6(_)) && self.in_learned_network(ip))
    }

    pub fn in_learned_network(&mut self, ip: Ip) -> bool {
        match ip {
            Ip::V4(_) => ip.render().as_str().starts_with(self.local_prefix().as_str()),
            Ip::V6(v) => {
                self.local_prefix6_cache = self.scan.local_prefix6().or(self.local_prefix6_cache);
                self.local_prefix6_cache == Some(crate::heuristics::scan::site6(v))
            }
        }
    }

    /// Does an outsider talk to a host of ours? What is known for sure decides first: the learned network
    /// can be the visitor's own when nobody else connected lately.
    pub fn comes_in(&mut self, src: Ip, dst: Ip) -> bool {
        if self.surely_ours(src) || self.surely_ours(dst) {
            return !self.surely_ours(src);
        }
        self.in_learned_network(dst) && !self.in_learned_network(src)
    }

    pub fn heuristics_enabled(&self) -> bool {
        self.cfg.use_heuristics
    }

    pub fn heuristic_enabled(&self, name: &str) -> bool {
        self.cfg.heuristic_enabled(name)
    }

    /// Is `name` worth remembering for a beaconing event (state.rs:Names)? Only while the heuristic runs,
    /// and only a name that cannot break the event's trail. Asked once per DNS answer, not per address.
    pub fn wants_name(&self, name: &str) -> bool {
        self.cfg.use_heuristics && self.heuristic_enabled("beaconing") && settings::is_valid_dns_name(name)
    }
}
