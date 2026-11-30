//! Per-worker state. Everything a worker touches while processing a packet lives here, so
//! the packet path never takes a lock and never shares a cache line with another worker.
//!
//! Heuristic state is therefore fragmented across workers; `CAPTURE_FANOUT_MODE` decides how
//! (`source` keeps every packet of a host on one worker, `hash` keeps a flow on one worker).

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

/// An HTTP connection as (client, client port, server, server port).
pub type HttpConn = (Ip, u16, Ip, u16);

/// What every capture worker shares. With `source` fanout a host's packets stay on one worker, so the
/// per-source heuristics need nothing shared - but a request lands on the client's worker and its answer on
/// the server's, and evidence counted per domain comes from many sources at once. Kept here, each piece
/// would see about 1 in N of what it correlates (tests/multi_worker_shared_tables.rs).
pub struct Shared {
    pub http: HttpHold,
    pub names: Names,
    /// `ScanState::track_udp`: who recently sent UDP to whom, so a reply is not counted as a probe.
    pub udp_sent: Box<[std::sync::atomic::AtomicU64]>,
    /// Per domain, from every source.
    pub dns_exhaustion: std::sync::Mutex<DnsExhaustion>,
    /// Per name, from every resolver; and consults `dns_exhaustion`, which the queries fill.
    pub nxdomain: std::sync::Mutex<NxCounters>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            http: HttpHold::default(),
            names: Names::default(),
            udp_sent: (0..crate::heuristics::scan::UDP_SENT_SLOTS).map(|_| Default::default()).collect(),
            dns_exhaustion: Default::default(),
            nxdomain: Default::default(),
        }
    }
}

/// A shared table's lock. A worker that panicked mid-update leaves at worst one stale entry, never a
/// reason to stop the others.
pub fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

type Held = crate::fasthash::FastMap<HttpConn, std::collections::VecDeque<(u64, Vec<crate::event::Event>)>>;

/// Events of flagged HTTP requests, by connection and in request order, waiting up to `HTTP_HOLD_SECS` for
/// the server's status line (process.rs:http_response); a response answers the oldest request waiting on
/// its connection, as HTTP/1.1 pipelining requires. The lock is taken to hold a flagged request - rare -
/// and to collect on an HTTP response only while `waiting` says something is held, so the per-packet path
/// stays lock-free.
#[derive(Default)]
pub struct HttpHold {
    waiting: std::sync::atomic::AtomicUsize,
    held: std::sync::Mutex<Held>,
}

impl HttpHold {
    /// Holds one request's `events` until `until`; hands them back when the table is full (write them now,
    /// never drop them).
    pub fn hold(
        &self,
        conn: HttpConn,
        until: u64,
        events: Vec<crate::event::Event>,
    ) -> Option<Vec<crate::event::Event>> {
        let mut held = lock(&self.held);
        if held.len() >= HTTP_HELD_MAX && !held.contains_key(&conn) {
            return Some(events);
        }
        held.entry(conn).or_default().push_back((until, events));
        self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        None
    }

    /// The events of the oldest request waiting on `conn`, if any.
    pub fn take(&self, conn: &HttpConn) -> Option<Vec<crate::event::Event>> {
        if self.waiting.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return None;
        }
        let mut held = lock(&self.held);
        let queue = held.get_mut(conn)?;
        let (_, events) = queue.pop_front()?;
        if queue.is_empty() {
            held.remove(conn);
            self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        }
        Some(events)
    }

    /// The events whose wait is over as of `now` (all of them when `all`).
    pub fn due(&self, now: u64, all: bool) -> Vec<crate::event::Event> {
        if self.waiting.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut held = lock(&self.held);
        let mut out = Vec::new();
        held.retain(|_, queue| {
            while queue.front().is_some_and(|(until, _)| all || *until <= now) {
                out.extend(queue.pop_front().map(|(_, events)| events).unwrap_or_default());
            }
            !queue.is_empty()
        });
        self.waiting.store(held.len(), std::sync::atomic::Ordering::Release);
        out
    }
}

/// How long a flagged request's events wait for the response (seconds of the packet/flush clock).
pub const HTTP_HOLD_SECS: u64 = 2;

/// Connections held at once. Past it a request's events are written at once, without a status - never
/// dropped, never delayed further.
pub const HTTP_HELD_MAX: usize = 4096;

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
    /// ClientHellos split across TCP segments or QUIC Initials (protocols/hello.rs).
    pub hello: crate::protocols::hello::Assembler,
    /// What all workers share. See `Shared`.
    pub shared: Arc<Shared>,
    /// Set only while `http_request` runs: the events it emits, admitted by this worker's throttle and
    /// held together until the server answers (process.rs:emit).
    pub http_pending: Option<Vec<crate::event::Event>>,
    /// Set only while a client's request or ClientHello is examined: its endpoints, so `emit` can tell a
    /// malware indicator an outsider sent IN (dropped) from one leaving (process.rs:inbound_malware).
    pub client_request: Option<crate::process::Endpoints>,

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
            connect_sec: 0,
            last_sec: 0,
            scan: ScanState::default(),
            dns_tunneling: DnsTunneling::default(),
            beacon: Default::default(),
            hello: Default::default(),
            shared: Arc::default(),
            http_pending: None,
            client_request: None,
            meta,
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
