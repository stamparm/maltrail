//! The condensed observable store — `LOG_DIR/meta.sqlite`.
//!
//! Port of `core/meta.py`. One cumulative row per distinct thing seen on the wire (a domain OR
//! an IP) with `first_seen` / `last_seen` / `count`, so the server can answer "have I EVER seen
//! this, since when, how often" — novelty checks, and retro-hunting a newly published IOC
//! against traffic that predates it — without keeping any raw traffic.
//!
//! # This file's shape is a contract, not an implementation detail
//!
//! `core/httpd.py`'s `/meta` endpoint reads this database through `core/meta.py:lookup()`, and
//! an operator may run the Maltrail server against a store this sensor wrote (that is the whole
//! point of writing it). So the schema, the key encoding and the journal mode are all fixed by
//! `core/meta.py` and reproduced exactly:
//!
//! * `WITHOUT ROWID`, primary key on `observable`, columns in the same order.
//! * IPs are stored as **4/16-byte BLOBs**, domains as **TEXT**. `lookup()` decides which to
//!   probe by parsing the query string, so an IP written as text would simply never be found.
//! * `journal_mode=DELETE`, **not WAL**. The sensor writes as root and the server usually reads
//!   as a non-root user; WAL would require that reader to create the `-shm` sidecar, which it
//!   cannot, and it would silently fall back to an empty result.
//! * The file is chmod'd world-readable for the same uid-split reason.
//! * The merge keeps `flags` from the first sighting, takes `MIN(first_seen)` / `MAX(last_seen)`
//!   and adds `count`. `core/meta.py` spells it `INSERT OR IGNORE` + `UPDATE` so it runs on SQLite
//!   older than 3.24; the sensor's bundled SQLite does the same as one upsert. The file is the
//!   same either way - the statement is not part of the format.
//! * Flushes append to `observables_delta` (same columns, plain rowid table, indexed on
//!   `observable`), which is folded into `observables` past `DELTA_MAX_ROWS` and on each prune (not
//!   at shutdown, see `flush`). Readers combine both. The table is additive: a store from before it gains it
//!   on the first flush, and an older reader that ignores it only sees counts as of the last fold.
//! * Schema 2 adds, all additively (a v1 store is upgraded in place on its first write):
//!   - `peer`: a recent LOCAL address on the other side (the latest client that used a name, the
//!     first host that talked to an address in the latest window), so "seen" also says "by whom";
//!   - `days` (main table only): on how many distinct UTC days the observable was seen. The fold
//!     counts the delta's distinct days and does not count the main row's last day twice. A row
//!     carried over from v1 starts at the lower bound its first/last seen allow (1 or 2);
//!   - `dns_pairs` (+ `dns_pairs_delta`): local passive DNS, which name resolved to which address;
//!   - `contacts` (+ `contacts_delta`): every LOCAL host that used a name, or opened a TCP connection to
//!     an address elsewhere, with its first and last time. `peer` is one of them, this is all of them.
//!     An address that only knocked from outside has no row here.
//!
//! # Concurrency
//!
//! Each worker owns a `MetaStore` and fills it lock-free on the packet path. Draining it is NOT
//! done on the worker: the write took 0.6-0.7 s at 200k keys on NVMe (more on an SD card, plus
//! up to `busy_timeout` waiting on another writer), and a capture thread that stops draining for
//! that long overflows its ring. A worker hands its window to one writer thread instead
//! (`writer()`) and goes back to capturing. Windows arrive out of order, which the merge's
//! `MIN`/`MAX` exist for. Counts are best-effort under a crash.
//!
//! # Cost
//!
//! The packet path does one bump per endpoint and one per DNS name, keyed by the *native* `Ip` —
//! no address is rendered to text until a key is first inserted, and never on a repeat sighting.
//! An IPv4 endpoint seen recently is found through `Recent`, a direct-mapped array, and only
//! otherwise through the map: the two map lookups were 161 of the 1,131 instructions an ICMP
//! echo cost (callgrind, refnet's ICMP), and are ~55 this way. Everything else happens once a
//! minute, off the packet path.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};

use rusqlite::{Connection, OpenFlags};

use crate::addr::Ip;
use crate::fasthash::{FastMap, StrMap};
use crate::settings;

/// Addresses kept of one name in a window. They are searched one by one, and whoever answers decides how
/// many there are: 1,000 forged answers a second for one name kept a CPU busy and the events late.
const MAX_PAIRS_PER_NAME: usize = 256;

/// `flags` bit 0 — the observable is a DNS name rather than an address.
pub const FLAG_DNS: u8 = 0x1;
/// `flags` bits 1-2 — scope of an address observable.
pub const SCOPE_LOCAL: u8 = 0x1;
pub const SCOPE_REMOTE: u8 = 0x2;

/// One aggregate row, in memory.
#[derive(Clone, Copy, Debug)]
struct Row {
    flags: u8,
    first_seen: u64,
    last_seen: u64,
    count: u64,
}

impl Row {
    #[inline]
    fn new(flags: u8, sec: u64) -> Row {
        Row { flags, first_seen: sec, last_seen: sec, count: 1 }
    }

    #[inline]
    fn bump(&mut self, sec: u64) {
        // last_seen is assigned unconditionally rather than taking a max: within one worker the
        // packet clock only moves forward, and the max is applied in SQL where windows really can arrive out of order.
        self.last_seen = sec;
        self.count += 1;
    }
}

/// A row and its `peer`. Address rows keep their peers in a parallel vector instead
/// (`MetaStore::ip_peers`): carried inside the row, a peer doubled the 32-byte row the packet path
/// bumps, which cost 4 ns of the 14 ns an `observe_conn` takes.
type PeerRow = (Row, Option<Ip>);

/// Which local host used what, for the `contacts` table: by name, and by (address, host).
#[derive(Default)]
struct Contacts {
    names: StrMap<String, Vec<(Ip, Row)>>,
    ips: StrMap<(Ip, Ip), Row>,
    rows: usize,
}

/// Is `ip` a host of this network, for `peer`.
#[inline]
pub fn is_local_peer(ip: Ip) -> bool {
    ip.is_local() && !ip.is_localhost()
}

/// Per-worker aggregate plus everything needed to drain it.
pub struct MetaStore {
    enabled: bool,
    db_path: PathBuf,
    /// The window's addresses and their rows, in the order first seen; `index` finds one.
    ips: Vec<(Ip, Row)>,
    /// `peer` of each row of `ips`, same positions.
    ip_peers: Vec<Option<Ip>>,
    index: FastMap<Ip, u32>,
    recent: Recent,
    /// Seeded hasher: these keys are attacker-chosen DNS names.
    names: StrMap<String, PeerRow>,
    /// DNS answers: queried name -> the addresses it resolved to (at most `dns::MAX_ADDRS` per
    /// answer). Keyed by name so a repeat answer is found without allocating.
    pairs: StrMap<String, Vec<(Ip, Row)>>,
    pair_rows: usize,
    contacts: Contacts,
    max_window_keys: usize,
    flush_period: u64,
    last_flush: u64,
    /// New keys refused because the window cap was already reached. Folded into the sensor's
    /// `state_saturations` metric, so an operator sees "the sensor is dropping detail" without
    /// having to know which structure filled up.
    pub saturations: u64,
    /// Rows merged into SQLite, and flushes that failed, as counted by the writer thread.
    results: Arc<FlushResults>,
}

/// Where recently seen IPv4 addresses are in `MetaStore::ips`: direct-mapped, by a multiplicative
/// hash of the address, so finding one is a multiply, one load and a compare. A slot holds the
/// address and its position plus one (0: empty), and a newer address simply takes the slot over;
/// whatever is not here is in `index`. 8 KB, cleared with the window it points into.
struct Recent(Box<[(u32, u32); RECENT_SLOTS]>);

const RECENT_SLOTS: usize = 1024;

impl Recent {
    fn new() -> Recent {
        Recent(Box::new([(0, 0); RECENT_SLOTS]))
    }

    #[inline]
    fn slot(v4: u32) -> usize {
        (u64::from(v4).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - RECENT_SLOTS.trailing_zeros())) as usize
    }

    #[inline]
    fn get(&self, v4: u32) -> Option<usize> {
        let (addr, at) = self.0[Recent::slot(v4)];
        (at != 0 && addr == v4).then(|| at as usize - 1)
    }

    #[inline]
    fn set(&mut self, v4: u32, at: usize) {
        self.0[Recent::slot(v4)] = (v4, at as u32 + 1);
    }

    fn clear(&mut self) {
        self.0.fill((0, 0));
    }
}

/// What became of one store's windows, written by the writer thread.
#[derive(Default)]
struct FlushResults {
    flushed: AtomicU64,
    /// The in-RAM window is lost when a flush fails; a locked store is tried `LOCKED_TRIES` times first.
    errors: AtomicU64,
}

/// One drained window on its way to the writer, or a request to say when it has caught up.
enum Job {
    Write {
        db_path: PathBuf,
        ips: Vec<(Ip, Row)>,
        ip_peers: Vec<Option<Ip>>,
        names: StrMap<String, PeerRow>,
        pairs: StrMap<String, Vec<(Ip, Row)>>,
        contacts: Contacts,
        results: Arc<FlushResults>,
    },
    Barrier(mpsc::Sender<()>),
    /// `prune()`, run here so a prune never contends with a window for the write lock.
    Prune {
        db_path: PathBuf,
        max_rows: usize,
        reply: mpsc::Sender<rusqlite::Result<usize>>,
    },
}

/// Set once shutdown is requested: a fold or an eviction not yet started is skipped, and one in
/// progress is interrupted (rolled back whole, redone at the next prune), so the last window is not
/// stuck behind it on the way out.
static STOP: AtomicBool = AtomicBool::new(false);

/// The connection a fold or an eviction is running on, for `request_stop()` to interrupt.
static RUNNING: Mutex<Option<rusqlite::InterruptHandle>> = Mutex::new(None);

/// Called by the main thread once shutdown is requested. Not from the signal handler:
/// `sqlite3_interrupt` is thread-safe, not async-signal-safe.
pub fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
    if let Ok(running) = RUNNING.lock() {
        if let Some(handle) = running.as_ref() {
            handle.interrupt();
        }
    }
}

/// Windows waiting for the writer. A worker never blocks on it: past this many, a window is
/// counted as saturation and dropped, like any other refusal to grow without bound.
const WRITER_BACKLOG: usize = 8;

/// How often a window is tried on a store somebody else holds, 8 s (`busy_timeout`) each: two minutes.
/// A reader keeps one snapshot for its whole answer, longer than 8 s on a slow disk, and a commit waits
/// for it. Bounded, so a reader that hangs is reported instead of filling the backlog in silence.
const LOCKED_TRIES: u32 = 15;

/// The one thread that writes `meta.sqlite`, started on first use.
fn writer() -> &'static Mutex<mpsc::SyncSender<Job>> {
    static WRITER: OnceLock<Mutex<mpsc::SyncSender<Job>>> = OnceLock::new();
    WRITER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Job>(WRITER_BACKLOG);
        std::thread::Builder::new()
            .name("meta-writer".into())
            .spawn(move || {
                for job in rx {
                    match job {
                        Job::Write { db_path, ips, ip_peers, names, pairs, contacts, results } => {
                            let rows =
                                (ips.len() + names.len() + pairs.values().map(Vec::len).sum::<usize>() + contacts.rows)
                                    as u64;
                            match write(&db_path, &ips, &ip_peers, &names, &pairs, &contacts, false) {
                                Ok(()) => {
                                    results.flushed.fetch_add(rows, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    results.errors.fetch_add(1, Ordering::Relaxed);
                                    crate::output::log_error(
                                        &format!("network memory: {rows} names and addresses could not be saved ({e})"),
                                        true,
                                    );
                                }
                            }
                        }
                        Job::Barrier(done) => {
                            let _ = done.send(());
                        }
                        Job::Prune { db_path, max_rows, reply } => {
                            let done = prune_now(&db_path, max_rows, &STOP);
                            if done.as_ref().is_err_and(is_damaged) {
                                set_aside(&db_path);
                            }
                            let _ = reply.send(done);
                        }
                    }
                }
            })
            .expect("spawn the meta.sqlite writer");
        Mutex::new(tx)
    })
}

impl MetaStore {
    /// A disabled store. Every hot-path method is a single predictable branch.
    pub fn disabled() -> MetaStore {
        MetaStore {
            enabled: false,
            db_path: PathBuf::new(),
            ips: Vec::new(),
            ip_peers: Vec::new(),
            index: FastMap::default(),
            recent: Recent::new(),
            names: StrMap::default(),
            pairs: StrMap::default(),
            pair_rows: 0,
            contacts: Contacts::default(),
            max_window_keys: settings::CONDENSED_MAX_WINDOW_KEYS,
            flush_period: settings::CONDENSED_FLUSH_PERIOD,
            last_flush: 0,
            saturations: 0,
            results: Arc::default(),
        }
    }

    /// `core/meta.py:configure()`.
    pub fn new(db_path: PathBuf, max_window_keys: usize, flush_period: u64) -> MetaStore {
        MetaStore {
            enabled: true,
            db_path,
            max_window_keys: if max_window_keys == 0 { settings::CONDENSED_MAX_WINDOW_KEYS } else { max_window_keys },
            flush_period: if flush_period == 0 { settings::CONDENSED_FLUSH_PERIOD } else { flush_period },
            ..MetaStore::disabled()
        }
    }

    /// Build the store a worker should use for this configuration.
    pub fn for_config(cfg: &crate::config::Config) -> MetaStore {
        if !cfg.use_condensed_storage {
            return MetaStore::disabled();
        }
        MetaStore::new(
            meta_db_path(&cfg.log_dir),
            settings::CONDENSED_MAX_WINDOW_KEYS,
            settings::CONDENSED_FLUSH_PERIOD,
        )
    }

    /// How many other devices opened a connection to `ip`, and since when `but` does. None: not known.
    pub fn others(&self, ip: Ip, but: Ip) -> Option<(usize, Option<i64>)> {
        if !self.enabled || !self.db_path.exists() {
            return None;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let con = Connection::open_with_flags(&self.db_path, flags).ok()?;
        let _ = con.busy_timeout(std::time::Duration::from_millis(20)); // a worker waits here: no answer is fine
        let sql = "SELECT host, MIN(first_seen) FROM (SELECT host, first_seen FROM contacts WHERE observable = ?1 \
                   UNION ALL SELECT host, first_seen FROM contacts_delta WHERE observable = ?1) GROUP BY host LIMIT 1000";
        let mut query = con.prepare(sql).ok()?;
        let rows = query.query_map([pack_ip(ip).as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)));
        let (own, mut others, mut first) = (pack_ip(but), 0, None);
        for row in rows.ok()? {
            let (host, since) = row.ok()?;
            if host.as_slice() == own.as_slice() {
                first = Some(since);
            } else {
                others += 1;
            }
        }
        // no word of this address at all, not even from the one who asks: that is not "only this device"
        (others > 0 || first.is_some()).then_some((others, first))
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub fn pending(&self) -> usize {
        self.held() + self.contacts.rows
    }

    /// What the window cap counts. `contacts` has a limit of its own, half of it: a flood of names has two rows for
    /// each, and in one budget the network's memory of names would be half as long as it was.
    fn held(&self) -> usize {
        self.ips.len() + self.names.len() + self.pair_rows
    }

    /// Hot path: record both endpoints of a connection. `core/meta.py:observe_conn()`.
    #[inline]
    pub fn observe_conn(&mut self, src: Ip, dst: Ip, sec: u64) {
        if !self.enabled {
            return;
        }
        self.observe_ip(dst, sec, src);
        self.observe_ip(src, sec, dst);
    }

    /// `other` is the far end. It becomes the row's `peer` (when local) only as the window's row is
    /// created: setting it on every sighting cost 4 ns of the 14 ns this call takes. So for an
    /// address `peer` is "the first local host that talked to it in the latest window".
    #[inline]
    fn observe_ip(&mut self, ip: Ip, sec: u64, other: Ip) {
        if let Ip::V4(v4) = ip {
            if let Some(at) = self.recent.get(v4) {
                self.ips[at].1.bump(sec);
                return;
            }
        }
        self.observe_ip_slow(ip, sec, other);
    }

    /// Not in `recent`: the map, and a new row if the address is new.
    #[inline(never)]
    fn observe_ip_slow(&mut self, ip: Ip, sec: u64, other: Ip) {
        let at = if let Some(&at) = self.index.get(&ip) {
            let at = at as usize;
            self.ips[at].1.bump(sec);
            at
        } else {
            if is_junk_ip(ip) {
                return;
            }
            if self.held() >= self.max_window_keys {
                self.saturations += 1;
                return;
            }
            let at = self.ips.len();
            self.ips.push((ip, Row::new(ip_flags(ip), sec)));
            self.ip_peers.push(is_local_peer(other).then_some(other));
            self.index.insert(ip, at as u32);
            at
        };
        if let Ip::V4(v4) = ip {
            self.recent.set(v4, at);
        }
    }

    /// The window's address rows, leaving it empty.
    fn take_ips(&mut self) -> (Vec<(Ip, Row)>, Vec<Option<Ip>>) {
        self.index.clear();
        self.recent.clear();
        (std::mem::take(&mut self.ips), std::mem::take(&mut self.ip_peers))
    }

    /// Hot path: record a domain name seen on the wire (asked over DNS, or named in SNI / an HTTP
    /// `Host`), with the local client that used it when there is one.
    #[inline]
    pub fn observe_dns(&mut self, name: &str, sec: u64, client: Ip) {
        if !self.enabled || name.is_empty() {
            return;
        }
        self.observe_dns_by(name, sec, is_local_peer(client).then_some(client));
    }

    /// `observe_dns` for a caller that knows whether the client is a device of ours (`WorkerState::is_device`).
    #[inline]
    pub fn observe_dns_by(&mut self, name: &str, sec: u64, peer: Option<Ip>) {
        if !self.enabled || name.is_empty() {
            return;
        }
        if let Some(host) = peer {
            self.contact(name, host, sec);
        }
        if let Some((row, last)) = self.names.get_mut(name) {
            row.bump(sec);
            if peer.is_some() {
                *last = peer;
            }
            return;
        }
        if self.held() >= self.max_window_keys {
            self.saturations += 1;
            return;
        }
        self.names.insert(name.to_string(), (Row::new(FLAG_DNS, sec), peer));
    }

    fn contact(&mut self, name: &str, host: Ip, sec: u64) {
        let full = self.contacts.rows >= self.max_window_keys / 2;
        if let Some(hosts) = self.contacts.names.get_mut(name) {
            if let Some((_, row)) = hosts.iter_mut().find(|(h, _)| *h == host) {
                row.bump(sec);
                return;
            }
        }
        if full {
            self.saturations += 1;
            return;
        }
        self.contacts.rows += 1;
        let new = (host, Row::new(0, sec));
        match self.contacts.names.get_mut(name) {
            Some(hosts) => hosts.push(new),
            None => {
                self.contacts.names.insert(name.to_string(), vec![new]);
            }
        }
    }

    /// `src` opens a TCP connection to `dst`: once per SYN, not per packet.
    /// ponytail: UDP to a bare address is not remembered by host, it would be a map lookup per packet
    pub fn observe_open(&mut self, src: Ip, dst: Ip, sec: u64) {
        if !is_local_peer(src) || is_local_peer(dst) {
            return;
        }
        self.observe_open_by(src, dst, sec);
    }

    /// `observe_open` for a caller that knows that `src` is a device of ours and `dst` is not.
    pub fn observe_open_by(&mut self, src: Ip, dst: Ip, sec: u64) {
        if !self.enabled || is_junk_ip(dst) {
            return;
        }
        if let Some(row) = self.contacts.ips.get_mut(&(dst, src)) {
            row.bump(sec);
        } else if self.contacts.rows >= self.max_window_keys / 2 {
            self.saturations += 1;
        } else {
            self.contacts.rows += 1;
            self.contacts.ips.insert((dst, src), Row::new(0, sec));
        }
    }

    /// Hot path: `name` resolved to `addr` in a successful DNS answer (local passive DNS).
    #[inline]
    pub fn observe_dns_pair(&mut self, name: &str, addr: Ip, sec: u64) {
        if !self.enabled || name.is_empty() {
            return;
        }
        let full = self.held() >= self.max_window_keys;
        if let Some(addrs) = self.pairs.get_mut(name) {
            if let Some((_, row)) = addrs.iter_mut().find(|(a, _)| *a == addr) {
                row.bump(sec);
            } else if full || addrs.len() >= MAX_PAIRS_PER_NAME {
                self.saturations += 1;
            } else {
                addrs.push((addr, Row::new(0, sec)));
                self.pair_rows += 1;
            }
            return;
        }
        if full {
            self.saturations += 1;
            return;
        }
        self.pairs.insert(name.to_string(), vec![(addr, Row::new(0, sec))]);
        self.pair_rows += 1;
    }

    /// The window's passive-DNS rows, leaving it empty.
    fn take_pairs(&mut self) -> StrMap<String, Vec<(Ip, Row)>> {
        self.pair_rows = 0;
        std::mem::take(&mut self.pairs)
    }

    /// Drain into SQLite if the flush period has elapsed. `now` is wall-clock seconds.
    pub fn maybe_flush(&mut self, now: u64) {
        if !self.enabled || self.pending() == 0 {
            return;
        }
        if self.last_flush == 0 {
            self.last_flush = now;
            return;
        }
        if now >= self.last_flush && now - self.last_flush < self.flush_period {
            // the clock may go back
            return;
        }
        self.last_flush = now;
        self.flush_async();
    }

    /// Hand this worker's aggregate to the writer thread and return at once. `core/meta.py:flush()`.
    ///
    /// A store locked by a reader is tried again (`LOCKED_TRIES`), until a stop is requested. Any other
    /// failure loses the window: the alternative is an unbounded in-RAM backlog on a host whose disk has
    /// gone read-only, which would turn a degraded auxiliary index into an OOM of the sensor itself.
    /// The error is logged, and the counter is exported.
    pub fn flush_async(&mut self) {
        if !self.enabled || self.pending() == 0 {
            return;
        }
        let rows = self.pending() as u64;
        let (ips, ip_peers) = self.take_ips();
        let names = std::mem::take(&mut self.names);
        let pairs = self.take_pairs();
        let contacts = std::mem::take(&mut self.contacts);
        let (db_path, results) = (self.db_path.clone(), self.results.clone());
        let job = Job::Write { db_path, ips, ip_peers, names, pairs, contacts, results };
        let sent = match writer().lock() {
            Ok(tx) => tx.try_send(job).is_ok(),
            Err(_) => false,
        };
        if !sent {
            self.saturations += rows;
        }
    }

    /// `flush_async()`, then wait until the writer has stored everything handed to it so far -
    /// for the last window on the way out, and for tests that read the file back.
    pub fn flush(&mut self) {
        if !self.enabled {
            return;
        }
        // Appended, not folded. A fold rewrites about twice the file, and on tripice's USB stick
        // that outlasted the 10 s main waits for a worker on the way out: the process exited
        // inside the transaction, so the fold AND this last window were rolled back by the next
        // writer. Readers combine both tables, and prune folds on every trail-update cycle.
        let (ips, ip_peers) = self.take_ips();
        let names = std::mem::take(&mut self.names);
        let pairs = self.take_pairs();
        let contacts = std::mem::take(&mut self.contacts);
        let (db_path, results) = (self.db_path.clone(), self.results.clone());
        let job = Job::Write { db_path, ips, ip_peers, names, pairs, contacts, results };
        // Blocking here is right: nothing is capturing any more, and this window is the tail.
        let tx = match writer().lock() {
            Ok(tx) => tx.clone(),
            Err(_) => return,
        };
        let _ = tx.send(job);
        let (done, wait) = mpsc::channel();
        if tx.send(Job::Barrier(done)).is_ok() {
            let _ = wait.recv();
        }
    }

    /// Rows merged into SQLite so far.
    pub fn flushed(&self) -> u64 {
        self.results.flushed.load(Ordering::Relaxed)
    }

    /// Flushes that failed so far.
    pub fn flush_errors(&self) -> u64 {
        self.results.errors.load(Ordering::Relaxed)
    }
}

/// Rows the delta table may hold before a flush folds it into `observables`. Bounds the extra file
/// size (~50 B per row with its index) and the rows a lookup aggregates; a fold costs about twice
/// the file whatever the delta holds, so the larger this is the rarer that cost.
const DELTA_MAX_ROWS: i64 = 500_000;

/// Every SET expression reads the row as it was before the update, so `days` and `peer` compare
/// against the main row's OLD `last_seen`. A delta row covers one flush window (minutes), so its
/// `last_seen` day is the day it was seen on. The delta's peer replaces the main one when the delta
/// row CARRYING it is at least as recent (`core/meta.py:_read()` and `lookup()` decide the same way),
/// not when any delta row is.
const FOLD_SQL: &str = "INSERT INTO observables (observable, flags, first_seen, last_seen, count, peer, days) \
     SELECT observable, MAX(flags), MIN(first_seen), MAX(last_seen), SUM(count), \
     (SELECT p.peer FROM observables_delta p WHERE p.observable = d.observable AND p.peer IS NOT NULL ORDER BY p.last_seen DESC LIMIT 1), \
     COUNT(DISTINCT last_seen / 86400) FROM observables_delta d WHERE true GROUP BY observable \
     ON CONFLICT(observable) DO UPDATE SET \
     days = days + excluded.days - EXISTS (SELECT 1 FROM observables_delta o WHERE o.observable = excluded.observable AND o.last_seen / 86400 = observables.last_seen / 86400), \
     peer = CASE WHEN excluded.peer IS NULL THEN peer WHEN peer IS NULL \
       OR (SELECT MAX(p.last_seen) FROM observables_delta p WHERE p.observable = excluded.observable AND p.peer IS NOT NULL) >= last_seen \
       THEN excluded.peer ELSE peer END, \
     first_seen = MIN(first_seen, excluded.first_seen), \
     last_seen = MAX(last_seen, excluded.last_seen), count = count + excluded.count; \
     DELETE FROM observables_delta; \
     INSERT INTO dns_pairs (name, address, first_seen, last_seen, count) \
     SELECT name, address, MIN(first_seen), MAX(last_seen), SUM(count) FROM dns_pairs_delta WHERE true GROUP BY name, address \
     ON CONFLICT(name, address) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen), \
     last_seen = MAX(last_seen, excluded.last_seen), count = count + excluded.count; \
     DELETE FROM dns_pairs_delta; \
     INSERT INTO contacts (observable, host, first_seen, last_seen, count) \
     SELECT observable, host, MIN(first_seen), MAX(last_seen), SUM(count) FROM contacts_delta WHERE true GROUP BY observable, host \
     ON CONFLICT(observable, host) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen), \
     last_seen = MAX(last_seen, excluded.last_seen), count = count + excluded.count; \
     DELETE FROM contacts_delta;";

/// Page cache for a fold or an eviction: 64 MB (the default is 2 MB). With the default the dirty
/// pages spilled to the file mid-transaction, which takes the EXCLUSIVE lock early and shuts readers
/// out for the rest of it: on tripice's USB stick (800k rows, a day's 170k-row delta) the fold held
/// readers off 45 s, and 18 s with this, most of it with readers still served. Chunking it was
/// measured too and is worse: random keys make every chunk rewrite most of the file's pages.
const FOLD_CACHE_KB: i64 = 65_536;

/// `sql` as one IMMEDIATE transaction that `request_stop()` can interrupt. Ok(false) when stopped
/// (before it began, or rolled back mid-way).
fn interruptible(con: &Connection, sql: &str, stop: &AtomicBool) -> rusqlite::Result<bool> {
    con.pragma_update(None, "cache_size", -FOLD_CACHE_KB)?;
    if let Ok(mut running) = RUNNING.lock() {
        *running = Some(con.get_interrupt_handle());
    }
    let result = if stop.load(Ordering::Relaxed) {
        Ok(false)
    } else {
        con.execute_batch(&format!("BEGIN IMMEDIATE; {sql} COMMIT;")).map(|()| true)
    };
    if let Ok(mut running) = RUNNING.lock() {
        *running = None;
    }
    match result {
        Err(e) => {
            let _ = con.execute_batch("ROLLBACK");
            if stop.load(Ordering::Relaxed) {
                Ok(false)
            } else {
                Err(e)
            }
        }
        done => done,
    }
}

/// Fold both delta tables into the main ones.
fn fold(con: &Connection, stop: &AtomicBool) -> rusqlite::Result<bool> {
    interruptible(con, FOLD_SQL, stop)
}

/// Is somebody else holding the store? Then nothing of the transaction was stored.
fn is_locked(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked))
}

/// Is the file itself broken (half a disk write, a bad stick)? It never heals by itself.
fn is_damaged(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt))
}

/// Puts a damaged store aside, so that the next window starts a new one. Without it nothing was
/// remembered any more, for good. The journal goes first: SQLite would play it into the new file.
fn set_aside(db_path: &Path) {
    let name = |suffix: &str| PathBuf::from(format!("{}{suffix}", db_path.display()));
    let _ = std::fs::remove_file(name("-journal"));
    let done = match std::fs::rename(db_path, name(".damaged")) {
        Ok(()) => "a new one is started, the old file is kept beside it".to_string(),
        Err(e) => format!("and could not be replaced ({e})"),
    };
    crate::output::log_error(&format!("network memory '{}' is damaged, {done}", db_path.display()), false);
}

/// `append_and_fold()`, on a new file when the old one is damaged.
fn write(
    db_path: &Path,
    ips: &[(Ip, Row)],
    ip_peers: &[Option<Ip>],
    names: &StrMap<String, PeerRow>,
    pairs: &StrMap<String, Vec<(Ip, Row)>>,
    contacts: &Contacts,
    fold: bool,
) -> rusqlite::Result<()> {
    match append_and_fold(db_path, ips, ip_peers, names, pairs, contacts, fold) {
        Err(e) if is_damaged(&e) => {
            set_aside(db_path);
            append_and_fold(db_path, ips, ip_peers, names, pairs, contacts, fold)
        }
        done => done,
    }
}

/// One window into SQLite, tried again while the store is locked, and the fold when one is due.
fn append_and_fold(
    db_path: &Path,
    ips: &[(Ip, Row)],
    ip_peers: &[Option<Ip>],
    names: &StrMap<String, PeerRow>,
    pairs: &StrMap<String, Vec<(Ip, Row)>>,
    contacts: &Contacts,
    fold: bool,
) -> rusqlite::Result<()> {
    let mut tries = 1;
    let (con, held) = loop {
        match append(db_path, ips, ip_peers, names, pairs, contacts) {
            Err(e) if is_locked(&e) && tries < LOCKED_TRIES && !STOP.load(Ordering::Relaxed) => tries += 1,
            done => break done?,
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    // The window is stored first: a fold that fails or is interrupted does not take it along. A fold
    // that found the store locked is no failed flush either: it is due again at the next one.
    if fold || held > DELTA_MAX_ROWS {
        match self::fold(&con, &STOP) {
            Err(e) if is_locked(&e) => {}
            done => {
                done?;
            }
        }
    }
    Ok(())
}

/// One window into SQLite, as a single transaction. The connection and the rows the delta now holds.
///
/// The window is APPENDED to `observables_delta`, not upserted into `observables`. Upserting
/// rewrote every 4 KB page a changed row sat on, twice (journal + file): on tripice 371 changed
/// rows, ~9 KB of data, cost 2.8 MB per flush, and at the 2M-row cap a flush cost ~2x the file
/// (76 MB) whatever it held. Appended, the same window is 0.16 MB. The pages are rewritten once
/// per fold instead of once per flush.
fn append(
    db_path: &Path,
    ips: &[(Ip, Row)],
    ip_peers: &[Option<Ip>],
    names: &StrMap<String, PeerRow>,
    pairs: &StrMap<String, Vec<(Ip, Row)>>,
    contacts: &Contacts,
) -> rusqlite::Result<(Connection, i64)> {
    let mut con = open_rw(db_path)?;
    // IMMEDIATE, not the default DEFERRED: this transaction only ever writes, and taking the
    // reserved lock up front is what lets `busy_timeout` do its job. A deferred transaction
    // that upgrades from read to write mid-way can be handed SQLITE_BUSY without the busy
    // handler being consulted at all, because SQLite cannot rule out a deadlock — which with
    // a server pruning the same file would show up as sporadic lost windows.
    let tx = con.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    {
        let mut append = tx.prepare_cached(
            "INSERT INTO observables_delta (observable, flags, first_seen, last_seen, count, peer) VALUES (?, ?, ?, ?, ?, ?)",
        )?;
        for ((ip, row), peer) in ips.iter().zip(ip_peers.iter().chain(std::iter::repeat(&None))) {
            let key = pack_ip(*ip);
            let peer = peer.map(pack_ip);
            append.execute(rusqlite::params![
                key.as_slice(),
                row.flags,
                row.first_seen as i64,
                row.last_seen as i64,
                row.count as i64,
                peer.as_ref().map(PackedIp::as_slice)
            ])?;
        }
        for (name, (row, peer)) in names {
            let peer = peer.map(pack_ip);
            append.execute(rusqlite::params![
                name,
                row.flags,
                row.first_seen as i64,
                row.last_seen as i64,
                row.count as i64,
                peer.as_ref().map(PackedIp::as_slice)
            ])?;
        }
        let mut append = tx.prepare_cached(
            "INSERT INTO dns_pairs_delta (name, address, first_seen, last_seen, count) VALUES (?, ?, ?, ?, ?)",
        )?;
        for (name, addrs) in pairs {
            for (addr, row) in addrs {
                append.execute(rusqlite::params![
                    name,
                    pack_ip(*addr).as_slice(),
                    row.first_seen as i64,
                    row.last_seen as i64,
                    row.count as i64
                ])?;
            }
        }
        let mut append = tx.prepare_cached(
            "INSERT INTO contacts_delta (observable, host, first_seen, last_seen, count) VALUES (?, ?, ?, ?, ?)",
        )?;
        let mut contact = |key: &dyn rusqlite::ToSql, host: Ip, row: &Row| {
            let (first, last, count) = (row.first_seen as i64, row.last_seen as i64, row.count as i64);
            append.execute(rusqlite::params![key, pack_ip(host).as_slice(), first, last, count]).map(|_| ())
        };
        for (name, hosts) in &contacts.names {
            for (host, row) in hosts {
                contact(name, *host, row)?;
            }
        }
        for ((ip, host), row) in &contacts.ips {
            contact(&pack_ip(*ip).as_slice(), *host, row)?;
        }
    }
    // MAX(rowid) is a B-tree edge read, and the table is emptied by every fold, so it is the row count.
    let held: i64 = tx.query_row(
        "SELECT MAX((SELECT IFNULL(MAX(rowid), 0) FROM observables_delta), (SELECT IFNULL(MAX(rowid), 0) FROM dns_pairs_delta), \
         (SELECT IFNULL(MAX(rowid), 0) FROM contacts_delta))",
        [],
        |r| r.get(0),
    )?;
    tx.commit()?;
    Ok((con, held))
}

/// `os.path.join(config.LOG_DIR, META_DB_FILENAME)`.
pub fn meta_db_path(log_dir: &Path) -> PathBuf {
    log_dir.join(settings::META_DB_FILENAME)
}

/// `core/meta.py:_JUNK_IPS` + `_is_mcast()` — never worth a row.
#[inline]
fn is_junk_ip(ip: Ip) -> bool {
    match ip {
        // 0.0.0.0, 255.255.255.255, and 224.0.0.0/4.
        Ip::V4(v) => v == 0 || v == u32::MAX || matches!((v >> 24) as u8, 224..=239),
        // `::`, and ff00::/8.
        Ip::V6(v) => v == 0 || (v >> 120) as u8 == 0xff,
    }
}

/// `core/meta.py:_flags_ip()`.
///
/// The IPv4 half is `core/common.py:is_local()`. The IPv6 half is *not* — meta.py applies its own
/// rule to the **rendered** address (`"::1"`, or a `fe`/`fc`/`fd` prefix), and this reproduces it
/// on the same rendering (`Ip::render()` matches `core/addr.py:inet_ntoa6()` quirks and all), so
/// the two implementations agree on every address including the odd ones.
#[inline]
fn ip_flags(ip: Ip) -> u8 {
    let local = match ip {
        Ip::V4(_) => ip.is_local(),
        Ip::V6(_) => {
            let text = ip.render();
            let s = text.as_str();
            s == "::1"
                || matches!(
                    s.as_bytes().first().zip(s.as_bytes().get(1)),
                    Some((b'f', b'e')) | Some((b'f', b'c')) | Some((b'f', b'd'))
                )
        }
    };
    // kind bit stays 0 (== ip)
    (if local { SCOPE_LOCAL } else { SCOPE_REMOTE }) << 1
}

/// `core/meta.py:_pack()` for addresses: the raw network-order bytes.
#[inline]
fn pack_ip(ip: Ip) -> PackedIp {
    match ip {
        Ip::V4(v) => PackedIp::V4(v.to_be_bytes()),
        Ip::V6(v) => PackedIp::V6(v.to_be_bytes()),
    }
}

enum PackedIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl PackedIp {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            PackedIp::V4(b) => b,
            PackedIp::V6(b) => b,
        }
    }
}

/// Open the store for writing, creating and initialising it if needed. `core/meta.py:_connect()`.
fn open_rw(path: &Path) -> rusqlite::Result<Connection> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut path = path.to_path_buf();
    // Whoever owns LOG_DIR could point a root sensor at any file. SQLite refuses a link anywhere in
    // the path, and LOG_DIR may well be reached through one (/var on macOS), so that is resolved first.
    #[cfg(unix)]
    if let (Some(Ok(folder)), Some(file)) = (path.parent().map(Path::canonicalize), path.file_name()) {
        path = folder.join(file);
        flags |= OpenFlags::SQLITE_OPEN_NOFOLLOW;
    }
    let path = path.as_path();
    let con = Connection::open_with_flags(path, flags)?;
    // See the module header: DELETE (rollback journal), never WAL.
    con.pragma_update(None, "journal_mode", "DELETE")?;
    con.pragma_update(None, "synchronous", "NORMAL")?;
    con.busy_timeout(std::time::Duration::from_millis(8000))?;
    install_schema(&con)?;
    // World-readable like the daily event logs: the sensor writes this as root and the server
    // typically reads it as a non-root user.
    make_readable(path);
    Ok(con)
}

pub const SCHEMA_VERSION: i64 = 2;

/// Create what is missing, and upgrade a v1 store in place: the two v2 columns are added inside
/// one IMMEDIATE transaction (the writer thread and a prune may both get here first), and the
/// rows carried over get the `days` lower bound their first/last seen allow.
fn install_schema(con: &Connection) -> rusqlite::Result<()> {
    con.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS observables (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, peer BLOB, days INTEGER DEFAULT 1, PRIMARY KEY(observable)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS observables_delta (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, peer BLOB);
         CREATE INDEX IF NOT EXISTS observables_delta_key ON observables_delta (observable);
         CREATE TABLE IF NOT EXISTS dns_pairs (name TEXT, address BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(name, address)) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS dns_pairs_address ON dns_pairs (address);
         CREATE TABLE IF NOT EXISTS dns_pairs_delta (name TEXT, address BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER);
         CREATE INDEX IF NOT EXISTS dns_pairs_delta_key ON dns_pairs_delta (name);
         CREATE INDEX IF NOT EXISTS dns_pairs_delta_address ON dns_pairs_delta (address);
         CREATE TABLE IF NOT EXISTS contacts (observable, host BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable, host)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS contacts_delta (observable, host BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER);
         CREATE INDEX IF NOT EXISTS contacts_delta_key ON contacts_delta (observable);
         CREATE TABLE IF NOT EXISTS meta_info (key TEXT PRIMARY KEY, value);
         INSERT OR IGNORE INTO meta_info (key, value) VALUES ('schema_version', {SCHEMA_VERSION});"
    ))?;
    let has = |table: &str, column: &str| -> rusqlite::Result<bool> {
        con.query_row("SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2", [table, column], |r| {
            r.get::<_, i64>(0)
        })
        .map(|n| n > 0)
    };
    if has("observables", "days")? && has("observables_delta", "peer")? {
        return Ok(());
    }
    con.execute_batch("BEGIN IMMEDIATE")?;
    let upgrade = || -> rusqlite::Result<()> {
        if !has("observables", "peer")? {
            con.execute_batch("ALTER TABLE observables ADD COLUMN peer BLOB")?;
        }
        if !has("observables", "days")? {
            con.execute_batch(
                "ALTER TABLE observables ADD COLUMN days INTEGER DEFAULT 1;
                 UPDATE observables SET days = CASE WHEN last_seen / 86400 > first_seen / 86400 THEN 2 ELSE 1 END;",
            )?;
        }
        if !has("observables_delta", "peer")? {
            con.execute_batch("ALTER TABLE observables_delta ADD COLUMN peer BLOB")?;
        }
        con.execute("UPDATE meta_info SET value = ?1 WHERE key = 'schema_version'", [SCHEMA_VERSION])?;
        Ok(())
    };
    match upgrade() {
        Ok(()) => con.execute_batch("COMMIT"),
        Err(e) => {
            let _ = con.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Make the aggregate world-readable, so a sensor dropped to an unprivileged user can read what
/// a privileged updater wrote.
///
/// Nothing to do on Windows: there is no POSIX mode there, and the ACL a file inherits from its
/// directory is what governs instead.
fn make_readable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // On an open file, not by name: a link put there meanwhile would have its target opened up.
        let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path) else { return };
        if file.metadata().is_ok_and(|meta| meta.permissions().mode() & 0o777 != 0o644) {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// One aggregate row as the read side sees it. `core/meta.py:lookup()`'s dict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub observable: String,
    /// `"dns"` or `"ip"`.
    pub kind: &'static str,
    /// `"local"`, `"remote"`, or `""`.
    pub scope: &'static str,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: i64,
    /// Distinct UTC days seen on (0 for an address read from a v1 store).
    pub days: i64,
    /// The latest local address on the other side, rendered.
    pub peer: Option<String>,
}

/// Read side: an O(1) primary-key lookup, exactly what `/meta` performs.
///
/// This is a port of `core/meta.py:lookup()` rather than a convenience wrapper, and it exists so
/// the writer above can be tested against the semantics the server actually applies — in
/// particular the key classification, which decides whether an observable is probed as a BLOB or
/// as TEXT. Written as text, an address would be stored perfectly and found never.
pub fn lookup(db_path: &Path, observable: &str) -> Option<Observation> {
    if observable.is_empty() || !db_path.exists() {
        return None;
    }
    // Read-only, like the server: no journal sidecar is created, so this works when the file is
    // root-owned and the reader is not.
    let con = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .ok()?;
    let row = |flags: i64, first_seen: i64, last_seen: i64, count: i64, days: i64, peer: Option<Vec<u8>>| Observation {
        observable: observable.to_string(),
        kind: if flags as u8 & FLAG_DNS != 0 { "dns" } else { "ip" },
        scope: match (flags >> 1) as u8 & 0x3 {
            SCOPE_LOCAL => "local",
            SCOPE_REMOTE => "remote",
            _ => "",
        },
        first_seen,
        last_seen,
        count,
        days,
        peer: peer.and_then(|b| match b.len() {
            4 => Some(Ip::V4(u32::from_be_bytes(b[..4].try_into().ok()?)).render().as_str().to_string()),
            16 => Some(Ip::V6(u128::from_be_bytes(b[..16].try_into().ok()?)).render().as_str().to_string()),
            _ => None,
        }),
    };
    // The main row and the not-yet-folded delta rows, combined the way a fold would combine them
    // (`FOLD_SQL`). The tests only read stores this sensor wrote, so always schema 2.
    const SQL: &str = "SELECT MAX(flags), MIN(first_seen), MAX(last_seen), SUM(count), \
        IFNULL((SELECT days FROM observables WHERE observable = ?1), 0) \
          + (SELECT COUNT(DISTINCT last_seen / 86400) FROM observables_delta WHERE observable = ?1) \
          - EXISTS (SELECT 1 FROM observables m JOIN observables_delta o ON o.observable = m.observable \
                    WHERE m.observable = ?1 AND o.last_seen / 86400 = m.last_seen / 86400), \
        (SELECT peer FROM (SELECT peer, last_seen FROM observables WHERE observable = ?1 \
                           UNION ALL SELECT peer, last_seen FROM observables_delta WHERE observable = ?1) \
         WHERE peer IS NOT NULL ORDER BY last_seen DESC LIMIT 1) \
        FROM (SELECT flags, first_seen, last_seen, count FROM observables WHERE observable = ?1 \
        UNION ALL SELECT flags, first_seen, last_seen, count FROM observables_delta WHERE observable = ?1) HAVING COUNT(*) > 0";
    // A v1 store (not yet written by this version) has no `days`/`peer`, and maybe no delta table.
    const SQL_V1: &str = "SELECT flags, first_seen, last_seen, count, 0, NULL FROM observables WHERE observable = ?1";
    let v2 =
        con.query_row("SELECT 1 FROM pragma_table_info('observables') WHERE name = 'days'", [], |_| Ok(())).is_ok();
    let sql = if v2 { SQL } else { SQL_V1 };
    // `core/meta.py:_pack_lookup()`: an IP if it parses as one, otherwise a domain. Deliberately
    // NOT `parse_canonical_ip()` — that one additionally requires the text to be Maltrail's own
    // rendering of the address, which is right for trail keys but wrong here: a user typing
    // `2001:0db8::1` into /meta means the same address as `2001:db8::1` and must find its row.
    let parsed = if observable.contains(':') {
        crate::addr::parse_ipv6(observable).map(Ip::V6)
    } else {
        crate::addr::addr_to_int(observable).map(Ip::V4)
    };
    let read = |r: &rusqlite::Row| Ok(row(r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?));
    let found = match parsed {
        Some(ip) => con.query_row(sql, [pack_ip(ip).as_slice()], read),
        None => con.query_row(sql, [observable], read),
    };
    found.ok()
}

/// `core/meta.py:_score()` — keep-worthiness: recurrence + longevity + mild recency.
fn score(count: f64, first_seen: f64, last_seen: f64) -> f64 {
    let span_days = (last_seen - first_seen).max(0.0) / 86400.0;
    (1.0 + count).log2() + (1.0 + span_days).log2() + last_seen / (30.0 * 86400.0)
}

/// `core/meta.py:prune()` — over budget, delete the lowest-scoring rows first.
///
/// An age cutoff cannot touch a fresh DGA burst, which is exactly the thing that fills this
/// store; scoring sheds `count = 1` zero-span junk and protects established low-and-slow
/// observables, which are the ones a retro-hunt is for. Returns the number of rows deleted.
///
/// Runs on the writer thread (the caller waits): run beside it, its fold held the write lock long
/// enough for a window to time out and be dropped.
pub fn prune(db_path: &Path, max_rows: usize) -> rusqlite::Result<usize> {
    let (reply, answer) = mpsc::channel();
    let job = Job::Prune { db_path: db_path.to_path_buf(), max_rows, reply };
    let tx = writer().lock().map(|tx| tx.clone());
    if let Ok(tx) = tx {
        if tx.send(job).is_ok() {
            if let Ok(result) = answer.recv() {
                return result;
            }
        }
    }
    // No writer thread to run it (it died): run it here rather than not at all.
    prune_now(db_path, max_rows, &STOP)
}

fn prune_now(db_path: &Path, max_rows: usize, stop: &AtomicBool) -> rusqlite::Result<usize> {
    if !db_path.exists() {
        return Ok(0);
    }
    // Also upgrades a v1 store: the fold names the v2 columns and tables.
    let con = open_rw(db_path)?;
    // Fold first (runs once per trail update): the budget is on all rows, and this is what keeps a
    // quiet sensor's delta table from growing towards DELTA_MAX_ROWS over weeks.
    if !fold(&con, stop)? {
        return Ok(0);
    }
    let total: i64 = con.query_row("SELECT COUNT(*) FROM observables", [], |r| r.get(0))?;
    let overflow = (total.max(0) as usize).saturating_sub(max_rows);
    // Passive DNS gets a quarter of the budget, on top: answers rotate through CDN addresses, so
    // without a bound of its own this table would grow while `observables` stays under its cap.
    let pairs: i64 = con.query_row("SELECT COUNT(*) FROM dns_pairs", [], |r| r.get(0))?;
    let pairs_overflow = (pairs.max(0) as usize).saturating_sub(max_rows / 4);
    let contacts: i64 = con.query_row("SELECT COUNT(*) FROM contacts", [], |r| r.get(0))?;
    let contacts_overflow = (contacts.max(0) as usize).saturating_sub(max_rows / 2);
    if overflow == 0 && pairs_overflow == 0 && contacts_overflow == 0 {
        return Ok(0);
    }

    con.create_scalar_function(
        "meta_score",
        3,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8 | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| Ok(score(ctx.get::<f64>(0)?, ctx.get::<f64>(1)?, ctx.get::<f64>(2)?)),
    )?;
    // WITHOUT ROWID tables have no rowid, so eviction goes by primary key. No VACUUM afterwards:
    // SQLite reuses the freed pages for the next rows, so the file stays bounded by its high-water
    // mark (measured: a 200k-row cap levels off at 1.5x a vacuumed file). VACUUM rewrote the whole
    // file under an EXCLUSIVE lock every cycle at the cap, and needed as much free space again.
    let evict = format!(
        "DELETE FROM observables WHERE observable IN (SELECT observable FROM observables ORDER BY meta_score(count, first_seen, last_seen) ASC LIMIT {overflow}); \
         DELETE FROM dns_pairs WHERE (name, address) IN (SELECT name, address FROM dns_pairs ORDER BY meta_score(count, first_seen, last_seen) ASC LIMIT {pairs_overflow}); \
         DELETE FROM contacts WHERE (observable, host) IN (SELECT observable, host FROM contacts ORDER BY meta_score(count, first_seen, last_seen) ASC LIMIT {contacts_overflow});"
    );
    Ok(if interruptible(&con, &evict, stop)? { overflow + pairs_overflow + contacts_overflow } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Ip {
        Ip::V4(u32::from_be_bytes([a, b, c, d]))
    }

    #[test]
    fn junk_filter_matches_python() {
        assert!(is_junk_ip(v4(0, 0, 0, 0)));
        assert!(is_junk_ip(v4(255, 255, 255, 255)));
        assert!(is_junk_ip(v4(239, 255, 255, 250))); // SSDP
        assert!(is_junk_ip(v4(224, 0, 0, 1)));
        assert!(!is_junk_ip(v4(223, 255, 255, 255)));
        assert!(!is_junk_ip(v4(240, 0, 0, 1)));
        assert!(!is_junk_ip(v4(8, 8, 8, 8)));
        assert!(is_junk_ip(Ip::V6(0)));
        assert!(is_junk_ip(Ip::V6(0xff02 << 112)));
        assert!(!is_junk_ip(Ip::V6(1)));
    }

    #[test]
    fn scope_flags_match_python() {
        assert_eq!(ip_flags(v4(192, 168, 0, 5)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(v4(10, 1, 2, 3)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(v4(172, 16, 0, 1)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(v4(8, 8, 8, 8)), SCOPE_REMOTE << 1);
        // ::1 and the unique-local / link-local prefixes, per meta.py's own v6 rule.
        assert_eq!(ip_flags(Ip::V6(1)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(Ip::V6(0xfe80 << 112)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(Ip::V6(0xfd00 << 112)), SCOPE_LOCAL << 1);
        assert_eq!(ip_flags(Ip::V6(0x2001_0db8 << 96)), SCOPE_REMOTE << 1);
    }

    #[test]
    fn packing_is_four_or_sixteen_bytes() {
        assert_eq!(pack_ip(v4(8, 8, 4, 4)).as_slice(), &[8, 8, 4, 4]);
        assert_eq!(pack_ip(Ip::V6(1)).as_slice().len(), 16);
    }

    #[test]
    fn score_orders_junk_below_established() {
        // 20 days of recurrence beats a one-hit name seen a moment ago.
        let established = score(500.0, 1000.0, 1000.0 + 20.0 * 86400.0);
        let one_hit = score(1.0, 100_000.0, 100_000.0);
        assert!(established > one_hit, "{established} !> {one_hit}");
    }

    #[test]
    fn it_is_saved_after_the_clock_went_back() {
        let mut store = MetaStore::new(scratch_db("clock"), 100, 60);
        let mut last = 0;
        // the first call only takes the time, the second is an hour back
        for now in [100_000, 96_400] {
            store.observe_dns("a.example", now, Ip::V4(0));
            store.maybe_flush(now);
            last = store.last_flush;
        }
        assert_eq!(last, 96_400);
    }

    #[test]
    fn disabled_store_records_nothing() {
        let mut store = MetaStore::disabled();
        store.observe_conn(v4(1, 1, 1, 1), v4(2, 2, 2, 2), 10);
        store.observe_dns("evil.com", 10, Ip::V4(0));
        assert_eq!(store.pending(), 0);
    }

    fn scratch_db(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-meta-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("meta.sqlite")
    }

    fn window(names: &[(&str, u64, u64, u64)]) -> StrMap<String, PeerRow> {
        let mut map = StrMap::default();
        for &(name, first, last, count) in names {
            map.insert(name.to_string(), (Row { flags: FLAG_DNS, first_seen: first, last_seen: last, count }, None));
        }
        map
    }

    fn rows_in(db: &Path, table: &str) -> i64 {
        Connection::open(db).unwrap().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_store_is_not_followed_but_one_to_its_folder_is() {
        let db = scratch_db("link");
        let dir = db.parent().unwrap();
        std::os::unix::fs::symlink(dir.join("victim"), &db).unwrap();
        assert!(open_rw(&db).is_err());
        assert!(!dir.join("victim").exists());
        std::fs::remove_file(&db).unwrap();
        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("logs")).unwrap();
        open_rw(&dir.join("logs").join("meta.sqlite")).unwrap();
        assert!(dir.join("real").join("meta.sqlite").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_store_from_before_the_delta_table_is_read_upgraded_and_folded() {
        let db = scratch_db("upgrade");
        // Exactly what every existing install has on disk: observables + meta_info, no delta table.
        let con = Connection::open(&db).unwrap();
        con.execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE observables (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable)) WITHOUT ROWID;
             CREATE TABLE meta_info (key TEXT PRIMARY KEY, value);
             INSERT INTO meta_info VALUES ('schema_version', 1);
             INSERT INTO observables VALUES ('evil.com', 1, 100, 200, 5);",
        )
        .unwrap();
        drop(con);
        let got = lookup(&db, "evil.com").expect("old store reads");
        assert_eq!((got.first_seen, got.last_seen, got.count), (100, 200, 5));

        // A flush appends: observables is not touched, the lookup combines both.
        write(
            &db,
            &[],
            &[],
            &window(&[("evil.com", 50, 300, 2), ("new.com", 400, 400, 1)]),
            &StrMap::default(),
            &Contacts::default(),
            false,
        )
        .unwrap();
        assert_eq!(rows_in(&db, "observables"), 1);
        assert_eq!(rows_in(&db, "observables_delta"), 2);
        let got = lookup(&db, "evil.com").unwrap();
        assert_eq!((got.first_seen, got.last_seen, got.count, got.kind), (50, 300, 7, "dns"));
        let got = lookup(&db, "new.com").unwrap();
        assert_eq!((got.first_seen, got.last_seen, got.count), (400, 400, 1));
        assert!(lookup(&db, "other.com").is_none());

        // Prune folds even under budget, and the answers do not change.
        assert_eq!(prune(&db, 1_000_000).unwrap(), 0);
        assert_eq!(rows_in(&db, "observables_delta"), 0);
        assert_eq!(rows_in(&db, "observables"), 2);
        let got = lookup(&db, "evil.com").unwrap();
        assert_eq!((got.first_seen, got.last_seen, got.count), (50, 300, 7));
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn days_and_peer_combine_main_and_delta_like_a_fold() {
        let db = scratch_db("days");
        let day = 86400;
        let peer = |d| Some(v4(192, 168, 0, d));
        let w = |name: &str, sec: u64, p: Option<Ip>| {
            let mut map = StrMap::default();
            map.insert(name.to_string(), (Row { flags: FLAG_DNS, first_seen: sec, last_seen: sec, count: 1 }, p));
            map
        };
        let none: StrMap<String, Vec<(Ip, Row)>> = StrMap::default();
        write(&db, &[], &[], &w("a.com", 10, peer(1)), &none, &Contacts::default(), true).unwrap(); // main: day 0
        write(&db, &[], &[], &w("a.com", 20, None), &none, &Contacts::default(), false).unwrap(); // delta: day 0 again
        write(&db, &[], &[], &w("a.com", 2 * day, peer(2)), &none, &Contacts::default(), false).unwrap(); // delta: day 2
        write(&db, &[], &[], &w("a.com", 2 * day + 9, None), &none, &Contacts::default(), false).unwrap(); // delta: day 2 again
        let read = lookup(&db, "a.com").unwrap();
        assert_eq!((read.count, read.days, read.peer.as_deref()), (4, 2, Some("192.168.0.2")));
        write(&db, &[], &[], &StrMap::default(), &none, &Contacts::default(), true).unwrap();
        let folded = lookup(&db, "a.com").unwrap();
        assert_eq!(folded, read, "a fold changes nothing a reader sees");
        // an older window with a peer does not displace the newer peer
        write(&db, &[], &[], &w("a.com", 5, peer(9)), &none, &Contacts::default(), true).unwrap();
        assert_eq!(lookup(&db, "a.com").unwrap().peer.as_deref(), Some("192.168.0.2"));
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn a_damaged_store_is_put_aside_and_a_new_one_started() {
        let db = scratch_db("damaged");
        let one =
            |name| write(&db, &[], &[], &window(&[(name, 1, 1, 1)]), &StrMap::default(), &Contacts::default(), false);
        std::fs::write(&db, b"this is no database at all, but long enough to be looked at as one".repeat(100)).unwrap();
        one("a.com").unwrap();
        assert!(lookup(&db, "a.com").is_some());
        // a good header with garbage behind it, as after a bad sector
        let mut bytes = std::fs::read(&db).unwrap();
        bytes[4096..].fill(0x5a);
        std::fs::write(&db, bytes).unwrap();
        one("b.com").unwrap();
        assert!(lookup(&db, "b.com").is_some());
        assert!(db.with_file_name("meta.sqlite.damaged").exists());
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn a_window_waits_for_a_reader_that_holds_the_store_past_the_busy_timeout() {
        let db = scratch_db("locked");
        let mut store = MetaStore::new(db.clone(), 100, 60);
        store.observe_dns("before.example", 100, v4(192, 168, 0, 7));
        store.flush();
        // What core/meta.py does: one snapshot, held for the whole answer.
        let reader = Connection::open(&db).unwrap();
        reader.execute_batch("BEGIN; SELECT COUNT(*) FROM observables_delta;").unwrap();
        store.observe_dns("during.example", 200, v4(192, 168, 0, 7));
        store.flush_async();
        std::thread::sleep(std::time::Duration::from_millis(9500));
        reader.execute_batch("COMMIT").unwrap();
        store.flush();
        assert_eq!(store.flush_errors(), 0);
        let count = |name| lookup(&db, name).map(|o| o.count);
        assert_eq!((count("before.example"), count("during.example")), (Some(1), Some(1)), "lost, or stored twice");
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn a_flush_folds_on_request_and_past_the_delta_cap() {
        let db = scratch_db("fold");
        write(&db, &[], &[], &window(&[("a.com", 1, 1, 1)]), &StrMap::default(), &Contacts::default(), false).unwrap();
        assert_eq!((rows_in(&db, "observables"), rows_in(&db, "observables_delta")), (0, 1));
        write(&db, &[], &[], &window(&[("a.com", 2, 2, 1)]), &StrMap::default(), &Contacts::default(), true).unwrap();
        assert_eq!((rows_in(&db, "observables"), rows_in(&db, "observables_delta")), (1, 0));
        // Past the cap the delta folds by itself. MAX(rowid) is the trigger, so jump it there.
        Connection::open(&db)
            .unwrap()
            .execute("INSERT INTO observables_delta (rowid, observable, flags, first_seen, last_seen, count) VALUES (?, 'b.com', 1, 3, 3, 1)", [DELTA_MAX_ROWS])
            .unwrap();
        write(&db, &[], &[], &window(&[("c.com", 4, 4, 1)]), &StrMap::default(), &Contacts::default(), false).unwrap();
        assert_eq!((rows_in(&db, "observables"), rows_in(&db, "observables_delta")), (3, 0));
        assert_eq!(lookup(&db, "a.com").unwrap().count, 2);
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    /// The answers come from outside: one name with a new address in each made every packet a longer search.
    #[test]
    fn one_name_keeps_a_limited_number_of_addresses() {
        let mut store = MetaStore::new(PathBuf::from("/nonexistent/meta.sqlite"), 200_000, 60);
        for n in 0..1000 {
            store.observe_dns_pair("a.com", Ip::V4(n), 1);
        }
        store.observe_dns_pair("b.com", Ip::V4(1), 1);
        assert_eq!((store.pairs["a.com"].len(), store.pairs["b.com"].len()), (MAX_PAIRS_PER_NAME, 1));
        assert_eq!(store.saturations, 1000 - MAX_PAIRS_PER_NAME as u64);
    }

    #[test]
    fn window_cap_refuses_new_keys_but_still_bumps() {
        let mut store = MetaStore::new(PathBuf::from("/nonexistent/meta.sqlite"), 2, 60);
        store.observe_dns("a.com", 1, Ip::V4(0));
        store.observe_dns("b.com", 1, Ip::V4(0));
        store.observe_dns("c.com", 1, Ip::V4(0)); // over cap
        assert_eq!(store.pending(), 2);
        assert_eq!(store.saturations, 1);
        store.observe_dns("a.com", 2, Ip::V4(0)); // an existing key bumps regardless
        assert_eq!(store.names["a.com"].0.count, 2);
        assert_eq!(store.names["a.com"].0.last_seen, 2);
    }
    /// `Recent` is a shortcut only: every row must come out exactly as a plain map keyed by the
    /// address makes it - times, count, flags, and every refusal at the cap - with slots taken
    /// over by colliding addresses, and across windows, whose rows the slots no longer point at.
    #[test]
    fn rows_match_a_plain_map_whatever_the_recent_slots_hold() {
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut shortcuts = 0usize;
        for (cap, pool) in [(10usize, 40u64), (5_000, 3_000), (100_000, 20)] {
            let mut store = MetaStore::new(PathBuf::from("/nonexistent/meta.sqlite"), cap, 60);
            for window in 0..3 {
                let mut reference: std::collections::HashMap<Ip, (u64, u64, u64)> = Default::default();
                let mut refused = 0;
                for sec in 1..30_000u64 {
                    // a pool larger than RECENT_SLOTS in one case, so slots are taken over;
                    // 0.0.0.0 (junk) and IPv6, which never uses the slots, are in every pool
                    let ip = match next(pool + 2) {
                        0 => v4(0, 0, 0, 0),
                        1 => Ip::V6(u128::from(next(4)) << 100),
                        n => Ip::V4(0x0a00_0000 + n as u32 * 7919),
                    };
                    let hit = matches!(ip, Ip::V4(a) if store.recent.get(a).is_some());
                    shortcuts += usize::from(hit);
                    store.observe_ip(ip, sec, Ip::V4(0));
                    if let Some(r) = reference.get_mut(&ip) {
                        r.1 = sec;
                        r.2 += 1;
                    } else if !is_junk_ip(ip) {
                        if reference.len() >= cap {
                            refused += 1;
                        } else {
                            reference.insert(ip, (sec, sec, 1));
                        }
                    }
                }
                assert_eq!(store.saturations, refused, "cap {cap} window {window}");
                store.saturations = 0;
                let (rows, _) = store.take_ips();
                assert_eq!(rows.len(), reference.len());
                for (ip, row) in &rows {
                    let (first, last, count) = reference[ip];
                    assert_eq!(
                        (row.first_seen, row.last_seen, row.count, row.flags),
                        (first, last, count, ip_flags(*ip))
                    );
                }
                assert!(cap > 1_000 || refused > 0, "cap {cap} never reached");
            }
        }
        // not vacuous: the slots answered most sightings
        assert!(shortcuts > 100_000, "{shortcuts}");
    }

    #[test]
    fn a_fold_keeps_the_peer_a_reader_shows() {
        // The main row's peer is newer than the delta row carrying one; a later delta row has none.
        // The fold must not hand the peer to the delta just because some delta row is newer.
        let db = scratch_db("peerfold");
        let w = |sec: u64, p: Option<Ip>| {
            let mut map = StrMap::default();
            map.insert("a.com".to_string(), (Row { flags: FLAG_DNS, first_seen: sec, last_seen: sec, count: 1 }, p));
            map
        };
        let none: StrMap<String, Vec<(Ip, Row)>> = StrMap::default();
        write(&db, &[], &[], &w(100, Some(v4(192, 168, 0, 1))), &none, &Contacts::default(), true).unwrap();
        write(&db, &[], &[], &w(50, Some(v4(192, 168, 0, 2))), &none, &Contacts::default(), false).unwrap();
        write(&db, &[], &[], &w(200, None), &none, &Contacts::default(), false).unwrap();
        let read = lookup(&db, "a.com").unwrap();
        assert_eq!(read.peer.as_deref(), Some("192.168.0.1"));
        write(&db, &[], &[], &StrMap::default(), &none, &Contacts::default(), true).unwrap();
        assert_eq!(lookup(&db, "a.com").unwrap(), read, "a fold changes nothing a reader sees");
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn who_else_went_to_an_address() {
        let db = scratch_db("others");
        let (me, server) = (v4(192, 168, 0, 5), v4(203, 0, 113, 9));
        let mut store = MetaStore::new(db.clone(), 100, 60);
        assert_eq!(store.others(server, me), None, "no memory yet: not known");
        store.observe_open(me, server, 1000);
        store.observe_open(v4(192, 168, 0, 6), v4(198, 51, 100, 1), 1000);
        store.flush();
        assert_eq!(store.others(server, me), Some((0, Some(1000))));
        assert_eq!(store.others(v4(203, 0, 113, 10), me), None, "a memory without that address knows nothing about it");
        store.observe_open(v4(192, 168, 0, 6), server, 2000);
        store.observe_open(me, server, 3000);
        store.flush();
        assert_eq!(store.others(server, me), Some((1, Some(1000))));
        assert_eq!(MetaStore::disabled().others(server, me), None);
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn a_stopped_fold_moves_nothing_and_the_eviction_meets_the_budget() {
        let db = scratch_db("stopfold");
        let keys = 12_345;
        let names: Vec<(String, u64)> = (0..keys).map(|i| (format!("n{i}.example"), i as u64)).collect();
        let mut map = StrMap::default();
        for (name, sec) in &names {
            map.insert(name.clone(), (Row { flags: FLAG_DNS, first_seen: *sec, last_seen: *sec, count: 1 }, None));
        }
        let mut pairs: StrMap<String, Vec<(Ip, Row)>> = StrMap::default();
        for (name, sec) in &names {
            pairs.insert(
                name.clone(),
                vec![(v4(10, 0, 0, 1), Row { flags: 0, first_seen: *sec, last_seen: *sec, count: 1 })],
            );
        }
        write(&db, &[], &[], &map, &pairs, &Contacts::default(), false).unwrap();
        let con = open_rw(&db).unwrap();
        // Stopped: nothing moves, and the delta waits for the next cycle.
        assert!(!fold(&con, &AtomicBool::new(true)).unwrap());
        assert_eq!(rows_in(&db, "observables_delta"), keys as i64);
        assert!(fold(&con, &AtomicBool::new(false)).unwrap());
        drop(con);
        assert_eq!((rows_in(&db, "observables_delta"), rows_in(&db, "observables")), (0, keys as i64));
        assert_eq!((rows_in(&db, "dns_pairs_delta"), rows_in(&db, "dns_pairs")), (0, keys as i64));
        // Evicting: exactly down to the budget, the oldest first.
        let budget = 1000;
        let deleted = prune_now(&db, budget, &AtomicBool::new(false)).unwrap();
        assert_eq!(deleted, (keys - budget) + (keys - budget / 4));
        assert_eq!((rows_in(&db, "observables"), rows_in(&db, "dns_pairs")), (budget as i64, (budget / 4) as i64));
        assert!(lookup(&db, &format!("n{}.example", keys - 1)).is_some(), "the newest is kept");
        assert!(lookup(&db, "n0.example").is_none(), "the oldest is gone");
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }
}
