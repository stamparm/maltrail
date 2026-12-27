//! Event-log throttling.
//!
//! ## Why this is not a straight port
//!
//! `core/log.py` throttles with
//!
//! ```text
//! current_bucket = sec // config.PROCESS_COUNT
//! if _thread_data.log_bucket != current_bucket:   # new bucket -> forget everything
//!     _thread_data.log_bucket = current_bucket
//!     _thread_data.log_trails = set()
//! else:                                           # same bucket -> at most one more
//!     if (src_ip, trail) in log_trails or (dst_ip, trail) in log_trails: return
//!     log_trails.add(...)
//! ```
//!
//! Three things fall out of that which are hard to defend as intended behaviour:
//!
//!  1. **The suppression window is `PROCESS_COUNT` seconds.** The number of CPU cores decides how
//!     long a repeated detection stays silent — 16 s on a 16-core box, 4 s on a 4-core one. The
//!     same traffic produces different logs on different hardware.
//!  2. **Exactly two events per bucket get through, not one.** A bucket change resets the set but
//!     does not record the current pair, so the first event of a bucket is logged *and* not
//!     remembered; the second is logged and remembered; the third is dropped. The "one per
//!     bucket" reading of the code is wrong, and the off-by-one is invisible.
//!  3. **Suppressed events vanish.** Ninety-seven dropped duplicates leave no trace in the log,
//!     so a burst is indistinguishable from a trickle.
//!
//! Because the state is per worker, the aggregate rate also scales with the worker count: the
//! same host logs 16x more lines with 16 workers than with one.
//!
//! ## What this does instead
//!
//! Standard alert-suppression behaviour (Suricata `threshold type both`, Snort `event_filter`,
//! Zeek's `suppress_for`): **log a small burst immediately, then summarize.**
//!
//! For each key — `(ip, trail)`, checked for the source and the destination, as Maltrail does:
//!
//!  * the first `burst` events in a `window` are written verbatim (an operator sees a new
//!    detection at once, which is the whole point of an IDS);
//!  * further events in that window are held, not dropped;
//!  * when the window closes, the held events are emitted as ONE line using Maltrail's own
//!    aggregation idiom (`core/log.py:flush_condensed_events`): the fields that vary — source
//!    port, destination address, destination port, protocol — become comma-joined lists in place.
//!    The line still has its eleven columns, so the server, fail2ban and any SIEM keep parsing it.
//!
//! So a hundred DNS lookups of one malware domain in five seconds produce `burst` immediate lines
//! plus one summary line naming every source port involved, instead of "some arbitrary number of
//! lines, decided by the core count".
//!
//! The window is wall-independent (it uses the packet clock), the key table is bounded, and
//! everything is per worker and lock-free, exactly as before.
//!
//! `EVENT_THROTTLE_MODE legacy` restores `core/log.py`'s bucketing verbatim, quirks included,
//! which is what the test harness (`testkit`) runs with.

use std::collections::HashMap;
use std::sync::Arc;

use crate::event::{Event, Field};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleMode {
    /// Burst, then one aggregated summary per window (default).
    Summarize,
    /// `core/log.py` verbatim: two events per `sec // PROCESS_COUNT` bucket, remainder discarded.
    Legacy,
    /// No throttling at all: every event is written.
    Off,
}

impl ThrottleMode {
    pub fn parse(value: &str) -> Option<ThrottleMode> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "summarize" | "smart" => Some(ThrottleMode::Summarize),
            "legacy" | "python" | "compat" => Some(ThrottleMode::Legacy),
            "off" | "none" | "false" | "disabled" => Some(ThrottleMode::Off),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThrottleMode::Summarize => "summarize",
            ThrottleMode::Legacy => "legacy",
            ThrottleMode::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    pub mode: ThrottleMode,
    /// Suppression window, in seconds of packet time.
    pub window: u64,
    /// Events written verbatim per key per window before summarizing.
    pub burst: u32,
    /// Cap on tracked keys, so a flood of distinct trails cannot grow memory without bound.
    pub max_keys: usize,
    /// `sec / divisor` bucket width for `Legacy` (`core/log.py`'s `PROCESS_COUNT`).
    pub legacy_divisor: u32,
}

impl Default for ThrottleConfig {
    fn default() -> ThrottleConfig {
        ThrottleConfig { mode: ThrottleMode::Summarize, window: 60, burst: 3, max_keys: 50_000, legacy_divisor: 1 }
    }
}

/// What the sink should do with an event.
#[derive(Debug, PartialEq)]
pub enum Decision {
    /// Write it.
    Write,
    /// Hold it back; it will come out in a later summary (or not at all, in legacy mode: `None`).
    Suppress(Option<Arc<Answers>>),
}

/// What became of a held event, told by whichever worker sees its answer (process.rs:write_annotated) to the
/// summary that has the event. Of several events once the summary is full (`output::collect`).
#[derive(Debug, Default)]
pub struct Answers(std::sync::Mutex<Told>);

#[derive(Debug, Default)]
struct Told {
    /// written on its own, as its answer was news: no longer the summary's
    written: u64,
    /// had an HTTP status that was no news, so one the log has already
    answered: u64,
    status: String,
    differ: bool,
}

impl Answers {
    pub fn tell(&self, note: Option<&str>, written: bool) {
        let mut told = crate::state::lock(&self.0);
        if written {
            told.written += 1;
        } else if let Some(status) = note.filter(|note| note.starts_with("HTTP ")) {
            told.differ |= told.answered > 0 && told.status != status;
            told.answered += 1;
            told.status = status.to_string();
        }
    }
}

/// Not a part of what the event says.
impl PartialEq for Answers {
    fn eq(&self, _: &Answers) -> bool {
        true
    }
}
impl Eq for Answers {}

struct KeyState {
    /// digest of the other endpoint in this key's latest event: only its answers share the budget
    peer: u64,
    /// second the current window opened
    window_start: u64,
    /// events written verbatim in this window
    written: u32,
    /// events held for the summary (capped at `MAX_CONDENSED_EVENTS`, see `output::collect`)
    held: Vec<Event>,
    /// last time this key saw anything, for eviction
    last_seen: u64,
    /// events in the current window, written or held
    seen: u32,
    /// this key's window length: `window`, doubled each time a window closes on a key that is
    /// still busy, up to `MAX_SPAN` (see `close_window`)
    span: u64,
}

impl KeyState {
    fn hold(&mut self, event: &Event) -> Decision {
        crate::output::collect(&mut self.held, event);
        // a full group counts the event with its last one, and so are their answers
        Decision::Suppress(self.held.last_mut().map(|last| last.throttled.get_or_insert_with(Arc::default).clone()))
    }

    /// The window is over at `now`. At the full hour as well: a summary is one line, counted whole in the
    /// hour (and the day) of its time.
    fn closed(&self, now: u64) -> bool {
        now < self.window_start || now - self.window_start >= self.span || now / 3600 != self.window_start / 3600
    }
}

/// The longest a still-busy key's window grows to: one summary line an hour.
const MAX_SPAN: u64 = 3600;

/// 64-bit digest of an (address, trail) pair, allocation-free.
///
/// FxHash over the two byte strings with a separator, so "10.0.0.1" + "x.com" cannot collide with
/// "10.0.0" + "1x.com".
#[inline]
fn hash_field(h: &mut crate::fasthash::FxHasher, field: &Field) {
    use std::hash::{Hash, Hasher};
    match field {
        // An integer field never needs the string it would have been rendered as.
        Field::Int(i) => i.hash(h),
        Field::Text(s) => s.as_bytes().hash(h),
    }
    let _ = h.finish();
}

/// What an event throttles under: its trail, except for a DNS trail that brackets a subdomain -
/// `(label).zone` - which throttles under `(*).zone`, i.e. per zone. That is the grouping the
/// dashboard already shows (normTrail strips the bracket), applied to the log: a DNS tunnel, a DGA
/// bot or a host browsing a listed TLD names a new label every time, and keyed on the full name
/// each label was its own event - 220 lines for one tunnel and 177 for one bot in the reference
/// network, against one threat in the UI.
///
/// A web heuristic groups the same way, per host (`host(path)` -> `host(*)`) and per scanner
/// (`Nikto (<full UA>)` -> `Nikto (*)`): a scanner requests a new URL every time, and Nikto puts
/// its test id in the User-Agent. Keyed on the full trail, one Nikto run from a live network was
/// ~400 lines a minute, every one of them its own key.
fn throttle_subject(event: &Event) -> std::borrow::Cow<'_, Field> {
    use crate::event::trail_type;
    if let Field::Text(trail) = &event.trail {
        let grouped = match event.trail_type {
            trail_type::DNS if trail.starts_with('(') => trail.find(").").map(|i| format!("(*){}", &trail[i + 1..])),
            trail_type::URL | trail_type::HTTP if event.reference == "(heuristic)" && !trail.starts_with('(') => {
                trail.find('(').map(|i| format!("{}(*)", &trail[..i]))
            }
            trail_type::UA if event.reference == "(heuristic)" => {
                trail.find(" (").map(|i| format!("{} (*)", &trail[..i]))
            }
            // a web scan names the paths it tried; one scanner is still one budget
            trail_type::PATH if event.reference == "(heuristic)" => Some("*".to_string()),
            _ => None,
        };
        if let Some(grouped) = grouped {
            return std::borrow::Cow::Owned(Field::Text(grouped));
        }
    }
    std::borrow::Cow::Borrowed(&event.trail)
}

/// The threat an event belongs to: its source, its trail as throttled, its info.
pub fn threat(event: &Event) -> u64 {
    digest_field(&event.src_ip, &throttle_subject(event), &event.info)
}

/// Digest of a plain address string against a trail field.
#[inline]
fn digest_field(addr: &str, trail: &Field, info: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = crate::fasthash::FxHasher::default();
    addr.as_bytes().hash(&mut h);
    0xffu8.hash(&mut h);
    hash_field(&mut h, trail);
    info.hash(&mut h);
    h.finish()
}

/// Digest of two fields, for the destination side where the address is itself a `Field`.
#[inline]
fn digest_field_pair(addr: &Field, trail: &Field, info: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = crate::fasthash::FxHasher::default();
    hash_field(&mut h, addr);
    0xffu8.hash(&mut h);
    hash_field(&mut h, trail);
    info.hash(&mut h);
    h.finish()
}

#[inline]
fn digest_address(addr: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = crate::fasthash::FxHasher::default();
    addr.hash(&mut h);
    h.finish()
}

pub struct Throttle {
    cfg: ThrottleConfig,
    keys: HashMap<u64, KeyState, crate::fasthash::FxBuildHasher>,
    // --- legacy mode state (a direct port of the two thread-locals) ---
    legacy_bucket: Option<u64>,
    legacy_trails: std::collections::HashSet<u64, crate::fasthash::FxBuildHasher>,
    /// keys dropped because `max_keys` was reached
    pub evicted: u64,
    /// events held back (summarized or, in legacy mode, discarded)
    pub suppressed: u64,
    /// summary lines emitted
    pub summaries: u64,
}

impl Throttle {
    pub fn new(cfg: ThrottleConfig) -> Throttle {
        Throttle {
            cfg,
            keys: HashMap::default(),
            legacy_bucket: None,
            legacy_trails: std::collections::HashSet::default(),
            evicted: 0,
            suppressed: 0,
            summaries: 0,
        }
    }

    pub fn mode(&self) -> ThrottleMode {
        self.cfg.mode
    }

    /// The key an event throttles under. Maltrail keys on the trail plus either endpoint, so one
    /// noisy host cannot be masked by another talking to the same trail.
    /// The two throttle keys for an event, as 64-bit digests of (address, trail).
    ///
    /// This used to return `[(String, String); 2]`, which allocated FOUR strings on every single
    /// event - two clones of the source address and destination, two of the trail - and then
    /// hashed two `(String, String)` tuples to look them up. Under a detection storm that is the
    /// packet path: measured on 3M all-detection packets, throttling cost 4,100 ns/packet, more
    /// than half of the 7,922 ns total, and the same run with throttling off ran at 253k pps
    /// against 149k. Live, that gap is what made the kernel drop 9.9M packets and lose 62% of
    /// injected detections - a mechanism for bounding log volume destroying the detections it
    /// exists to record.
    ///
    /// Digesting the bytes in place allocates nothing and hashes once. A collision would make two
    /// unrelated (address, trail) pairs share one budget; at 50,000 live keys that is around one
    /// chance in 10^10, and the consequence is a held event that comes out in a summary rather
    /// than verbatim - never a lost detection.
    fn keys_for(event: &Event) -> [u64; 2] {
        // Never ACROSS detections: a tunnel's one `dns tunneling` event shares its zone with that
        // tunnel's long-domain events, and a port scan's trail is the scanner's address - the
        // same trail as a feed listing it. In one budget the second was held behind the first and
        // folded into a summary carrying the first one's info (#782).
        let subject = throttle_subject(event);
        [digest_field(&event.src_ip, &subject, &event.info), digest_field_pair(&event.dst_ip, &subject, &event.info)]
    }

    /// Decide what happens to `event`, and return any summary events that became due.
    ///
    /// Summaries are returned rather than written directly so the caller keeps sole ownership of
    /// the log handles (and so this is testable without touching the filesystem).
    pub fn admit(&mut self, event: &Event) -> (Decision, Vec<Event>) {
        match self.cfg.mode {
            ThrottleMode::Off => (Decision::Write, Vec::new()),
            ThrottleMode::Legacy => (self.admit_legacy(event), Vec::new()),
            ThrottleMode::Summarize => self.admit_summarizing(event),
        }
    }

    /// `core/log.py` verbatim, including the reset-without-recording quirk that lets two events
    /// through per bucket.
    fn admit_legacy(&mut self, event: &Event) -> Decision {
        let bucket = event.sec / self.cfg.legacy_divisor.max(1) as u64;
        if self.legacy_bucket != Some(bucket) {
            self.legacy_bucket = Some(bucket);
            self.legacy_trails.clear();
            return Decision::Write;
        }
        let [src_key, dst_key] = Self::keys_for(event);
        if self.legacy_trails.contains(&src_key) || self.legacy_trails.contains(&dst_key) {
            self.suppressed += 1;
            return Decision::Suppress(None);
        }
        self.legacy_trails.insert(src_key);
        self.legacy_trails.insert(dst_key);
        Decision::Write
    }

    fn admit_summarizing(&mut self, event: &Event) -> (Decision, Vec<Event>) {
        let sec = event.sec;
        let [src_key, dst_key] = Self::keys_for(event);
        let mut due = Vec::new();

        // Which key is already tracking this pair? The source key is canonical for new pairs; an
        // existing destination-side entry wins so both directions share one budget - of the SAME two
        // hosts. A resolver that asked upstream for a listed name has a key too, and every client
        // asking it went under that one: one line with the first client's address, the rest nowhere.
        let src = digest_address(&event.src_ip);
        let dst = match &event.dst_ip {
            Field::Text(dst) => digest_address(dst),
            Field::Int(_) => 0,
        };
        let answer = !self.keys.contains_key(&src_key) && self.keys.get(&dst_key).is_some_and(|s| s.peer == src);
        let (key, peer) = if answer { (dst_key, src) } else { (src_key, dst) };
        // The way back is held as the way there: with both in one line a device had contacted itself
        let turned;
        let event = match &event.dst_ip {
            Field::Text(host) if answer => {
                turned = Event {
                    src_ip: host.clone(),
                    src_port: event.dst_port.clone(),
                    dst_ip: Field::Text(event.src_ip.clone()),
                    dst_port: event.src_port.clone(),
                    ..event.clone()
                };
                &turned
            }
            _ => event,
        };

        if let Some(state) = self.keys.get_mut(&key) {
            state.peer = peer;
            // The window is measured on the packet clock, so a replay behaves like live traffic.
            // `sec < window_start` (a pcap that goes backwards, a clock step) closes the window
            // too: better to summarize early than to hold events indefinitely.
            let expired = state.closed(sec);
            if expired {
                if let Some(summary) = Self::summarize(state) {
                    due.push(summary);
                    self.summaries += 1;
                }
                // Quiet since the window opened (one event or none): a new detection, written at
                // once. Still busy: it is the same thing going on - into the next summary.
                let busy = Self::close_window(state, sec, self.cfg.window, self.cfg.burst);
                state.last_seen = sec;
                state.seen = 1;
                if !busy {
                    state.written = 1;
                    return (Decision::Write, due);
                }
                self.suppressed += 1;
                return (state.hold(event), due);
            }

            state.last_seen = sec;
            state.seen = state.seen.saturating_add(1);
            if state.written < self.cfg.burst {
                state.written += 1;
                return (Decision::Write, due);
            }
            self.suppressed += 1;
            return (state.hold(event), due);
        }

        // A new key. Make room first: evicting a stale entry can itself produce a summary, which
        // is exactly what we want (nothing is dropped silently).
        if self.keys.len() >= self.cfg.max_keys {
            due.extend(self.evict_batch());
        }
        self.keys.insert(
            key,
            KeyState {
                peer,
                window_start: sec,
                written: 1,
                held: Vec::new(),
                last_seen: sec,
                seen: 1,
                span: self.cfg.window,
            },
        );
        (Decision::Write, due)
    }

    /// Open the next window for `state` at `now`, and say whether the key is still active.
    ///
    /// A key that was seen within the last `MAX_SPAN` is still doing what it was doing: its window
    /// grows (doubling while events keep coming, up to `MAX_SPAN`) and starts with the burst spent,
    /// so its events go into one summary per window instead of a fresh burst. Measured from the
    /// LAST EVENT, not per window: a host polling a public-IP service every five minutes - a DNS
    /// line and a TLS line 50 ms apart, then silence - looked quiet to every 60 s window, was
    /// forgotten between polls, and wrote 24 lines an hour all night on a live network. A key
    /// silent for `MAX_SPAN` starts over: its next event is a new detection, written at once.
    fn close_window(state: &mut KeyState, now: u64, window: u64, burst: u32) -> bool {
        let active = now.saturating_sub(state.last_seen) < MAX_SPAN.max(window);
        state.window_start = now;
        if !active {
            state.span = window;
        } else if state.seen > 0 {
            state.span = state.span.saturating_mul(2).clamp(window, MAX_SPAN.max(window));
        }
        state.seen = 0;
        state.written = if active { burst } else { 0 };
        active
    }

    /// Turn a key's held events into one aggregated event, resetting its buffer.
    ///
    /// It carries the time of the LAST of them: the first ones of a threat are lines of their own, and
    /// with the first one's time whatever goes on was last seen an hour ago.
    ///
    /// Without the events that were written after all, for an answer that was news. The status is that of
    /// every event in it, or none.
    fn summarize(state: &mut KeyState) -> Option<Event> {
        let mut held = std::mem::take(&mut state.held);
        let (mut status, mut same) = (None, true);
        held.retain_mut(|event| {
            let Some(answers) = event.throttled.take() else { return true };
            let told = crate::state::lock(&answers.0);
            event.count = event.count.saturating_sub(told.written);
            if event.count == 0 {
                return false;
            }
            same &= told.answered == event.count && !told.differ;
            same &= *status.get_or_insert_with(|| told.status.clone()) == told.status;
            true
        });
        let mut merged = crate::output::merge_events(&held)?;
        // A group of DIFFERENT names (long domains, one per zone) is named as the group, not as
        // whichever of them happened to be held first.
        if held.iter().any(|e| e.trail != held[0].trail) {
            merged.trail = throttle_subject(&held[0]).into_owned();
        }
        let last = held.last()?;
        (merged.sec, merged.usec) = (last.sec, last.usec);
        if let (true, Some(status), Field::Text(trail)) = (same, status, &mut merged.trail) {
            trail.push_str(&format!(" ({status})"));
        }
        Some(merged)
    }

    /// Drop the least recently used ~1% of keys, emitting their pending summaries.
    ///
    /// Evicting ONE key per new key meant a full O(`max_keys`) scan per new key: at the shipped
    /// 50,000 that measured **349 us**, on the capture thread, for traffic an attacker chooses by
    /// inventing distinct (src_ip, trail) pairs. The packet path budgets ~500 ns, so every new key
    /// cost roughly 700 packets' worth of time — capture drops, which on this project means
    /// missed detections.
    ///
    /// Batching is what makes it cheap, and it deliberately does NOT add an index. An earlier
    /// `BTreeSet<(last_seen, key)>` attempt desynchronised from the key table (caught by
    /// `the_key_table_is_bounded_and_evictions_are_summarized`) and was reverted; there is still
    /// exactly one source of truth here. One pass over the timestamps picks a cutoff by linear
    /// selection, a second removes everything at or below it, and the cost amortises to
    /// O(`max_keys` / batch) per new key.
    ///
    /// Nothing is dropped silently: every evicted key still emits its pending summary.
    fn evict_batch(&mut self) -> Vec<Event> {
        let mut due = Vec::new();
        if self.keys.is_empty() {
            return due;
        }
        // Never evict the whole table: a batch that emptied it would throw away the state of keys
        // that are still active, and the next packet would just refill it.
        let target = (self.cfg.max_keys / 100).max(1).min(self.keys.len().saturating_sub(1).max(1));

        let mut stamps: Vec<u64> = self.keys.values().map(|s| s.last_seen).collect();
        let (_, cutoff, _) = stamps.select_nth_unstable(target - 1);
        let cutoff = *cutoff;

        let mut evicted = 0u64;
        let mut summaries = 0u64;
        // Ties on `last_seen` are common (one packet-second covers many keys), so this can remove
        // more than `target`. That is fine - it is a bound, not a quota - and `retain` keeps it to
        // a single pass with no key cloning.
        self.keys.retain(|_, state| {
            if state.last_seen > cutoff {
                return true;
            }
            if let Some(summary) = Self::summarize(state) {
                due.push(summary);
                summaries += 1;
            }
            evicted += 1;
            false
        });
        self.evicted += evicted;
        self.summaries += summaries;
        due
    }

    /// Emit summaries for every window that has closed as of `now`, and forget idle keys.
    /// Called periodically so a burst that simply stops still gets reported.
    pub fn flush_due(&mut self, now: u64) -> Vec<Event> {
        if self.cfg.mode != ThrottleMode::Summarize {
            return Vec::new();
        }
        let mut due = Vec::new();
        let (window, burst) = (self.cfg.window, self.cfg.burst);
        let mut idle: Vec<u64> = Vec::new();
        for (key, state) in self.keys.iter_mut() {
            if !state.closed(now) {
                continue;
            }
            if let Some(summary) = Self::summarize(state) {
                due.push(summary);
            }
            // A key silent for MAX_SPAN carries no information; dropping it keeps the table
            // proportional to ACTIVE detections rather than to all of history.
            if !Self::close_window(state, now, window, burst) {
                idle.push(*key);
            }
        }
        self.summaries += due.len() as u64;
        for key in idle {
            self.keys.remove(&key);
        }
        due
    }

    /// Flush everything, whatever the window says (shutdown).
    pub fn flush_all(&mut self) -> Vec<Event> {
        let mut due = Vec::new();
        for state in self.keys.values_mut() {
            if let Some(summary) = Self::summarize(state) {
                due.push(summary);
            }
        }
        self.summaries += due.len() as u64;
        self.keys.clear();
        due
    }

    pub fn tracked_keys(&self) -> usize {
        self.keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, Field};

    fn event(sec: u64, src_port: u16, trail: &str) -> Event {
        Event {
            sec,
            usec: 0,
            src_ip: "10.0.0.1".to_string(),
            src_port: Field::Int(src_port as i64),
            dst_ip: Field::Text("1.1.1.1".to_string()),
            dst_port: Field::Int(53),
            proto: Field::Text("UDP".to_string()),
            trail_type: crate::event::trail_type::DNS,
            trail: Field::Text(trail.to_string()),
            info: "malware (test)".to_string(),
            reference: "(static)".to_string(),
            throttled: None,
            count: 1,
        }
    }

    fn cfg(mode: ThrottleMode) -> ThrottleConfig {
        ThrottleConfig { mode, window: 60, burst: 3, max_keys: 8, legacy_divisor: 16 }
    }

    fn long_domain(label: &str, zone: &str) -> Event {
        Event { info: "long domain (suspicious)".to_string(), ..event(1000, 40000, &format!("({label}).{zone}")) }
    }

    #[test]
    fn any_bracketed_dns_subdomain_throttles_per_zone_and_other_trails_do_not() {
        // a listed TLD hit for every name a host looks up under it
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let written =
            (0..50).filter(|i| t.admit(&event(1000, 40000, &format!("(name{i}).xyz"))).0 == Decision::Write).count();
        assert_eq!(written, 3);
        assert_eq!(t.flush_all()[0].trail, Field::Text("(*).xyz".to_string()));
        // a different detection in the same zone keeps its own budget: never held behind the others
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..10 {
            t.admit(&long_domain(&format!("{i:052}"), "t1.exfil.example"));
        }
        let tunnel =
            Event { info: "potential dns tunneling (suspicious)".to_string(), ..long_domain("x", "t1.exfil.example") };
        assert_eq!(t.admit(&tunnel).0, Decision::Write, "the tunnel verdict was held behind long-domain events");
        // only DNS trails are grouped: a URL trail of the same shape keeps its exact key
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..5 {
            let url = Event {
                trail_type: crate::event::trail_type::URL,
                ..event(1000, 40000, &format!("(gate{i}).example.com/x.php"))
            };
            assert_eq!(t.admit(&url).0, Decision::Write, "URL trail {i}");
        }
    }

    #[test]
    fn a_second_detection_on_the_same_trail_has_its_own_budget() {
        // #782: a port scan's trail is the scanner's address, the same as a feed listing it
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..10 {
            let _ = t.admit(&Event { info: "known attacker".to_string(), ..event(1000, 40000 + i, "203.0.113.9") });
        }
        let scan =
            Event { info: "potential port scanning (suspicious)".to_string(), ..event(1000, 41000, "203.0.113.9") };
        assert_eq!(t.admit(&scan).0, Decision::Write, "held behind the feed hits, it surfaced as \"known attacker\"");
    }

    #[test]
    fn a_resolver_asking_upstream_does_not_hide_its_clients() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let query = |src: &str, dst: &str, port| Event {
            src_ip: src.to_string(),
            dst_ip: Field::Text(dst.to_string()),
            ..event(1000, port, "evil.com")
        };
        for i in 0..12u16 {
            let client = query(&format!("192.168.1.{}", 50 + i), "192.168.1.1", 40000 + i);
            assert_eq!(t.admit(&client).0, Decision::Write, "client {i} is in no line of its own");
            t.admit(&query("192.168.1.1", "203.0.113.53", 41000 + i));
        }
        // The control: the two directions of one conversation still share a budget.
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let written = (0..10u16)
            .flat_map(|i| [query("10.0.0.5", "66.66.66.66", i), query("66.66.66.66", "10.0.0.5", i)])
            .filter(|e| t.admit(e).0 == Decision::Write)
            .count();
        assert_eq!(written, 3);
        let summary = &t.flush_all()[0];
        assert_eq!((summary.src_ip.as_str(), &summary.dst_ip), ("10.0.0.5", &Field::Text("66.66.66.66".to_string())));
        assert_eq!(summary.count, 17);
    }

    #[test]
    fn a_web_scanner_throttles_per_host_and_per_tool() {
        // a Nikto run: a new URL on every request, and its test id in the User-Agent
        let heuristic = |trail_type, trail: String, info: &str| Event {
            trail_type,
            info: info.to_string(),
            reference: "(heuristic)".to_string(),
            ..event(1000, 40000, &trail)
        };
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let mut written = 0;
        for i in 0..200 {
            let xss = heuristic(
                crate::event::trail_type::URL,
                format!("203.0.113.9(/index.php?q=<script>{i}</script>)"),
                "potential xss injection (suspicious)",
            );
            let ua = heuristic(
                crate::event::trail_type::UA,
                format!("Nikto (Mozilla/5.00 \\(Nikto/2.1.5\\) \\(Test:{i:06}\\))"),
                "user agent (suspicious)",
            );
            written += [xss, ua].iter().filter(|e| t.admit(e).0 == Decision::Write).count();
        }
        assert_eq!(written, 6, "one budget per host and detection, one per scanner");
        let mut trails: Vec<_> = t.flush_all().into_iter().map(|e| e.trail).collect();
        trails.sort_by_key(|f| format!("{f:?}"));
        assert_eq!(trails, vec![Field::Text("203.0.113.9(*)".to_string()), Field::Text("Nikto (*)".to_string())]);
        // one scanner sweeping many hosts names different paths each time, and is still one budget
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let written = (0..50)
            .filter(|i| {
                let scan = heuristic(crate::event::trail_type::PATH, format!("/a{i}, /b{i}"), "potential web scanning");
                t.admit(&scan).0 == Decision::Write
            })
            .count();
        assert_eq!(written, 3, "a web scan throttles per scanner, not per path list");
        // a static URL trail names one indicator, and keeps its own key
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..5 {
            let url = Event {
                trail_type: crate::event::trail_type::URL,
                ..event(1000, 40000, &format!("203.0.113.9(/gate{i}.php)"))
            };
            assert_eq!(t.admit(&url).0, Decision::Write, "static URL trail {i}");
        }
    }

    #[test]
    fn long_domains_throttle_per_zone_and_summarise_as_the_zone() {
        // a DNS tunnel: a new label on every query, all to one zone
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let written = (0..200)
            .filter(|i| t.admit(&long_domain(&format!("{i:052}"), "t1.exfil.example")).0 == Decision::Write)
            .count();
        assert_eq!(written, 3, "one zone is one budget, not one per label");
        let summaries = t.flush_all();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].trail, Field::Text("(*).t1.exfil.example".to_string()));

        // another zone has its own budget, and an ordinary trail still throttles per exact name
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for zone in ["a.example", "b.example"] {
            for i in 0..3 {
                assert_eq!(t.admit(&long_domain(&format!("{i:052}"), zone)).0, Decision::Write, "{zone}");
            }
        }
        for i in 0..5 {
            assert_eq!(t.admit(&event(1000, 40000, &format!("evil{i}.example"))).0, Decision::Write);
        }
        // one repeated long name still summarises under its own name, not "(*)"
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for _ in 0..10 {
            t.admit(&long_domain("samelabelsamelabelsamelabelsamelabelsamelabel", "c.example"));
        }
        assert_eq!(
            t.flush_all()[0].trail,
            Field::Text("(samelabelsamelabelsamelabelsamelabelsamelabel).c.example".to_string())
        );
    }

    #[test]
    fn a_burst_is_written_then_summarized() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let mut written = 0;
        for i in 0..100u16 {
            let (decision, due) = t.admit(&event(1000, 40000 + i, "evil.example"));
            assert!(due.is_empty(), "no summary is due inside the window");
            if decision == Decision::Write {
                written += 1;
            }
        }
        assert_eq!(written, 3, "the configured burst, no more");
        assert_eq!(t.suppressed, 97);

        // The window closes: one summary, carrying every suppressed source port.
        let due = t.flush_due(1000 + 60);
        assert_eq!(due.len(), 1, "exactly one summary line");
        let ports = due[0].src_port.as_plain();
        assert!(ports.contains(','), "the summary must merge the varying ports: {ports}");
        assert_eq!(ports.split(',').count(), crate::settings::MAX_CONDENSED_EVENTS.min(97));
        // ... and the line still has its usual shape.
        assert_eq!(due[0].trail.as_plain(), "evil.example");
        assert_eq!(due[0].info, "malware (test)");
    }

    #[test]
    fn a_flood_past_the_held_cap_reports_its_true_volume() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        // burst + the full held cap + extra: `held` stops growing at the cap, the count goes on
        let total = 3 + crate::settings::MAX_CONDENSED_EVENTS as u16 + 137;
        for i in 0..total {
            t.admit(&event(1000, 40000 + i % 10, "evil.example"));
        }
        let due = t.flush_due(1000 + 60);
        assert_eq!(due.len(), 1);
        assert_eq!(
            (due[0].count, due[0].info_text().into_owned()),
            (u64::from(total) - 3, format!("malware (test) (+{} more)", total - 3 - 10)),
            "ten ports are named, the rest are counted"
        );
    }

    /// Lines written for `seconds`, one event from one port each: (time, count).
    fn beacon(seconds: impl Iterator<Item = u64>) -> Vec<Event> {
        let mut t = Throttle::new(ThrottleConfig::default());
        let mut lines = Vec::new();
        for sec in seconds {
            lines.extend(t.flush_due(sec));
            let e = event(sec, 13081, "evil.example");
            if t.admit(&e).0 == Decision::Write {
                lines.push(e);
            }
        }
        lines.extend(t.flush_all());
        lines
    }

    #[test]
    fn repeats_from_one_port_are_counted() {
        // a beacon from one socket: nothing differs, so no comma list says how many there were
        let lines = beacon((0..300).map(|i| 1_000_000 + 2 * i));
        assert_eq!(lines.iter().map(|e| e.count).sum::<u64>(), 300);
        assert!(lines.last().is_some_and(|e| e.src_port == Field::Int(13081) && e.info_text().ends_with(" more)")));
        assert_eq!(lines[0].info_text(), "malware (test)");
    }

    #[test]
    fn a_summary_has_the_hour_and_the_last_time_of_its_events() {
        // one every 30 s, 11:35 to 16:14:30
        let start = 11 * 3600 + 35 * 60;
        let seconds: Vec<u64> = (0..560).map(|i| start + 30 * i).collect();
        let lines = beacon(seconds.iter().copied());
        let hours = |of: &mut dyn Iterator<Item = (u64, u64)>| {
            let mut hours = std::collections::BTreeMap::new();
            of.for_each(|(sec, count)| *hours.entry(sec / 3600).or_insert(0) += count);
            hours
        };
        assert_eq!(
            hours(&mut lines.iter().map(|e| (e.sec, e.count))),
            hours(&mut seconds.iter().map(|&sec| (sec, 1))),
            "every event in its own hour"
        );
        assert_eq!(lines.last().map(|e| e.sec), seconds.last().copied(), "last seen");
        assert!(lines.len() < 20, "still a handful of lines: {}", lines.len());
    }

    #[test]
    fn a_key_that_went_quiet_starts_writing_again() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..10u16 {
            t.admit(&event(1000, 40000 + i, "evil.example"));
        }
        // the busy window closes into a summary...
        assert_eq!(t.flush_due(1000 + 60).len(), 1, "the closed window must be summarized, not forgotten");
        // ... then an hour with nothing, and the key is forgotten
        assert!(t.flush_due(1000 + 60 + 120).is_empty());
        assert_eq!(t.tracked_keys(), 1, "a key quiet for one window is still remembered");
        assert!(t.flush_due(1000 + 3600).is_empty());
        assert_eq!(t.tracked_keys(), 0, "a quiet key leaves the table");
        let (decision, _) = t.admit(&event(1000 + 4000, 50000, "evil.example"));
        assert_eq!(decision, Decision::Write, "after a quiet spell it is a new detection, written at once");
    }

    #[test]
    fn a_once_a_minute_poller_is_summarized_with_backoff() {
        // What a live network showed: one host resolving and contacting a public-IP service every
        // 60 s, three events each time - exactly the burst. Written verbatim forever, that was 748
        // events in three hours. Now: the first burst at once, then one summary per window, the
        // window doubling to an hour while the polling goes on.
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let (mut written, mut summaries) = (0, 0);
        for minute in 0..180u64 {
            for k in 0..3u16 {
                let sec = 1000 + minute * 60 + u64::from(k);
                summaries += t.flush_due(sec).len();
                if t.admit(&event(sec, 40000 + k, "api.ipify.org")).0 == Decision::Write {
                    written += 1;
                }
            }
        }
        summaries += t.flush_all().len();
        assert_eq!(written, 3, "only the first burst is written verbatim");
        assert!(
            (5..=12).contains(&summaries),
            "a handful of summary lines over three hours, not 540 events: {summaries}"
        );
    }

    #[test]
    fn a_five_minute_poller_is_summarized_too() {
        // The same host overnight: every five minutes a DNS line and a TLS line 50 ms apart, then
        // silence. Each poll looked quiet to a 60 s window, so each started over - 24 lines an
        // hour. Ten hours of it is now the first poll plus about one summary an hour.
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        let (mut written, mut summaries) = (0, 0);
        // ticked every second, as the sensor's loop does: the bug lived in what happens to a key
        // BETWEEN polls
        for sec in 1000..1000 + 10 * 3600u64 {
            summaries += t.flush_due(sec).len();
            if (sec - 1000) % 300 == 0 {
                for k in 0..2u16 {
                    if t.admit(&event(sec, 40000 + k, "api.ipify.org")).0 == Decision::Write {
                        written += 1;
                    }
                }
            }
        }
        summaries += t.flush_all().len();
        assert_eq!(written, 2, "only the first poll is written verbatim");
        assert!((8..=20).contains(&summaries), "about one summary an hour, not 240 events: {summaries}");
    }

    #[test]
    fn different_trails_and_hosts_have_independent_budgets() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..10u16 {
            assert_eq!(t.admit(&event(1000, 40000 + i, &format!("evil{i}.example"))).0, Decision::Write);
        }
        let mut other = event(1000, 41000, "evil.example");
        other.src_ip = "10.0.0.2".to_string();
        assert_eq!(t.admit(&other).0, Decision::Write);
    }

    #[test]
    fn the_key_table_is_bounded_and_evictions_are_summarized() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        // fill the table, holding one event under the first key so eviction has something to say
        for i in 0..8u16 {
            t.admit(&event(1000 + i as u64, 40000, &format!("evil{i}.example")));
        }
        for i in 0..5u16 {
            t.admit(&event(1000, 42000 + i, "evil0.example"));
        }
        assert_eq!(t.tracked_keys(), 8);
        let (_, due) = t.admit(&event(2000, 43000, "fresh.example"));
        assert_eq!(t.tracked_keys(), 8, "the table must stay bounded");
        assert_eq!(t.evicted, 1);
        assert_eq!(due.len(), 1, "the evicted key's held events must still be reported");
    }

    #[test]
    fn evictions_are_batched_and_lose_nothing() {
        // The guard above runs at max_keys=8, where a 1% batch is one key - so it passes just as
        // well against the per-key eviction this replaced. This one runs at a realistic cap, where
        // evicting one key per new key cost a full O(max_keys) scan: 349 us per new key at 50,000,
        // on the capture thread, for traffic an attacker picks by inventing distinct trails.
        const MAX: usize = 1_000;
        let mut t = Throttle::new(ThrottleConfig {
            mode: ThrottleMode::Summarize,
            window: 60,
            burst: 3,
            max_keys: MAX,
            legacy_divisor: 16,
        });

        // Fill the table, pushing each key PAST `burst` so it is holding something a summary owes.
        for i in 0..MAX {
            for port in 0..(3 + 2u16) {
                t.admit(&event(1000 + i as u64, 40000 + port, &format!("evil{i}.example")));
            }
        }
        assert_eq!(t.tracked_keys(), MAX);

        // Push well past the cap and watch the occupancy. Per-key eviction pins it at exactly MAX
        // forever; batching drops it and lets it refill, which is what makes the amortised cost
        // O(max_keys / batch) instead of O(max_keys).
        let mut summaries = 0;
        let mut dipped_below_cap = false;
        for i in 0..(MAX / 2) {
            let (_, due) = t.admit(&event(5000, 43000, &format!("fresh{i}.example")));
            summaries += due.len();
            assert!(t.tracked_keys() <= MAX, "the table must never exceed its cap");
            if t.tracked_keys() < MAX {
                dipped_below_cap = true;
            }
        }
        assert!(dipped_below_cap, "eviction must happen in batches, not one key per insert");
        // Every evicted key was holding an event, so nothing was discarded quietly.
        assert!(summaries > 0, "evicted keys must still report what they were holding");
        assert_eq!(summaries as u64, t.summaries, "summary accounting must match what was emitted");
        assert!(t.evicted >= (MAX / 2) as u64, "every new key past the cap costs an eviction");
    }

    #[test]
    fn shutdown_flushes_everything() {
        let mut t = Throttle::new(cfg(ThrottleMode::Summarize));
        for i in 0..10u16 {
            t.admit(&event(1000, 40000 + i, "evil.example"));
        }
        let due = t.flush_all();
        assert_eq!(due.len(), 1, "held events must not be lost on shutdown");
        assert_eq!(t.tracked_keys(), 0);
    }

    #[test]
    fn summarize_mode_accounts_for_every_event() {
        // Legacy mode drops a repeat of (trail, address) within its bucket even from a different
        // source: 200 attackers sending one probe to 91 servers came out as 92 lines. Summarize must
        // account for every event - written verbatim, or held and named in a summary (each probe
        // here has its own source port, so a summary's port list says which it carried).
        let mut t = Throttle::new(ThrottleConfig::default());
        let (mut ports, mut sources) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
        let mut note = |e: &Event| {
            for source in e.src_ip.split(',') {
                sources.insert(source.to_string());
            }
            for port in e.src_port.as_plain().split(',') {
                ports.insert(port.to_string());
            }
        };
        let mut sent = 0;
        for i in 0..50u16 {
            for k in 0..6u16 {
                let e = Event {
                    src_ip: format!("198.51.100.{}", 1 + i),
                    dst_ip: Field::Text(format!("10.0.0.{}", 10 + i % 7)),
                    trail_type: crate::event::trail_type::URL,
                    info: "potential directory traversal (suspicious)".to_string(),
                    ..event(
                        1000 + u64::from(k),
                        10000 + i * 10 + k,
                        "trav.example(/download?file=../../../../etc/passwd)",
                    )
                };
                sent += 1;
                let (decision, due) = t.admit(&e);
                if decision == Decision::Write {
                    note(&e);
                }
                due.iter().for_each(&mut note);
            }
        }
        t.flush_all().iter().for_each(&mut note);
        assert!(t.suppressed > 0, "positive control: some events were held, not all written");
        assert_eq!(sources.len(), 50, "every attacker is in the log");
        assert_eq!(ports.len(), sent, "every one of the {sent} events is written or summarised");
    }

    #[test]
    fn legacy_mode_reproduces_core_log_py_exactly() {
        // Measured against core/log.py itself: PROCESS_COUNT=16, one worker, 100 events spread
        // over five seconds -> 4 lines (two per `sec // 16` bucket, and five seconds spans two).
        let mut t = Throttle::new(cfg(ThrottleMode::Legacy));
        let mut written = 0;
        for i in 0..100u16 {
            let sec = 1786091293 + (i as u64) / 20;
            if t.admit(&event(sec, 40000 + i, "malware.bakewithdavid.com")).0 == Decision::Write {
                written += 1;
            }
        }
        assert_eq!(written, 4, "legacy mode must match core/log.py line for line");
        assert!(t.flush_due(1786091400).is_empty(), "legacy mode never summarizes");
    }

    #[test]
    fn legacy_divisor_one_matches_python_with_process_count_one() {
        // Same measurement with PROCESS_COUNT=1 -> 10 lines (two per second, five seconds).
        let mut t = Throttle::new(ThrottleConfig { legacy_divisor: 1, ..cfg(ThrottleMode::Legacy) });
        let mut written = 0;
        for i in 0..100u16 {
            let sec = 1786091293 + (i as u64) / 20;
            if t.admit(&event(sec, 40000 + i, "malware.bakewithdavid.com")).0 == Decision::Write {
                written += 1;
            }
        }
        assert_eq!(written, 10);
    }

    #[test]
    fn off_mode_writes_everything() {
        let mut t = Throttle::new(cfg(ThrottleMode::Off));
        for i in 0..100u16 {
            assert_eq!(t.admit(&event(1000, 40000 + i, "evil.example")).0, Decision::Write);
        }
        assert_eq!(t.suppressed, 0);
    }

    #[test]
    fn modes_parse_like_the_documented_names() {
        assert_eq!(ThrottleMode::parse(""), Some(ThrottleMode::Summarize));
        assert_eq!(ThrottleMode::parse("summarize"), Some(ThrottleMode::Summarize));
        assert_eq!(ThrottleMode::parse("LEGACY"), Some(ThrottleMode::Legacy));
        assert_eq!(ThrottleMode::parse("off"), Some(ThrottleMode::Off));
        assert_eq!(ThrottleMode::parse("nonsense"), None);
    }
}
