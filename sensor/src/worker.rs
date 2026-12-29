//! The run-to-completion capture worker.
//!
//! One worker owns one capture handle, its own detection state and its own event sink, so
//! the packet path performs no locking and no cross-thread hand-off.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::capture::Handle;
use crate::config::{Config, TimestampSource};
use crate::metrics::MetricsSlot;
use crate::output::{EventSink, OutputConfig};
use crate::process;
use crate::state::WorkerState;
use crate::trails::{TrailStore, TrailView};
use crate::whitelist::Whitelist;

/// How many packets between housekeeping checks (trail reload, condense flush, metrics
/// publish, shutdown). Coarse enough that the per-packet cost is a single compare.
const HOUSEKEEPING_INTERVAL: u64 = 1024;

pub struct WorkerContext {
    pub id: usize,
    pub cfg: Arc<Config>,
    pub whitelist: Arc<Whitelist>,
    pub store: Arc<TrailStore>,
    pub output: Arc<OutputConfig>,
    pub slot: Arc<MetricsSlot>,
    pub shutdown: Arc<AtomicBool>,
    /// What all workers share (state.rs:Shared).
    pub shared: Arc<crate::state::Shared>,
}

/// Why a worker left its capture loop.
///
/// Both variants are *expected* endings. Anything else is a `WorkerError`, and the distinction
/// is the whole point: `main` must be able to tell "this worker finished its pcap" from "this
/// worker's interface went away", because the second one means the host has stopped being
/// monitored and the process must not exit 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// Shutdown was requested (signal, or another worker failing) and the loop obeyed.
    Shutdown,
    /// Offline replay reached the end of its pcap file(s).
    OfflineEof,
}

/// Why a worker stopped when it should not have.
#[derive(Debug, Clone)]
pub enum WorkerError {
    /// The capture handle failed persistently. Carries the last error text for the operator.
    Capture(String),
    /// The worker thread unwound. Filled in by `main` from the join result, not returned here.
    Panic,
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkerError::Capture(e) => write!(f, "capture failed: {e}"),
            WorkerError::Panic => write!(f, "worker thread panicked"),
        }
    }
}

/// How many consecutive capture errors, with no packet in between, before a live worker gives
/// up. A single error is often transient (an interface flap, a buffer hiccup); an unbroken run
/// of them is not, and the previous code looped on it forever, logging every time and capturing
/// nothing — a detection outage that looked like a quiet network.
const LIVE_CAPTURE_ERROR_LIMIT: u32 = 64;

/// Drive one capture handle to completion. Returns when the handle reaches EOF (offline) or
/// shutdown is requested (live); errors when capture fails persistently.
pub fn run(handle: Handle, ctx: WorkerContext) -> Result<WorkerExit, WorkerError> {
    run_all(vec![(handle, String::new())], ctx)
}

/// Drive several capture handles through ONE worker state, in order.
///
/// This is what `-r a.pcap,b.pcap` must do. Giving each file its own worker also gave it its own
/// `WorkerState`, so evidence split across files never accumulated: two captures that between
/// them cross a scan threshold would each stay under it and nothing would fire. An analyst
/// replaying a capture set expects one stream, and expects it to be deterministic — which a set
/// of racing per-file workers is not.
///
/// Live capture still uses one handle per worker; that is what `PACKET_FANOUT` parallelises.
pub fn run_all(handles: Vec<(Handle, String)>, ctx: WorkerContext) -> Result<WorkerExit, WorkerError> {
    let mut remaining = handles.into_iter();
    let Some((mut handle, mut label)) = remaining.next() else {
        return Ok(WorkerExit::OfflineEof);
    };
    // Per-file accounting for offline replay. Replaying several captures produced one set of
    // totals with nothing saying which file they came from, so a run over a directory could not
    // be read at all (issue #19078).
    let mut file_started = Instant::now();
    let mut file_packets = 0u64;
    let mut file_events = 0u64;
    let offline = handle.is_offline();
    // Re-read per file: a capture set can mix link types (an `any`-interface capture next to an
    // Ethernet one), and resolving the second file with the first file's DLT would misparse it.
    let mut datalink = handle.datalink();
    let snaplen = ctx.cfg.capture_snaplen;
    let use_wallclock = offline && ctx.cfg.offline_timestamps == TimestampSource::Wallclock;

    let sink = EventSink::new(ctx.output.clone());
    let view = TrailView::new(ctx.store.clone());
    let mut st = WorkerState::new(ctx.id, ctx.cfg.clone(), ctx.whitelist.clone(), view, sink);
    st.shared = ctx.shared.clone();
    if !ctx.cfg.is_offline_replay() {
        st.beacon = crate::heuristics::beacon::BeaconTracker::live();
        crate::state::lock(&st.shared.dead_names).set_live();
    }

    let mut since_housekeeping = 0u64;
    let mut scratch: Vec<u8> = Vec::new();
    // Live handles are non-blocking (see capture::Handle::open_live), so an idle interface is
    // waited on with poll() here instead of inside libpcap. That keeps the shutdown check on a
    // bounded leash - at most `capture_timeout_ms`, and never more than the second housekeeping is due
    // in: with the 60 s it may be, a stop gave up on this worker and lost what it was holding.
    let mut poll_fd = handle.selectable_fd();
    let poll_timeout = ctx.cfg.capture_timeout_ms.clamp(1, 1000);
    // Housekeeping runs after this many packets OR after this long, whichever comes first, so a
    // quiet interface still publishes fresh metrics instead of waiting for 1024 packets.
    let mut last_housekeeping = Instant::now();
    const HOUSEKEEPING_MAX_IDLE: std::time::Duration = std::time::Duration::from_secs(1);
    // Packet-path timing is sampled (see below); every Nth packet is measured.
    const TIMING_SAMPLE_STRIDE: u32 = 64;
    let mut timing_countdown: u32 = 1;
    let mut capture_counters = CaptureCounters::default();

    // How this loop ended, decided inside it and reported to `main` on the way out.
    let mut outcome: Result<WorkerExit, WorkerError> = Ok(WorkerExit::Shutdown);
    let mut consecutive_errors: u32 = 0;

    ctx.slot.mark_alive();

    loop {
        if ctx.shutdown.load(Ordering::Relaxed) {
            break;
        }

        // Drain everything currently available, bounded so housekeeping still runs under load.
        let mut drained = 0u32;
        let mut fatal = false;
        loop {
            match handle.next_packet() {
                Ok(Some(captured)) => {
                    st.metrics.packets_received += 1;
                    file_packets += 1;
                    drained += 1;
                    // Progress: the run of errors is broken, so the limit only ever counts an
                    // UNINTERRUPTED failure streak rather than accumulating over a long uptime.
                    consecutive_errors = 0;

                    // A live handle caps packets at the snaplen but an offline one does not, so
                    // a pcap recorded with `-s 0` can exceed it. Truncating here matches what
                    // live capture enforces at capture time.
                    let data: &[u8] = if captured.data.len() > snaplen {
                        scratch.clear();
                        scratch.extend_from_slice(&captured.data[..snaplen]);
                        &scratch
                    } else {
                        captured.data
                    };

                    let (sec, usec) = if use_wallclock { now_parts() } else { (captured.sec, captured.usec) };

                    // Time one packet in TIMING_SAMPLE_STRIDE, not every one. `Instant::now()` is
                    // a vDSO clock_gettime; the pair around the packet path measured 56 ns, which
                    // was ~6% of the sensor's whole per-packet budget - a metric that expensive
                    // distorts the thing it reports. Sampling costs <1 ns/packet and the estimate
                    // is within a couple of percent on any realistic packet mix.
                    timing_countdown -= 1;
                    let started = if timing_countdown == 0 {
                        timing_countdown = TIMING_SAMPLE_STRIDE;
                        Some(Instant::now())
                    } else {
                        None
                    };
                    let ip_offset = st.dlt.resolve(datalink, data);
                    if let Some(offset) = ip_offset {
                        // Each packet runs inside catch_unwind: a parser bug must never take the
                        // sensor down.
                        let result = catch_unwind(AssertUnwindSafe(|| {
                            process::process_packet(&mut st, data, sec, usec, offset);
                        }));
                        if result.is_err() {
                            st.metrics.panics_recovered += 1;
                            crate::output::log_error(
                                &format!("unhandled panic in process_packet (worker {})", ctx.id),
                                true,
                            );
                        }
                    } else {
                        st.metrics.packets_ignored += 1;
                    }
                    if let Some(started) = started {
                        st.metrics.processing_nanos += started.elapsed().as_nanos() as u64;
                        st.metrics.processing_samples += 1;
                    }

                    if drained >= HOUSEKEEPING_INTERVAL as u32 {
                        break;
                    }
                }
                // offline: end of file. live: nothing available right now.
                Ok(None) => {
                    if offline {
                        // Carry the SAME state into the next file rather than ending here.
                        match remaining.next() {
                            Some((next, next_label)) => {
                                report_file(&ctx, &label, file_packets, st.sink.events - file_events, file_started);
                                handle = next;
                                label = next_label;
                                file_started = Instant::now();
                                file_packets = 0;
                                file_events = st.sink.events;
                                datalink = handle.datalink();
                                poll_fd = handle.selectable_fd();
                                continue;
                            }
                            None => {
                                outcome = Ok(WorkerExit::OfflineEof);
                                fatal = true;
                            }
                        }
                    }
                    break;
                }
                Err(e) => {
                    crate::output::log_error(&format!("capture error on worker {} ({e})", ctx.id), true);
                    if offline {
                        // A capture error is NOT a clean end of file. If it happened before a
                        // single packet was read, the capture could not be read at all, and
                        // reporting a successful replay of zero packets would be a silent blind
                        // spot: the analyst sees "no detections" when the truth is "your file was
                        // never parsed".
                        //
                        // A `mergecap` output does exactly this: libpcap refuses a pcapng whose
                        // interfaces have different link types, which used to replay to
                        // "success" with received=0.
                        //
                        // After packets HAVE been read this is a truncated tail: the events found
                        // so far are real and worth keeping, so the run still succeeds and the
                        // error stands in the log.
                        if st.metrics.packets_received == 0 {
                            outcome = Err(WorkerError::Capture(format!("{e} (no packets could be read)")));
                        } else {
                            outcome = Ok(WorkerExit::OfflineEof);
                        }
                        fatal = true;
                    } else {
                        // Live: tolerate a transient hiccup, but never spin here forever. An
                        // unbroken run of errors means the interface is gone, and a sensor that
                        // cannot capture must say so rather than quietly logging in a loop.
                        consecutive_errors += 1;
                        if consecutive_errors >= LIVE_CAPTURE_ERROR_LIMIT {
                            outcome = Err(WorkerError::Capture(format!(
                                "{consecutive_errors} consecutive capture errors, last: {e}"
                            )));
                            fatal = true;
                        }
                    }
                    break;
                }
            }
        }

        if fatal {
            break;
        }

        // Nothing to read: wait for readability (or the timeout) so shutdown is noticed fast.
        if drained == 0 {
            match poll_fd {
                Some(fd) => wait_readable(fd, poll_timeout),
                None => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }

        since_housekeeping += u64::from(drained).max(1);
        if since_housekeeping >= HOUSEKEEPING_INTERVAL || last_housekeeping.elapsed() >= HOUSEKEEPING_MAX_IDLE {
            since_housekeeping = 0;
            last_housekeeping = Instant::now();
            st.refresh_trails();
            st.sink.maybe_flush_condensed();
            // Close throttle windows on the same coarse tick.
            //
            // The clock has to differ between the two modes. Offline, `last_sec` (the packet clock)
            // is right: a replay must be deterministic and must not depend on how long it took.
            // LIVE, `last_sec` is wrong: it stops advancing the moment traffic stops, so a burst
            // that ends leaves its summary buffered until the next packet arrives — which on a
            // quiet interface may be minutes, or never before shutdown. Wall clock is what "the
            // window has closed" means for a live sensor.
            let flush_clock = if offline { st.last_sec } else { now_parts().0 };
            crate::process::release_held(&mut st, flush_clock, false);
            st.sink.flush_throttled(flush_clock);
            // The condensed store drains on wall clock in BOTH modes, unlike the throttle above.
            // Its period is a write-rate budget (how often this worker is allowed to touch
            // SQLite), not a property of the traffic, and pacing it off the packet clock would
            // make a fast replay of a week-long capture issue a flush per simulated minute.
            st.meta.maybe_flush(now_parts().0);
            capture_counters.publish(handle.stats(), &mut st);
            ctx.slot.heartbeat();
            publish(&ctx.slot, &mut st);
        }
    }

    // Evidence from the last second has had no later packet to trigger its sweep.
    process::final_heuristics_sweep(&mut st);
    // Flush the tail: condensed events are only emitted on a flush, so skipping this would
    // lose them.
    let stopped = if offline { st.last_sec } else { now_parts().0 };
    crate::process::release_held(&mut st, stopped, true);
    st.sink.flush_condensed();
    if offline {
        report_file(&ctx, &label, file_packets, st.sink.events - file_events, file_started);
    }
    st.sink.flush_throttled_all();
    // Without this, an offline replay shorter than one flush period would write nothing at all to the store.
    st.meta.flush();
    capture_counters.publish(handle.stats(), &mut st);
    publish(&ctx.slot, &mut st);
    // Marked dead AFTER the final publish, so a scrape landing in this window still sees the
    // worker's last counters rather than a half-torn-down slot.
    ctx.slot.mark_dead();
    outcome
}

/// A packet that panics the parser is contained by `catch_unwind` above, but std's default hook
/// has already printed the panic, with its message and location, to stderr - once per PACKET.
/// Packets are the attacker's to choose, so one crafted packet replayed at line rate became that
/// many lines a second into journald, which drops everything else past its rate limit, the
/// sensor's own messages included. Each panic location is now reported once; repeats are counted
/// in `maltrail_panics_recovered_total` instead.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        if first_panic_at(&location) {
            default(info);
        }
    }));
}

/// True the first time a location is seen. Bounded, and never blocks: a panic raised while
/// another thread holds the lock is simply not printed, which beats a hook that can deadlock.
fn first_panic_at(location: &str) -> bool {
    const MAX_LOCATIONS: usize = 64;
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let Ok(mut seen) = SEEN.try_lock() else { return false };
    if seen.iter().any(|s| s == location) || seen.len() >= MAX_LOCATIONS {
        return false;
    }
    seen.push(location.to_string());
    true
}

/// libpcap's counters are 32-bit (`struct pcap_stat`) and wrap at 4.29 billion packets: twelve
/// hours at 100k packets/s. Read raw, `maltrail_capture_received_total` then fell back towards
/// zero and the drop counters with it, so a sensor that had been dropping looked as if it had
/// stopped. Widened here by adding each sample's wrapping difference, which is exact as long as
/// it is sampled more often than once per 2^32 packets - it is sampled every housekeeping pass.
#[derive(Default)]
struct CaptureCounters {
    last: [u32; 3],
    total: [u64; 3],
}

impl CaptureCounters {
    fn widen(&mut self, raw: [u32; 3]) -> [u64; 3] {
        for (i, value) in raw.into_iter().enumerate() {
            self.total[i] += u64::from(value.wrapping_sub(self.last[i]));
            self.last[i] = value;
        }
        self.total
    }

    fn publish(&mut self, stats: Option<(u32, u32, u32)>, st: &mut WorkerState) {
        if let Some((received, dropped, ifdropped)) = stats {
            let [received, dropped, ifdropped] = self.widen([received, dropped, ifdropped]);
            st.metrics.capture_received = received;
            st.metrics.capture_dropped = dropped;
            st.metrics.capture_ifdropped = ifdropped;
        }
    }
}

/// One line per replayed capture: what was read from it, what it produced, and how long it took.
///
/// Printed as each file finishes rather than collected for the end, so a long replay shows
/// progress and a file that stalls is identifiable while it is still running.
fn report_file(ctx: &WorkerContext, label: &str, packets: u64, events: u64, started: Instant) {
    if label.is_empty() || ctx.cfg.quiet {
        return;
    }
    let elapsed = started.elapsed();
    let size = std::fs::metadata(label).map(|m| m.len()).unwrap_or(0);
    crate::cprintln!(
        "[i] {}: {} ({} packet(s), {} event(s)) in {:.3}s",
        label,
        human_bytes(size),
        packets,
        events,
        elapsed.as_secs_f64()
    );
}

/// Size in the same style the rest of the sensor prints byte counts.
fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= KB * KB * KB {
        format!("{:.1} GB", b / (KB * KB * KB))
    } else if b >= KB * KB {
        format!("{:.1} MB", b / (KB * KB))
    } else if b >= KB {
        format!("{:.1} kB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn publish(slot: &MetricsSlot, st: &mut WorkerState) {
    st.metrics.events = st.sink.events;
    st.metrics.events_written = st.sink.events_written;
    st.metrics.events_unwritten = st.sink.events_unwritten;
    st.metrics.log_write_errors = st.sink.log_write_errors;
    st.metrics.remote_log_errors = st.sink.remote_log_errors;
    let (throttled, summarized, _tracked, evicted) = st.sink.throttle_stats();
    st.metrics.events_throttled = throttled;
    st.metrics.events_summarized = summarized;
    st.metrics.throttle_evictions = evicted;
    // Every bounded map that refused a new key, in one number: an operator should not have to
    // know which structure saturated to know the sensor is degraded.
    // The shared tables once, not once per worker: the metric is summed over workers.
    let shared = if st.id == 0 {
        crate::state::lock(&st.shared.nxdomain).saturations()
            + crate::state::lock(&st.shared.dns_exhaustion).saturations()
            + crate::state::lock(&st.shared.dead_names).saturations()
    } else {
        0
    };
    st.metrics.state_saturations =
        shared + st.beacon.saturations() + st.sink.condense_saturations + st.meta.saturations;
    st.metrics.meta_flushed = st.meta.flushed();
    st.metrics.meta_flush_errors = st.meta.flush_errors();
    slot.publish(&st.metrics);
}

/// Wait until `fd` is readable or `timeout_ms` elapses. Errors (including EINTR) simply return,
/// so the caller re-checks its shutdown flag.
fn wait_readable(fd: i32, timeout_ms: i32) {
    #[cfg(unix)]
    {
        let mut pollfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: `pollfd` is a single valid, initialised pollfd we own for the duration of the
        // call; `fd` is owned by the live pcap handle held by this worker.
        unsafe {
            libc::poll(&mut pollfd, 1, timeout_ms);
        }
    }
    // Unreachable on Windows: selectable_fd() returns None there, so the caller never gets a
    // descriptor to wait on and takes the timed-read path instead. Kept as a definition rather
    // than cfg'd away at every call site.
    #[cfg(not(unix))]
    {
        let _ = (fd, timeout_ms);
    }
}

/// `sec, usec = [int(_) for _ in ("%.6f" % time.time()).split('.')]`
pub fn now_parts() -> (u64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_micros()),
        Err(_) => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallclock_parts_are_plausible() {
        let (sec, usec) = now_parts();
        assert!(sec > 1_600_000_000);
        assert!(usec < 1_000_000);
    }

    #[test]
    fn a_panic_location_is_reported_once() {
        assert!(first_panic_at("src/x.rs:1"));
        assert!(!first_panic_at("src/x.rs:1"), "a repeat must be silent");
        assert!(first_panic_at("src/x.rs:2"), "a different bug must still be reported");
    }

    #[test]
    fn capture_counters_survive_libpcaps_32_bit_wrap() {
        let mut c = CaptureCounters::default();
        assert_eq!(c.widen([10, 1, 0]), [10, 1, 0]);
        assert_eq!(c.widen([u32::MAX - 5, 7, 0]), [u64::from(u32::MAX) - 5, 7, 0]);
        // received wraps past 2^32: 6 to reach it, 20 after
        assert_eq!(c.widen([20, 7, 3]), [u64::from(u32::MAX) + 21, 7, 3]);
        assert_eq!(c.widen([20, 7, 3]), [u64::from(u32::MAX) + 21, 7, 3], "an unchanged sample adds nothing");
    }
}
