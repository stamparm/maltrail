//! Periodic-beacon detection.
//!
//! An implant that phones home does the one thing neither a human nor an exploit kit does
//! reliably: it reconnects to the same address on a timer. Maltrail's existing heuristics all
//! answer "how MUCH is this host talking"; this one answers "how REGULARLY", which survives
//! exactly the traffic the volume heuristics miss - a low-and-slow C2 channel deliberately
//! staying under any per-second threshold.
//!
//! The statistic is the coefficient of variation of the inter-arrival gaps between consecutive
//! SYNs to one `(src_ip, dst_ip, dst_port)`: mean/stddev at or below [`MAX_CV`] over at least
//! [`MIN_INTERVALS`] gaps. CV is used instead of raw stdev because it is scale-free - a 30 s and
//! a 30 min beacon score identically - which is what lets the interval bounds stay wide.
//!
//! False-positive honesty: anything built as a poller scores as a beacon, because it IS one -
//! uptime monitors, mail clients, license checks. That is why every event is rated
//! `potential periodic beaconing (suspicious)` with a `(heuristic)` reference, never `malware`,
//! and why the whole heuristic can be silenced by name through `DISABLED_HEURISTICS beaconing`.
//! A single noisy poller is quieter to silence than that: whitelisting its ADDRESS (the
//! destination side is checked too) or an `IGNORE_EVENTS_REGEX` on the info text both work.
//!
//! Cost discipline: the hot path here is one hash lookup plus O(1) arithmetic on the crossing
//! check; the variance is only computed when a new gap is appended. State is bounded two ways -
//! new flows are refused at [`super::HEURISTIC_MAX_KEYS`] (counted in `state_saturations`), and
//! an hourly tick drops flows silent for [`STALE_AFTER_SECS`].

use crate::addr::Ip;
use crate::fasthash::FastMap;
use std::collections::hash_map::Entry;

/// Distinct inter-arrival gaps required before a verdict (so 9 connections).
pub const MIN_INTERVALS: usize = 8;

/// Coefficient of variation (stdev/mean) at or below which the gaps count as periodic.
pub const MAX_CV: f64 = 0.2;

/// How long the rhythm has to go on before it is told. An open page that reloads itself (every 30 s, for five minutes)
/// and nine connections of a script were most of 165 events in 58 days; an implant is there all day, and is found with
/// any jitter that `MAX_CV` allows. Not for a capture file, which seldom has that many hours.
pub const MIN_SPAN_SECS: u64 = 4 * 3600;

/// A rhythm once found goes on up to this CV. Chance alone takes 16 gaps with 30% jitter past `MAX_CV` now and then,
/// and each time the hours would start over.
const KEEP_CV: f64 = 0.35;

/// Gaps outside this range are not implant timers: below ~5 s is retransmission/backoff noise,
/// above 6 h is longer than any dwell this sensor can plausibly confirm within its state budget.
pub const MIN_INTERVAL_SECS: u64 = 5;
pub const MAX_INTERVAL_SECS: u64 = 6 * 3600;

/// Repeatedly-contacted destinations (counting the one being judged) at which a source is a
/// swarm client rather than a beacon. See `BeaconTracker::is_swarm`.
pub const SWARM_PEERS: usize = 8;

/// Gaps after which such a destination counts.
const SWARM_GAPS: usize = 2;

/// An hourly tick drops flows whose last SYN is older than this.
pub const STALE_AFTER_SECS: u64 = 24 * 3600;

/// A beacon that goes on is told again after this long.
const TELL_AGAIN_SECS: u64 = 24 * 3600;

/// How many recent gaps are kept. More history would only sharpen the estimate past the point
/// where the CV bound already separates timers from humans.
const KEPT_INTERVALS: usize = MIN_INTERVALS * 2;

#[derive(Clone, Copy)]
struct Flow {
    last_sec: u64,
    /// Ring buffer of the most recent accepted gaps, seconds.
    gaps: [u16; KEPT_INTERVALS],
    len: usize,
    head: usize,
    /// When it was told, 0 if not yet. Once a day: a beacon that went on was in the log of its first day only.
    alerted: u64,
    /// When the rhythm began, 0 without one.
    steady: u64,
}

impl Flow {
    fn new(sec: u64) -> Flow {
        Flow { last_sec: sec, gaps: [0; KEPT_INTERVALS], len: 0, head: 0, alerted: 0, steady: 0 }
    }

    fn push_gap(&mut self, gap: u64) {
        self.gaps[self.head] = gap.min(u16::MAX as u64) as u16;
        self.head = (self.head + 1) % KEPT_INTERVALS;
        self.len = (self.len + 1).min(KEPT_INTERVALS);
    }

    /// Coefficient of variation over the `len` freshest gaps.
    fn cv(&self) -> f64 {
        let n = self.len;
        if n < 2 {
            return f64::INFINITY;
        }
        let gaps = &self.gaps[..n];
        let sum: u64 = gaps.iter().map(|&g| g as u64).sum();
        let mean = sum as f64 / n as f64;
        if mean <= 0.0 {
            return f64::INFINITY;
        }
        let var: f64 = gaps
            .iter()
            .map(|&g| {
                let d = g as f64 - mean;
                d * d
            })
            .sum();
        (var / n as f64).sqrt() / mean
    }
}

#[derive(Default)]
pub struct BeaconTracker {
    flows: FastMap<(Ip, Ip, u16), Flow>,
    /// New keys refused because `HEURISTIC_MAX_KEYS` was reached. Folded into the sensor's
    /// `state_saturations` metric like the other heuristics'.
    saturations: u64,
    pruned_hour: Option<u64>,
    /// 0 for a capture file
    min_span: u64,
}

impl BeaconTracker {
    /// For live traffic, where a rhythm has to last (`MIN_SPAN_SECS`).
    pub fn live() -> BeaconTracker {
        let mut tracker = BeaconTracker::default();
        tracker.set_live();
        tracker
    }

    /// Switch a tracker to the live threshold (when it starts in a shared table).
    pub fn set_live(&mut self) {
        self.min_span = MIN_SPAN_SECS;
    }

    /// Record one connection attempt; `true` exactly when THIS packet completes the verdict.
    ///
    /// Gap handling: below `MIN_INTERVAL_SECS` the attempt is treated as part of the same burst
    /// (the clock does not move, so a retry storm cannot manufacture tiny regular gaps);
    /// above `MAX_INTERVAL_SECS` the pattern is considered broken and the history resets.
    pub fn observe(&mut self, src: Ip, dst: Ip, dst_port: u16, sec: u64) -> bool {
        let full = self.flows.len() >= super::HEURISTIC_MAX_KEYS;
        match self.flows.entry((src, dst, dst_port)) {
            Entry::Occupied(mut e) => {
                let flow = e.get_mut();
                if sec <= flow.last_sec {
                    return false; // replayed/reordered pcap clock: no gap at all
                }
                let gap = sec - flow.last_sec;
                flow.last_sec = sec;
                if gap > MAX_INTERVAL_SECS {
                    flow.len = 0;
                    flow.head = 0;
                    flow.steady = 0;
                    return false;
                }
                if gap < MIN_INTERVAL_SECS {
                    return false;
                }
                flow.push_gap(gap);
                if flow.alerted > 0 && sec - flow.alerted < TELL_AGAIN_SECS || flow.len < MIN_INTERVALS {
                    return false;
                }
                if flow.cv() > if flow.steady > 0 { KEEP_CV } else { MAX_CV } {
                    flow.steady = 0;
                    return false;
                }
                if flow.steady == 0 {
                    flow.steady = sec - flow.gaps[..flow.len].iter().map(|&g| g as u64).sum::<u64>().min(sec - 1);
                }
                if sec - flow.steady < self.min_span {
                    return false;
                }
                flow.alerted = sec;
                !self.is_swarm(src, sec)
            }
            Entry::Vacant(v) => {
                if full {
                    self.saturations += 1;
                    return false;
                }
                v.insert(Flow::new(sec));
                false
            }
        }
    }

    /// Is `src` keeping a timer to many peers at once? An implant beacons to one or two addresses;
    /// a BitTorrent client retries every peer in its swarm on a timer, and on a live network that
    /// was 28 "beacons" from one host in 3 hours, one per peer. Peers listen on high ports: a workstation
    /// polling eight services on 443 is no swarm. Two gaps are enough to be one: with more, the first peers
    /// of a client just started were judged before the rest could count. Only asked on a verdict, which is
    /// rare, so a scan of the table here costs nothing on the packet path.
    fn is_swarm(&self, src: Ip, sec: u64) -> bool {
        let mut peers = 0;
        for (&(s, _, port), flow) in &self.flows {
            if s == src && port >= 1024 && flow.len >= SWARM_GAPS && sec - flow.last_sec.min(sec) <= MAX_INTERVAL_SECS {
                peers += 1;
                if peers >= SWARM_PEERS {
                    return true;
                }
            }
        }
        false
    }

    /// Hourly prune of flows gone quiet (`maybe_prune` idiom shared with the NX counters).
    pub fn maybe_prune(&mut self, sec: u64) {
        let hour = sec / 3600;
        if self.pruned_hour == Some(hour) {
            return;
        }
        self.pruned_hour = Some(hour);
        self.flows.retain(|_, flow| sec.saturating_sub(flow.last_sec) <= STALE_AFTER_SECS);
    }

    pub fn saturations(&self) -> u64 {
        self.saturations
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_regular_timer_is_caught_exactly_once() {
        let mut b = BeaconTracker::default();
        let mut fired = 0;
        for i in 0..=MIN_INTERVALS + 3 {
            // first SYN seeds the flow, then MIN_INTERVALS regular 30 s gaps
            if b.observe(Ip::V4(1), Ip::V4(2), 443, 1000 + 30 * i as u64) {
                fired += 1;
            }
        }
        assert_eq!(fired, 1, "one alert at the eighth regular gap, never again");
    }

    #[test]
    fn live_a_rhythm_has_to_last_for_hours() {
        // jitter: a fixed pattern of +-30% around the interval
        let run = |every: u64, jitter: bool, hours: u64| {
            let (mut b, mut sec, mut i) = (BeaconTracker::live(), 1_000_000u64, 0usize);
            let start = sec;
            while sec - start < hours * 3600 {
                if b.observe(Ip::V4(1), Ip::V4(2), 443, sec) {
                    return Some((sec - start) / 60);
                }
                let percent = if jitter { [70, 127, 95, 118, 78, 104, 130, 84, 110, 87][i % 10] } else { 100 };
                sec += every * percent / 100;
                i += 1;
            }
            None
        };
        assert_eq!(run(30, false, 3), None, "a page that was open for three hours");
        for (every, jitter) in [(30, false), (30, true), (300, false), (300, true), (3600, false)] {
            let after = run(every, jitter, 24).unwrap_or_else(|| panic!("missed: every {every} s, jitter {jitter}"));
            assert!((240..=540).contains(&after), "every {every} s: after {after} min");
        }
        // two visits of three hours with a pause between them are no six hours
        let mut b = BeaconTracker::live();
        let visits = (0..360).map(|i| 30 * i).chain((0..360).map(|i| 5 * 3600 + 30 * i));
        assert!(!visits.into_iter().any(|sec| b.observe(Ip::V4(1), Ip::V4(2), 443, 1000 + sec)));
    }

    #[test]
    fn human_jitter_does_not_cross() {
        let mut b = BeaconTracker::default();
        // ±35% swing around 60 s - well past what any timer produces
        let gaps = [52u64, 71, 44, 83, 39, 66, 91, 48, 77, 55];
        let mut sec = 10_000u64;
        let mut fired = false;
        for g in gaps {
            sec += g;
            fired |= b.observe(Ip::V4(1), Ip::V4(2), 443, sec);
        }
        assert!(!fired);
    }

    #[test]
    fn retries_do_not_count_as_gaps() {
        let mut b = BeaconTracker::default();
        // nine regular 30 s beacons, each preceded by 1 s/2 s SYN retransmissions
        let mut fired_at = None;
        for beacon in 0..12u64 {
            let base = 1000 + 30 * beacon;
            for retry in [0u64, 1, 3] {
                if b.observe(Ip::V4(1), Ip::V4(2), 443, base + retry) && fired_at.is_none() {
                    fired_at = Some(beacon);
                }
            }
        }
        assert_eq!(fired_at, Some(8), "fires on the ninth beacon (eighth full gap), retries ignored");
    }

    #[test]
    fn a_long_outage_resets_the_pattern() {
        let mut b = BeaconTracker::default();
        for i in 0..=MIN_INTERVALS {
            b.observe(Ip::V4(1), Ip::V4(2), 443, 1000 + 30 * i as u64);
        }
        // the outage itself must not be read as a verdict
        assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443, 1000 + 30 * MIN_INTERVALS as u64 + MAX_INTERVAL_SECS + 1));
        let before = b.len();
        // after the reset the counter starts from scratch: no second alert from stale history
        let mut fired = false;
        for i in 0..MIN_INTERVALS {
            fired |= b.observe(Ip::V4(1), Ip::V4(2), 443, 20_000 + 30 * i as u64);
        }
        assert!(!fired, "history must have been wiped by the outage");
        assert_eq!(b.len(), before);
    }

    #[test]
    fn the_flow_table_is_bounded_and_pruned() {
        let mut b = BeaconTracker::default();
        for i in 0..super::super::HEURISTIC_MAX_KEYS + 100 {
            b.observe(Ip::V4(i as u32), Ip::V4(2), 443, 10);
        }
        assert_eq!(b.len(), super::super::HEURISTIC_MAX_KEYS);
        assert!(b.saturations() > 0);

        // an hourly tick drops everything silent for over STALE_AFTER_SECS
        b.maybe_prune(25 * 3600); // 24 h + a bit past the sec=10 seeds
        assert!(b.is_empty());
        b.observe(Ip::V4(7), Ip::V4(8), 443, 25 * 3600 + 1);
        b.maybe_prune(25 * 3600 + 5); // same hour: no-op
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn distinct_destinations_are_independent() {
        let mut b = BeaconTracker::default();
        for i in 0..=MIN_INTERVALS {
            assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443 + (i % 2) as u16, 1000 + 30 * i as u64));
        }
        // alternating ports split the history: neither side reaches MIN_INTERVALS
        assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443, 1000 + 30 * (MIN_INTERVALS + 1) as u64));
    }

    #[test]
    fn hostile_clocks_stay_bounded() {
        let mut b = BeaconTracker::default();
        // u64 extremes: the seed itself alerts nothing...
        assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443, u64::MAX));
        // ...a clock jumping backwards records no gap at all...
        assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443, 0));
        // ...and an equal or overflowing second neither wraps nor fires
        assert!(!b.observe(Ip::V4(1), Ip::V4(2), 443, u64::MAX));

        // a gap of EXACTLY MAX_INTERVAL_SECS is still a plausible timer
        let mut exact = BeaconTracker::default();
        let fired =
            (0..=MIN_INTERVALS).any(|i| exact.observe(Ip::V4(3), Ip::V4(4), 443, 1000 + i as u64 * MAX_INTERVAL_SECS));
        assert!(fired);

        // a permanent sub-MIN_INTERVAL drumbeat manufactures no history to judge
        let mut drum = BeaconTracker::default();
        for i in 0..200u64 {
            assert!(!drum.observe(Ip::V4(5), Ip::V4(6), 443, 1000 + i * (MIN_INTERVAL_SECS - 1)));
        }
        assert_eq!(drum.len(), 1);
    }
}
