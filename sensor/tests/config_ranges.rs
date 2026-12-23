//! Numeric option bounds: out-of-range values are refused, not silently accepted.
//!
//! Each of these was accepted silently and produced a sensor that looked configured and
//! detected badly or not at all:
//!
//!   * `CAPTURE_SNAPLEN 0` — every packet truncated to nothing
//!   * `CAPTURE_TIMEOUT` — narrowed by an `as i32` cast; a wrapped negative value means poll()
//!     blocks forever, so shutdown is only noticed when a packet happens to arrive
//!   * `PROCESS_COUNT` — an absurd count tries to spawn that many threads
//!   * `EVENT_THROTTLE_*` — zero disables the bounding the throttle exists to provide
//!
//! Policy: clamp and report, never refuse to start. A sensor that will not run because of a
//! mistyped tunable protects nothing.

use std::path::PathBuf;

use maltrail_sensor::config::Config;

fn write_config(name: &str, extra: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("maltrail-ranges-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("logs")).unwrap();
    std::fs::write(dir.join("trails.csv"), "").unwrap();
    let conf = dir.join("maltrail.conf");
    std::fs::write(
        &conf,
        format!(
            "MONITOR_INTERFACE any\n\
             CAPTURE_BUFFER 64MB\n\
             PROCESS_COUNT 2\n\
             UPDATE_PERIOD 999999999\n\
             DISABLE_CHECK_SUDO true\n\
             USE_CONDENSED_STORAGE false\n\
             SENSOR_NAME ranges\n\
             LOG_DIR {}\n\
             TRAILS_FILE {}\n\
             {extra}\n",
            dir.join("logs").display(),
            dir.join("trails.csv").display()
        ),
    )
    .unwrap();
    (dir, conf)
}

fn load(name: &str, extra: &str) -> Config {
    let (_dir, conf) = write_config(name, extra);
    Config::load(&conf).expect("configuration must still load — clamping never refuses to start")
}

#[test]
fn a_sane_configuration_reports_no_clamps() {
    let cfg = load("sane", "");
    assert!(cfg.clamps.is_empty(), "nothing should be clamped here: {:?}", cfg.clamps);
    assert!(cfg.capture_snaplen >= 68);
    assert!(cfg.capture_timeout_ms > 0);
}

#[test]
fn a_zero_snaplen_is_raised_to_something_parseable() {
    let cfg = load("snaplen", "CAPTURE_SNAPLEN 0");
    assert!(cfg.capture_snaplen >= 68, "got {}", cfg.capture_snaplen);
    assert!(cfg.clamps.iter().any(|c| c.contains("CAPTURE_SNAPLEN")), "{:?}", cfg.clamps);
}

#[test]
fn an_overflowing_capture_timeout_never_becomes_negative() {
    // The old `as i32` cast wrapped: 99999999999 became 1215752191, and other values became
    // negative — which libpcap/poll read as "block forever".
    let cfg = load("timeout", "CAPTURE_TIMEOUT 99999999999");
    assert!(cfg.capture_timeout_ms > 0, "a timeout must stay positive, got {}", cfg.capture_timeout_ms);
    assert!(cfg.capture_timeout_ms <= 60_000, "got {}", cfg.capture_timeout_ms);
    assert!(cfg.clamps.iter().any(|c| c.contains("CAPTURE_TIMEOUT")), "{:?}", cfg.clamps);
}

#[test]
fn an_absurd_worker_count_is_bounded() {
    // CAPTURE_WORKERS, not PROCESS_COUNT: the worker count is no longer derived from the latter
    // (see config.rs), so an absurd value has to be asked for explicitly to be worth clamping.
    let cfg = load("workers", "CAPTURE_WORKERS 999999");
    assert!(cfg.capture_workers <= 1024, "got {}", cfg.capture_workers);
    assert!(cfg.capture_workers >= 1);
    assert!(cfg.clamps.iter().any(|c| c.contains("CAPTURE_WORKERS")), "{:?}", cfg.clamps);
}

#[test]
fn zero_throttle_settings_cannot_disable_the_bound() {
    let cfg = load("throttle", "EVENT_THROTTLE_WINDOW 0\nEVENT_THROTTLE_BURST 0\nEVENT_THROTTLE_MAX_KEYS 0");
    assert!(cfg.event_throttle_window >= 1);
    assert!(cfg.event_throttle_burst >= 1);
    assert!(cfg.event_throttle_max_keys >= 1);
    assert_eq!(cfg.clamps.len(), 3, "all three must be reported: {:?}", cfg.clamps);
}

/// The capture ring is sized PER WORKER, which is the surprise when scaling out: a large ring with
/// one worker per core asks for more memory than the machine has. `-T` prints this total so it is
/// discovered before deployment, not during.
///
/// It must be computed from `CAPTURE_BUFFER_SIZE`, the value actually handed to libpcap. It used
/// to be computed from `CAPTURE_BUFFER`, which the Rust sensor requires but never passes to the
/// capture: `-T` then answered "capture ring≈512 MB total" for a sensor about to run with the
/// 16 MB default. An operator raises this setting precisely to be told the ring is big enough, so
/// a preflight overstating it by 64x is worse than printing nothing.
#[test]
fn capture_ring_memory_is_reported_per_worker() {
    let cfg = load("ring", "CAPTURE_WORKERS 8\nCAPTURE_BUFFER 100MB\nCAPTURE_BUFFER_SIZE 32MB");
    assert_eq!(
        cfg.estimated_capture_memory_bytes(),
        cfg.capture_buffer_size * 8,
        "the estimate must multiply the REAL ring by the worker count"
    );
    assert_eq!(cfg.estimated_capture_memory_bytes(), 32 * 1024 * 1024 * 8);
}

/// The report must follow the ring even when CAPTURE_BUFFER says something entirely different -
/// the exact shape of the bug, where the two disagreed and `-T` believed the wrong one.
#[test]
fn capture_ring_report_ignores_capture_buffer() {
    let cfg = load("ring_mismatch", "CAPTURE_BUFFER 512MB\nCAPTURE_BUFFER_SIZE 8MB");
    assert_eq!(
        cfg.estimated_capture_memory_bytes(),
        8 * 1024 * 1024,
        "-T must report the ring libpcap gets, not the option that does not reach it"
    );
}

/// The ring must never be the 16 MB it used to default to, whatever the config says.
///
/// A dropped packet is never seen by any detection logic, so this is the one setting whose being
/// wrong cannot be compensated for anywhere else - and sensor/docs/INSTALL.md was already telling
/// people to run 64-256 MB while the code shipped 16.
#[test]
fn capture_ring_defaults_are_sane_for_a_real_link() {
    // Nothing said: the documented floor for throughput, not the old 16 MB.
    let cfg = load("ring_default", "");
    assert_eq!(cfg.capture_buffer_size, maltrail_sensor::config::DEFAULT_CAPTURE_RING);
    assert!(cfg.capture_buffer_size >= 64 * 1024 * 1024);

    // CAPTURE_BUFFER is mandatory and everybody sets it; reading it as the ring is what
    // maltrail.conf has always claimed. Small values still get the sane floor.
    let cfg = load("ring_small_buffer", "CAPTURE_BUFFER 32MB");
    assert_eq!(cfg.capture_buffer_size, maltrail_sensor::config::DEFAULT_CAPTURE_RING);

    // ...but an INFERRED ring is capped, because CAPTURE_BUFFER ships as `10%` of physical memory
    // and that is gigabytes of locked kernel memory PER WORKER.
    let cfg = load("ring_huge_buffer", "CAPTURE_BUFFER 8GB");
    assert_eq!(cfg.capture_buffer_size, maltrail_sensor::config::MAX_INFERRED_CAPTURE_RING);

    // A small host's floor is a tenth of its memory, not 64 MB: on a 256 MB Raspberry Pi (221 MB
    // visible) that ring is locked kernel memory and would be over a quarter of the machine.
    use maltrail_sensor::config::{inferred_capture_ring, DEFAULT_CAPTURE_RING, MIN_CAPTURE_RING};
    let pi = 221 * 1024 * 1024;
    assert_eq!(inferred_capture_ring(pi / 10, Some(pi)), pi / 10);
    assert_eq!(inferred_capture_ring(0, Some(pi)), pi / 10);
    assert_eq!(inferred_capture_ring(1024, Some(pi)), pi / 10, "still floored, at the small host's floor");
    assert_eq!(inferred_capture_ring(0, Some(16 << 20)), MIN_CAPTURE_RING);
    assert_eq!(inferred_capture_ring(32 << 20, Some(16 << 30)), DEFAULT_CAPTURE_RING, "big hosts are unchanged");
    assert_eq!(inferred_capture_ring(0, None), DEFAULT_CAPTURE_RING);

    // An EXPLICIT value is an instruction rather than an inference, so it goes higher.
    let cfg = load("ring_explicit", "CAPTURE_BUFFER 32MB\nCAPTURE_BUFFER_SIZE 512MB");
    assert_eq!(cfg.capture_buffer_size, 512 * 1024 * 1024);

    // Absurd either way is clamped, and reported rather than silently applied.
    let cfg = load("ring_absurd", "CAPTURE_BUFFER 32MB\nCAPTURE_BUFFER_SIZE 8GB");
    assert_eq!(cfg.capture_buffer_size, maltrail_sensor::config::MAX_CAPTURE_RING);
}

#[test]
fn a_one_second_heartbeat_is_floored_but_zero_still_means_off() {
    // `HEARTBEAT_PERIOD 1` is a typo, and it would aim a datagram per second at the server's
    // single receive loop for the life of the process.
    let cfg = load("heartbeat-typo", "HEARTBEAT_PERIOD 1");
    assert_eq!(cfg.heartbeat_period, 10);
    assert!(cfg.clamps.iter().any(|c| c.contains("HEARTBEAT_PERIOD")), "{:?}", cfg.clamps);

    // 0 is the documented way to turn heartbeats off, so the floor must not touch it - a clamp
    // that raised it to 10 would do the exact opposite of what the operator asked for.
    let cfg = load("heartbeat-off", "HEARTBEAT_PERIOD 0");
    assert_eq!(cfg.heartbeat_period, 0);
    assert!(cfg.clamps.is_empty(), "turning heartbeats off is not a range error: {:?}", cfg.clamps);

    let cfg = load("heartbeat-default", "");
    assert_eq!(cfg.heartbeat_period, 300, "the shipped default");
}

/// `EVENT_THROTTLE_WINDOW abc` was 60 seconds, and nothing said so.
#[test]
fn a_number_that_is_none_is_reported() {
    for bad in ["SCAN_WINDOW abc", "HEARTBEAT_PERIOD 5m", "CAPTURE_SNAPLEN 9k", "TRAIL_RELOAD_MIN_RATIO 50"] {
        let cfg = load("no-number", bad);
        assert_eq!(cfg.clamps.len(), 1, "{bad}: {:?}", cfg.clamps);
        assert!(cfg.clamps[0].starts_with(bad.split(' ').next().unwrap()), "{:?}", cfg.clamps);
    }
    let cfg = load("numbers", "SCAN_WINDOW 40\nHEARTBEAT_PERIOD 0\nTRAIL_RELOAD_MIN_RATIO 0.2");
    assert!(cfg.clamps.is_empty(), "{:?}", cfg.clamps);
}
