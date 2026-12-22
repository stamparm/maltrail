//! Shutdown during a fold of the condensed store. Its own test binary: `meta::request_stop()` is
//! process-wide, and would skip the folds of every other test sharing the process.
//!
//! On tripice's USB stick a day's fold takes ~18 s, longer than main waits for the workers, whose
//! last windows queue behind it on the writer thread. Interrupted, the fold rolls back whole (the
//! delta is folded at the next prune) and the window that waited is still written.

use maltrail_sensor::addr::Ip;
use maltrail_sensor::meta::{self, MetaStore};

#[test]
fn a_stop_interrupts_a_fold_and_the_last_window_is_still_written() {
    let dir = std::env::temp_dir().join(format!("maltrail-meta-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("meta.sqlite");
    let client = Ip::V4(0xc0a8_0007);

    // A delta big enough that its fold is still running when the stop arrives.
    let names = 450_000; // under DELTA_MAX_ROWS, or the flush would fold it itself
    let mut store = MetaStore::new(db.clone(), names + 10, 3600);
    for i in 0..names {
        store.observe_dns(&format!("n{i}.example"), 1000 + i as u64, client);
    }
    store.flush();
    let delta = || {
        rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM observables_delta", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(delta(), names as i64);

    let pruning = {
        let db = db.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            (meta::prune(&db, usize::MAX), started.elapsed())
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    meta::request_stop();
    let (result, took) = pruning.join().unwrap();
    assert_eq!(result.expect("a stopped prune is not an error"), 0);
    assert_eq!(delta(), names as i64, "the fold was rolled back whole (it ran {took:?}), not left half done");

    // The window that comes after the stop is written (appended; no fold any more).
    store.observe_dns("last.example", 9_999_999, client);
    store.flush();
    assert_eq!(store.flush_errors(), 0);
    assert!(meta::lookup(&db, "last.example").is_some());
    assert!(meta::lookup(&db, "n123.example").is_some(), "and the delta still reads");

    // A reader holding the store on the way out costs one wait (8 s), not the retries of a running sensor.
    let reader = rusqlite::Connection::open(&db).unwrap();
    reader.execute_batch("BEGIN; SELECT COUNT(*) FROM observables_delta;").unwrap();
    store.observe_dns("held.example", 9_999_999, client);
    let started = std::time::Instant::now();
    store.flush();
    assert!(started.elapsed() < std::time::Duration::from_secs(12), "the stop took {:?}", started.elapsed());
    assert_eq!(store.flush_errors(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
