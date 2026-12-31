//! The condensed observable store, end to end (`src/meta.rs` <-> `core/meta.py`).
//!
//! The unit tests inside `src/meta.rs` cover the classification rules in isolation. These drive
//! the real packet path and then assert on the SQLite file that came out of it, because the file
//! IS the contract: `core/httpd.py` serves `/meta` by reading it with `core/meta.py:lookup()`,
//! and an operator may point the Python server at a store this sensor wrote.
//!
//! Two things are checked that a behavioural test alone would miss:
//!
//!   * the **storage class** of the key column (4/16-byte BLOB for addresses, TEXT for domains).
//!     Get this wrong and every write still succeeds, every row is present, and no lookup ever
//!     matches — a failure mode that is completely invisible from the writing side.
//!   * the **schema** itself (WITHOUT ROWID, `meta_info.schema_version`, rollback journal),
//!     which the Python reader depends on.
//!
//! `core/meta.py` reads the same store, which is what keeps the format a shared contract and
//! diffing the two stores row for row.

use std::path::Path;

use maltrail_sensor::meta::{self, MetaStore};
use maltrail_sensor::testkit::{dns_query, http_get, ipv4, ipv6, tcp, udp, Harness, HarnessOptions};

/// A harness with the store switched on, writing into its own log directory.
fn harness() -> Harness {
    let mut options = HarnessOptions::quiet();
    options.extra.push("USE_CONDENSED_STORAGE true".to_string());
    Harness::with_options(&[], options)
}

fn db_of(h: &Harness) -> std::path::PathBuf {
    meta::meta_db_path(&h.log_dir())
}

fn syn(src: &str, dst: &str, sec: u64, h: &mut Harness) {
    let packet = ipv4(6, src, dst, &tcp(12345, 80, 0x02, b""));
    h.feed_ip(&packet, sec);
}

fn query(name: &str, sec: u64, h: &mut Harness) {
    let packet = ipv4(17, "192.168.0.5", "8.8.8.8", &udp(33333, 53, &dns_query(name, 1, 1, 0x0100)));
    h.feed_ip(&packet, sec);
}

/// One row's raw storage class and byte length, straight from SQLite.
fn key_typeof(db: &Path, sql_where: &str) -> Vec<(String, i64)> {
    let con = rusqlite::Connection::open(db).expect("open store");
    let mut stmt = con
        .prepare(&format!("SELECT typeof(observable), length(observable) FROM observables WHERE {sql_where}"))
        .expect("prepare");
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows");
    rows
}

#[test]
fn switched_off_by_default_writes_nothing() {
    // The stock harness config has USE_CONDENSED_STORAGE false.
    let mut h = Harness::new(&[]);
    syn("192.168.0.5", "8.8.8.8", 100, &mut h);
    query("evil.com", 100, &mut h);
    assert!(!h.state.meta.is_enabled());
    assert_eq!(h.state.meta.pending(), 0);
    assert!(!db_of(&h).exists(), "no store file may be created when the switch is off");
}

#[test]
fn an_http_host_is_remembered_whatever_check_host_domains_says() {
    for check_host_domains in [false, true] {
        let options = HarnessOptions {
            check_host_domains,
            extra: vec!["USE_CONDENSED_STORAGE true".into()],
            ..HarnessOptions::quiet()
        };
        let mut h = Harness::with_options(&[], options);
        let get = tcp(40000, 80, 0x18, &http_get("/", Some("Shop.Example.com:80"), "curl/8"));
        h.feed_ip(&ipv4(6, "192.168.0.5", "93.184.216.34", &get), 100);
        h.state.meta.flush();
        let name = meta::lookup(&db_of(&h), "shop.example.com").expect("the Host name");
        assert_eq!(name.count, 1, "check_host_domains {check_host_domains}");
    }
}

#[test]
fn a_name_a_visitor_asks_our_server_for_is_not_remembered() {
    let mut h = harness();
    let get = tcp(40000, 80, 0x18, &http_get("/", Some("leaksite.net"), "curl/8"));
    h.feed_ip(&ipv4(6, "85.155.14.11", "192.168.0.200", &get), 100);
    h.state.meta.flush();
    assert!(meta::lookup(&db_of(&h), "leaksite.net").is_none());
    h.feed_ip(&ipv4(6, "192.168.0.5", "93.184.216.34", &get), 200); // one of ours who asks for it
    h.state.meta.flush();
    assert_eq!(meta::lookup(&db_of(&h), "leaksite.net").expect("our own").first_seen, 200);
    // the same for a question to our DNS server
    for (sec, client) in [(300, "85.155.14.11"), (400, "192.168.0.5")] {
        let ask = udp(40000, 53, &dns_query("asked.net", 1, 1, 0x0100));
        h.feed_ip(&ipv4(17, client, "192.168.0.200", &ask), sec);
    }
    h.state.meta.flush();
    assert_eq!(meta::lookup(&db_of(&h), "asked.net").expect("our own").first_seen, 400);
}

#[test]
fn a_device_with_a_public_ipv6_address_is_remembered() {
    let mut options = HarnessOptions::heuristics();
    options.extra.push("USE_CONDENSED_STORAGE true".to_string());
    let mut h = Harness::with_options(&[], options);
    let ours = "2001:db8:1:2::7";
    for i in 0..8u8 {
        // the network learns its own prefix from who connects out
        let host = format!("2001:db8:1:2::{}", 7 + i);
        h.feed_ip(&ipv6(6, &host, "2606:4700::1", &tcp(50000 + u16::from(i), 443, 0x02, b"")), 100);
    }
    h.feed_ip(&ipv6(17, ours, "2606:4700::1111", &udp(40000, 53, &dns_query("asked.net", 1, 1, 0x0100))), 200);
    h.feed_ip(&ipv6(6, "2a00:1450:4001::9", ours, &tcp(50000, 80, 0x02, b"")), 210); // a visitor
    h.state.meta.flush();
    let hosts = |what: &str| -> i64 {
        let db = rusqlite::Connection::open(db_of(&h)).unwrap();
        let key = match what.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => rusqlite::types::Value::Blob(ip.octets().to_vec()),
            Err(_) => rusqlite::types::Value::Text(what.to_string()),
        };
        let sql = "SELECT (SELECT COUNT(*) FROM contacts WHERE observable = ?1) + (SELECT COUNT(*) FROM contacts_delta WHERE observable = ?1)";
        db.query_row(sql, [key], |row| row.get(0)).unwrap()
    };
    assert!(hosts("asked.net") > 0 && hosts("2606:4700::1") > 0);
    assert_eq!(hosts(ours), 0, "a visitor is no device of ours");
}

#[test]
fn both_endpoints_and_the_queried_name_are_recorded() {
    let mut h = harness();
    syn("192.168.0.5", "8.8.8.8", 100, &mut h);
    query("evil.com", 100, &mut h);
    h.state.meta.flush();

    let db = db_of(&h);
    let src = meta::lookup(&db, "192.168.0.5").expect("source endpoint");
    let dst = meta::lookup(&db, "8.8.8.8").expect("destination endpoint");
    let name = meta::lookup(&db, "evil.com").expect("queried name");

    assert_eq!(src.kind, "ip");
    assert_eq!(src.scope, "local");
    assert_eq!(dst.kind, "ip");
    assert_eq!(dst.scope, "remote");
    assert_eq!(name.kind, "dns");
    assert_eq!(name.count, 1);
    assert_eq!(name.first_seen, 100);
}

#[test]
fn addresses_are_packed_blobs_and_domains_stay_text() {
    let mut h = harness();
    syn("8.8.4.4", "1.1.1.1", 100, &mut h);
    let v6 = maltrail_sensor::testkit::ipv6(6, "2001:db8::1", "2001:db8::2", &tcp(1, 2, 0x02, b""));
    h.feed_ip(&v6, 100);
    query("evil.com", 100, &mut h);
    h.state.meta.flush();

    let db = db_of(&h);
    meta::prune(&db, usize::MAX).unwrap(); // the fold: this test reads `observables` itself
                                           // 8.8.4.4 and 1.1.1.1, plus the two endpoints the DNS packet itself carries.
    assert_eq!(key_typeof(&db, "flags & 1 = 0 AND length(observable) = 4").len(), 4, "four IPv4 rows");
    assert_eq!(key_typeof(&db, "flags & 1 = 0 AND length(observable) = 16").len(), 2, "two IPv6 rows");
    for (class, _) in key_typeof(&db, "flags & 1 = 0") {
        assert_eq!(class, "blob", "addresses must be stored as BLOBs");
    }
    assert_eq!(key_typeof(&db, "flags & 1 = 1"), vec![("text".to_string(), 8)], "evil.com as TEXT");

    // And the whole point of the encoding: a lookup by printable form finds the row.
    for probe in ["8.8.4.4", "1.1.1.1", "2001:db8::1", "2001:db8::2", "evil.com"] {
        assert!(meta::lookup(&db, probe).is_some(), "{probe} must be findable");
    }
}

#[test]
fn schema_matches_the_python_reader() {
    let mut h = harness();
    query("evil.com", 100, &mut h);
    h.state.meta.flush();

    let con = rusqlite::Connection::open(db_of(&h)).expect("open store");
    let ddl: String = con
        .query_row("SELECT sql FROM sqlite_master WHERE name = 'observables'", [], |r| r.get(0))
        .expect("observables table");
    assert!(ddl.contains("WITHOUT ROWID"), "{ddl}");
    assert!(ddl.contains("PRIMARY KEY(observable)"), "{ddl}");

    let version: i64 = con
        .query_row("SELECT value FROM meta_info WHERE key = 'schema_version'", [], |r| r.get(0))
        .expect("schema_version");
    assert_eq!(version, meta::SCHEMA_VERSION);

    // NOT WAL: the server reads this as a non-root user and cannot create the -shm sidecar.
    let journal: String = con.query_row("PRAGMA journal_mode", [], |r| r.get(0)).expect("journal_mode");
    assert_eq!(journal.to_lowercase(), "delete");

    // World-readable for the same uid-split reason as the daily event logs. Windows has no mode
    // to assert - the store inherits its directory's ACL there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(db_of(&h)).expect("stat store").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "store must be readable by the (non-root) server");
    }
}

#[test]
fn counts_sum_and_bounds_widen_across_out_of_order_flushes() {
    // Two flushes stand in for two workers merging into one file. The second carries an EARLIER
    // window, which is what makes MIN(first_seen) rather than "whatever arrived first" necessary.
    let mut h = harness();
    syn("192.168.0.5", "8.8.8.8", 200, &mut h);
    syn("192.168.0.6", "8.8.8.8", 250, &mut h);
    h.state.meta.flush();
    syn("192.168.0.7", "8.8.8.8", 50, &mut h);
    h.state.meta.flush();

    let row = meta::lookup(&db_of(&h), "8.8.8.8").expect("merged row");
    assert_eq!(row.count, 3, "counts add across flushes");
    assert_eq!(row.first_seen, 50, "MIN even when the earlier window is flushed later");
    assert_eq!(row.last_seen, 250, "MAX");
}

#[test]
fn a_flush_empties_the_window() {
    let mut h = harness();
    query("a.com", 1, &mut h);
    assert_eq!(h.state.meta.pending(), 4); // a.com, who asked, and both endpoints of the query packet
    h.state.meta.flush();
    assert_eq!(h.state.meta.pending(), 0);
    // A second flush with nothing pending must not fail or duplicate anything.
    h.state.meta.flush();
    assert_eq!(meta::lookup(&db_of(&h), "a.com").expect("a.com").count, 1);
}

#[test]
fn broadcast_and_multicast_never_get_a_row() {
    let mut h = harness();
    syn("0.0.0.0", "255.255.255.255", 10, &mut h);
    syn("192.168.0.9", "239.255.255.250", 10, &mut h); // SSDP
    h.state.meta.flush();

    let db = db_of(&h);
    for junk in ["0.0.0.0", "255.255.255.255", "239.255.255.250"] {
        assert!(meta::lookup(&db, junk).is_none(), "{junk} must be filtered");
    }
    assert!(meta::lookup(&db, "192.168.0.9").is_some(), "the real endpoint survives");
}

#[test]
fn prune_sheds_junk_and_keeps_established_observables() {
    // Mirrors tests/test_meta.py:TestSmartPrune — 20 recurring, long-lived names against 200
    // one-hit DGA names, pruned to a budget of 50.
    let dir = std::env::temp_dir().join(format!("maltrail-meta-prune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let db = dir.join("meta.sqlite");

    let mut store = MetaStore::new(db.clone(), 100_000, 60);
    for i in 0..20 {
        let name = format!("good-{i}.net");
        // 500 sightings spread over 20 days.
        for k in 0..500 {
            store.observe_dns(&name, 1000 + (k * 20 * 86400 / 499), maltrail_sensor::addr::Ip::V4(0));
        }
    }
    for i in 0..200 {
        store.observe_dns(&format!("dga-{i}.xyz"), 100_000 + i, maltrail_sensor::addr::Ip::V4(0));
    }
    store.flush();

    let deleted = meta::prune(&db, 50).expect("prune");
    assert_eq!(deleted, 170, "220 rows pruned to a budget of 50");

    let survivors = (0..20).filter(|i| meta::lookup(&db, &format!("good-{i}.net")).is_some()).count();
    assert_eq!(survivors, 20, "every established observable must survive");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prune_is_a_no_op_under_budget_and_on_a_missing_store() {
    let dir = std::env::temp_dir().join(format!("maltrail-meta-nop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let db = dir.join("meta.sqlite");

    // Never written: nothing to prune, and no file must be created by asking.
    assert_eq!(meta::prune(&db, 10).expect("missing store"), 0);
    assert!(!db.exists());

    let mut store = MetaStore::new(db.clone(), 100_000, 60);
    store.observe_dns("a.com", 1, maltrail_sensor::addr::Ip::V4(0));
    store.flush();
    assert_eq!(meta::prune(&db, 10).expect("under budget"), 0);
    assert!(meta::lookup(&db, "a.com").is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lookup_accepts_any_spelling_of_an_address() {
    let dir = std::env::temp_dir().join(format!("maltrail-meta-spelling-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let db = dir.join("meta.sqlite");

    let mut store = MetaStore::new(db.clone(), 100_000, 60);
    store.observe_conn(
        maltrail_sensor::addr::Ip::V6(0x2001_0db8_u128 << 96 | 1),
        maltrail_sensor::addr::Ip::V4(u32::from_be_bytes([8, 8, 8, 8])),
        10,
    );
    store.flush();

    // `/meta?observable=...` is typed by a human. Python's reader packs whatever inet_pton
    // accepts, so the expanded form has to resolve to the same row as the compressed one.
    assert!(meta::lookup(&db, "2001:db8::1").is_some());
    assert!(meta::lookup(&db, "2001:0db8:0000:0000:0000:0000:0000:0001").is_some());
    assert!(meta::lookup(&db, "8.8.8.8").is_some());
    assert!(meta::lookup(&db, "8.8.8.9").is_none());
    assert!(meta::lookup(&db, "not-an-address").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_workers_merge_into_one_file_without_losing_a_count() {
    // Workers are threads in one process, so several
    // `MetaStore`s really do contend for the same file at the same instant. Every flush must
    // either land whole or fail loudly — a silently dropped window would show up as an
    // undercounted observable, which is invisible unless something checks the arithmetic.
    const WORKERS: u64 = 8;
    const PER_WORKER: u64 = 50;

    let dir = std::env::temp_dir().join(format!("maltrail-meta-concurrent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let db = dir.join("meta.sqlite");

    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let db = db.clone();
        handles.push(std::thread::spawn(move || {
            let mut store = MetaStore::new(db, 100_000, 60);
            for round in 0..PER_WORKER {
                // One name every worker touches, plus one only this worker touches.
                store.observe_dns("shared.example.net", 1000 + round, maltrail_sensor::addr::Ip::V4(0));
                store.observe_dns(
                    &format!("worker-{worker}.example.net"),
                    1000 + round,
                    maltrail_sensor::addr::Ip::V4(0),
                );
                if round % 10 == 9 {
                    store.flush();
                }
            }
            store.flush();
            store.flush_errors()
        }));
    }
    let errors: u64 = handles.into_iter().map(|h| h.join().expect("worker thread")).sum();
    assert_eq!(errors, 0, "no flush may fail under contention");

    let shared = meta::lookup(&db, "shared.example.net").expect("shared row");
    assert_eq!(shared.count as u64, WORKERS * PER_WORKER, "every sighting is accounted for");
    assert_eq!(shared.first_seen, 1000);
    assert_eq!(shared.last_seen as u64, 1000 + PER_WORKER - 1);
    for worker in 0..WORKERS {
        let row = meta::lookup(&db, &format!("worker-{worker}.example.net")).expect("per-worker row");
        assert_eq!(row.count as u64, PER_WORKER);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failing_flush_does_not_take_the_sensor_down() {
    // The log directory is gone (a mount that vanished, a disk gone read-only). The window is
    // lost and counted; nothing panics and the sensor keeps processing packets.
    let mut store = MetaStore::new(std::path::PathBuf::from("/nonexistent-dir/meta.sqlite"), 100_000, 60);
    store.observe_dns("a.com", 1, maltrail_sensor::addr::Ip::V4(0));
    store.flush();
    assert_eq!(store.flush_errors(), 1);
    assert_eq!(store.pending(), 0, "the window is dropped, not retried into an unbounded backlog");
    store.observe_dns("b.com", 2, maltrail_sensor::addr::Ip::V4(0));
    assert_eq!(store.pending(), 1, "and the store keeps accepting observations");
}

/// A successful A answer for `name`: the query with QR set, one answer record per address.
fn answer(name: &str, addrs: &[[u8; 4]]) -> Vec<u8> {
    let mut m = dns_query(name, 1, 1, 0x8180);
    m[6..8].copy_from_slice(&(addrs.len() as u16).to_be_bytes());
    for a in addrs {
        m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend_from_slice(a);
    }
    m
}

#[test]
fn a_name_seen_only_in_an_http_host_header_is_remembered_with_its_client() {
    let mut h = harness();
    let get = maltrail_sensor::testkit::http_get("/", Some("NoDns.Example.org:8080"), "curl/8");
    h.feed_ip(&ipv4(6, "192.168.0.7", "203.0.113.9", &tcp(40000, 80, 0x18, &get)), 100);
    h.state.meta.flush();
    let row = meta::lookup(&db_of(&h), "nodns.example.org").expect("Host-only name");
    assert_eq!((row.kind, row.count, row.days), ("dns", 1, 1));
    assert_eq!(row.peer.as_deref(), Some("192.168.0.7"));
    // the remote address learns its local peer too, and the local one gets none (its peer is remote)
    assert_eq!(meta::lookup(&db_of(&h), "203.0.113.9").unwrap().peer.as_deref(), Some("192.168.0.7"));
    assert_eq!(meta::lookup(&db_of(&h), "192.168.0.7").unwrap().peer, None);
}

#[test]
fn successful_answers_are_kept_as_passive_dns() {
    let mut h = harness();
    let resp = answer("cdn.example.net", &[[198, 51, 100, 1], [198, 51, 100, 2]]);
    h.feed_ip(&ipv4(17, "8.8.8.8", "192.168.0.5", &udp(53, 33333, &resp)), 100);
    h.feed_ip(&ipv4(17, "8.8.8.8", "192.168.0.5", &udp(53, 33333, &resp)), 200);
    h.state.meta.flush();
    meta::prune(&db_of(&h), usize::MAX).unwrap(); // the fold: this test reads `dns_pairs` itself
    let con = rusqlite::Connection::open(db_of(&h)).unwrap();
    let rows: Vec<(String, Vec<u8>, i64, i64, i64)> = con
        .prepare("SELECT name, address, first_seen, last_seen, count FROM dns_pairs ORDER BY address")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            ("cdn.example.net".into(), vec![198, 51, 100, 1], 100, 200, 2),
            ("cdn.example.net".into(), vec![198, 51, 100, 2], 100, 200, 2)
        ]
    );
    // the client of a response is its destination
    assert_eq!(meta::lookup(&db_of(&h), "cdn.example.net").unwrap().peer.as_deref(), Some("192.168.0.5"));
}

#[test]
fn days_count_distinct_days_across_flushes_and_folds() {
    let dir = std::env::temp_dir().join(format!("mt-meta-days-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("meta.sqlite");
    let mut store = MetaStore::new(db.clone(), 100_000, 60);
    let day = 86400u64;
    let local = |d| maltrail_sensor::addr::Ip::V4(u32::from_be_bytes([192, 168, 0, d]));
    // day 0 twice (two windows, the second folded), day 1, day 1 again after a fold, day 5
    for (sec, fold, client) in
        [(10, false, 1), (20, true, 2), (day + 5, false, 3), (day + 50, true, 4), (5 * day, false, 5)]
    {
        // flush() folds every time; the unfolded-delta arithmetic is a unit test in src/meta.rs
        // (flush_async drops a window when parallel tests fill the shared writer's backlog)
        let _ = fold;
        store.observe_dns("recurring.example", sec, local(client));
        store.flush();
    }
    store.flush();
    assert_eq!((store.flush_errors(), store.saturations), (0, 0));
    let row = meta::lookup(&db, "recurring.example").unwrap();
    assert_eq!((row.count, row.days), (5, 3), "{row:?}");
    assert_eq!(row.peer.as_deref(), Some("192.168.0.5"), "the latest client");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_v1_store_is_upgraded_in_place() {
    let dir = std::env::temp_dir().join(format!("mt-meta-v1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("meta.sqlite");
    let con = rusqlite::Connection::open(&db).unwrap();
    con.execute_batch(
        "CREATE TABLE observables (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable)) WITHOUT ROWID;
         CREATE TABLE observables_delta (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER);
         CREATE TABLE meta_info (key TEXT PRIMARY KEY, value);
         INSERT INTO meta_info VALUES ('schema_version', 1);
         INSERT INTO observables VALUES ('old.example', 1, 100, 100 + 10 * 86400, 7);
         INSERT INTO observables VALUES ('sameday.example', 1, 100, 200, 3);
         INSERT INTO observables_delta VALUES ('old.example', 1, 100 + 11 * 86400, 100 + 11 * 86400, 1);",
    )
    .unwrap();
    drop(con);
    let mut store = MetaStore::new(db.clone(), 100_000, 60);
    store.observe_dns("old.example", 100 + 11 * 86400 + 5, maltrail_sensor::addr::Ip::V4(0));
    store.flush();
    let old = meta::lookup(&db, "old.example").unwrap();
    // lower bound 2 from v1, plus day 11 (the v1 delta row and the new one share it)
    assert_eq!((old.count, old.days), (9, 3), "{old:?}");
    assert_eq!(meta::lookup(&db, "sameday.example").unwrap().days, 1);
    let con = rusqlite::Connection::open(&db).unwrap();
    let version: i64 =
        con.query_row("SELECT value FROM meta_info WHERE key = 'schema_version'", [], |r| r.get(0)).unwrap();
    assert_eq!(version, meta::SCHEMA_VERSION);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Whoever goes back a version keeps the store: one that a later version gave more columns and tables is written and
/// read as before, and what is in them stays. So a later version may only ADD to it.
#[test]
fn a_store_of_a_later_version_still_works() {
    let dir = std::env::temp_dir().join(format!("mt-meta-later-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("meta.sqlite");
    let host = maltrail_sensor::addr::Ip::V4(0xc0a8_0007);
    let write = |sec: u64| {
        let mut store = MetaStore::new(db.clone(), 100_000, 60);
        store.observe_dns("known.example", sec, host);
        store.flush();
        assert_eq!((store.flush_errors(), store.saturations), (0, 0));
        meta::prune(&db, 100_000).unwrap(); // merges what was appended into the main tables
    };
    write(100);
    let con = rusqlite::Connection::open(&db).unwrap();
    for table in ["observables", "observables_delta", "dns_pairs", "dns_pairs_delta", "contacts", "contacts_delta"] {
        con.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN sent INTEGER DEFAULT 5")).unwrap();
    }
    con.execute_batch(
        "CREATE TABLE volumes (host BLOB, day INTEGER); INSERT INTO volumes VALUES (x'01', 1);
         UPDATE observables SET sent = 77; UPDATE meta_info SET value = 99 WHERE key = 'schema_version';",
    )
    .unwrap();
    drop(con);
    write(100 + 86400);
    let row = meta::lookup(&db, "known.example").unwrap();
    assert_eq!((row.count, row.days), (2, 2), "{row:?}");
    let con = rusqlite::Connection::open(&db).unwrap();
    let one = |sql: &str| -> i64 { con.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(one("SELECT value FROM meta_info WHERE key = 'schema_version'"), 99, "not taken back");
    assert_eq!((one("SELECT COUNT(*) FROM volumes"), one("SELECT MAX(sent) FROM observables")), (1, 77));
    let _ = std::fs::remove_dir_all(&dir);
}

/// "Who else?": every host of ours that used a name or opened a connection, not only the latest.
#[test]
fn the_devices_of_names_do_not_use_up_the_room_for_names() {
    let mut store = MetaStore::new(std::env::temp_dir().join("maltrail-never-written.sqlite"), 100, 3600);
    for i in 0..100 {
        store.observe_dns(&format!("n{i}.example"), 1000, maltrail_sensor::addr::Ip::V4(0xc0a8_0007));
    }
    assert_eq!(store.pending(), 150, "all 100 names, and the device of the first 50");
}

#[test]
fn every_local_host_of_a_name_and_of_an_address_is_kept() {
    let mut h = harness();
    let ask = |h: &mut Harness, client: &str, sec: u64| {
        let packet = ipv4(17, client, "8.8.8.8", &udp(33333, 53, &dns_query("c2.badsite.org", 1, 1, 0x0100)));
        h.feed_ip(&packet, sec);
    };
    ask(&mut h, "192.168.0.11", 100);
    ask(&mut h, "192.168.0.13", 150); // both in one window
    syn("192.168.0.11", "203.0.113.9", 160, &mut h);
    syn("198.51.100.77", "192.168.0.11", 170, &mut h); // a scanner knocking: nobody of ours contacted it
    h.state.meta.flush();
    ask(&mut h, "192.168.0.11", 300);
    h.state.meta.flush();
    let read = |table: &str| -> Vec<(String, String, i64, i64)> {
        let con = rusqlite::Connection::open(db_of(&h)).unwrap();
        let rows = con
            .prepare(&format!(
                "SELECT CASE typeof(observable) WHEN 'text' THEN observable ELSE hex(observable) END, hex(host), \
                 MIN(first_seen), MAX(last_seen) FROM {table} GROUP BY observable, host ORDER BY 1, 2"
            ))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows
    };
    let expected: Vec<(String, String, i64, i64)> = vec![
        ("CB007109".into(), "C0A8000B".into(), 160, 160),
        ("c2.badsite.org".into(), "C0A8000B".into(), 100, 300),
        ("c2.badsite.org".into(), "C0A8000D".into(), 150, 150),
    ];
    assert_eq!(read("contacts_delta"), expected);
    meta::prune(&db_of(&h), usize::MAX).unwrap();
    assert_eq!((read("contacts"), read("contacts_delta").len()), (expected, 0));
}
