//! What a request and its answer correlate must not depend on the number of capture workers. With the
//! default `source` fanout a request lands on the client's worker and its answer on the server's, so:
//! - a flagged HTTP request's status code (process.rs:http_response) waits in one table for all workers
//!   (state.rs:HttpHold). Per worker it reached about 1 request in N: 4 workers 24%, 8 workers 12.5%;
//! - the name a client resolved, for its beaconing event (#19667), is one map for all workers
//!   (state.rs:Names). Per worker, a DNS answer named a beacon only when resolver and client hashed alike.
use maltrail_sensor::testkit::*;

/// The kernel's source-affine split, as tests/multi_worker_parity.rs models it.
fn source_worker(packet: &[u8], workers: usize) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in &packet[12..16] {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    (h % workers as u64) as usize
}

/// (traversal lines written, of them carrying "(HTTP 404)", request/response pairs split across workers)
fn run(workers: usize, shared: bool) -> (usize, usize, usize) {
    let mut hs: Vec<Harness> = (0..workers).map(|_| Harness::with_options(&[], HarnessOptions::heuristics())).collect();
    if shared {
        let (first, rest) = hs.split_at_mut(1);
        for h in rest {
            h.share_tables(&first[0]);
        }
    }
    let mut split = 0;
    for i in 0..200u16 {
        let client = format!("198.51.100.{}", 1 + i % 200);
        let server = format!("10.0.{}.{}", i % 7, 10 + i % 13);
        let get = http_get("/download?file=../../../../etc/passwd", Some("trav.example"), "curl/8");
        let req = ipv4(6, &client, &server, &tcp(40000 + i, 80, 0x18, &get));
        let resp = ipv4(6, &server, &client, &tcp(80, 40000 + i, 0x18, b"HTTP/1.1 404 Not Found\r\n\r\n"));
        let (wq, wr) = (source_worker(&req, workers), source_worker(&resp, workers));
        split += usize::from(wq != wr);
        hs[wq].feed_ip(&req, 1);
        hs[wr].feed_ip(&resp, 1);
    }
    let lines: Vec<_> =
        hs.iter_mut().flat_map(|h| h.events()).filter(|e| e.info.contains("directory traversal")).collect();
    (lines.len(), lines.iter().filter(|e| e.trail.ends_with(" (HTTP 404)")).count(), split)
}

#[test]
fn every_worker_count_gets_the_status() {
    for workers in [1, 2, 4, 8] {
        let (lines, annotated, split) = run(workers, true);
        assert!(lines > 0, "{workers} workers: no traversal written at all");
        assert_eq!(annotated, lines, "{workers} workers: every written request carries its status");
        if workers > 1 {
            assert!(split > 0, "{workers} workers: no request/response pair was split - the test proves nothing");
        }
    }
    // the control: one table per worker loses the status of every split pair
    let (lines, annotated, split) = run(4, false);
    assert!(split > 0 && annotated < lines, "per-worker tables at 4 workers: {annotated}/{lines}, {split} split");
}

/// An A answer from 192.0.2.53 telling 10.0.0.5 that `name` is 93.184.216.34.
fn a_answer(name: &str) -> Vec<u8> {
    let mut dns = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    for label in name.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.extend_from_slice(&[0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    ipv4(17, "192.0.2.53", "10.0.0.5", &udp(53, 40000, &dns))
}

#[test]
fn a_beacon_is_named_by_an_answer_another_worker_saw() {
    let beacon_trail = |shared: bool| {
        let resolver_worker = Harness::with_options(&[], HarnessOptions::heuristics());
        let mut client_worker = Harness::with_options(&[], HarnessOptions::heuristics());
        if shared {
            client_worker.share_tables(&resolver_worker);
        }
        let mut resolver_worker = resolver_worker;
        resolver_worker.feed_ip(&a_answer("c2.example.org"), 999);
        for i in 0..12u64 {
            client_worker.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
        }
        let events = client_worker.events();
        assert_eq!(events.len(), 1, "{events:?}");
        events[0].trail.clone()
    };
    assert_eq!(beacon_trail(true), "93.184.216.34:443 (c2.example.org)");
    // the control: a worker of its own never hears the answer
    assert_eq!(beacon_trail(false), "93.184.216.34:443");
}

// --- the cross-source heuristics: each must count at N workers what it counts at one ---------------

fn workers(n: usize, shared: bool) -> Vec<Harness> {
    let mut hs: Vec<Harness> = (0..n).map(|_| Harness::with_options(&[], HarnessOptions::heuristics())).collect();
    if shared {
        let (first, rest) = hs.split_at_mut(1);
        for h in rest {
            h.share_tables(&first[0]);
        }
    }
    hs
}

fn feed(hs: &mut [Harness], packet: &[u8], sec: u64) {
    let n = hs.len();
    hs[source_worker(packet, n)].feed_ip(packet, sec);
}

/// Every worker's once-a-second sweep runs.
fn tick(hs: &mut [Harness], sec: u64) {
    for h in hs.iter_mut() {
        h.feed_ip(&ipv4(17, "203.0.113.250", "192.0.2.2", &udp(1, 2, &[0u8; 8])), sec);
    }
}

fn count(hs: &mut [Harness], needle: &str) -> usize {
    hs.iter_mut().flat_map(|h| h.events()).filter(|e| e.info.contains(needle)).count()
}

/// `(count at 1 worker, at 2, 4 and 8 with shared tables, at 8 with per-worker tables)`
fn across_workers(needle: &str, traffic: impl Fn(&mut [Harness])) -> (usize, Vec<usize>, usize) {
    let run = |n, shared| {
        let mut hs = workers(n, shared);
        traffic(&mut hs);
        count(&mut hs, needle)
    };
    (run(1, true), [2, 4, 8].iter().map(|&n| run(n, true)).collect(), run(8, false))
}

#[test]
fn a_udp_reply_is_no_scan_whichever_worker_saw_the_request() {
    // BitTorrent trackers answering 16 clients from one port to each client's many source ports
    let (one, many, control) = across_workers("potential udp scanning", |hs| {
        for t in 0..16u16 {
            let (client, tracker) = (format!("192.168.0.{}", 10 + t), format!("45.137.{}.{}", t, 7 + t));
            for i in 0..20u16 {
                feed(hs, &ipv4(17, &client, &tracker, &udp(40000 + i * 97, 6969, &[0u8; 16])), i as u64);
                feed(hs, &ipv4(17, &tracker, &client, &udp(6969, 40000 + i * 97, &[0u8; 16])), i as u64);
            }
        }
        tick(hs, 25);
    });
    assert_eq!(one, 0);
    assert_eq!(many, [0, 0, 0], "false udp scans at 2/4/8 workers");
    assert!(control > 0, "per-worker tables: the test proves nothing");
}

/// 1200 subdomains of one zone from 50 sources in 30 s: water torture spread over a botnet.
fn torture(hs: &mut [Harness]) {
    for i in 0..1200u32 {
        let src = format!("198.51.100.{}", 1 + i % 50);
        let query = dns_query(&format!("r{i}x.victim-zone.com"), 1, 1, 0x0100);
        feed(hs, &ipv4(17, &src, "10.0.0.53", &udp(30000 + (i % 1000) as u16, 53, &query)), 100 + (i / 40) as u64);
    }
}

#[test]
fn dns_exhaustion_from_many_sources_is_one_count() {
    let (one, many, control) = across_workers("dns exhaustion", torture);
    assert_eq!(one, 1);
    assert_eq!(many, [1, 1, 1], "alerts at 2/4/8 workers");
    assert_eq!(control, 0, "per-worker tables: the test proves nothing");
}

#[test]
fn nxdomain_answers_from_several_resolvers_are_one_count() {
    let (one, many, control) = across_workers("no such domain", |hs| {
        let resolvers = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"];
        for i in 0..30u32 {
            let answer = dns_query(&format!("q{i}zz.dga-zone.com"), 1, 1, 0x8183);
            let r = resolvers[i as usize % resolvers.len()];
            feed(hs, &ipv4(17, r, "2.3.4.5", &udp(53, 40000 + i as u16, &answer)), 1000 + i as u64);
        }
    });
    assert_eq!(one, 1);
    assert_eq!(many, [1, 1, 1], "alerts at 2/4/8 workers");
    assert_eq!(control, 0, "per-worker tables: the test proves nothing");
}

#[test]
fn an_exhausted_zone_mutes_its_nxdomain_answers_on_any_worker() {
    // the torture's queries, each answered NXDOMAIN by the resolver: the zone is under attack, not a
    // DGA - one 'dns exhaustion' and no 'excessive no such domain'
    let (one, many, control) = across_workers("no such domain", |hs| {
        // a client whose queries land on another worker than its resolver's answers
        let n = hs.len();
        let answer_worker = source_worker(&ipv4(17, "8.8.4.4", "2.3.4.5", &udp(53, 1, &[0; 12])), n);
        let client = (5..250)
            .map(|k| format!("2.3.4.{k}"))
            .find(|c| n == 1 || source_worker(&ipv4(17, c, "8.8.4.4", &udp(1, 53, &[0; 12])), n) != answer_worker)
            .unwrap();
        let client = client.as_str();
        for i in 0..3000u32 {
            let (name, port, sec) =
                (format!("r{i}x.victim-zone.com"), 30000 + (i % 1000) as u16, 100 + (i / 40) as u64);
            feed(hs, &ipv4(17, client, "8.8.4.4", &udp(port, 53, &dns_query(&name, 1, 1, 0x0100))), sec);
            feed(hs, &ipv4(17, "8.8.4.4", client, &udp(53, port, &dns_query(&name, 1, 1, 0x8183))), sec);
        }
    });
    assert_eq!(many, vec![one; 3], "excessive-NX at 2/4/8 workers vs {one} at one");
    assert!(control > one, "per-worker tables ({control}): the test proves nothing");
}

#[test]
fn a_scanners_held_requests_share_one_throttle_budget() {
    // one scanner, 200 flagged requests to 40 servers, each answered on the server's worker
    let (one, many, control) = across_workers("traversal", |hs| {
        for k in 0..40u16 {
            let server = format!("10.0.{}.{}", k % 7, 10 + k);
            for j in 0..5u16 {
                let port = 40000 + k * 10 + j;
                let get = http_get(&format!("/d{j}?file=../../../../etc/passwd"), Some("trav.example"), "curl/8");
                feed(hs, &ipv4(6, "203.0.113.66", &server, &tcp(port, 80, 0x18, &get)), 10 + k as u64 / 4);
                feed(
                    hs,
                    &ipv4(6, &server, "203.0.113.66", &tcp(80, port, 0x18, b"HTTP/1.1 404 Not Found\r\n\r\n")),
                    10 + k as u64 / 4,
                );
            }
        }
    });
    assert_eq!(many, vec![one; 3], "lines written at 2/4/8 workers vs {one} at one");
    let _ = control; // the throttle is per worker whether or not the tables are shared
}

/// A client's failed-name (DGA) counter must be one subject even when its DNS answers come from
/// resolvers on different workers.
#[test]
fn failed_names_through_several_resolvers_are_one_count() {
    let names = [
        "xkqwzlvb.com",
        "pqmnmpdcnl.net",
        "jbhqkobykwk.net",
        "fwoffgpzltm.org",
        "jlqcqzwfgl.info",
        "ztrkpwqmx.biz",
        "qhvbnmzz.com",
        "wrtplkjh.net",
        "vbnmtrwq.com",
        "kkqjzxcv.com",
    ];
    let (one, many, control) = across_workers("potential dga domains", |hs| {
        let resolvers = ["192.168.0.100", "192.168.0.101"];
        for (i, name) in names.iter().enumerate() {
            let answer = dns_query(name, 1, 1, 0x8183);
            feed(
                hs,
                &ipv4(17, resolvers[i % resolvers.len()], "192.168.0.77", &udp(53, 40000 + i as u16, &answer)),
                100 + 7 * i as u64,
            );
        }
    });
    assert_eq!(one, 1);
    assert_eq!(many, [1, 1, 1], "DGA alerts at 2/4/8 workers");
    assert_eq!(control, 0, "per-worker tables: the test proves nothing");
}

/// A dead name asked for on a timer is one beacon even when the answers come from resolvers on
/// different workers.
#[test]
fn an_nxdomain_beacon_through_several_resolvers_is_one_count() {
    let (one, many, control) = across_workers("periodic beaconing", |hs| {
        let resolvers = ["192.168.0.100", "192.168.0.101"];
        for i in 0..16u64 {
            let answer = dns_query("gate.example-c2.com", 1, 1, 0x8183);
            feed(
                hs,
                &ipv4(17, resolvers[i as usize % resolvers.len()], "192.168.0.77", &udp(53, 40000, &answer)),
                1000 + 600 * i,
            );
        }
    });
    assert_eq!(one, 1);
    assert_eq!(many, [1, 1, 1], "NXDOMAIN beacon alerts at 2/4/8 workers");
    assert_eq!(control, 0, "per-worker tables: the test proves nothing");
}

/// A lookup of a listed name, its answer and the connection after it each land on another worker: the
/// client's query on the client's, the answer on the resolver's, the SYN-ACK on the server's.
#[test]
fn a_listed_lookup_learns_it_connected_whichever_worker_saw_each_part() {
    let outcome = |n: usize, shared: bool| {
        let listed = [("evil-c2.com", "c2 (malware)", "(static)")];
        let mut hs: Vec<Harness> = (0..n).map(|_| Harness::with_options(&listed, HarnessOptions::quiet())).collect();
        if shared {
            let (first, rest) = hs.split_at_mut(1);
            for h in rest {
                h.share_tables(&first[0]);
            }
        }
        let query = dns_query("evil-c2.com", 1, 1, 0x0100);
        let mut answer = dns_query("evil-c2.com", 1, 1, 0x8180);
        answer[7] = 1; // one answer: evil-c2.com A 93.184.216.34
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        for packet in [
            ipv4(17, "10.0.0.5", "192.0.2.53", &udp(40000, 53, &query)),
            ipv4(17, "192.0.2.53", "10.0.0.5", &udp(53, 40000, &answer)),
            ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")),
            ipv4(6, "93.184.216.34", "10.0.0.5", &tcp(443, 50000, 0x12, b"")),
        ] {
            feed(&mut hs, &packet, 1);
        }
        hs.iter_mut().flat_map(|h| h.events()).map(|e| e.trail).collect::<Vec<_>>()
    };
    for n in [1, 2, 4, 8] {
        assert_eq!(outcome(n, true), ["evil-c2.com (connected 93.184.216.34:443)"], "{n} workers");
    }
    assert_ne!(
        outcome(8, false),
        ["evil-c2.com (connected 93.184.216.34:443)"],
        "per-worker tables: the test proves nothing"
    );
}
