//! A flagged HTTP request gets its server's status code (process.rs:http_response) whatever the number of
//! capture workers. With the default `source` fanout a request lands on the client's worker and its response
//! on the server's, so the waiting requests are one table for all workers (state.rs:HttpHold). Per worker,
//! the status reached about 1 request in N: 4 workers 24%, 8 workers 12.5%.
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
            h.share_http_hold(&first[0]);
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
