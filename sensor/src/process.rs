//! The per-packet detection path: `process_packet()` and the domain check `check_domain()`.
//!
//! Details that are observable in the emitted events (ordering, bracketing, which guard
//! short-circuits first, a cache that is consulted before a whitelist) are part of the log
//! format the server and existing deployments rely on, so they are kept stable and commented
//! where they look odd — see `docs/BEHAVIOUR.md`.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};

use crate::addr::Ip;
use crate::event::{proto as PROTO, trail_type as TRAIL, Event, Field};
use crate::fasthash::{name_key, SeededHasher};
use crate::heuristics::device;
use crate::heuristics::dns_exhaustion::Outcome;
use crate::heuristics::nxdomain::{consonant_count, could_be_registered, label_entropy, NxAlert};
use crate::heuristics::scan::{InfectionDetail, PathDetail, PortDetail};
use crate::packet::{self, tunnel, Drop};
use crate::protocols::stream::{self, Dedup, Kind};
use crate::protocols::{dns, hello, http};
use crate::settings;
use crate::state::{FlowStamp, WorkerState};

/// The 5-tuple carried through the detection functions.
#[derive(Clone, Copy, Debug)]
pub struct Endpoints {
    pub src: Ip,
    pub src_port: u16,
    pub dst: Ip,
    pub dst_port: u16,
}

#[allow(clippy::too_many_arguments)]
fn emit(
    st: &mut WorkerState,
    sec: u64,
    usec: u32,
    src_ip: &str,
    src_port: Field,
    dst_ip: Field,
    dst_port: Field,
    proto: &str,
    trail_type: &'static str,
    trail: Field,
    info: &str,
    reference: &str,
) {
    let mut event = Event {
        sec,
        usec,
        src_ip: src_ip.to_string(),
        src_port,
        dst_ip,
        dst_port,
        proto: Field::Text(proto.to_string()),
        trail_type,
        trail,
        info: info.to_string(),
        reference: reference.to_string(),
        throttled: None,
        count: 1,
    };
    if inbound_malware(st, info, reference) {
        return;
    }
    if st.dedup != Dedup::Off {
        let mut h = SeededHasher::default();
        (event.trail_type, &event.trail).hash(&mut h);
        let fired = h.finish();
        match st.dedup {
            Dedup::Record | Dedup::RecordHeld => st.stream_fired.push(fired),
            Dedup::Filter | Dedup::FilterMerge if st.stream_fired.contains(&fired) => return,
            _ => {}
        }
    }
    st.metrics.events += 1;
    match st.pending.as_mut() {
        // Admitted (throttle, whitelist, condensing) here, on the client's worker, where the rest of this
        // client's events are counted; only the write waits for the response.
        Some(pending) => {
            let admitted = st.sink.admit_event(&event);
            if admitted != crate::output::Admit::Drop {
                if let crate::output::Admit::Throttled(answers) = admitted {
                    event.throttled = Some(answers);
                }
                pending.push(event.clone());
            }
        }
        None => st.sink.log_event(&event, false, false),
    }
    device_sign(st, &event);
}

/// Adds up what a device of ours does (heuristics/device.rs), and tells when it looks infected.
fn device_sign(st: &mut WorkerState, event: &Event) {
    if !st.cfg.use_heuristics || !st.heuristic_enabled("infected_device") {
        return;
    }
    let Some(src) = crate::addr::parse_canonical_ip(&event.src_ip).filter(|ip| st.surely_ours(*ip)) else { return };
    let outside = crate::addr::parse_canonical_ip(&event.dst_ip.as_plain()).is_some_and(|ip| !st.surely_ours(ip));
    let Some((kind, connected, what)) = crate::heuristics::device::sign(event, &event.trail.as_plain(), outside) else {
        return;
    };
    // what somebody muted is no sign either
    if st.sink.ignores(event) {
        return;
    }
    let told = crate::state::lock(&st.shared.devices).observe(
        src,
        kind,
        connected,
        &event.dst_ip.as_plain(),
        &what,
        event.sec,
    );
    let Some(signs) = told else { return };
    // not one of the events that wait for the answer to a request
    let (pending, dedup) = (st.pending.take(), std::mem::replace(&mut st.dedup, Dedup::Off));
    let verdict = Event {
        trail_type: TRAIL::IP,
        trail: Field::Text(format!("{} ({signs})", event.src_ip)),
        info: "potential malware infection (suspicious)".to_string(),
        reference: "(heuristic)".to_string(),
        throttled: None,
        count: 1,
        ..event.clone()
    };
    st.metrics.events += 1;
    st.sink.log_event(&verdict, false, false);
    (st.pending, st.dedup) = (pending, dedup);
}

/// A listed MALWARE indicator in a request or ClientHello an outsider sent to one of our servers: an
/// emotet path, a tofsee JA3, a C2 name in Host or SNI. Malware goes out; one of these coming in is a
/// scanner or a bot knocking, not an infection here - the rule a SYN or a datagram from a listed malware
/// address already follows. Attacks on the server (heuristics: traversal, an IoT dropper in the URL)
/// stay (`WorkerState::comes_in`).
fn inbound_malware(st: &mut WorkerState, info: &str, reference: &str) -> bool {
    let Some(ep) = st.client_request else { return false };
    if reference == "(heuristic)" || !info.contains("malware") {
        return false;
    }
    st.comes_in(ep.src, ep.dst)
}

/// The status code of an HTTP response's status line ("HTTP/1.1 404 Not Found"), if it has one.
fn http_status(tcp_data: &str) -> Option<u16> {
    let rest = tcp_data.split_once(' ')?.1.as_bytes();
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = (code[0] - b'0') as u16 * 100 + (code[1] - b'0') as u16 * 10 + (code[2] - b'0') as u16;
    (100..=599).contains(&code).then_some(code)
}

/// 1xx other than 101 is interim (RFC 9110 15.2): "100 Continue" to a POST is followed by the real answer.
fn is_interim(code: u16) -> bool {
    (100..200).contains(&code) && code != 101
}

/// Writes the held events whose wait is over as of `now` (all of them when `all`), with what was known by
/// then (state.rs:Await::timed_out) - a SYN nobody answered, an address nobody contacted. Any worker may
/// release any worker's events: the table is shared (state.rs:Held).
pub fn release_held(st: &mut WorkerState, now: u64, all: bool) {
    for (note, events) in st.shared.held.due(now, all) {
        write_annotated(st, events, note.as_deref());
    }
}

/// Runs `question`, holding what it emits under `conn` until its answer or `wait` seconds (state.rs:Held). The
/// events are admitted (throttle, whitelist) now, on the asking side's worker; only the write waits.
fn hold_answer(
    st: &mut WorkerState,
    conn: crate::state::Conn,
    sec: u64,
    wait: u64,
    awaits: crate::state::Await,
    question: impl FnOnce(&mut WorkerState),
) {
    st.pending = Some(Vec::new());
    question(st);
    let events = st.pending.take().unwrap_or_default();
    if !events.is_empty() {
        // A split request's whole-message events join what its segments already hold: queued
        // apart, they took the NEXT response's status ("(HTTP 200)" for a request answered 404).
        let merge = st.dedup == Dedup::FilterMerge;
        if let (false, crate::state::Await::Http(seq)) = (merge, &awaits) {
            if st.shared.held.resent(&conn, *seq, sec, &events) {
                return;
            }
        }
        if st.dedup == Dedup::Record {
            st.dedup = Dedup::RecordHeld;
        }
        for event in st.shared.held.hold(conn, sec + wait, awaits, events, merge).unwrap_or_default() {
            st.sink.write_admitted(&event);
        }
    }
}

/// Writes held events, the answer's fact appended to each trail: "1.2.3.4 (connected)". A fact, not a
/// verdict, and an annotation, so the event stays the same threat.
///
/// A throttled event is written only when its answer is news of that threat today: a C2 dead for nine
/// SYNs and up for the tenth read "(no answer)" all day, as the tenth was past the budget. That it is
/// still not answering is no news.
fn write_annotated(st: &mut WorkerState, events: Vec<Event>, note: Option<&str>) {
    for mut event in events {
        let news = note.is_some_and(|note| st.shared.outcomes.is_new(&event, note));
        if let Some(answers) = &event.throttled {
            let write = news && note != Some("no answer");
            answers.tell(note, write);
            if !write {
                continue;
            }
        }
        if let (Some(note), Field::Text(trail)) = (note, &event.trail) {
            event.trail = Field::Text(format!("{trail} ({note})"));
        }
        st.sink.write_admitted(&event);
    }
}

/// A SYN-ACK or RST from a server: the answer to a held SYN to a listed address, and - a SYN-ACK - the
/// client of a held lookup reaching an address it was given.
///
/// A connected one waits a moment longer for the name the client asks for (`asked_for`). A shared host's
/// address says little: a "metasploit" at a cloud provider was Plex, and only the name told.
fn tcp_outcome(st: &mut WorkerState, ep: Endpoints, flags: u8, sec: u64) {
    use crate::state::Await;
    let syn_ack = flags & 0x12 == 0x12;
    let conn = (ep.dst, ep.dst_port, ep.src, ep.src_port);
    for (_, events) in st.shared.held.take(&conn, true, |a| matches!(a, Await::Syn)) {
        if !syn_ack {
            write_annotated(st, events, Some("refused"));
        } else if !st.cfg.check_tls_sni {
            write_annotated(st, events, Some("connected"));
        } else if let Some(events) =
            st.shared.held.hold(conn, sec + crate::state::HELLO_WAIT_SECS, Await::Hello, events, false)
        {
            write_annotated(st, events, Some("connected"));
        }
    }
    if syn_ack {
        if !ep.src.is_local() && !st.shared.held.is_empty() {
            st.shared.held.sees(ep.dst);
        }
        contacted(st, ep, "");
    }
}

/// The client of a held connection to a listed address named the server it wants. Its own words, so a note
/// and never a verdict: malware can say any name.
fn asked_for(st: &mut WorkerState, sni: &str, ep: Endpoints) {
    let conn = (ep.src, ep.src_port, ep.dst, ep.dst_port);
    for (_, events) in st.shared.held.take(&conn, true, |a| matches!(a, crate::state::Await::Hello)) {
        let note = match settings::is_valid_dns_name(sni) {
            true => format!("connected, asked for {}", sni.to_ascii_lowercase()),
            false => "connected".to_string(),
        };
        write_annotated(st, events, Some(&note));
    }
}

/// `ep.src` answered `ep.dst`: a held lookup of `ep.dst`'s that returned `ep.src` is now "connected".
fn contacted(st: &mut WorkerState, ep: Endpoints, suffix: &str) {
    use crate::state::Await;
    let key = (ep.dst, 0, ep.dst, 0);
    let held = st.shared.held.take(&key, true, |a| matches!(a, Await::Connect(addrs) if addrs.contains(&ep.src)));
    for (_, events) in held {
        write_annotated(st, events, Some(&format!("connected {}{suffix}", ep.src.addr_port(ep.src_port).as_str())));
    }
}

/// A DNS response to a held query for a listed name: NXDOMAIN and the other failures are the answer; a
/// sinkhole address says the name was taken down; any other addresses are held again, for the client to
/// contact one ("connected 1.2.3.4:443") or not ("resolved 1.2.3.4, no connection"). A client whose
/// connections never pass this sensor may have: "resolved 1.2.3.4".
fn dns_outcome(st: &mut WorkerState, dns_data: &[u8], ep: Endpoints, name_end: usize, flags_low: u8, sec: u64) {
    use crate::state::{addr_list, Await};
    if st.shared.held.is_empty() {
        return; // nearly every response: no lookup of a listed name is waiting, so no answer is parsed
    }
    let rcode = flags_low & 0x0f;
    let (mut found, mut n) = ([None; dns::MAX_ADDRS], 0);
    if rcode == 0 {
        dns::for_each_addr(dns_data, name_end, |addr| {
            found[n] = Some(addr);
            n += 1;
        });
        if n == 0 {
            return; // an empty answer - the AAAA half of a dual-stack lookup, a CNAME alone: the other may carry them
        }
    }
    let conn = (ep.dst, ep.dst_port, ep.src, ep.src_port);
    let held = st.shared.held.take(&conn, true, |a| matches!(a, Await::Answer));
    if held.is_empty() {
        return;
    }
    let addrs: Box<[Ip]> = found[..n].iter().flatten().copied().collect();
    let sinkhole =
        addrs.iter().find(|a| st.trails.db().get_ip(**a).is_some_and(|v| v.info.contains("sinkhole"))).copied();
    let client = ep.dst;
    for (_, events) in held {
        match (rcode, sinkhole) {
            (3, _) => write_annotated(st, events, Some("NXDOMAIN")),
            (2, _) => write_annotated(st, events, Some("SERVFAIL")),
            (5, _) => write_annotated(st, events, Some("REFUSED")),
            (0, Some(at)) => write_annotated(st, events, Some(&format!("sinkholed {}", at.render().as_str()))),
            (0, None) => {
                let until = sec + crate::state::CONNECT_WAIT_SECS;
                let back =
                    st.shared.held.hold((client, 0, client, 0), until, Await::Connect(addrs.clone()), events, false);
                if let Some(events) = back {
                    write_annotated(st, events, Some(&format!("resolved {}", addr_list(&addrs))));
                }
            }
            _ => write_annotated(st, events, Some(&format!("rcode {rcode}"))),
        }
    }
}

/// Emit with the standard endpoint fields.
#[allow(clippy::too_many_arguments)]
fn emit_ep(
    st: &mut WorkerState,
    sec: u64,
    usec: u32,
    ep: Endpoints,
    proto: &str,
    trail_type: &'static str,
    trail: Field,
    info: &str,
    reference: &str,
) {
    let src = ep.src.render();
    let dst = ep.dst.render();
    emit(
        st,
        sec,
        usec,
        src.as_str(),
        Field::port(ep.src_port),
        Field::Text(dst.as_str().to_string()),
        Field::port(ep.dst_port),
        proto,
        trail_type,
        trail,
        info,
        reference,
    );
}

// ---------------------------------------------------------------------------
// check_domain
// ---------------------------------------------------------------------------

/// Check a domain name against the trails, the whitelist and the domain heuristics.
pub fn check_domain(st: &mut WorkerState, query: &str, sec: u64, usec: u32, ep: Endpoints, proto: &str) {
    remember_name(st, query, sec, ep);
    check_domain_inner(st, query, sec, usec, ep, proto, None, None);
}

/// Network memory for a name that was not a DNS question.
fn remember_name(st: &mut WorkerState, query: &str, sec: u64, ep: Endpoints) {
    // A name in SNI, an HTTP Host header or a proxy request is as much "seen on the wire" as a DNS
    // question, and for a client using DoH/DoT it is the ONLY place the name shows: on tripice,
    // replaying an hour added 18% names (dns.google, mask.icloud.com, ...). Same normalisation as
    // the DNS path: lower-case, no port, no trailing dot, valid name, not an address.
    // Not what a visitor asks OUR server for: people go through the web servers of the Internet with the names of
    // ransomware sites, looking for the machine behind them, and once such a name was listed it read "this network
    // was in contact with it".
    if st.meta.is_enabled() && (st.ours(ep.src) || !st.ours(ep.dst)) {
        let peer = st.is_device(ep.src).then_some(ep.src);
        let name = query.split(':').next().unwrap_or(query).trim_end_matches('.');
        let last_label = name.rsplit('.').next().unwrap_or(name);
        if !name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !st.statics.ignore_dns_query_suffixes.contains(last_label)
        {
            if name.bytes().any(|b| b.is_ascii_uppercase()) {
                let lowered = name.to_ascii_lowercase();
                if settings::is_valid_dns_name(&lowered) {
                    st.meta.observe_dns_by(&lowered, sec, peer);
                }
            } else if settings::is_valid_dns_name(name) {
                st.meta.observe_dns_by(name, sec, peer);
            }
        }
    }
}

/// A TLS/QUIC server name: checked like any domain, and remembered for the beaconing event.
fn sni_domain(st: &mut WorkerState, sni: &str, sec: u64, usec: u32, ep: Endpoints, proto: &str) {
    if st.wants_name(sni) {
        st.shared.names.remember(ep.src, sni, [ep.dst]);
    }
    if proto == PROTO::TCP && !st.shared.held.is_empty() {
        asked_for(st, sni, ep);
    }
    check_domain(st, sni, sec, usec, ep, proto);
}

/// The trail text of a hit on a CNAME target: `<trail> (<the name the client asked for>)`, the
/// same shape as an IP trail hit on a query, `<ip> (<query>)`. Without the query an analyst sees a
/// name the client never looked up.
fn alias_trail(trail: String, alias_of: Option<&str>) -> String {
    match alias_of {
        Some(query) => format!("{trail} ({query})"),
        None => trail,
    }
}

/// `check_domain()` with an optional PRECOMPUTED whitelist depth (0 = not whitelisted).
///
/// Only the DNS query path passes one, and its name is already lower-case, colon-free and
/// through `is_valid_dns_name`, so those three checks are skipped for it.
///
/// The DNS path used to walk the whitelist twice per query: once for the registrable domain (the
/// last two or three labels) to gate the exhaustion heuristic, and once for the full name here.
/// Those walks are redundant in the common case, because `check_domain_member(x)` tests `x` and
/// every parent suffix of `x`, and the suffixes of the domain are a SUBSET of the suffixes of the
/// full name. So `member(full) == false` implies `member(domain) == false` — one walk answers both
/// whenever the answer is "not whitelisted", which is nearly every packet.
#[allow(clippy::too_many_arguments)]
fn check_domain_inner(
    st: &mut WorkerState,
    query: &str,
    sec: u64,
    usec: u32,
    ep: Endpoints,
    proto: &str,
    precomputed_whitelisted: Option<u32>,
    alias_of: Option<&str>,
) -> bool {
    match domain_hit(st, query, precomputed_whitelisted, alias_of) {
        Some(hit) => {
            emit_ep(st, sec, usec, ep, proto, TRAIL::DNS, Field::Text(hit.trail), &hit.info, &hit.reference);
            true
        }
        None => false,
    }
}

/// A domain trail hit: what `check_domain_inner` would write, before it is written.
struct DomainHit {
    trail: String,
    info: String,
    reference: String,
}

/// The decision half of `check_domain_inner`: the hit `query` makes, if any, without emitting it.
fn domain_hit(
    st: &mut WorkerState,
    query: &str,
    precomputed_whitelisted: Option<u32>,
    alias_of: Option<&str>,
) -> Option<DomainHit> {
    // query = query.lower(); if ':' in query: query = query.split(':', 1)[0]
    //
    // Borrowed unless the name actually needs changing. Real DNS traffic is already lowercase and
    // portless, so this used to allocate a copy of every query for nothing.
    let verified = precomputed_whitelisted.is_some();
    // Byte loops, not `find`/`memchr`: on a name this short their setup costs more than the scan.
    let trimmed = if verified {
        query
    } else {
        match query.bytes().position(|b| b == b':') {
            Some(idx) => &query[..idx],
            None => query,
        }
    };
    // if query.replace('.', "").isdigit(): return   (an IP address, not a domain). Lower-casing
    // cannot change the answer, and a name fails it on its first letter.
    if trimmed.bytes().all(|b| b == b'.' || b.is_ascii_digit()) && trimmed.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let lowered: Cow<'_, str> = if !verified && trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    let q: &str = lowered.as_ref();

    let clean_hash = st.domain_clean.hash_of(q);
    if st.domain_clean.get_hashed(clean_hash, q).is_some() {
        st.metrics.cache_hits += 1;
        return None;
    }
    st.metrics.cache_misses += 1;

    let mut found: Option<DomainHit> = None;
    // DEPTH of the closest whitelisted ancestor (0 = none), not a bare verdict. Longest-match
    // precedence: an exact static trail on a MORE SPECIFIC name than its whitelisted ancestor
    // fires anyway. A shared-platform apex in
    // the whitelist ("cloudfront.net") is a platform decision, not a veto on the specific IOC
    // somebody added under it — 3,082 static trails were exactly this shape and could never
    // fire. Only exact-name trail hits get this precedence: wildcard regex trails and the
    // heuristics below stay fully suppressed by any whitelisted ancestor, and an entry equal
    // to the queried name still wins over everything (a tie goes to the whitelist).
    let whitelist_depth = match precomputed_whitelisted {
        Some(v) => v,
        None => st.check_domain_whitelist_depth(q),
    };
    let whitelisted = whitelist_depth > 0;
    if verified || settings::is_valid_dns_name(q) {
        let dots = Dots::of(q);
        let label_count = dots.label_count();
        let first_label = dots.label(q, 0);

        // Reference: https://www.virustotal.com/gui/domain/ip-adress.com/relations
        if !whitelisted && q.ends_with(".ip-adress.com") {
            let base = dots.prefix_upto(q, label_count.saturating_sub(2));
            if let Some(info) = st.trails.db().get(base) {
                let (i, r) = (info.info.to_string(), info.reference.to_string());
                let trail = format!("{base}(.ip-adress.com)");
                found = Some(DomainHit { trail: alias_trail(trail, alias_of), info: i, reference: r });
            }
        }

        if found.is_none() {
            // The parent walk: `for i in range(len(parts)): domain = '.'.join(parts[i:])`.
            // Each of those joins rebuilt a String; a suffix of a dotted name is already a
            // contiguous slice of it, so walk the dot offsets instead.
            let mut start = 0usize;
            loop {
                let domain = &q[start..];
                if let Some(hit) = st.trails.db().get(domain) {
                    let (info, reference) = (hit.info.to_string(), hit.reference.to_string());

                    let is_whole = start == 0;
                    let trail = if is_whole {
                        domain.to_string()
                    } else {
                        // `(prefix).suffix`, where the '.' before the suffix belongs to the suffix
                        format!("({}){}", &q[..start - 1], &q[start - 1..])
                    };

                    // e.g. ns2.nobel.su - an infrastructure name under a "suspicious"/"sinkhole"
                    // parent is not itself an indicator
                    let skip_ns = st.statics.ns_like_prefix.is_match(q)
                        && (info.contains("suspicious") || info.contains("sinkhole"));
                    // e.g. noip.com - the bare domain (or its www) of a dynamic-DNS / free-web
                    // provider is not an indicator
                    let skip_dynamic =
                        (is_whole || first_label == "www") && (info.contains("dynamic") || info.contains("free web"));

                    if !skip_ns && !skip_dynamic {
                        // Longest-match precedence: this (most specific) trail hit fires unless a
                        // whitelisted ancestor is at least as specific. A losing hit means every
                        // less specific one loses too, so the walk can stop here.
                        let trail_labels = q.as_bytes()[start..].iter().filter(|&&b| b == b'.').count() as u32 + 1;
                        if trail_labels > whitelist_depth {
                            found = Some(DomainHit { trail: alias_trail(trail, alias_of), info, reference });
                        }
                        break;
                    }
                }
                match q.as_bytes()[start..].iter().position(|&b| b == b'.') {
                    Some(rel) => start += rel + 1,
                    None => break,
                }
            }
        }

        // IDN homograph of a listed (popular) domain - see heuristics/homograph.rs. Heuristics judge
        // names a client asked for: a CNAME target is the resolver's answer, matched against trails only.
        if found.is_none()
            && !whitelisted
            && alias_of.is_none()
            && st.cfg.use_heuristics
            && st.heuristic_enabled("idn_homograph")
        {
            if let Some(brand) = crate::heuristics::homograph::impersonated(q, &st.whitelist).map(str::to_string) {
                let info = format!("potential homograph of {brand} (suspicious)");
                found = Some(DomainHit { trail: q.to_string(), info, reference: "(heuristic)".to_string() });
            }
        }

        // Wildcard regex trails stay fully suppressed by any whitelisted ancestor: only an
        // exact-name trail (the parent walk above) earns the precedence.
        if found.is_none() && !whitelisted && !st.trails.db().regex().is_empty() {
            // The wildcard/regex static-trail fallback.
            let hit = st.trails.db().regex().find(q).map(|h| (h.start, h.end, h.candidate.to_string()));
            if let Some((start, end, candidate)) = hit {
                if let Some(info) = st.trails.db().get(&candidate) {
                    let (i, r) = (info.info.to_string(), info.reference.to_string());
                    let mut trail = q[start..end].to_string();
                    let prefix = &q[..start];
                    let suffix = &q[end..];
                    if !prefix.is_empty() {
                        trail = format!("({prefix}){trail}");
                    }
                    if !suffix.is_empty() {
                        trail = format!("{trail}({suffix})");
                    }
                    found = Some(DomainHit {
                        trail: alias_trail(trail.replace(".)", ")."), alias_of),
                        info: i,
                        reference: r,
                    });
                }
            }
        }

        if found.is_none() && !whitelisted && crate::protocols::has(q, ".onion.") {
            // re.sub(r"(\.onion)(\..*)", r"\1($2)", query)
            let trail = st.statics.onion_suffix.replace(q, "$1($2)").to_string();
            let base = trail.split('(').next().unwrap_or("").to_string();
            if let Some(info) = st.trails.db().get(&base) {
                let (i, r) = (info.info.to_string(), info.reference.to_string());
                found = Some(DomainHit { trail: alias_trail(trail, alias_of), info: i, reference: r });
            }
        }
    }

    // Not for a CNAME target: its check skipped the heuristics, and a "clean" verdict cached from
    // it would let a later direct query for the same name skip them too.
    if found.is_none() && alias_of.is_none() {
        st.domain_clean.insert_if_seen_before_hashed(clean_hash, q, ());
    }
    found
}

// ---------------------------------------------------------------------------
// process_packet
// ---------------------------------------------------------------------------

/// Process one raw IP-layer packet.
pub fn process_packet(st: &mut WorkerState, packet_bytes: &[u8], sec: u64, usec: u32, ip_offset: usize) {
    // Iterative, not recursive. A self-recursive function cannot be inlined, and this one is the
    // per-packet entry point - making it recursive to unwrap tunnels would charge every packet,
    // tunnelled or not, for a call it never makes.
    let mut offset = ip_offset;
    for depth in 0..=tunnel::MAX_TUNNEL_DEPTH {
        match process_layer(st, packet_bytes, sec, usec, offset, depth) {
            Some(inner) => offset = inner,
            None => break,
        }
    }
}

/// One IP header and its payload. Returns where the encapsulated packet starts, if there is one.
fn process_layer(
    st: &mut WorkerState,
    packet_bytes: &[u8],
    sec: u64,
    usec: u32,
    ip_offset: usize,
    depth: usize,
) -> Option<usize> {
    st.last_sec = sec;
    if st.cfg.use_heuristics && depth == 0 {
        // once per PACKET, not once per layer: the sweep is a clock tick, and running it again
        // for an inner header would age state by the number of tunnels in front of it. Called
        // only when the second has moved on; within one, all it would do is this assignment.
        if sec > st.connect_sec {
            heuristics_sweep(st, sec, usec);
        } else {
            st.connect_sec = sec;
        }
    }

    let Some(ip_data) = packet_bytes.get(ip_offset..) else {
        st.metrics.packets_ignored += 1;
        return None;
    };

    let header = match packet::parse_ip(ip_data) {
        Ok(h) => h,
        Err(Drop::NotIp) => {
            st.metrics.packets_ignored += 1;
            return None;
        }
        Err(Drop::Fragment) => {
            st.metrics.packets_fragment += 1;
            return None;
        }
        Err(Drop::Truncated) => {
            st.metrics.packets_truncated += 1;
            return None;
        }
    };

    st.metrics.packets_processed += 1;

    // Condensed store: both endpoints of every connection, before any protocol dispatch.
    // After the IP header is parsed and fragments have been dropped, so it sees exactly the
    // packets the detections see.
    st.meta.observe_conn(header.src, header.dst, sec);

    // TLS/QUIC handshake-head SNI -> check_domain, so malicious domains surface on encrypted
    // traffic. Two independent features share the TLS handshake record, so either one is
    // reason enough to look at it: SNI extraction and certificate matching.
    if st.cfg.check_tls_sni || st.cfg.check_tls_fingerprints {
        handshake_sni(st, ip_data, &header, sec, usec);
    }

    match header.protocol {
        6 => tcp(st, packet_bytes, ip_data, &header, sec, usec),
        17 => udp(st, ip_data, &header, sec, usec),
        other => other_proto(st, ip_data, &header, other, sec, usec),
    }

    // If this packet carries another one, tell the caller where it starts.
    //
    // ADDITIVE on purpose: the outer header has already been matched above, exactly as it was
    // before tunnels were unwrapped at all, so a tunnel endpoint that is itself a listed address
    // still fires. The inner packet is then processed as a packet in its own right, which is what
    // gives an overlay's hosts their own detections.
    if depth < tunnel::MAX_TUNNEL_DEPTH && tunnel::may_encapsulate(header.protocol) {
        if let Some(inner) = tunnel::inner_ip_offset(packet_bytes, ip_offset, &header) {
            st.metrics.packets_decapsulated += 1;
            return Some(inner);
        }
    }
    None
}

/// A segment of a ClientHello in parts: the whole of it is examined once the last one is here.
#[allow(clippy::too_many_arguments)]
fn hello_part(
    st: &mut WorkerState,
    key: u64,
    off: usize,
    payload: &[u8],
    want: u8,
    ep: Endpoints,
    sec: u64,
    usec: u32,
) {
    let Some(done) = st.hello.put(key, sec, off, payload) else { return };
    st.metrics.handshakes_reassembled += 1;
    let reported = done.reported;
    // Owned: `done` borrows the assembler, which is part of `st`.
    let ch = crate::protocols::tls::parse_client_hello_with(done.bytes, want).map(|ch| ch.into_owned());
    if let Some(ch) = ch {
        client_hello(st, &ch, !reported, sec, usec, ep, PROTO::TCP);
    }
}

/// Pull the SNI out of a TLS ClientHello (TCP) or a QUIC Initial (UDP) and run it through the
/// normal domain check, so malicious domains are surfaced on encrypted traffic.
///
/// A ClientHello longer than one segment or one Initial is reassembled (`protocols/hello.rs`).
/// IPv6 is handled like IPv4.
fn handshake_sni(st: &mut WorkerState, ip_data: &[u8], header: &packet::IpHeader, sec: u64, usec: u32) {
    let sni_on = st.cfg.check_tls_sni;
    match header.protocol {
        6 => {
            let Some(tcph) = packet::parse_tcp(ip_data, header.header_len) else { return };
            // Everything but a handshake record leaves here, as before, unless a ClientHello is
            // waiting for its next segment.
            let first = tcph.payload(ip_data, header.header_len).first().copied();
            if first.is_none() || (first != Some(0x16) && st.hello.idle(sec)) {
                return;
            }
            let (payload, whole) = tcp_wire_payload(ip_data, header, &tcph);
            if payload.is_empty() {
                return;
            }
            let seq = packet::tcp_seq(ip_data, header.header_len);
            let ep = Endpoints { src: header.src, src_port: tcph.src_port, dst: header.dst, dst_port: tcph.dst_port };
            let key = || hello::flow_key(ep.src, ep.src_port, ep.dst, ep.dst_port, &[]);
            // A flow is hashed only while some ClientHello is waiting for its next segment.
            let pending = if st.hello.idle(sec) {
                None
            } else {
                let k = key();
                st.hello.base(k, sec).map(|base| (k, base))
            };
            if let Some((key, base)) = pending {
                if payload.first() != Some(&0x16) || payload.get(5) != Some(&0x01) {
                    let off = seq.wrapping_sub(base) as usize;
                    let want = wanted_fingerprints(st);
                    hello_part(st, key, off, payload, want, ep, sec, usec);
                    return;
                }
            }
            if payload.first() != Some(&0x16) {
                return;
            }
            // A ClientHello whose rest is in the next segment, or in another record: check the SNI now if
            // it is already here, and parse the whole thing once it has arrived.
            if whole && hello::in_parts(payload) {
                let need = payload.get(3..5).map_or(0, |l| 5 + u16::from_be_bytes([l[0], l[1]]) as usize);
                let one_record = payload.len() < need;
                let sni = if sni_on && one_record { crate::protocols::tls::client_hello_sni(payload) } else { None };
                if let Some(ref sni) = sni {
                    sni_domain(st, sni, sec, usec, ep, PROTO::TCP);
                }
                let key = key();
                st.hello.start(key, seq, hello::RECORDS, sec, sni.is_some());
                let want = wanted_fingerprints(st);
                hello_part(st, key, 0, payload, want, ep, sec, usec);
                return;
            }
            // The same record type carries both directions: a ClientHello gives a domain and
            // client fingerprints, the server's flight gives a certificate. A packet is one or
            // the other, so the ClientHello parse discriminates them.
            if let Some(ch) = crate::protocols::tls::parse_client_hello_with(payload, wanted_fingerprints(st)) {
                client_hello(st, &ch, true, sec, usec, ep, PROTO::TCP);
                return;
            }
            if st.cfg.check_tls_fingerprints && st.trails.db().has_fingerprints(crate::trails::FP_CERT) {
                check_server_certificate(st, payload, sec, usec, ep);
            }
        }
        // QUIC carries no cleartext certificate, but its ClientHello has a JA3 and a JA4 like a
        // TCP one (JA4 starting `q`).
        17 if sni_on || st.cfg.check_tls_fingerprints => {
            let Some(udph) = packet::parse_udp(ip_data, header.header_len) else { return };
            let payload = packet::udp_payload(ip_data, header.header_len);
            if payload.first().map(|b| b & 0x80 == 0).unwrap_or(true) {
                return;
            }
            let ep = Endpoints { src: header.src, src_port: udph.src_port, dst: header.dst, dst_port: udph.dst_port };
            let Some(opened) = crate::protocols::quic::open_initial(payload) else { return };
            let want = wanted_fingerprints(st);
            if want != 0 {
                quic_client_hello(st, &opened, want, sec, usec, ep);
                return;
            }
            if !sni_on {
                return;
            }
            let (sni, chunks) = opened.scan();
            if let Some(sni) = sni {
                sni_domain(st, &sni, sec, usec, ep, PROTO::UDP);
                return;
            }
            let Some(chunks) = chunks else { return };
            let key = hello::flow_key(ep.src, ep.src_port, ep.dst, ep.dst_port, opened.dcid);
            if !st.hello.pending(key, sec) {
                // Only a ClientHello that starts here and does not end here is worth a slot.
                let Some(head) = chunks.get(&0) else { return };
                if head.len() < 4 || head[0] != 0x01 {
                    return;
                }
                let need = 4 + u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
                if crate::protocols::quic::contiguous(&chunks).len() >= need {
                    return;
                }
                st.hello.start(key, 0, need, sec, false);
            }
            for (&off, chunk) in &chunks {
                if let Some(done) = st.hello.put(key, sec, off.min(usize::MAX as u64) as usize, chunk) {
                    st.metrics.handshakes_reassembled += 1;
                    if let Some(sni) = crate::protocols::quic::client_hello_sni(done.bytes) {
                        sni_domain(st, &sni, sec, usec, ep, PROTO::UDP);
                    }
                    return;
                }
            }
            // Not complete yet, but the SNI may already be in what has arrived.
            if let Some(sni) = st.hello.prefix(key, sec).and_then(crate::protocols::quic::client_hello_sni) {
                st.hello.forget(key, sec);
                sni_domain(st, &sni, sec, usec, ep, PROTO::UDP);
            }
        }
        _ => {}
    }
}

/// A QUIC ClientHello when a fingerprint is wanted: the whole message, not just the SNI near its
/// start - from this Initial, or reassembled across Initials like the SNI-only path does.
///
/// It used to stop at the SNI: no QUIC hello was ever fingerprinted, so a JA3 or JA4 trail never
/// matched HTTP/3 traffic - 16 of 16 (source, JA3) pairs in a sandbox corpus went unseen.
fn quic_client_hello(
    st: &mut WorkerState,
    opened: &crate::protocols::quic::Opened,
    want: u8,
    sec: u64,
    usec: u32,
    ep: Endpoints,
) {
    use crate::protocols::{quic, tls};
    let Some(chunks) = opened.crypto() else { return };
    let key = hello::flow_key(ep.src, ep.src_port, ep.dst, ep.dst_port, opened.dcid);
    if !st.hello.pending(key, sec) {
        let head = quic::contiguous(&chunks);
        if head.len() < 4 || head[0] != 0x01 {
            return;
        }
        let need = 4 + u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
        if head.len() >= need {
            if let Some(ch) = tls::parse_client_hello_over(&head[..need], want, b'q') {
                let ch = ch.into_owned();
                client_hello(st, &ch, true, sec, usec, ep, PROTO::UDP);
            }
            return;
        }
        // The rest is in a later Initial. The SNI is checked now if it is already here, as on
        // the SNI-only path, and the fingerprints once the message is whole.
        let sni = if st.cfg.check_tls_sni { quic::client_hello_sni(&head) } else { None };
        if let Some(ref sni) = sni {
            sni_domain(st, sni, sec, usec, ep, PROTO::UDP);
        }
        st.hello.start(key, 0, need, sec, sni.is_some());
    }
    for (&off, chunk) in &chunks {
        if let Some(done) = st.hello.put(key, sec, off.min(usize::MAX as u64) as usize, chunk) {
            st.metrics.handshakes_reassembled += 1;
            let reported = done.reported;
            let ch = tls::parse_client_hello_over(done.bytes, want, b'q').map(|ch| ch.into_owned());
            if let Some(ch) = ch {
                client_hello(st, &ch, !reported, sec, usec, ep, PROTO::UDP);
            }
            return;
        }
    }
}

/// The TCP payload as sent, without link-layer padding, and whether all of it was captured (a
/// snaplen-cut segment cannot be continued by the next one).
fn tcp_wire_payload<'a>(ip_data: &'a [u8], header: &packet::IpHeader, tcph: &packet::TcpHeader) -> (&'a [u8], bool) {
    let payload = tcph.payload(ip_data, header.header_len);
    let length = if header.version == 4 { ip_data.get(2..4) } else { ip_data.get(4..6) };
    let Some(length) = length.map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else { return (payload, false) };
    if length == 0 {
        // Segmentation offload: the card cuts it up and writes the lengths, the capture is before that.
        return (payload, true);
    }
    let total = if header.version == 4 { length } else { 40 + length };
    let wire = total.saturating_sub(header.header_len + ((tcph.data_offset as usize) << 2));
    if payload.len() >= wire {
        (&payload[..wire], true)
    } else {
        (payload, false)
    }
}

/// A parsed ClientHello: the SNI against the domain trails, the fingerprints against JA3/JA4.
/// The client fingerprints worth computing: those the trail set could match at all.
fn wanted_fingerprints(st: &WorkerState) -> u8 {
    use crate::trails::{FP_JA3, FP_JA4};
    if !st.cfg.check_tls_fingerprints {
        return 0;
    }
    let db = st.trails.db();
    (if db.has_fingerprints(FP_JA3) { FP_JA3 } else { 0 }) | (if db.has_fingerprints(FP_JA4) { FP_JA4 } else { 0 })
}

fn client_hello(
    st: &mut WorkerState,
    ch: &crate::protocols::tls::ClientHello,
    check_sni: bool,
    sec: u64,
    usec: u32,
    ep: Endpoints,
    proto: &'static str,
) {
    st.client_request = Some(ep);
    if check_sni && st.cfg.check_tls_sni {
        if let Some(ref sni) = ch.sni {
            sni_domain(st, sni, sec, usec, ep, proto);
        }
    }
    if st.cfg.check_tls_fingerprints {
        check_client_fingerprint(st, ch, sec, usec, ep, proto);
    }
    st.client_request = None;
}

/// Match a TLS CLIENT hello against the trail set by its JA3 / JA4 fingerprint.
///
/// Client fingerprints are the counterpart of `check_server_certificate`: where a certificate
/// identifies a SERVER that survives moving, an implant's TLS stack identifies the MALWARE
/// itself - the same binary phones home from every address it lands on with byte-identical
/// hello fields, so the hash survives domain rotation, IP rotation and CDN fronting alike.
/// abuse.ch SSLBL publishes JA3s of known implant clients; JA4 keys can be carried as custom
/// or static trails for site-specific implants.
///
/// Both hashes come from one parse (`protocols::tls::parse_client_hello`, byte-identical to
/// `core/tls_intel.py`), so this is two exact-match lookups on handshake packets only. Governed
/// by CHECK_TLS_FINGERPRINTS like the server-flight check: one switch answers "match TLS
/// handshake intelligence against the trail set".
fn check_client_fingerprint(
    st: &mut WorkerState,
    ch: &crate::protocols::tls::ClientHello,
    sec: u64,
    usec: u32,
    ep: Endpoints,
    proto: &'static str,
) {
    // JA3 first: that is what feeds publish. A hit short-circuits the second lookup. Either is
    // empty when no trail has its shape (`wanted_fingerprints`).
    if ch.ja3.is_empty() && ch.ja4.is_empty() {
        return;
    }
    st.metrics.trail_lookups += 1;
    if let Some(hit) = st.trails.db().get(ch.ja3.as_str()).filter(|_| !ch.ja3.is_empty()) {
        let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
        emit_ep(st, sec, usec, ep, proto, TRAIL::JA3, Field::Text(ch.ja3.clone()), &info, &reference);
        return;
    }
    st.metrics.trail_lookups += 1;
    if let Some(hit) = st.trails.db().get(ch.ja4.as_str()).filter(|_| !ch.ja4.is_empty()) {
        let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
        emit_ep(st, sec, usec, ep, proto, TRAIL::JA4, Field::Text(ch.ja4.clone()), &info, &reference);
    }
}

/// Match a TLS server certificate against the trail set by its SHA-1 fingerprint.
///
/// Certificate fingerprints are what threat feeds publish for C2 servers (abuse.ch SSLBL lists
/// ~10,000 of them, still growing), and they are the one indicator that survives when a C2 moves
/// address and domain: re-keying costs the operator more than re-registering.
///
/// The fingerprint is looked up in the ordinary trail store, so it inherits updating,
/// whitelisting and atomic reloads with no separate machinery — a 40-character hex string is
/// just another exact-match key.
fn check_server_certificate(st: &mut WorkerState, payload: &[u8], sec: u64, usec: u32, ep: Endpoints) {
    let Some(der) = crate::protocols::tls::server_certificate_der(payload) else { return };
    // SHA-1 is what certificate feeds publish; SHA-256 is what most reports and crt.sh cite, and a
    // static trail may be either ("cert:<40 or 64 hex>"). A server flight is a rare packet, so
    // both are computed rather than tracking which the trail set holds.
    for digest in [hex_digest::<sha1::Sha1>(der), hex_digest::<sha2::Sha256>(der)] {
        st.metrics.trail_lookups += 1;
        if let Some((info, reference)) =
            st.trails.db().get(&digest).map(|v| (v.info.to_string(), v.reference.to_string()))
        {
            emit_ep(st, sec, usec, ep, PROTO::TCP, TRAIL::CERT, Field::Text(digest), &info, &reference);
            return;
        }
    }
}

/// Lower-case hex digest, the form certificate trails are written in.
fn hex_digest<D: sha2::Digest>(data: &[u8]) -> String {
    let out = D::digest(data);
    let mut hex = String::with_capacity(out.len() * 2);
    for byte in out {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0xf) as u32, 16).unwrap_or('0'));
    }
    hex
}

/// One last sweep when the packets stop (end of a replay, or shutdown). The sweep otherwise runs
/// only when a LATER packet arrives, so a threshold crossed in the final second of a capture was
/// never reported. Stamped with the last packet's own second.
pub fn final_heuristics_sweep(st: &mut WorkerState) {
    if st.cfg.use_heuristics && st.last_sec > 0 {
        // the sweep runs at most once per second; this is the one for the last packet's second
        st.connect_sec = st.last_sec - 1;
        heuristics_sweep(st, st.last_sec, 0);
    }
}

fn heuristics_sweep(st: &mut WorkerState, sec: u64, usec: u32) {
    let connect_sec = st.connect_sec;
    st.connect_sec = sec;
    if sec <= connect_sec {
        return;
    }

    // --- port scanning ---
    if st.heuristic_enabled("port_scanning") {
        for (src, dst, detail) in st.scan.port_scan_candidates(settings::PORT_SCANNING_THRESHOLD) {
            // NOT locality-suppressed: internal->internal lateral recon is a real detection.
            if st.whitelist.check_whitelisted_ip(src) {
                continue;
            }
            // a torrent client of ours, dialling its peers
            if st.surely_ours(src) && !st.surely_ours(dst) && !st.scan.tried_a_service(src, dst) {
                continue;
            }
            let trail = src.render().as_str().to_string();
            emit_ep(
                st,
                sec,
                usec,
                Endpoints { src, src_port: detail.src_port, dst, dst_port: detail.dst_port },
                PROTO::TCP,
                TRAIL::IP,
                Field::Text(trail),
                "potential port scanning (suspicious)",
                "(heuristic)",
            );
            st.scan.mark_port_alerted(src, dst);
        }
    } else {
        // Nothing is marked and nothing is logged; the accumulator keeps growing until the
        // window boundary.
    }

    // --- infection scanning ---
    if st.heuristic_enabled("infection") {
        for (src, dst_port, detail) in st.scan.infection_candidates(settings::INFECTION_SCANNING_THRESHOLD) {
            if !st.ours(src) {
                continue;
            }
            emit_ep(
                st,
                sec,
                usec,
                Endpoints { src, src_port: detail.src_port, dst: detail.dst_ip, dst_port },
                PROTO::TCP,
                TRAIL::PORT,
                Field::Int(dst_port as i64),
                "potential infection (suspicious)",
                "(heuristic)",
            );
            st.scan.mark_infection_alerted(src, dst_port);
        }
    }

    // --- web scanning ---
    if st.heuristic_enabled("web_scanning") {
        for (src, dst, detail) in st.scan.web_scan_candidates(settings::WEB_SCANNING_THRESHOLD) {
            // FP guards: whitelisted sources and internal<->internal traffic (reverse
            // proxies, service meshes, health checks) are not web scanning.
            if st.whitelist.check_whitelisted_ip(src) || (src.is_local() && dst.is_local()) {
                continue;
            }
            emit_ep(
                st,
                detail.sec,
                detail.usec,
                Endpoints { src, src_port: detail.src_port, dst, dst_port: detail.dst_port },
                PROTO::TCP,
                TRAIL::PATH,
                Field::Text(st.scan.scanned_paths(src, dst)),
                "potential web scanning (suspicious)",
                "(heuristic)",
            );
            st.scan.mark_path_alerted(src, dst);
        }
    }

    // --- UDP scanning ---
    if st.heuristic_enabled("udp_scanning") {
        for (src, dst, detail) in st.scan.udp_scan_candidates(settings::PORT_SCANNING_THRESHOLD) {
            if st.whitelist.check_whitelisted_ip(src) {
                continue;
            }
            let trail = src.render().as_str().to_string();
            emit_ep(
                st,
                sec,
                usec,
                Endpoints { src, src_port: detail.src_port, dst, dst_port: detail.dst_port },
                PROTO::UDP,
                TRAIL::IP,
                Field::Text(trail),
                "potential udp scanning (suspicious)",
                "(heuristic)",
            );
            st.scan.mark_udp_alerted(src, dst);
        }
    }

    // --- ICMP tunneling --- (the trail is the far end: that is where the data goes)
    if st.heuristic_enabled("icmp_tunneling") {
        for (src, dst, _) in st.scan.icmp_tunnel_candidates() {
            if st.whitelist.check_whitelisted_ip(src) || st.whitelist.check_whitelisted_ip(dst) {
                continue;
            }
            let label = match dst {
                Ip::V4(_) => PROTO::ICMP,
                Ip::V6(_) => settings::ipproto_label(58).unwrap_or(PROTO::ICMP),
            };
            let trail = dst.render().as_str().to_string();
            emit_ep(
                st,
                sec,
                usec,
                Endpoints { src, src_port: 0, dst, dst_port: 0 },
                label,
                TRAIL::IP,
                Field::Text(trail),
                "potential icmp tunneling (suspicious)",
                "(heuristic)",
            );
            st.scan.mark_icmp_alerted(src, dst);
        }
    }

    // Hourly prune of beacon flows gone quiet; the call is a no-op except on the hour change.
    st.beacon.maybe_prune(sec);
    crate::state::lock(&st.shared.dead_names).maybe_prune(sec);

    // SLIDING WINDOW: state is cleared only at the window boundary, so a scan spread over
    // up to SCAN_WINDOW seconds still accumulates.
    // A clock that went back (NTP step, captures out of order) closes it too, as in throttle.rs.
    if sec < st.scan.window_start || sec - st.scan.window_start >= st.cfg.scan_window {
        st.scan.clear_window(sec);
    }
}

/// The needle `Statics::f_http_slash` searches for; named so the length guard cannot drift from it.
const HTTP_SLASH: &[u8] = b"HTTP/";

/// Payload size at which the SIMD searcher starts beating a plain window scan.
///
/// Measured on this needle: at 8 bytes the searcher costs 6.33 ns against the scan's 2.06, at 32
/// it is 7.55 against 13.75, and from there the scan grows linearly while the searcher stays
/// flat. The crossover sits around two dozen bytes, so short payloads - TLS alerts, keepalives,
/// interactive traffic - take the scan and bulk data takes the searcher.
const HTTP_SCAN_CROSSOVER: usize = 24;

/// Does `payload` contain `HTTP/`? Cheap either side of `HTTP_SCAN_CROSSOVER`.
#[inline]
fn contains_http_marker(st: &WorkerState, payload: &[u8]) -> bool {
    if payload.len() < HTTP_SLASH.len() {
        return false;
    }
    if payload.len() < HTTP_SCAN_CROSSOVER {
        return payload.windows(HTTP_SLASH.len()).any(|w| w == HTTP_SLASH);
    }
    st.statics.f_http_slash.find(payload).is_some()
}

fn tcp(st: &mut WorkerState, packet_bytes: &[u8], ip_data: &[u8], header: &packet::IpHeader, sec: u64, usec: u32) {
    let Some(tcph) = packet::parse_tcp(ip_data, header.header_len) else {
        st.metrics.packets_truncated += 1;
        return;
    };
    let ep = Endpoints { src: header.src, src_port: tcph.src_port, dst: header.dst, dst_port: tcph.dst_port };

    // A server answering: a held SYN or lookup learns whether it connected (`Held`, gated on its atomic)
    if tcph.flags & 0x12 == 0x12 || tcph.flags & 0x04 != 0 {
        tcp_outcome(st, ep, tcph.flags, sec);
    }

    // SYN set, ACK/FIN/RST/PSH/URG clear. ECE and CWR are ignored: an ECN-setup SYN (RFC 3168)
    // carries both, and is still the start of a connection.
    if tcph.flags & 0x3f == 0x02 {
        if st.meta.is_enabled() && st.is_device(ep.src) && !st.is_device(ep.dst) {
            st.meta.observe_open_by(ep.src, ep.dst, sec);
        }
        st.shared.seen.note(ep.src, &st.shared.own, sec);
        syn(st, ep, sec, usec);
        return;
    }

    if st.cfg.use_heuristics
        && settings::STEALTH_FLAGS.contains(&tcph.flags)
        && !ep.dst.is_localhost()
        && st.heuristic_enabled("port_scanning")
    {
        // NULL (0x00) / bare-FIN (0x01) / XMAS (0x29) are combinations no legitimate stack
        // sends, so they feed the same port-scan accumulator as SYN. ACK/Maimon scans are
        // deliberately excluded (a bare ACK is normal mid-connection traffic).
        st.scan.track_port(
            ep.src,
            ep.dst,
            ep.dst_port,
            PortDetail { sec, usec, src_port: ep.src_port, dst_port: ep.dst_port },
        );
        return;
    }

    // without the padding of a short Ethernet frame: a stream would take it for data
    let (payload, _) = tcp_wire_payload(ip_data, header, &tcph);
    // From port 53 it is an answer, unless it is an HTTP request: sent from source port 53 (which
    // firewalls let through for DNS), a request was never examined at all.
    let dns = ep.dst_port == 53 || (ep.src_port == 53 && answer_from_53(payload));
    // A message split across segments is examined again once whole (protocols/stream.rs). The
    // segment itself goes through the same path as always; while it does, `emit` notes what it
    // fired, so the whole-message pass adds only what the split hid.
    if !payload.is_empty() {
        st.tcp_at = (packet::tcp_seq(ip_data, header.header_len), packet::tcp_ack(ip_data, header.header_len));
    }
    let stream = stream_flow(st, ep, payload, dns, sec);
    if stream.is_some() {
        st.stream_fired.clear();
        st.dedup = Dedup::Record;
    }
    tcp_payload(st, packet_bytes, payload, ep, dns, sec, usec);
    if let Some((key, opens)) = stream {
        let held = st.dedup == Dedup::RecordHeld;
        st.dedup = Dedup::Off;
        let kind = if dns { Kind::Dns } else { Kind::Http };
        reassemble(st, key, kind, opens, held, packet::tcp_seq(ip_data, header.header_len), payload, ep, sec, usec);
    }
    if tcph.flags & 0x05 != 0 {
        flow_ended(st, ep, sec);
    }
}

/// Out of line, like `flow_ended`: inlined, these two rare branches cost bulk TLS ~6 ns a packet
/// through the layout of `tcp()` alone (hotpath bench, 46 -> 52 ns).
#[cold]
#[inline(never)]
fn answer_from_53(payload: &[u8]) -> bool {
    !stream::is_http_request(payload)
}

/// FIN or RST: the flow's reassembly slot (either direction) is free now, not at the sweep.
#[cold]
#[inline(never)]
fn flow_ended(st: &mut WorkerState, ep: Endpoints, sec: u64) {
    if !st.streams.idle(sec) {
        st.streams.close(stream::flow_key(ep.src, ep.src_port, ep.dst, ep.dst_port));
        st.streams.close(stream::flow_key(ep.dst, ep.dst_port, ep.src, ep.src_port));
    }
}

/// `Some((flow, opens))` when a segment opens a reassembly or continues one. Bulk TLS with no
/// reassembly running pays `http_opens`' first-byte test and nothing else, the flow is hashed
/// only while some slot is live.
#[inline]
fn stream_flow(st: &mut WorkerState, ep: Endpoints, payload: &[u8], dns: bool, sec: u64) -> Option<(u64, bool)> {
    if payload.is_empty() {
        return None;
    }
    let opens = if dns { stream::dns_opens(payload) } else { stream::http_opens(payload) };
    if !opens && st.streams.idle(sec) {
        return None;
    }
    let key = stream::flow_key(ep.src, ep.src_port, ep.dst, ep.dst_port);
    (opens || st.streams.has(key, sec)).then_some((key, opens))
}

// Out of line: it runs only while a flow is being reassembled, and inlined into the packet path
// it grew `process_layer` by ~900 bytes, which bulk TLS paid for in layout.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn reassemble(
    st: &mut WorkerState,
    key: u64,
    kind: Kind,
    opens: bool,
    held: bool,
    seq: u32,
    payload: &[u8],
    ep: Endpoints,
    sec: u64,
    usec: u32,
) {
    // A new request on the connection restarts its slot; DNS bytes always continue the stream.
    if opens && !(kind == Kind::Dns && st.streams.has(key, sec)) && !st.streams.goes_on(key, seq, payload) {
        st.streams.open(key, kind, seq, sec, payload);
    } else {
        st.streams.append(key, seq, sec, payload);
    }
    // What this segment fired joins what the flow's earlier ones did; the whole message is
    // filtered against all of it.
    st.streams.remember(key, &st.stream_fired, held);
    let merge = st.streams.recall(key, &mut st.stream_fired);
    while let Some((kind, message)) = st.streams.take(key, sec) {
        st.dedup = if merge { Dedup::FilterMerge } else { Dedup::Filter };
        match kind {
            Kind::Dns => _ = dns_packet(st, &message, ep, PROTO::TCP, sec, usec),
            Kind::Http => http_payload(st, &message, &message, ep, sec, usec),
        }
        st.dedup = Dedup::Off;
    }
}

/// One segment's payload, exactly as it was handled before reassembly existed.
#[inline]
fn tcp_payload(
    st: &mut WorkerState,
    packet_bytes: &[u8],
    payload: &[u8],
    ep: Endpoints,
    dns: bool,
    sec: u64,
    usec: u32,
) {
    if dns {
        dns_over_tcp(st, payload, ep, sec, usec);
        return;
    }
    http_payload(st, packet_bytes, payload, ep, sec, usec);
}

fn http_payload(st: &mut WorkerState, packet_bytes: &[u8], payload: &[u8], ep: Endpoints, sec: u64, usec: u32) {
    // Only HTTP is acted on below, so skip the (costly) full-payload decode for the bulk of
    // line-rate traffic (TLS/443).
    //
    // Through the PREBUILT searcher. `memmem::find(haystack, needle)` builds a `Finder` - and its
    // rare-byte ranker - on every call, which is the same trap `http::header_value_with` was
    // written to avoid; `Statics` had already prepared `f_http_slash` for this needle and nothing
    // used it. This gate runs on every TCP packet carrying a payload, so it is the single most
    // executed line in the path: measured on a 1400-byte payload, 71.1 ns -> 39.1 ns.
    if !contains_http_marker(st, payload) {
        return;
    }
    // `from_utf8_lossy` goes through `Utf8Chunks`, which the profile showed at 4.5% of the
    // packet path. `str::from_utf8` uses the optimised validator and borrows; the lossy path is
    // only needed for genuinely invalid UTF-8.
    let tcp_data: Cow<'_, str> = match std::str::from_utf8(payload) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(String::from_utf8_lossy(payload).into_owned()),
    };

    if tcp_data.starts_with("HTTP/") {
        http_response(st, &tcp_data, ep, sec, usec);
    }

    if let Some(at) = st.statics.f_sp_http.find(tcp_data.as_bytes()) {
        let bare_lf = tcp_data.as_bytes().get(at + " HTTP/1.1".len()) == Some(&b'\n');
        let tcp_data = if bare_lf { Cow::Owned(http::with_crlf(&tcp_data)) } else { tcp_data };
        // What a flagged request's events say is half the story; the server's answer on this connection is
        // the other half, so they wait for it (http_response) - see `emit`.
        let conn = (ep.src, ep.src_port, ep.dst, ep.dst_port);
        st.client_request = Some(ep);
        hold_answer(st, conn, sec, crate::state::HTTP_HOLD_SECS, crate::state::Await::Http(st.tcp_at.0), |st| {
            let mut rest: &str = &tcp_data;
            while let Some(next) = stream::next_request(rest.as_bytes()) {
                http_request(st, packet_bytes, &rest[..next], ep, sec, usec);
                rest = &rest[next..];
            }
            http_request(st, packet_bytes, rest, ep, sec, usec)
        });
        st.client_request = None;
    }
}

/// DNS over TCP (RFC 7766): every message carries a 2-byte length prefix, and a segment may hold
/// several (pipelined queries). The segment is parsed only when it is whole messages back to back
/// and nothing else, which is what a query segment is. A message split across segments - a
/// length prefix sent on its own, an answer larger than one segment - is skipped: without the
/// stream there is no telling a length prefix from the middle of an earlier message.
fn dns_over_tcp(st: &mut WorkerState, payload: &[u8], ep: Endpoints, sec: u64, usec: u32) {
    let messages = || {
        let mut rest = payload;
        std::iter::from_fn(move || {
            let len = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
            let message = rest.get(2..2 + len)?;
            rest = &rest[2 + len..];
            Some(message)
        })
    };
    if payload.is_empty() || messages().map(|m| m.len() + 2).sum::<usize>() != payload.len() {
        return;
    }
    for message in messages() {
        dns_packet(st, message, ep, PROTO::TCP, sec, usec);
    }
}

fn syn(st: &mut WorkerState, ep: Endpoints, sec: u64, usec: u32) {
    let stamp = FlowStamp { sec, src: ep.src, src_port: ep.src_port, dst: ep.dst, dst_port: ep.dst_port };
    let previous = st.last_syn.replace(stamp);
    if previous == Some(stamp) {
        return; // skip bursts
    }

    st.metrics.trail_lookups += 1;
    let dst_hit = st.trails.db().get_ip(ep.dst).map(|v| (v.info.to_string(), v.reference.to_string()));
    let dst_port_hit =
        st.trails.db().get_ip_port(ep.dst, ep.dst_port).map(|v| (v.info.to_string(), v.reference.to_string()));

    if dst_hit.is_some() || dst_port_hit.is_some() {
        let previous_logged = st.last_logged_syn.replace(stamp);
        if previous_logged != Some(stamp) {
            // IPORT iff the matched key is the addr_port form (not the bare IP).
            let (trail, info, reference, trail_type) = match dst_port_hit {
                Some((info, reference)) => {
                    (ep.dst.addr_port(ep.dst_port).as_str().to_string(), info, reference, TRAIL::IPORT)
                }
                None => {
                    let (info, reference) = dst_hit.expect("one of the two matched");
                    (ep.dst.render().as_str().to_string(), info, reference, TRAIL::IP)
                }
            };
            let parking_off_web = info.contains("parking site") && !matches!(ep.dst_port, 80 | 443);
            if !info.contains("attacker") && !parking_off_web {
                let conn = (ep.src, ep.src_port, ep.dst, ep.dst_port);
                hold_answer(st, conn, sec, crate::state::SYN_WAIT_SECS, crate::state::Await::Syn, |st| {
                    emit_ep(st, sec, usec, ep, PROTO::TCP, trail_type, Field::Text(trail), &info, &reference)
                });
            }
        }
    } else if !ep.dst.is_localhost() {
        let src_hit = st.trails.db().get_ip(ep.src).map(|v| (v.info.to_string(), v.reference.to_string()));
        let src_port_hit =
            st.trails.db().get_ip_port(ep.src, ep.src_port).map(|v| (v.info.to_string(), v.reference.to_string()));
        if src_hit.is_some() || src_port_hit.is_some() {
            let previous_logged = st.last_logged_syn.replace(stamp);
            if previous_logged != Some(stamp) {
                let (trail, info, reference, trail_type) = match src_port_hit {
                    Some((info, reference)) => {
                        (ep.src.addr_port(ep.src_port).as_str().to_string(), info, reference, TRAIL::IPORT)
                    }
                    None => {
                        let (info, reference) = src_hit.expect("one of the two matched");
                        (ep.src.render().as_str().to_string(), info, reference, TRAIL::IP)
                    }
                };
                if !info.contains("malware") {
                    emit_ep(st, sec, usec, ep, PROTO::TCP, trail_type, Field::Text(trail), &info, &reference);
                }
            }
        }
    }

    if st.cfg.use_heuristics && !ep.dst.is_localhost() {
        st.scan.track_port(
            ep.src,
            ep.dst,
            ep.dst_port,
            PortDetail { sec, usec, src_port: ep.src_port, dst_port: ep.dst_port },
        );
        // Inside, an admin's tool logs in to every device; on the internet, only a worm does.
        if settings::POTENTIAL_INFECTION_PORTS.contains(&ep.dst_port)
            || settings::SWEEP_PORTS.contains(&ep.dst_port) && !st.surely_ours(ep.dst)
        {
            st.scan.track_infection(
                ep.src,
                ep.dst_port,
                ep.dst,
                InfectionDetail { sec, usec, src_port: ep.src_port, dst_ip: ep.dst },
            );
        }
    }

    // Beacon heuristic: a timer-driven reconnect pattern to one
    // destination - the low-and-slow C2 shape every volume heuristic is built to miss. See
    // heuristics/beacon.rs for the statistic and its false-positive honesty.
    //
    // Both ends honour the whitelist. The DESTINATION is the side worth tuning here: the
    // source is the victim, so silencing an NTP pool or a monitoring endpoint by whitelisting
    // the local host would blind every other detection for that host.
    //
    // Only connections out of private address space count: a C2 server is not on the LAN. An
    // internet client connecting IN is a visitor to a server - on a live network with a web server
    // exposed, 51 of 54 beaconing events were monitors, crawlers and returning clients - and LAN to
    // LAN is a phone polling a Chromecast or the router's UPnP, 7 of the next 10.
    if st.cfg.use_heuristics
        && !ep.dst.is_localhost()
        && !ep.dst.is_local()
        && st.heuristic_enabled("beaconing")
        && st.beacon.observe(ep.src, ep.dst, ep.dst_port, sec)
        && !st.comes_in(ep.src, ep.dst)
        && !st.whitelist.check_whitelisted_ip(ep.src)
        && !st.whitelist.check_whitelisted_ip(ep.dst)
    {
        let name = st.shared.names.get(ep.src, ep.dst);
        if name.as_deref().is_some_and(|name| st.check_domain_whitelisted(name)) {
            return; // a browser's push service, a phone's connectivity check
        }
        // Named by what the client resolved or sent as SNI (#19667): a bare address costs a manual
        // lookup per event, and its absence is a signal too - a timer to an IP nobody resolved. The
        // name is an annotation in the trail, as a CNAME's queried name is ('a.b.com (c.com)'), never
        // in the info: severity is read from the info by regex, and 'antimalware.example.com' there
        // turned this LOW event HIGH.
        let mut trail = ep.dst.addr_port(ep.dst_port).as_str().to_string();
        if let Some(name) = name {
            trail = format!("{trail} ({name})");
        }
        // An app has its timer on every device that runs it, an implant is where it was put.
        match st.meta.others(ep.dst, ep.src) {
            Some((0, first)) => {
                trail.push_str(" (only this device");
                if let Some(day) = first.and_then(|sec| u64::try_from(sec).ok()) {
                    trail.push_str(", since ");
                    trail.push_str(&crate::event::local_time_string(day, 0).as_str()[..10]);
                }
                trail.push(')');
            }
            Some((n, _)) => {
                let _ = write!(trail, "{}{n} other device{})", device::OTHERS, if n == 1 { "" } else { "s" });
            }
            None => {}
        }
        emit_ep(
            st,
            sec,
            usec,
            ep,
            PROTO::TCP,
            TRAIL::IPORT,
            Field::Text(trail),
            "potential periodic beaconing (suspicious)",
            "(heuristic)",
        );
    }
}

/// The `tcp_data.startswith("HTTP/")` branch: sinkhole banner, seized-domain title and
/// suspicious content types.
fn http_response(st: &mut WorkerState, tcp_data: &str, ep: Endpoints, sec: u64, usec: u32) {
    // The answer to a flagged request on this connection: its events are written now, the status code
    // annotated on the trail - "192.168.0.200(/dd.php) (HTTP 404)". A fact, not a verdict: plenty of
    // servers answer 200 to anything, so the code is shown and nothing is rated on it.
    let code = http_status(tcp_data);
    if !code.is_some_and(is_interim) {
        let conn = (ep.dst, ep.dst_port, ep.src, ep.src_port);
        for (_, held) in st.shared.held.take(&conn, false, |a| matches!(a, crate::state::Await::Http(_))) {
            st.shared.held.answers(conn, st.tcp_at.1, sec);
            write_annotated(st, held, code.map(|c| format!("HTTP {c}")).as_deref());
        }
    }
    // Our device asked and the server only answered: named the other way round, an infected device read as the
    // victim of a stranger. The DNS answers are turned the same way.
    let ep = Endpoints { src: ep.dst, src_port: ep.dst_port, dst: ep.src, dst_port: ep.src_port };
    // GENERIC_SINKHOLE_REGEX over the first 2000 CHARACTERS (not bytes) of the response
    let head: String = tcp_data.chars().take(2000).collect();
    if let Some(m) = st.statics.generic_sinkhole.find(&head) {
        let trail = m.as_str().to_string();
        emit_ep(
            st,
            sec,
            usec,
            ep,
            PROTO::TCP,
            TRAIL::HTTP,
            Field::Text(trail),
            "sinkhole response (malware)",
            "(heuristic)",
        );
    } else if let Some(index) = tcp_data.find("<title>") {
        // Only extract when the closing tag is in the captured bytes; a missing one must not
        // turn most of the body into a bogus multi-KB trail.
        let start = index + "<title>".len();
        if let Some(rel_end) = tcp_data[start..].find("</title>") {
            let title = &tcp_data[start..start + rel_end];
            if st.statics.seized_domain.is_match(title) {
                let trail = title.to_string();
                emit_ep(
                    st,
                    sec,
                    usec,
                    ep,
                    PROTO::TCP,
                    TRAIL::HTTP,
                    Field::Text(trail),
                    "seized domain (suspicious)",
                    "(heuristic)",
                );
            }
        }
    }

    if let Some(value) =
        http::header_value_with(tcp_data, &st.statics.f_content_type, "\r\nContent-Type:".len(), &st.statics.f_crlf)
    {
        let content_type = value.trim().to_lowercase();
        if !content_type.is_empty() && st.statics.suspicious_content_types.contains(content_type.as_str()) {
            emit_ep(
                st,
                sec,
                usec,
                ep,
                PROTO::TCP,
                TRAIL::HTTP,
                Field::Text(content_type),
                "content type (suspicious)",
                "(heuristic)",
            );
        }
    }
}

/// Apply `SUSPICIOUS_HTTP_REQUEST_FORCE_ENCODE_CHARS`, borrowing when nothing needs encoding.
fn force_encode(value: &str) -> Cow<'_, str> {
    if !settings::SUSPICIOUS_HTTP_REQUEST_FORCE_ENCODE_CHARS.iter().any(|(ch, _)| value.contains(*ch)) {
        return Cow::Borrowed(value);
    }
    let mut out = value.to_string();
    for (ch, replacement) in settings::SUSPICIOUS_HTTP_REQUEST_FORCE_ENCODE_CHARS {
        out = out.replace(ch, replacement);
    }
    Cow::Owned(out)
}

/// The source field of an HTTP request's event: the address, plus the client a forwarded-for
/// header names (searched in the RAW packet bytes, case-insensitively). Built only for a request
/// that is reported - it was built for every request, rendering the address and searching the
/// packet each time, for the four places that read it. The packet does not change in between,
/// so building it there gives the same string.
fn http_source_field(st: &WorkerState, ep: Endpoints, packet_bytes: &[u8]) -> String {
    let mut field = ep.src.render().as_str().to_string();
    if crate::settings::has_forwarded_for_header(packet_bytes) {
        if let Some(caps) = st.statics.forwarded_for.captures(packet_bytes) {
            // only an address: "2" (an IPv6 client cut short) or "cafe" is not a client to name or ban
            let ip = caps
                .get(2)
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                // "192.168.1.50" said by somebody outside is a host of THEIR network, not the one we have here
                .filter(|ip| {
                    ep.src.is_local()
                        || !crate::addr::parse_canonical_ip(&ip.to_string()).is_some_and(|ip| ip.is_local())
                });
            if let Some(ip) = ip {
                field = format!("{field},{ip}");
            }
        }
    }
    field
}

/// `emit_ep` for an event of an HTTP request: its source names the forwarded client too ("edge,client"), as the
/// heuristics' events always did. A static URL hit carried the CDN edge alone, and the server then handed the
/// edge - shared by every visitor - to fail2ban (httpd.py:_ban_target).
#[allow(clippy::too_many_arguments)]
fn emit_http(
    st: &mut WorkerState,
    sec: u64,
    usec: u32,
    ep: Endpoints,
    packet_bytes: &[u8],
    trail_type: &'static str,
    trail: Field,
    info: &str,
    reference: &str,
) {
    let src = http_source_field(st, ep, packet_bytes);
    let dst = ep.dst.render();
    emit(
        st,
        sec,
        usec,
        &src,
        Field::port(ep.src_port),
        Field::Text(dst.as_str().to_string()),
        Field::port(ep.dst_port),
        PROTO::TCP,
        trail_type,
        trail,
        info,
        reference,
    );
}

/// The name in "name:port".
fn name_of(host: &str) -> &str {
    host.split(':').next().unwrap_or("")
}

/// http://1.2.3.4/mirai.arm7, with a port or without.
fn is_dropper_url(st: &WorkerState, host: &str, path: &str) -> bool {
    let address = http::without_port(host).unwrap_or(host);
    // "[2001:db8::9]" is as bare an address as a dotted one, which is what the pattern knows
    let address = if address.starts_with('[') && address.ends_with(']') { "0.0.0.0" } else { address };
    st.statics.dotted_host.is_match(address)
        && st.statics.suspicious_direct_ip_url.is_match(&format!("{address}{path}"))
}

fn http_request(st: &mut WorkerState, packet_bytes: &[u8], tcp_data: &str, ep: Endpoints, sec: u64, usec: u32) {
    let Some(line) = http::request_line(tcp_data, &st.statics.f_crlf, &st.statics.f_sp_http) else { return };
    let method = line.method;
    // Borrowed unless the request actually needs rewriting. A plain `GET /x HTTP/1.1` with a
    // lower-case Host used to allocate a copy of the method, the path, the destination address
    // and the host before doing any work.
    let mut path: Cow<'_, str> = if line.path.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(line.path.to_lowercase())
    } else {
        Cow::Borrowed(line.path)
    };

    let dst_addr = ep.dst.render();
    let dst_rendered: &str = dst_addr.as_str();
    let mut host: Cow<'_, str> = Cow::Borrowed(dst_rendered);
    // Was the name in Host looked up? A proxy request has it twice.
    let mut host_checked = false;
    // Told only when no trail knows the server by name: "mirai" says more than "potential iot-malware".
    let mut dropper = false;
    // The server as a URL trail may have it as well: "1.2.3.4:8080/x" for a request without a Host.
    let mut other_host: Option<String> = None;

    match http::header_value_with(tcp_data, &st.statics.f_host, "\r\nHost:".len(), &st.statics.f_crlf) {
        Some(raw_host) => {
            let cleaned = http::clean_host(raw_host.trim());
            host = if cleaned.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(cleaned.to_lowercase())
            } else {
                cleaned
            };

            if !st.cfg.check_host_domains {
                remember_name(st, &host, sec, ep); // check_domain() below does it otherwise
            }

            let first_is_alpha = host.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false);
            let dst_trail = st.trails.db().get_ip(ep.dst).map(|v| (v.info.to_string(), v.reference.to_string()));

            if let (false, true, Some((info, reference))) = (host.is_empty(), first_is_alpha, dst_trail) {
                // Both may be listed: a C2's name on an address that is a mass scanner too. One request, one
                // event, the graver of the two.
                let named = if st.cfg.check_host_domains {
                    remember_name(st, &host, sec, ep);
                    domain_hit(st, &host, None, None)
                } else {
                    None
                };
                let address = st.sink.severity_for(&info, &reference);
                match named.filter(|hit| st.sink.severity_for(&hit.info, &hit.reference) > address) {
                    Some(hit) => {
                        let trail = Field::Text(hit.trail);
                        emit_ep(st, sec, usec, ep, PROTO::TCP, TRAIL::DNS, trail, &hit.info, &hit.reference);
                    }
                    None => {
                        let host_only = host.split(':').next().unwrap_or("");
                        let trail = Field::Text(format!("{dst_rendered} ({host_only})"));
                        emit_http(st, sec, usec, ep, packet_bytes, TRAIL::IP, trail, &info, &reference);
                    }
                }
            } else if is_dropper_url(st, &host, &path) {
                // Only OUR host fetching the dropper means anything. Checking the destination
                // alone let any transit or inbound request carrying an architecture-tagged path
                // raise the event - somebody else's scan of somebody else, filed as our
                // infection (#19622).
                dropper = st.ours(ep.src) && !st.comes_in(ep.src, ep.dst) && !st.in_learned_network(ep.dst);
            } else if st.cfg.check_host_domains {
                let host_copy = host.to_string();
                check_domain(st, &host_copy, sec, usec, ep, PROTO::TCP);
                host_checked = true;
            }
        }
        None => {
            if ep.dst_port != 80 && matches!(ep.dst, Ip::V4(_)) {
                other_host = Some(format!("{dst_rendered}:{}", ep.dst_port));
            }
            if st.cfg.use_heuristics && st.cfg.check_missing_host {
                let trail = format!("{host}{path}");
                emit_http(
                    st,
                    sec,
                    usec,
                    ep,
                    packet_bytes,
                    TRAIL::HTTP,
                    Field::Text(trail),
                    "missing host header (suspicious)",
                    "(heuristic)",
                );
            }
        }
    }

    // Borrowed: copying the whole request body on every HTTP packet is pure overhead.
    let post_data: Option<&str> = st.statics.f_crlf2.find(tcp_data.as_bytes()).map(|i| &tcp_data[i + 4..]);

    let mut url: Option<String> = None;
    if st.cfg.use_heuristics && path.starts_with('/') {
        // Tracked only for web_scanning, so a muted heuristic costs nothing per request.
        if !dropper && st.heuristic_enabled("web_scanning") {
            // without its query: a tracker's /announce.php?info_hash=.. is one path, asked for again and again
            let segment = path.split(['/', '?']).nth(1).unwrap_or("");
            st.scan.track_path(
                ep.src,
                ep.dst,
                segment,
                PathDetail { sec, usec, src_port: ep.src_port, dst_port: ep.dst_port },
            );
        }
    } else if st.cfg.use_heuristics
        && ep.dst_port == 80
        && path.starts_with("http://")
        && st.statics.proxy_probe_pre_condition.is_match(path.as_ref())
        && !{
            let probe_host = path.split('/').nth(2).unwrap_or("").to_string();
            st.check_domain_whitelisted(&probe_host)
        }
    {
        // trail = re.sub(r"(http://[^/]+/)(.+)", r"\g<1>(\g<2>)", path) then the host is
        // stripped of its port and trailing dots.
        let staged = st.statics.proxy_probe_path.replace(&path, "$1($2)").to_string();
        let trail = st
            .statics
            .proxy_probe_host
            .replace(&staged, |caps: &regex::Captures| {
                let host = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let cleaned = host.split(':').next().unwrap_or("").trim_end_matches('.');
                format!("{}{}", caps.get(1).map(|m| m.as_str()).unwrap_or(""), cleaned)
            })
            .to_string();
        emit_http(
            st,
            sec,
            usec,
            ep,
            packet_bytes,
            TRAIL::HTTP,
            Field::Text(trail),
            "potential proxy probe (suspicious)",
            "(heuristic)",
        );
        return;
    } else if crate::protocols::has(&path, "://") {
        let unquoted_path = http::unquote(&path);
        // NOTE: to prevent malware-domain FPs caused by outside scanners
        if !st.statics.code_execution.is_match(unquoted_path.as_ref()) {
            let mut candidate = path.split_once("://").map(|(_, rest)| rest).unwrap_or("").to_string();
            if !candidate.contains('/') {
                candidate.push('/');
            }
            let (h, rest) = candidate.split_once('/').unwrap_or((candidate.as_str(), ""));
            let h = http::clean_host(h).into_owned();
            path = Cow::Owned(format!("/{rest}"));
            let known = host_checked && name_of(&h) == name_of(&host);
            host = Cow::Owned(h);
            url = Some(format!("{host}{path}"));
            if !known {
                check_domain(st, name_of(&host), sec, usec, ep, PROTO::TCP);
            }
        }
    } else if method == "CONNECT" {
        let named = host_checked.then(|| name_of(&host).to_string());
        if let Some((h, rest)) = path.clone().split_once('/') {
            host = Cow::Owned(h.to_string());
            path = Cow::Owned(format!("/{rest}"));
        } else {
            host = Cow::Owned(path.to_string());
            path = Cow::Borrowed("/");
        }
        host = Cow::Owned(http::clean_host(&host).into_owned());
        url = Some(format!("{host}{path}"));
        if named.as_deref() != Some(name_of(&host)) {
            check_domain(st, name_of(&host), sec, usec, ep, PROTO::TCP);
        }
    }

    // `url` is only read when a trail actually matches, so it is not built up front any more.
    let prebuilt_url = url;

    if st.cfg.use_heuristics && !dropper {
        if let Some(raw_ua) =
            http::header_value_with(tcp_data, &st.statics.f_user_agent, "\r\nUser-Agent:".len(), &st.statics.f_crlf)
        {
            // Borrowed unless the header is percent-encoded: the cache is keyed by `str`, so a
            // hit — which is what a repeated user agent is, and they repeat heavily — no longer
            // has to allocate a copy of the string first just to look it up.
            let unquoted_ua = http::unquote_cow(raw_ua);
            let user_agent = unquoted_ua.trim();
            if !user_agent.is_empty() {
                let cached = st.user_agent.get(user_agent).cloned();
                let result = match cached {
                    Some(v) => {
                        st.metrics.cache_hits += 1;
                        v
                    }
                    None => {
                        st.metrics.cache_misses += 1;
                        let computed = classify_user_agent(st, user_agent);
                        st.user_agent.insert(user_agent.to_string(), computed.clone());
                        computed
                    }
                };
                if let Some(trail) = result {
                    emit_http(
                        st,
                        sec,
                        usec,
                        ep,
                        packet_bytes,
                        TRAIL::UA,
                        Field::Text(trail),
                        "user agent (suspicious)",
                        "(heuristic)",
                    );
                }
            }
        }
    }

    // Longest-match precedence (same policy as `check_domain`): only an entry
    // equal to the FULL host vetoes everything. A whitelisted ANCESTOR (a shared-platform
    // apex) no longer hides exact trail hits on the more specific host — but it still
    // suppresses every heuristic below, which would otherwise fire on benign platform traffic.
    let host_for_whitelist = host.clone();
    let host_labels = (host.as_bytes().iter().filter(|&&b| b == b'.').count() + 1) as u32;
    let whitelist_depth = st.check_domain_whitelist_depth(&host_for_whitelist);
    if whitelist_depth >= host_labels {
        return;
    }
    let heuristics_suppressed = whitelist_depth > 0;

    if crate::protocols::has(&path, "//") {
        path = Cow::Owned(path.replace("//", "/"));
    }
    let unquoted_path = http::unquote_cow(&path);
    let unquoted_post_data = http::unquote_cow(post_data.unwrap_or(""));

    let checks = http::build_checks(&path, post_data, &unquoted_post_data, &st.statics.param_value);

    // "evil.com/x" is that on every port, malware is often served on an odd one.
    if let Some(name) = http::without_port(&host) {
        other_host = Some(name.to_string());
    }

    // One reusable buffer instead of `format!` per (check, prefix) pair - `build_checks` returns
    // up to six candidates and each was tried with and without the host prefix.
    let mut candidate = String::with_capacity(host.len() + 96);
    for check in checks.iter().filter(|c| !c.is_empty()) {
        for prefix in ["", host.as_ref()].into_iter().chain(other_host.as_deref()) {
            candidate.clear();
            candidate.push_str(prefix);
            candidate.push_str(check);
            let Some(hit) = st.trails.db().get(&candidate) else { continue };
            let (info, reference) = (hit.info.to_string(), hit.reference.to_string());

            if !path.contains('?') && candidate.contains('?') && post_data.is_some() {
                let body = post_data.unwrap_or("").trim().to_string();
                let trail = format!("{host}({path} \\({method} {body}\\))");
                emit_http(st, sec, usec, ep, packet_bytes, TRAIL::HTTP, Field::Text(trail), &info, &reference);
            } else {
                // parts = url.split(check); every non-empty part is bracketed
                let url = match (&prebuilt_url, &other_host) {
                    (_, Some(other)) if prefix == other => Cow::Owned(format!("{other}{path}")),
                    (Some(u), _) => Cow::Borrowed(u.as_str()),
                    _ => Cow::Owned(format!("{host}{path}")),
                };
                let trail = bracket_around(&url, &candidate);
                emit_http(st, sec, usec, ep, packet_bytes, TRAIL::URL, Field::Text(trail), &info, &reference);
            }
            return;
        }
    }

    // `format!("{host}/")` allocated on every request; the candidate buffer is already sized.
    for name in [Some(host.as_ref()), other_host.as_deref()].into_iter().flatten() {
        candidate.clear();
        candidate.push_str(name);
        candidate.push('/');
        if let Some(hit) = st.trails.db().get(&candidate) {
            let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
            emit_http(st, sec, usec, ep, packet_bytes, TRAIL::URL, Field::Text(candidate.clone()), &info, &reference);
            return;
        }
    }

    if dropper {
        let trail = Field::Text(format!("({host}){path}"));
        let info = "potential iot-malware download (suspicious)";
        emit_http(st, sec, usec, ep, packet_bytes, TRAIL::HTTP, trail, info, "(heuristic)");
        return;
    }

    if !st.cfg.use_heuristics || heuristics_suppressed {
        return;
    }

    // `SUSPICIOUS_HTTP_REQUEST_FORCE_ENCODE_CHARS` rewriting allocated once per character in the
    // table, whether or not the character occurred. Check first; ordinary paths contain none.
    let encoded_path = force_encode(&path);
    let encoded_post = post_data.map(force_encode);

    let unquoted_lower: Cow<'_, str> = if unquoted_path.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(unquoted_path.to_lowercase())
    } else {
        Cow::Borrowed(unquoted_path.as_ref())
    };
    if !st.statics.whitelist_request_paths.is_match(unquoted_lower.as_ref()) {
        if st.statics.pre_condition.is_match(unquoted_path.as_ref()) {
            let found = match st.path_findings.get(unquoted_path.as_ref()).cloned() {
                Some(v) => {
                    st.metrics.cache_hits += 1;
                    v
                }
                None => {
                    st.metrics.cache_misses += 1;
                    let mut found = String::new();
                    for (desc, re) in &st.statics.suspicious_http_request {
                        if re.is_match(unquoted_path.as_ref()) {
                            found = desc.to_string();
                            break;
                        }
                    }
                    st.path_findings.insert(unquoted_path.to_string(), found.clone());
                    found
                }
            };
            // "data leakage" towards a local destination is not reported
            let local_data_leakage = found.contains("data leakage") && ep.dst.is_local();
            if !found.is_empty() && !local_data_leakage {
                let trail = format!("{host}({encoded_path})");
                let info = format!("{found} (suspicious)");
                let src_ip_field = http_source_field(st, ep, packet_bytes);
                emit(
                    st,
                    sec,
                    usec,
                    &src_ip_field,
                    Field::port(ep.src_port),
                    Field::Text(dst_rendered.to_string()),
                    Field::port(ep.dst_port),
                    PROTO::TCP,
                    TRAIL::URL,
                    Field::Text(trail),
                    &info,
                    "(heuristic)",
                );
                return;
            }
        }

        if st.statics.pre_condition.is_match(unquoted_post_data.as_ref()) {
            let found = match st.post_findings.get(unquoted_post_data.as_ref()).cloned() {
                Some(v) => {
                    st.metrics.cache_hits += 1;
                    v
                }
                None => {
                    st.metrics.cache_misses += 1;
                    let mut found = String::new();
                    for (desc, re) in &st.statics.suspicious_http_request {
                        if re.is_match(unquoted_post_data.as_ref()) {
                            found = desc.to_string();
                            break;
                        }
                    }
                    st.post_findings.insert(unquoted_post_data.to_string(), found.clone());
                    found
                }
            };
            if !found.is_empty() {
                let body = encoded_post.as_deref().unwrap_or("").trim().to_string();
                let trail = format!("{host}({encoded_path} \\({method} {body}\\))");
                let info = format!("{found} (suspicious)");
                let src_ip_field = http_source_field(st, ep, packet_bytes);
                emit(
                    st,
                    sec,
                    usec,
                    &src_ip_field,
                    Field::port(ep.src_port),
                    Field::Text(dst_rendered.to_string()),
                    Field::port(ep.dst_port),
                    PROTO::TCP,
                    TRAIL::HTTP,
                    Field::Text(trail),
                    &info,
                    "(heuristic)",
                );
                return;
            }
        }
    }

    if encoded_path.contains('.') {
        let url: Cow<'_, str> = match &prebuilt_url {
            Some(u) => Cow::Borrowed(u.as_str()),
            None => Cow::Owned(format!("{host}{path}")),
        };
        let parts = http::urlparse_path_query(&url);
        let filename = parts.path.rsplit('/').next().unwrap_or("");
        let (name, extension) = http::splitext(filename);

        // The lower-cased path and the trail built from it are only ever read by the two emit
        // arms below, and neither fires on ordinary traffic — building them up front meant two
        // allocations per HTTP request to throw away. The whitelist scan moves behind the three
        // cheap tests for the same reason; all five are pure predicates, so the order is free.
        if st.statics.suspicious_download_extensions.contains(extension)
            && !ep.dst.is_local()
            && !parts.query.contains('=')
            && name.chars().count() < 10
            && !st.statics.whitelist_direct_download.is_match(&encoded_path.to_lowercase())
        {
            let trail = format!("{host}({})", encoded_path.to_lowercase());
            let info = format!("direct {extension} download (suspicious)");
            let src_ip_field = http_source_field(st, ep, packet_bytes);
            emit(
                st,
                sec,
                usec,
                &src_ip_field,
                Field::port(ep.src_port),
                Field::Text(dst_rendered.to_string()),
                Field::port(ep.dst_port),
                PROTO::TCP,
                TRAIL::URL,
                Field::Text(trail),
                &info,
                "(heuristic)",
            );
        } else {
            let mut hit = None;
            for (desc, re) in &st.statics.suspicious_http_path {
                if re.is_match(filename) {
                    hit = Some(desc.to_string());
                    break;
                }
            }
            if let Some(desc) = hit {
                let trail = format!("{host}({})", encoded_path.to_lowercase());
                let info = format!("{desc} (suspicious)");
                let src_ip_field = http_source_field(st, ep, packet_bytes);
                emit(
                    st,
                    sec,
                    usec,
                    &src_ip_field,
                    Field::port(ep.src_port),
                    Field::Text(dst_rendered.to_string()),
                    Field::port(ep.dst_port),
                    PROTO::TCP,
                    TRAIL::URL,
                    Field::Text(trail),
                    &info,
                    "(heuristic)",
                );
            }
        }
    }
}

/// `parts = url.split(check); check.join("(%s)" % p if p else p for p in parts)`
fn bracket_around(url: &str, check: &str) -> String {
    let parts: Vec<&str> = url.split(check).collect();
    let mut out = String::with_capacity(url.len() + 4);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push_str(check);
        }
        if part.is_empty() {
            continue;
        }
        out.push('(');
        out.push_str(part);
        out.push(')');
    }
    out
}

/// The user-agent classifier (`SUSPICIOUS_UA_REGEX` / `WHITELIST_UA_REGEX` block).
fn classify_user_agent(st: &WorkerState, user_agent: &str) -> Option<String> {
    if st.statics.whitelist_ua.is_match(user_agent) {
        return None;
    }
    let re = st.statics.suspicious_ua.as_ref()?;
    let m = re.find(user_agent)?;
    if m.as_str().is_empty() {
        return None;
    }
    let matched = m.as_str();

    // def _(value): return value.rstrip('\\').replace('(', "\\(").replace(')', "\\)")
    let esc = |value: &str| value.trim_end_matches('\\').replace('(', "\\(").replace(')', "\\)");

    let parts: Vec<&str> = user_agent.splitn(2, matched).collect();
    if parts.len() > 1 && !parts[0].is_empty() && !parts[parts.len() - 1].is_empty() {
        return Some(format!("{} ({})", esc(matched), esc(user_agent)));
    }
    // _(match).join(("(%s)" if part else "%s") % _(part) for part in parts)
    let rendered: Vec<String> =
        parts.iter().map(|part| if part.is_empty() { esc(part) } else { format!("({})", esc(part)) }).collect();
    Some(rendered.join(&esc(matched)))
}

/// Bytes of a UDP payload mixed into the burst-suppression digest.
///
/// The digest only has to tell two datagrams of one burst apart, and a retransmit is identical
/// from its first byte, so a prefix does the job. Hashing the WHOLE payload measured 1141 ns on a
/// 1200-byte QUIC datagram - on its own about four times the 290 ns the entire mixed-traffic
/// packet path costs - because the work grew with the packet while the information did not.
/// A 64-byte prefix is flat at 49 ns for any size, and still covers a DNS header plus ~50
/// characters of the queried name, which is what has to be distinguishable here.
const DIGEST_PREFIX: usize = 64;

/// A 64-bit digest of a UDP payload prefix plus its length, to tell two datagrams of one burst
/// apart.
///
/// A collision costs one skipped packet in a burst, never a false event, so a non-cryptographic
/// mix is the right tool - and it runs on every UDP packet, so it has to stay a single bounded
/// pass with no allocation. The length is mixed in so two datagrams sharing a prefix but differing
/// in size do not collide.
///
/// Consumes the prefix in 8-byte WORDS. The obvious byte-at-a-time FNV-1a here was a chain of 64
/// dependent multiplies, and each one has to wait for the last: 56 ns per packet, which on the
/// clean-UDP pass-through was more than half the entire packet cost. Eight word-sized multiplies
/// do the same job in 6.2 ns.
fn payload_digest(payload: &[u8]) -> u64 {
    const MIX: u64 = 0x9E37_79B9_7F4A_7C15;
    let take = payload.len().min(DIGEST_PREFIX);
    let mut hash = payload.len() as u64 ^ 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i + 8 <= take {
        let word = u64::from_le_bytes(payload[i..i + 8].try_into().unwrap());
        hash ^= word;
        hash = hash.wrapping_mul(MIX);
        hash ^= hash >> 29;
        i += 8;
    }
    if i < take {
        // Tail shorter than a word: zero-pad rather than read past the payload.
        let mut tail = [0u8; 8];
        tail[..take - i].copy_from_slice(&payload[i..take]);
        hash ^= u64::from_le_bytes(tail);
        hash = hash.wrapping_mul(MIX);
    }
    hash ^ (hash >> 32)
}

fn udp(st: &mut WorkerState, ip_data: &[u8], header: &packet::IpHeader, sec: u64, usec: u32) {
    let Some(udph) = packet::parse_udp(ip_data, header.header_len) else {
        st.metrics.packets_truncated += 1;
        return;
    };
    let ep = Endpoints { src: header.src, src_port: udph.src_port, dst: header.dst, dst_port: udph.dst_port };

    let stamp = FlowStamp { sec, src: ep.src, src_port: ep.src_port, dst: ep.dst, dst_port: ep.dst_port };

    // Burst suppression. Comparing only the 5-tuple plus the second would collapse two
    // DIFFERENT datagrams sent back-to-back on one socket in one second into one - and because
    // the check runs before dns_packet(), the second would never be parsed at all. A stub
    // resolver walking its `search` list, a retry, or a forwarder multiplexing two clients
    // upstream all reuse the socket, so the dropped datagram carries a different name than the
    // one that was examined: silent detection loss, not deduplication.
    //
    // Mixing a payload digest into the comparison keeps the intent (a genuinely repeated
    // datagram is still skipped, byte for byte) and removes the collision. See
    // tests/detection.rs and docs/BEHAVIOUR.md.
    let payload = packet::udp_payload(ip_data, header.header_len);
    let digest = payload_digest(payload);
    let previous = st.last_udp.replace(stamp);
    let previous_digest = std::mem::replace(&mut st.last_udp_payload, digest);
    if previous == Some(stamp) && previous_digest == digest {
        return; // skip bursts
    }
    if ep.dst_port == 53 {
        st.shared.seen.note(ep.src, &st.shared.own, sec);
    }

    let dns = ep.src_port == 53 || ep.dst_port == 53;
    if dns && dns_packet(st, payload, ep, PROTO::UDP, sec, usec) {
        return;
    }
    // Not DNS, or a question nobody checks (PTR, foo.local): port 53 is what firewalls let out, so a C2
    // on it is no less one.
    let two_way = udp_addresses(st, ep, stamp, sec, usec);

    // UDP scan coverage (nmap -sU): one source hitting many distinct UDP ports on one
    // host. Benign UDP rarely fans many ports at one host. Tracked only for udp_scanning, so
    // a muted heuristic costs nothing per packet. (track_port and track_infection cannot be
    // gated the same way: the sources they record also feed local_prefix().)
    // A scan can come from port 53 too (nmap -g 53), but what a DNS server answers is none.
    let answer = dns && dns::flags_high(payload).is_some_and(|flags| flags & 0x80 != 0);
    if !answer && st.cfg.use_heuristics && !ep.dst.is_localhost() && st.heuristic_enabled("udp_scanning") {
        st.scan.track_udp(
            two_way,
            ep.src,
            ep.dst,
            ep.dst_port,
            PortDetail { sec, usec, src_port: ep.src_port, dst_port: ep.dst_port },
        );
    }
}

/// The two ends of a datagram against the trails. Says whether both have been sending (`udp_exchange`).
fn udp_addresses(st: &mut WorkerState, ep: Endpoints, stamp: FlowStamp, sec: u64, usec: u32) -> bool {
    use crate::heuristics::scan::Asked;
    st.metrics.trail_lookups += 1;
    // An answer to a datagram the destination sent us first (a BitTorrent node answering a DHT query from
    // a botted router) is that remote's exchange, not our host reaching out: it is matched on the side
    // that started it, the datagram that came in, and never on its destination. Malware goes out.
    //
    // The one exception is a MALWARE listing whose own datagram is minutes old: what our host still sends it is
    // no answer any more. It hid a C2 for good that was heard once before our host was - a sensor started in the
    // middle of their exchange.
    let (asked, two_way) =
        crate::heuristics::scan::udp_exchange(&st.shared.udp_sent, ep.src, ep.src_port, ep.dst, ep.dst_port, sec);
    contacted(st, ep, "/udp");

    // Which side matched decides which listings are suppressed, exactly as the TCP path
    // does: a datagram TO a listed host is the detection worth having, so only "attacker"
    // listings (noise we provoked) are dropped there, while a datagram FROM a listed host is
    // usually backscatter and drops "malware".
    //
    // The two sides are kept apart on purpose. Collapsing them into one `trail` and applying
    // the src-side "malware" rule to whichever had matched would discard every UDP flow *to*
    // a known malware/C2 address, which is the single most valuable thing this branch can
    // see. See tests/detection.rs and docs/BEHAVIOUR.md.
    let db = st.trails.db();
    let side = |ip: Ip, port: u16, drop: &'static str| {
        db.get_ip_port(ip, port)
            .map(|v| (ip, Some(port), v, drop))
            .or_else(|| db.get_ip(ip).map(|v| (ip, None, v, drop)))
    };
    let hit = side(ep.dst, ep.dst_port, "attacker")
        .filter(|(_, _, v, _)| match asked {
            Asked::No => true,
            Asked::Lately => false,
            Asked::Before => v.info.contains("malware"),
        })
        // what answers our own datagram is told with it, not as a second thing that came in
        .or_else(|| if asked == Asked::No { side(ep.src, ep.src_port, "malware") } else { None })
        .map(|(ip, port, v, drop)| (ip, port, v.info.to_string(), v.reference.to_string(), drop));

    if let Some((trail_ip, trail_port, info, reference, suppressed)) = hit {
        let previous_logged = st.last_logged_udp.replace(stamp);
        if previous_logged != Some(stamp) && !info.contains(suppressed) {
            let (kind, trail) = match trail_port {
                Some(port) => (TRAIL::IPORT, trail_ip.addr_port(port).as_str().to_string()),
                None => (TRAIL::IP, trail_ip.render().as_str().to_string()),
            };
            emit_ep(st, sec, usec, ep, PROTO::UDP, kind, Field::Text(trail), &info, &reference);
        }
    }
    two_way
}

/// Label separator offsets of a dotted name, so suffixes and prefixes can be BORROWED from the
/// name instead of rebuilt with `join(".")`.
///
/// Only the tail offsets are recorded, because that is all the DNS query path indexes; the scan
/// is a single backward pass and the struct is a few words on the stack.
struct Dots {
    /// byte offset of the first '.' (if any)
    first: Option<usize>,
    /// byte offsets of the last three '.', nearest last
    tail: [Option<usize>; 3],
    count: usize,
    len: usize,
}

impl Dots {
    fn of(name: &str) -> Dots {
        let b = name.as_bytes();
        let mut d = Dots { first: None, tail: [None; 3], count: 0, len: b.len() };
        for (i, c) in b.iter().enumerate() {
            if *c == b'.' {
                if d.first.is_none() {
                    d.first = Some(i);
                }
                d.tail[2] = d.tail[1];
                d.tail[1] = d.tail[0];
                d.tail[0] = Some(i);
                d.count += 1;
            }
        }
        d
    }

    /// `len(query.split('.'))`
    #[inline]
    fn label_count(&self) -> usize {
        self.count + 1
    }

    /// `parts[-1]`
    #[inline]
    fn last_label<'a>(&self, name: &'a str) -> &'a str {
        match self.tail[0] {
            Some(i) => &name[i + 1..],
            None => name,
        }
    }

    /// `parts[index]` — only label 0 and the last three are addressable, which is all the
    /// query path needs.
    #[inline]
    fn label<'a>(&self, name: &'a str, index: usize) -> &'a str {
        let count = self.label_count();
        if index == 0 {
            return match self.first {
                Some(i) => &name[..i],
                None => name,
            };
        }
        let from_end = count - 1 - index;
        match from_end {
            0 => self.last_label(name),
            1 | 2 => {
                let start = self.tail[from_end].map(|i| i + 1).unwrap_or(0);
                let end = self.tail[from_end - 1].unwrap_or(self.len);
                &name[start..end]
            }
            _ => "",
        }
    }

    /// `parts[index..].join(".")` — begins just after the dot that precedes label `index`, which
    /// is the `count - index`-th dot counted from the end.
    #[inline]
    fn suffix_from<'a>(&self, name: &'a str, index: usize) -> &'a str {
        if index == 0 {
            return name;
        }
        match self.count.checked_sub(index) {
            Some(t) if t < self.tail.len() => match self.tail[t] {
                Some(i) => &name[i + 1..],
                None => name,
            },
            // `index` beyond the recorded tail (or past the last label): the query path never
            // asks for those, and an empty slice is the safe answer.
            _ => "",
        }
    }

    /// `parts[..index].join(".")` — ends at that same dot.
    #[inline]
    fn prefix_upto<'a>(&self, name: &'a str, index: usize) -> &'a str {
        if index == 0 {
            return "";
        }
        if index >= self.label_count() {
            return name;
        }
        match self.count.checked_sub(index) {
            Some(t) if t < self.tail.len() => match self.tail[t] {
                Some(i) => &name[..i],
                None => "",
            },
            _ => "",
        }
    }
}

/// Whether a question is checked against the trails: class IN, any type but PTR (a reverse
/// lookup names an address, not a domain). AAAA is checked like A: a host on an IPv6-only or
/// Happy Eyeballs stack may ask for nothing else.
fn checked_qtype(type_: u16, class_: u16) -> bool {
    type_ != 12 && class_ == 1
}

/// Whether the message was one whose name, and the server asked, are matched against the trails. When not,
/// nothing was matched.
fn dns_packet(st: &mut WorkerState, dns_data: &[u8], ep: Endpoints, proto: &str, sec: u64, usec: u32) -> bool {
    if !dns::qdcount(dns_data).is_some_and(|qd| qd > 0) {
        return false;
    }
    // The name is decoded into a buffer the worker keeps, not a fresh String per packet.
    let mut name = std::mem::take(&mut st.dns_name);
    let matched = dns::question_into(dns_data, &mut name)
        .is_some_and(|name_end| dns_name(st, dns_data, ep, proto, &name, name_end, sec, usec));
    st.dns_name = name;
    matched
}

/// Is there a trail for `query` or a name above it? Of "backup.corp" and the like only somebody's own trail
/// says so, a decoy for instance: such a name is looked at, the rest of these endings is noise.
fn listed_name(st: &WorkerState, query: &str) -> bool {
    let mut name = query;
    while let Some(dot) = name.find('.') {
        if st.trails.db().get(name).is_some() {
            return true;
        }
        name = &name[dot + 1..];
    }
    false
}

/// The DNS path past the question decode; `query` is the lower-cased name and `name_end` the
/// offset of its terminating label.
#[allow(clippy::too_many_arguments)]
fn dns_name(
    st: &mut WorkerState,
    dns_data: &[u8],
    ep: Endpoints,
    proto: &str,
    query: &str,
    name_end: usize,
    sec: u64,
    usec: u32,
) -> bool {
    // `query.split('.')` used to build a Vec here, and every `parts[k..].join(".")` below
    // rebuilt a String. Both are unnecessary: the labels are contiguous inside `query`, so a
    // suffix of them IS a substring of it. `Dots` records the last few separator offsets in one
    // backward scan and hands out borrowed slices - no Vec, no join, no allocation, for the
    // shape that dominates DNS traffic.
    let dots = Dots::of(query);
    if query.is_empty()
        || !settings::is_valid_dns_name(query)
        || query.bytes().enumerate().any(|(i, b)| b == b'.' && query.as_bytes()[i..].starts_with(b".intranet."))
        || (st.statics.ignore_dns_query_suffixes.contains(dots.last_label(query)) && !listed_name(st, query))
    {
        return false;
    }

    // Condensed store: the queried name, recorded after the validity/ignore filter above and
    // before the standard-query check, so a response-only capture still contributes. The client
    // is the source of a query and the destination of a response.
    let client = if dns_data.get(2).is_some_and(|b| b & 0x80 != 0) { ep.dst } else { ep.src };
    // Not what a visitor asks OUR DNS server (see remember_name).
    let server = if client == ep.src { ep.dst } else { ep.src };
    let remembered = st.meta.is_enabled() && (st.ours(client) || !st.ours(server));
    if remembered {
        let peer = st.is_device(client).then_some(client);
        st.meta.observe_dns_by(query, sec, peer);
    }

    let label_count = dots.label_count();
    // The whitelist DEPTH for the FULL query name, computed once for this packet. `query` is
    // already lower-case and contains no ':' (a DNS name that did would fail
    // `is_valid_dns_name`), so this is exactly what `check_domain` would compute for it.
    let wl_query = st.check_domain_whitelist_depth(query);

    let Some(flags_high) = dns::flags_high(dns_data) else { return false };
    let Some(flags_low) = dns::flags_low(dns_data) else { return false };

    if flags_high & 0xfa == 0x00 {
        // standard query (recursive or not)
        let Some((type_, class_)) = dns::question_type_class(dns_data, name_end) else { return false };

        'zone: {
            if label_count <= 2 {
                break 'zone;
            }
            let domain = if label_count > 3 && dots.label(query, label_count - 2).len() <= 3 {
                dots.suffix_from(query, label_count - 3)
            } else {
                dots.suffix_from(query, label_count - 2)
            };

            // One walk, reused. `wl_query` covers the domain's suffixes too, so when it is zero
            // the domain cannot be whitelisted either and the second walk is skipped entirely.
            let wl_domain = if wl_query > 0 { st.check_domain_whitelisted(domain) } else { false };
            if !wl_domain {
                // Dashed-quad first labels (e.g. 1-2-3-4.dyn.example) are not tracked.
                // Each name hashed once, for both accumulators. One lock for the reset and the count.
                let subdomain_part = dots.prefix_upto(query, label_count - 2);
                let (domain_key, subdomain_key) = (name_key(domain), name_key(subdomain_part));
                let outcome = {
                    let mut exhaustion = crate::state::lock(&st.shared.dns_exhaustion);
                    exhaustion.maybe_hourly_reset(sec);
                    (!settings::is_dashed_quad(dots.label(query, 0))).then(|| {
                        exhaustion.observe_keyed(domain_key, subdomain_key, sec, settings::DNS_EXHAUSTION_THRESHOLD)
                    })
                };
                if let Some(outcome) = outcome {
                    match outcome {
                        Outcome::Continue => {}
                        Outcome::Alert => {
                            let trail = format!(
                                "({}).{}",
                                dots.prefix_upto(query, label_count - 2),
                                dots.suffix_from(query, label_count - 2)
                            );
                            // generic DNSBL check
                            if !st.statics.bl_word.is_match(&trail)
                                && !crate::state::lock(&st.shared.dns_exhaustion).has_local_lookup(domain)
                                && st.heuristic_enabled("dns_exhaustion")
                            {
                                emit_ep(
                                    st,
                                    sec,
                                    usec,
                                    ep,
                                    proto,
                                    TRAIL::DNS,
                                    Field::Text(trail),
                                    "potential dns exhaustion (suspicious)",
                                    "(heuristic)",
                                );
                                crate::state::lock(&st.shared.dns_exhaustion).mark_exhausted(domain);
                            }
                            break 'zone;
                        }
                        Outcome::Suppress => break 'zone,
                    }
                }

                // DNS tunneling. Deliberately AFTER the exhaustion block and sharing its
                // `!wl_domain` guard: a whitelisted zone is exempt from both, which is what keeps
                // the antivirus and blocklist lookups that look exactly like a tunnel out of this.
                // The rest of the bar lives in the accumulator, which reports at most once per
                // (source, zone) per window and only when volume, uniqueness, payload size and a
                // two-minute span all hold at once.
                // use_heuristics AND the per-name mute, the same pair every other heuristic
                // uses. Without the first, USE_HEURISTICS false still produced tunneling events
                // and still paid for the accumulator - this one was only checking the mute.
                if st.cfg.use_heuristics && st.heuristic_enabled("dns_tunneling") {
                    use crate::heuristics::dns_tunneling::{allowed_zone, may_contain_bl, pair_key, Outcome};
                    st.dns_tunneling.maybe_window_reset(sec);
                    let key = pair_key(ep.src, domain_key);
                    let bl_word = &st.statics.bl_word;
                    let exempt = || allowed_zone(domain) || (may_contain_bl(domain) && bl_word.is_match(domain));
                    let subdomain = (subdomain_key, subdomain_part.len());
                    if st.dns_tunneling.observe_unless(key, subdomain, dots.label(query, 0), sec, exempt)
                        == Outcome::Alert
                    {
                        let trail = format!("({subdomain_part}).{domain}");
                        emit_ep(
                            st,
                            sec,
                            usec,
                            ep,
                            proto,
                            TRAIL::DNS,
                            Field::Text(trail),
                            "potential dns tunneling (suspicious)",
                            "(heuristic)",
                        );
                    }
                }
            }
        }

        if checked_qtype(type_, class_) {
            // A dual-stack resolver asks A and AAAA for the same name together, in either order,
            // from one socket or two: one lookup, so one event. Only a question that produced an
            // event is remembered, so clean traffic between the pair does not displace it, and
            // only the OTHER type is folded in: a repeated question of the same type is left to
            // the throttle, as it always was.
            let seen = |(s, src, dst, t, name): &(u64, Ip, Ip, u16, String)| {
                sec.abs_diff(*s) <= 1 && *src == ep.src && *dst == ep.dst && *t != type_ && name == query
            };
            if st.last_dns_hit.as_ref().is_some_and(seen) {
                return true;
            }
            st.metrics.trail_lookups += 1;
            // The rendered destination is only needed on a hit; rendering it up front cost a
            // String allocation on every clean DNS query, which is nearly all of them.
            let ip_hit = if let Some(hit) = st.trails.db().get_ip_port(ep.dst, ep.dst_port) {
                let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
                let trail = format!("{} ({query})", ep.dst.render().as_str());
                emit_ep(st, sec, usec, ep, proto, TRAIL::IPORT, Field::Text(trail), &info, &reference);
                true
            } else if let Some(hit) = st.trails.db().get_ip(ep.dst) {
                let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
                let trail = format!("{} ({query})", ep.dst.render().as_str());
                emit_ep(st, sec, usec, ep, proto, TRAIL::IP, Field::Text(trail), &info, &reference);
                true
            } else if let Some(hit) = st.trails.db().get_ip(ep.src).filter(|hit| !hit.info.contains("malware")) {
                let (info, reference) = (hit.info.to_string(), hit.reference.to_string());
                let trail = ep.src.render().as_str().to_string();
                emit_ep(st, sec, usec, ep, proto, TRAIL::IP, Field::Text(trail), &info, &reference);
                true
            } else {
                false
            };

            // Over UDP the listed name's event waits for the answer (`dns_outcome`); over TCP it is written at once.
            let mut domain = false;
            st.client_request = Some(ep); // a stranger asking OUR server for a listed name is no infection here
            if proto == PROTO::UDP {
                let conn = (ep.src, ep.src_port, ep.dst, ep.dst_port);
                hold_answer(st, conn, sec, crate::state::ANSWER_WAIT_SECS, crate::state::Await::Answer, |st| {
                    domain = check_domain_inner(st, query, sec, usec, ep, proto, Some(wl_query), None)
                });
            } else {
                domain = check_domain_inner(st, query, sec, usec, ep, proto, Some(wl_query), None);
            }
            st.client_request = None;
            if domain || ip_hit {
                st.last_dns_hit = Some((sec, ep.src, ep.dst, type_, query.to_string()));
            }
        }
        return checked_qtype(type_, class_);
    }

    let response = flags_high & 0x80 != 0;
    if response {
        if st.last_resolver != Some(ep.src) && ep.src_port == 53 && st.surely_ours(ep.src) {
            st.last_resolver = Some(ep.src);
            crate::state::lock(&st.shared.devices).is_resolver(ep.src);
        }
        dns_outcome(st, dns_data, ep, name_end, flags_low, sec);
    }

    // The addresses a successful answer handed the client: remembered under the name it asked for,
    // and kept as local passive DNS (before the heuristics gate, so USE_HEURISTICS false still
    // builds it).
    let wants = st.wants_name(query);
    if flags_high & 0x80 != 0 && flags_low & 0x0f == 0 && (wants || remembered) {
        let (mut addrs, mut n) = ([None; dns::MAX_ADDRS], 0);
        dns::for_each_addr(dns_data, name_end, |addr| {
            addrs[n] = Some(addr);
            n += 1;
        });
        for addr in addrs[..n].iter().flatten() {
            if remembered {
                st.meta.observe_dns_pair(query, *addr, sec);
            }
        }
        if n > 0 && wants {
            st.shared.names.remember(ep.dst, query, addrs[..n].iter().flatten().copied());
        }
    }

    // A response that aliases the name (CNAME) is checked against the trails for every target.
    // The client asked for the first name only; the resolver followed the chain, so a listed name
    // behind an innocent-looking alias was never looked up by anyone and never matched. Reported
    // like the query it answers - source the client, destination the resolver - so the event sits
    // with the host that did the lookup, not with the resolver that answered it. Each target is
    // one ordinary domain check: at most MAX_CNAMES per response, and the same throttle as every
    // other event. One response yields at most ONE event, for the first listed name in its
    // chain: a response is one lookup, and a zone owner could otherwise fill each answer with
    // MAX_CNAMES fresh listed names and turn every response into a burst of distinct events.
    //
    // An alias listed under the SAME label as the name the client asked for says nothing new: the
    // UI groups events into threats by trail, so it only split one lookup into two threats
    // (checkip.amazonaws.com -> checkip.check-ip.aws.a2z.com, both ipinfo). For a query type the
    // query path checks, that lookup is already the request's own event, so the alias is dropped.
    // A PTR request is never checked there; dropping its alias would lose the lookup, so it
    // is written under the queried name instead and joins that threat. Stateless on purpose: a
    // request and its response land on different workers under the default `source` fanout.
    if flags_high & 0x80 != 0 && flags_low & 0x0f == 0 {
        let client = Endpoints { src: ep.dst, src_port: ep.dst_port, dst: ep.src, dst_port: ep.src_port };
        for target in dns::cname_targets(dns_data, name_end) {
            if target == query || !settings::is_valid_dns_name(&target) {
                continue;
            }
            let Some(hit) = domain_hit(st, &target, None, Some(query)) else { continue };
            let hit = match domain_hit(st, query, None, None).filter(|own| own.info == hit.info) {
                None => hit,
                Some(own) => {
                    let reported_by_request = dns::question_type_class(dns_data, name_end)
                        .is_some_and(|(type_, class_)| checked_qtype(type_, class_));
                    if reported_by_request {
                        break;
                    }
                    own
                }
            };
            emit_ep(st, sec, usec, client, proto, TRAIL::DNS, Field::Text(hit.trail), &hit.info, &hit.reference);
            break;
        }
    }

    if !response || !st.cfg.use_heuristics {
        return response;
    }

    // From here on this is a DNS RESPONSE. The branches below index labels from both ends, so
    // they split the name into a Vec - but only once one of them has something to report or
    // track; a plain answer (nearly every response) never builds it.
    let parts = || -> Vec<&str> { query.split('.').collect() };

    // AD and CD (RFC 4035) say how the answer was validated, not what it is.
    let flags_low = flags_low & !0x30;
    if flags_low == 0x80 {
        // Recursion available, no error -> look for a sinkhole or a parking site among the addresses. A
        // malware server among them is reported when the client connects to it.
        let (db, mut found) = (st.trails.db(), None);
        dns::for_each_addr(dns_data, name_end, |addr| {
            let info =
                || db.get_ip(addr).map(|trail| trail.info).filter(|i| i.contains("sinkhole") || i.contains("parking"));
            found = found.or_else(info);
        });
        // The client asked, the resolver only answered: like the CNAME event above.
        let ep = Endpoints { src: ep.dst, src_port: ep.dst_port, dst: ep.src, dst_port: ep.src_port };
        if let Some(info) = found.map(str::to_string).filter(|_| !st.check_domain_whitelisted(query)) {
            let parts = parts();
            let trail = format!("({}).{}", parts[..parts.len() - 1].join("."), parts[parts.len() - 1..].join("."));
            let text = if info.contains("sinkhole") {
                // e.g. kitro.pl, devomchart.com, jebena.ananikolic.su, vuvet.cn
                format!("sinkholed by {} (malware)", info.split(' ').nth(1).unwrap_or(""))
            } else {
                "parked site (suspicious)".to_string()
            };
            emit_ep(st, sec, usec, ep, proto, TRAIL::DNS, Field::Text(trail), &text, "(heuristic)");
        }
        return response;
    }

    if flags_low != 0x83 {
        return response;
    }

    // --- recursion available, no such name (NXDOMAIN) ---
    let parts = parts();
    let parent = parts[parts.len().saturating_sub(2)..].join(".");
    if crate::state::lock(&st.shared.dns_exhaustion).is_exhausted(&parent)
        || st.check_domain_whitelisted(query)
        || st.trails.db().contains_domain_member(query)
    {
        return response;
    }
    if parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit()) && !parts[parts.len() - 1].is_empty() {
        return response;
    }
    // generic check for DNSBL IP lookups
    let dnsbl_lookup = parts.len() > 4
        && parts[..4].iter().all(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().map(|v| v < 256).unwrap_or(false)
        });

    // The client asked, the server only answered.
    let client = Endpoints { src: ep.dst, src_port: ep.dst_port, dst: ep.src, dst_port: ep.src_port };
    let address = matches!(dns::question_type_class(dns_data, name_end), Some((1 | 28 | 65, 1)));
    if !dnsbl_lookup && address && st.ours(client.src) && could_be_registered(query) {
        failed_name(st, query, client, proto, sec, usec);
    }

    if !dnsbl_lookup {
        if !ep.dst.is_local() {
            let wildcard = if query.matches('.').count() > 1 {
                Some(format!("*.{}", parts[parts.len() - 2..].join(".")))
            } else {
                None
            };
            let alert = {
                let mut nx = crate::state::lock(&st.shared.nxdomain);
                nx.maybe_prune(sec);
                std::iter::once(query.to_string()).chain(wildcard).find_map(|key| nx.observe(&key, query, sec))
            };
            match alert {
                None => {}
                Some(NxAlert::Wildcard { trail, .. }) => {
                    if !st.statics.local_subdomain_lookups.is_match(&trail) {
                        emit_ep(
                            st,
                            sec,
                            usec,
                            client,
                            proto,
                            TRAIL::DNS,
                            Field::Text(trail),
                            "excessive no such domain (suspicious)",
                            "(heuristic)",
                        );
                    }
                }
                Some(NxAlert::Exact { trail }) => {
                    emit_ep(
                        st,
                        sec,
                        usec,
                        client,
                        proto,
                        TRAIL::DNS,
                        Field::Text(trail),
                        "excessive no such domain (suspicious)",
                        "(heuristic)",
                    );
                }
            }
        }

        if parts.len() == 2 && !parts[0].is_empty() && !parts[0].contains('-') {
            let part = parts[0].to_string();
            let trail = format!("({}).{}", parts[0], parts[1]);

            let result = match st.dga_findings.get(&part).cloned() {
                Some(v) => {
                    st.metrics.cache_hits += 1;
                    v
                }
                None => {
                    st.metrics.cache_misses += 1;
                    // Reference: https://github.com/exp0se/dga_detector
                    let mut verdict = None;
                    if label_entropy(&part) > settings::SUSPICIOUS_DOMAIN_ENTROPY_THRESHOLD {
                        verdict = Some("entropy threshold no such domain (suspicious)".to_string());
                    }
                    if verdict.is_none() && consonant_count(&part) > settings::SUSPICIOUS_DOMAIN_CONSONANT_THRESHOLD {
                        verdict = Some("consonant threshold no such domain (suspicious)".to_string());
                    }
                    st.dga_findings.insert(part.clone(), verdict.clone());
                    verdict
                }
            };

            if let Some(info) = result {
                emit_ep(st, sec, usec, client, proto, TRAIL::DNS, Field::Text(trail), &info, "(heuristic)");
            }
        }
    }
    response
}

/// The `elif protocol in IPPROTO_LUT` branch (ICMP and friends).
fn other_proto(st: &mut WorkerState, ip_data: &[u8], header: &packet::IpHeader, protocol: u8, sec: u64, usec: u32) {
    let Some(label) = settings::ipproto_label(protocol) else {
        st.metrics.packets_ignored += 1;
        return;
    };

    if protocol == 1 {
        // ICMP: only echo requests
        if dns_or_icmp_type(ip_data, header.header_len) != Some(0x08) {
            return;
        }
    } else if protocol == 58 {
        // ICMPv6: only echo requests
        if dns_or_icmp_type(ip_data, header.header_len) != Some(0x80) {
            return;
        }
    }

    // ICMP tunneling: count distinct echo payloads that are no ping tool's (heuristics/icmp.rs).
    // A tunnel's far end is past the firewall: echoes to a private address are not judged. Live,
    // a Mac pinging its own router with 1,480-byte random payloads was the only event it raised.
    if (protocol == 1 || protocol == 58)
        && st.cfg.use_heuristics
        && st.heuristic_enabled("icmp_tunneling")
        && !header.dst.is_localhost()
        && !header.dst.is_local()
    {
        if let Some(data) = ip_data.get(header.header_len + 8..) {
            if !crate::heuristics::icmp::is_standard_echo_payload(data) {
                use std::hash::BuildHasher;
                let digest = crate::fasthash::SeededBuildHasher::default()
                    .hash_one(crate::heuristics::icmp::distinct_part(data));
                st.scan.track_icmp(header.src, header.dst, digest, PortDetail { sec, usec, src_port: 0, dst_port: 0 });
            }
        }
    }

    st.metrics.trail_lookups += 1;
    let hit =
        st.trails.db().get_ip(header.dst).map(|v| (header.dst, v.info.to_string(), v.reference.to_string())).or_else(
            || {
                st.trails
                    .db()
                    .get_ip(header.src)
                    .filter(|v| !v.info.contains("malware")) // it knocks, as a SYN or a datagram of its own does
                    .map(|v| (header.src, v.info.to_string(), v.reference.to_string()))
            },
        );

    if let Some((trail_ip, info, reference)) = hit {
        let src = header.src.render();
        let dst = header.dst.render();
        let trail = trail_ip.render().as_str().to_string();
        emit(
            st,
            sec,
            usec,
            src.as_str(),
            Field::dash(),
            Field::Text(dst.as_str().to_string()),
            Field::dash(),
            label,
            TRAIL::IP,
            Field::Text(trail),
            &info,
            &reference,
        );
    }
}

/// A device of ours asked for a name that does not exist.
fn failed_name(st: &mut WorkerState, query: &str, client: Endpoints, proto: &str, sec: u64, usec: u32) {
    // a DNS server passes on what others ask, and they are seen
    if crate::state::lock(&st.shared.devices).resolves(client.src) {
        return;
    }
    if st.heuristic_enabled("random_domains") {
        let n = crate::state::lock(&st.shared.failed_names).observe(client.src, query, sec);
        if let Some(n) = n {
            let trail = Field::Text(format!("{query} (one of {n} names that do not exist)"));
            emit_ep(
                st,
                sec,
                usec,
                client,
                proto,
                TRAIL::DNS,
                trail,
                "potential dga domains (suspicious)",
                "(heuristic)",
            );
        }
    }
    if st.heuristic_enabled("beaconing") {
        let mut h = SeededHasher::default();
        query.hash(&mut h);
        let fired = crate::state::lock(&st.shared.dead_names).observe(client.src, Ip::V6(h.finish() as u128), 53, sec);
        if fired {
            let trail = Field::Text(format!("{query} (NXDOMAIN)"));
            let info = "potential periodic beaconing (suspicious)";
            emit_ep(st, sec, usec, client, proto, TRAIL::DNS, trail, info, "(heuristic)");
        }
    }
}

fn dns_or_icmp_type(ip_data: &[u8], header_len: usize) -> Option<u8> {
    packet::icmp_type(ip_data, header_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Dots` replaces `query.split('.')` plus `join(".")` on the DNS query path. It must agree
    /// with that exactly, for every index the path uses, on every shape of name — this is index
    /// arithmetic, which is precisely where an optimisation quietly changes behaviour.
    #[test]
    fn dots_agrees_with_split_and_join() {
        let names = [
            "evil.com",
            "a.b.com",
            "a.b.c.com",
            "deep.a.b.c.d.example.com",
            "nodot",
            "",
            ".",
            "..",
            "a..b",
            ".leading.com",
            "trailing.com.",
            "1-2-3-4.dyn.example.org",
            "x.y.z",
        ];
        for name in names {
            let parts: Vec<&str> = name.split('.').collect();
            let dots = Dots::of(name);
            assert_eq!(dots.label_count(), parts.len(), "label_count for {name:?}");
            assert_eq!(dots.last_label(name), parts[parts.len() - 1], "last_label for {name:?}");
            assert_eq!(dots.label(name, 0), parts[0], "label(0) for {name:?}");

            // the query path indexes the last three labels and the matching suffixes/prefixes
            for back in 1..=3usize {
                if parts.len() < back + 1 {
                    continue;
                }
                let index = parts.len() - back;
                assert_eq!(dots.label(name, index), parts[index], "label({index}) for {name:?}");
                assert_eq!(dots.suffix_from(name, index), parts[index..].join("."), "suffix_from({index}) {name:?}");
                assert_eq!(dots.prefix_upto(name, index), parts[..index].join("."), "prefix_upto({index}) {name:?}");
            }
        }
    }

    #[test]
    fn bracketing_matches_python_join() {
        assert_eq!(bracket_around("evil.com/bad.php", "/bad.php"), "(evil.com)/bad.php");
        assert_eq!(bracket_around("/bad.php", "/bad.php"), "/bad.php");
        assert_eq!(bracket_around("a/bad.php?x", "/bad.php"), "(a)/bad.php(?x)");
    }
}
