//! A second look at messages split across TCP segments: an HTTP request whose headers or body did
//! not fit one segment, and a DNS-over-TCP message whose length prefix arrived without (all of)
//! its body.
//!
//! Additive by construction. Every segment still goes through the per-segment path exactly as
//! before (process.rs:tcp), and only a message that completes here is examined again, as a whole.
//! What the whole message yields that the segments already did is dropped in `emit`
//! (`Dedup::Filter`), so a split request gains the detections its later segments hid and loses
//! none (sensor/tests/detection.rs:reassembly_*).
//!
//! In order only: a segment past a gap closes the flow's slot, because the per-segment path
//! already saw it, and the bytes in between are not coming. A retransmission is ignored. Bounded
//! like `hello::Assembler`: `SLOTS` flows at a time, `CAP` bytes each, `TTL` seconds of silence.

use crate::addr::Ip;
use crate::fasthash::SeededHasher;
use std::hash::{Hash, Hasher};

pub const SLOTS: usize = 16;
/// Headers past 8 KB are rare and most servers refuse them; a body is examined up to here.
pub const CAP: usize = 8192;
const TTL: u64 = 10;

/// What `emit` does with an event while a reassembled flow is examined (process.rs:tcp).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dedup {
    Off,
    /// The per-segment pass over a flow with a slot: remember each trail it fires.
    Record,
    /// `Record`, and the segment is holding events for the server's answer (process.rs:hold_answer).
    RecordHeld,
    /// The whole-message pass: drop a trail the segments already fired.
    Filter,
    /// `Filter`, and what it adds joins the events a segment of the request is holding.
    FilterMerge,
}

/// Trails a slot remembers its segments firing; past this a duplicate may slip through, and the
/// event throttle is still in front of the log.
const FIRED_MAX: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    Dns,
}

struct Slot {
    key: u64,
    kind: Kind,
    /// The sequence number the next in-order segment starts at.
    next: u32,
    sec: u64,
    buf: Vec<u8>,
    /// What this flow's segments fired (`Dedup::Record`), so the whole message adds only the rest.
    /// Kept with the slot, it lives and dies with the flow: in one ring shared by every flow, 64
    /// other events pushed a flow's out and its whole message fired them a second time.
    fired: Vec<u64>,
    /// A segment of this request is holding events for the server's answer (process.rs:hold_answer).
    held: bool,
}

#[derive(Default)]
pub struct Streams {
    slots: Vec<Slot>,
    live: usize,
    next_sweep: u64,
}

pub fn flow_key(src: Ip, src_port: u16, dst: Ip, dst_port: u16) -> u64 {
    let mut h = SeededHasher::default();
    (src, src_port, dst, dst_port).hash(&mut h);
    h.finish() | 1 // 0 marks a free slot
}

const METHODS: [&[u8]; 8] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT "];

/// A segment that starts an HTTP request.
pub fn is_http_request(payload: &[u8]) -> bool {
    METHODS.iter().any(|m| payload.starts_with(m))
}

/// The first segment of an HTTP request that this segment does not complete. Rejects everything
/// else on the first byte, so bulk TLS pays one comparison.
pub fn http_opens(payload: &[u8]) -> bool {
    if !matches!(payload.first(), Some(b'G' | b'P' | b'H' | b'D' | b'O' | b'C')) {
        return false;
    }
    let Some(method) = METHODS.iter().find(|m| payload.starts_with(m) || m.starts_with(payload)) else { return false };
    if payload.len() < method.len() {
        return true; // cut inside the method ("P", "GE"): a tiny first segment is how evasion starts
    }
    if payload[0] != b'P' && payload.ends_with(b"\r\n\r\n") {
        return false; // the usual whole GET: no search
    }
    if head_end(payload).is_none() {
        return true; // headers still coming
    }
    // complete headers: only a body (POST, PUT, PATCH) can still be missing
    payload[0] == b'P' && http_end(payload).is_none()
}

fn crlf2() -> &'static memchr::memmem::Finder<'static> {
    static F: std::sync::OnceLock<memchr::memmem::Finder<'static>> = std::sync::OnceLock::new();
    F.get_or_init(|| memchr::memmem::Finder::new(b"\r\n\r\n"))
}

/// Where the headers end, with CRLF or with bare LF line ends.
fn head_end(buf: &[u8]) -> Option<usize> {
    crlf2().find(buf).map(|at| at + 4).or_else(|| find(buf, b"\n\n").map(|at| at + 2))
}

/// Where the next request starts in a segment with several (pipelining).
#[inline]
pub fn next_request(buf: &[u8]) -> Option<usize> {
    let end = if buf.first() == Some(&b'P') { http_end(buf)? } else { crlf2().find(buf)? + 4 };
    is_http_request(&buf[end..]).then_some(end)
}

/// A DNS-over-TCP segment that ends in a message whose length prefix promises more than this
/// segment holds, or cannot say yet - after zero or more whole pipelined messages.
pub fn dns_opens(payload: &[u8]) -> bool {
    let mut rest = payload;
    loop {
        let (a, b) = match rest {
            [] => return false,
            [_] => return true, // half a length prefix
            [a, b, ..] => (*a, *b),
        };
        let len = usize::from(u16::from_be_bytes([a, b]));
        if len < 12 {
            return false;
        }
        let need = len + 2;
        if need > rest.len() {
            return true;
        }
        rest = &rest[need..];
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

/// Where a complete HTTP request in `buf` ends: after its headers, plus its body when it declares
/// a `Content-Length` or chunked framing. `None` while incomplete.
fn http_end(buf: &[u8]) -> Option<usize> {
    let head = head_end(buf)?;
    let mut chunked = false;
    for line in buf[..head].split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let name = &line[..colon];
        let value = std::str::from_utf8(&line[colon + 1..]).unwrap_or("").trim(); // [u8]::trim_ascii is Rust 1.80
        if name.eq_ignore_ascii_case(b"content-length") {
            let Ok(n) = value.parse::<usize>() else { return Some(head) }; // unparseable: no body to wait for
            let end = head.saturating_add(n);
            return (buf.len() >= end).then_some(end);
        }
        chunked |= name.eq_ignore_ascii_case(b"transfer-encoding") && value.eq_ignore_ascii_case("chunked");
    }
    if !chunked {
        return Some(head);
    }
    let body = &buf[head..];
    if body.starts_with(b"0\r\n\r\n") {
        return Some(head + 5);
    }
    find(body, b"\r\n0\r\n\r\n").map(|at| head + at + 7)
}

impl Streams {
    /// No flow is being reassembled: the caller skips hashing the segment's flow at all. Slots
    /// silent past `TTL` are swept here, at most once per `TTL`: a flow that never sent again
    /// (a client gone, an upload refused after `Expect: 100-continue`) kept `live` above zero, and
    /// every TCP segment after it paid the flow hash and a slot scan, ~32% on bulk TLS, for good.
    #[inline]
    pub fn idle(&mut self, sec: u64) -> bool {
        if self.live == 0 {
            return true;
        }
        if sec >= self.next_sweep {
            self.sweep(sec);
        }
        self.live == 0
    }

    #[cold]
    fn sweep(&mut self, sec: u64) {
        for i in 0..self.slots.len() {
            if sec > self.slots[i].sec + TTL {
                self.free(i);
            }
        }
        self.next_sweep = sec + TTL;
    }

    /// The flow ended (FIN or RST): its slot is free for the next one.
    pub fn close(&mut self, key: u64) {
        if let Some(i) = self.slots.iter().position(|s| s.key == key) {
            self.free(i);
        }
    }

    /// Adds what a segment of the flow fired (and whether it held events for the answer) to
    /// what its slot remembers.
    pub fn remember(&mut self, key: u64, fired: &[u64], held: bool) {
        if let Some(s) = self.slots.iter_mut().find(|s| s.key == key) {
            let room = FIRED_MAX.saturating_sub(s.fired.len());
            s.fired.extend(fired.iter().take(room));
            s.held |= held;
        }
    }

    /// Everything the flow's segments fired, into `out`; whether one of them holds events.
    pub fn recall(&self, key: u64, out: &mut Vec<u64>) -> bool {
        out.clear();
        match self.slots.iter().find(|s| s.key == key) {
            Some(s) => {
                out.extend_from_slice(&s.fired);
                s.held
            }
            None => false,
        }
    }

    fn slot(&mut self, key: u64, sec: u64) -> Option<usize> {
        let i = self.slots.iter().position(|s| s.key == key)?;
        if sec > self.slots[i].sec + TTL {
            self.free(i);
            return None;
        }
        Some(i)
    }

    fn free(&mut self, i: usize) {
        if self.slots[i].key != 0 {
            self.slots[i].key = 0;
            self.live -= 1;
        }
    }

    pub fn has(&mut self, key: u64, sec: u64) -> bool {
        self.slot(key, sec).is_some()
    }

    /// Is this the next segment of a request, and too short to tell if it starts one? Sent a byte at a time,
    /// the H of "HTTP/1.1" looked like the start of a HEAD, and what was there was thrown away.
    pub fn goes_on(&self, key: u64, seq: u32, data: &[u8]) -> bool {
        data.len() < 8 && self.slots.iter().any(|s| s.key == key && s.next == seq)
    }

    /// Starts (or restarts) reassembly of a flow with the segment at `seq`. When every slot is
    /// taken, the flow heard from longest ago gives its slot up.
    pub fn open(&mut self, key: u64, kind: Kind, seq: u32, sec: u64, data: &[u8]) {
        if self.slots.is_empty() {
            self.slots = (0..SLOTS)
                .map(|_| Slot { key: 0, kind, next: 0, sec: 0, buf: Vec::new(), fired: Vec::new(), held: false })
                .collect();
        }
        let i = self
            .slots
            .iter()
            .position(|s| s.key == key)
            .or_else(|| self.slots.iter().position(|s| s.key == 0))
            .unwrap_or_else(|| (0..SLOTS).min_by_key(|&i| self.slots[i].sec).unwrap_or(0));
        if self.slots[i].key == 0 {
            self.live += 1;
        }
        let s = &mut self.slots[i];
        s.key = key;
        s.kind = kind;
        s.sec = sec;
        s.next = seq.wrapping_add(data.len() as u32);
        s.buf.clear();
        s.buf.extend_from_slice(&data[..data.len().min(CAP)]);
        s.fired.clear();
        s.held = false;
    }

    /// Adds a flow's next segment. A retransmission adds what it carries past `next`, a gap
    /// closes the slot.
    pub fn append(&mut self, key: u64, seq: u32, sec: u64, data: &[u8]) {
        let Some(i) = self.slot(key, sec) else { return };
        let s = &mut self.slots[i];
        let behind = s.next.wrapping_sub(seq) as i32;
        if behind < 0 {
            self.free(i);
            return;
        }
        let Some(new) = data.get(behind as usize..) else { return };
        s.sec = sec;
        s.next = s.next.wrapping_add(new.len() as u32);
        let room = CAP - s.buf.len();
        s.buf.extend_from_slice(&new[..new.len().min(room)]);
    }

    /// The next complete message of a flow (cut at `CAP` when longer). An HTTP request
    /// ends the slot (the next request on the connection opens a new one); DNS keeps whatever
    /// follows the message, which is the next message's start.
    pub fn take(&mut self, key: u64, sec: u64) -> Option<(Kind, Vec<u8>)> {
        let i = self.slot(key, sec)?;
        let s = &mut self.slots[i];
        let full = s.buf.len() >= CAP;
        match s.kind {
            Kind::Http => {
                let end = http_end(&s.buf).map(|end| end.min(s.buf.len())).or(full.then_some(CAP))?;
                let message = s.buf[..end].to_vec();
                self.free(i);
                Some((Kind::Http, message))
            }
            Kind::Dns => {
                let len = usize::from(u16::from_be_bytes([*s.buf.first()?, *s.buf.get(1)?]));
                if len < 12 {
                    // Shorter than a DNS header: not a message, so not a stream worth following.
                    // Taken one by one, 730 of them in a segment of zeros drained the buffer 730
                    // times (12 us a packet pair, 220 us at CAP).
                    self.free(i);
                    return None;
                }
                if s.buf.len() < 2 + len {
                    if full {
                        self.free(i); // longer than CAP: the next boundary cannot be found
                    }
                    return None;
                }
                let message = s.buf[2..2 + len].to_vec();
                s.buf.drain(..2 + len);
                if s.buf.is_empty() {
                    self.free(i);
                }
                Some((Kind::Dns, message))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: u64 = 7;

    #[test]
    fn a_split_request_completes_once_its_headers_and_body_are_in() {
        let mut s = Streams::default();
        let a = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n";
        assert!(http_opens(a));
        s.open(K, Kind::Http, 100, 1, a);
        assert!(s.take(K, 1).is_none());
        s.append(K, 100 + a.len() as u32, 1, b"\r\nab");
        assert!(s.take(K, 1).is_none(), "the body is not all there");
        s.append(K, 100 + a.len() as u32 + 2, 1, b"abcde"); // a retransmission of "ab", then "cde"
        let (kind, m) = s.take(K, 1).unwrap();
        assert_eq!((kind, &m[m.len() - 5..]), (Kind::Http, &b"abcde"[..]));
        assert!(s.idle(1));
    }

    #[test]
    fn whole_requests_and_non_http_do_not_open() {
        assert!(!http_opens(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"));
        assert!(!http_opens(b"\x16\x03\x01\x02\x00"));
        assert!(!http_opens(b"GETAWAY"));
        assert!(http_opens(b"P") && http_opens(b"GE"), "cut inside the method");
        assert!(http_opens(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc"), "body still coming");
        assert!(!http_opens(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"));
    }

    #[test]
    fn a_gap_closes_the_slot_and_ttl_expires_it() {
        let mut s = Streams::default();
        s.open(K, Kind::Http, 1, 1, b"GET /");
        s.append(K, 50, 1, b"x HTTP/1.1\r\n\r\n");
        assert!(s.idle(1), "a gap");
        s.open(K, Kind::Http, 1, 1, b"GET /");
        assert!(!s.has(K, 1 + TTL + 1));
        assert!(s.idle(1));
        // a flow that never sends again is swept by time alone, so other traffic stops paying for it
        s.open(K, Kind::Http, 1, 1, b"GET /");
        assert!(!s.idle(2));
        assert!(s.idle(2 + 2 * TTL));
        // and FIN/RST frees it at once
        s.open(K, Kind::Http, 1, 100, b"GET /");
        s.close(K);
        assert!(s.idle(100));
    }

    #[test]
    fn a_slot_remembers_what_its_flow_fired_until_it_is_reopened() {
        let mut s = Streams::default();
        let mut out = vec![9];
        s.open(K, Kind::Http, 1, 1, b"GET /");
        s.remember(K, &[1, 2], false);
        s.remember(K, &[3], true);
        s.remember(8, &[4], true); // no slot: nothing
        assert!(s.recall(K, &mut out));
        assert_eq!(out, vec![1, 2, 3]);
        s.open(K, Kind::Http, 1, 1, b"GET /");
        assert!(!s.recall(K, &mut out) && out.is_empty(), "a new request starts clean");
    }

    #[test]
    fn a_dns_length_below_a_header_ends_the_stream() {
        let mut s = Streams::default();
        s.open(K, Kind::Dns, 0, 1, &[0]);
        s.append(K, 1, 1, &[0u8; 1459]);
        assert!(s.take(K, 1).is_none());
        assert!(s.idle(1));
    }

    #[test]
    fn dns_messages_split_and_pipelined() {
        let mut s = Streams::default();
        let q = [0u8; 12];
        assert!(dns_opens(&[0, 12]));
        assert!(!dns_opens(&[0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), "whole");
        s.open(K, Kind::Dns, 9, 1, &[0, 12]);
        s.append(K, 11, 1, &[&q[..], &[0, 12], &q[..5]].concat());
        assert_eq!(s.take(K, 1).unwrap().1, q.to_vec());
        assert!(s.take(K, 1).is_none(), "the second is not whole yet");
        s.append(K, 11 + 19, 1, &q[5..]);
        assert_eq!(s.take(K, 1).unwrap().1, q.to_vec());
        assert!(s.idle(1));
    }

    #[test]
    fn the_quietest_flow_gives_up_its_slot_when_all_are_taken() {
        let mut s = Streams::default();
        for k in 1..=SLOTS as u64 {
            s.open(k, Kind::Http, 0, if k == 1 { 19 } else { 20 }, b"GET /");
        }
        s.open(99, Kind::Http, 0, 30, b"GET /");
        assert!(!s.has(1, 30) && s.has(2, 30) && s.has(99, 30));
    }

    #[test]
    fn a_message_past_cap_is_handed_over_cut() {
        let mut s = Streams::default();
        s.open(K, Kind::Http, 0, 1, b"GET /");
        s.append(K, 5, 1, &vec![b'a'; CAP]);
        assert_eq!(s.take(K, 1).unwrap().1.len(), CAP);
    }
}
