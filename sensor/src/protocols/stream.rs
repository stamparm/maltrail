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
    Record(u64),
    /// The whole-message pass: drop a trail the segments already fired.
    Filter(u64),
}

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
}

#[derive(Default)]
pub struct Streams {
    slots: Vec<Slot>,
    live: usize,
}

pub fn flow_key(src: Ip, src_port: u16, dst: Ip, dst_port: u16) -> u64 {
    let mut h = SeededHasher::default();
    (src, src_port, dst, dst_port).hash(&mut h);
    h.finish() | 1 // 0 marks a free slot
}

/// The first segment of an HTTP request that this segment does not complete. Rejects everything
/// else on the first byte, so bulk TLS pays one comparison.
pub fn http_opens(payload: &[u8]) -> bool {
    const METHODS: [&[u8]; 8] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT "];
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
    if crlf2().find(payload).is_none() {
        return true; // headers still coming
    }
    // complete headers: only a body (POST, PUT, PATCH) can still be missing
    payload[0] == b'P' && http_end(payload).is_none()
}

fn crlf2() -> &'static memchr::memmem::Finder<'static> {
    static F: std::sync::OnceLock<memchr::memmem::Finder<'static>> = std::sync::OnceLock::new();
    F.get_or_init(|| memchr::memmem::Finder::new(b"\r\n\r\n"))
}

/// A DNS-over-TCP message start whose length prefix promises more than this segment holds, or
/// cannot say yet.
pub fn dns_opens(payload: &[u8]) -> bool {
    match payload {
        [a, b, ..] => {
            let len = usize::from(u16::from_be_bytes([*a, *b]));
            len >= 12 && len + 2 > payload.len()
        }
        [_] => true, // half a length prefix
        [] => false,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

/// Where a complete HTTP request in `buf` ends: after its headers, plus its body when it declares
/// a `Content-Length` or chunked framing. `None` while incomplete.
fn http_end(buf: &[u8]) -> Option<usize> {
    let head = crlf2().find(buf)? + 4;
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
    /// No flow is being reassembled: the caller skips hashing the segment's flow at all.
    #[inline]
    pub fn idle(&self) -> bool {
        self.live == 0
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

    /// Starts (or restarts) reassembly of a flow with the segment at `seq`. When every slot is
    /// taken, the flow heard from longest ago gives its slot up.
    pub fn open(&mut self, key: u64, kind: Kind, seq: u32, sec: u64, data: &[u8]) {
        if self.slots.is_empty() {
            self.slots = (0..SLOTS).map(|_| Slot { key: 0, kind, next: 0, sec: 0, buf: Vec::new() }).collect();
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
        assert!(s.idle());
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
        assert!(s.idle(), "a gap");
        s.open(K, Kind::Http, 1, 1, b"GET /");
        assert!(!s.has(K, 1 + TTL + 1));
        assert!(s.idle());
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
        assert!(s.idle());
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
