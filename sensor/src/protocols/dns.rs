//! DNS extraction for the packet path.
//!
//! Compatibility notes (all deliberate; the emitted names are part of the log format):
//!  * Question names follow compression pointers (RFC 1035 4.1.4), like answer names do. A
//!    legitimate client never compresses its question, but a resolver may accept one, and a
//!    pointer used to be read as a 192-byte label: the query was dropped before any trail check.
//!  * A truncated question leaves the trailing dot on the name, which then fails
//!    `VALID_DNS_NAME_REGEX` and drops the packet.
//!  * Non-UTF-8 label bytes become U+FFFD (a lossy decode), which also fails the name regex.

/// The parsed question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Lower-cased query name without the trailing dot.
    pub name: String,
    /// Offset of the terminating zero-length label.
    pub name_end: usize,
    /// True when the walk ended because the buffer ran out rather than at a zero label.
    pub truncated: bool,
}

/// `qdcount` from the header, or `None` when the datagram is shorter than 7 bytes
/// (`if len(dns_data) > 6`).
pub fn qdcount(dns_data: &[u8]) -> Option<u16> {
    if dns_data.len() <= 6 {
        return None;
    }
    Some(u16::from_be_bytes([dns_data[4], dns_data[5]]))
}

/// Byte 2 of the header (flags high byte).
pub fn flags_high(dns_data: &[u8]) -> Option<u8> {
    dns_data.get(2).copied()
}

/// Byte 3 of the header (flags low byte: RA + rcode).
pub fn flags_low(dns_data: &[u8]) -> Option<u8> {
    dns_data.get(3).copied()
}

/// Decode the question name starting at offset 12.
pub fn question(dns_data: &[u8]) -> Option<Question> {
    let mut name = String::with_capacity(64);
    let (name_end, truncated) = decode_name(dns_data, &mut name);
    Some(Question { name, name_end, truncated })
}

/// `question()` into a caller-owned buffer, returning only `name_end`: the packet path keeps one
/// buffer per worker instead of allocating a name per datagram.
#[inline]
pub fn question_into(dns_data: &[u8], name: &mut String) -> Option<usize> {
    Some(decode_name(dns_data, name).0)
}

/// The question-name walk: `name` is cleared and filled; returns `(name_end, truncated)`.
fn decode_name(dns_data: &[u8], name: &mut String) -> (usize, bool) {
    let mut offset = 12usize;
    let mut truncated = true;
    let mut non_ascii = false;
    // Where the question's own name field ends once a pointer was followed: `name_end` keeps
    // meaning "the last byte of the name field" (QTYPE starts right after it), whichever bytes
    // the name itself was read from.
    let mut field_end = None;
    let mut jumps = 0u8;
    // Built as bytes: every part is valid UTF-8 on its own (see the end).
    let mut buf = std::mem::take(name).into_bytes();
    buf.clear();

    while dns_data.len() > offset {
        let length = dns_data[offset] as usize;
        if length & 0xc0 == 0xc0 {
            // Bounded, so a pointer loop cannot hang a worker; a broken chain stays truncated.
            jumps += 1;
            let Some(&low) = dns_data.get(offset + 1) else { break };
            if jumps > 16 {
                break;
            }
            field_end.get_or_insert(offset + 1);
            offset = ((length & 0x3f) << 8) | low as usize;
            continue;
        }
        if length == 0 {
            // query = query[:-1] - drop the trailing dot
            buf.pop();
            truncated = false;
            break;
        }
        // A label running past the buffer yields the bytes that are there, not an error.
        let start = offset + 1;
        let end = (offset + length + 1).min(dns_data.len());
        if start <= end {
            let label = &dns_data[start..end];
            // Fast path: the label is copied lower-cased.
            //
            // A DNS name that is not pure ASCII cannot pass `VALID_DNS_NAME_REGEX`, so it is
            // dropped before anything observable happens; the slow path is kept anyway so the
            // decoded text is exact for every input.
            if label.is_ascii() {
                // A byte loop: `extend_from_slice` is a libc memcpy call per label.
                buf.extend(label.iter().map(u8::to_ascii_lowercase));
            } else {
                non_ascii = true;
                buf.extend_from_slice(String::from_utf8_lossy(label).as_bytes());
            }
        }
        buf.push(b'.');
        offset += length + 1;
        // Past a pointer, no real name is longer. Bounded by the jump count alone, a loop of
        // 63-byte labels was decoded 16 times over: a 1400-byte query became a 24 KB name, 16x
        // the CPU of an uncompressed one. An uncompressed name is still decoded whole, as always.
        if field_end.is_some() && buf.len() > 255 {
            break;
        }
    }

    // SAFETY: `buf` is a concatenation of whole UTF-8 strings: ASCII labels, '.', and the
    // output of `from_utf8_lossy`. Validating it again cost ~100 instructions per query, more
    // than the walk itself.
    *name = unsafe { String::from_utf8_unchecked(buf) };
    // The whole decoded name is lower-cased Unicode-aware; only the non-ASCII case needs it,
    // and only that case pays for it.
    if non_ascii {
        *name = name.to_lowercase();
    }
    (field_end.unwrap_or(offset), truncated)
}

/// QTYPE and QCLASS, the two big-endian u16s after the question name.
pub fn question_type_class(dns_data: &[u8], name_end: usize) -> Option<(u16, u16)> {
    let start = name_end.checked_add(1)?;
    // `checked_add` on BOTH ends: `name_end` is caller-supplied, and `start + 4` overflows for a
    // hostile value. Debug builds panicked on it (release wrapped to an empty range and returned
    // None) — a parser whose contract is "never panics on arbitrary input" must not rely on the
    // build profile for that.
    let slice = dns_data.get(start..start.checked_add(4)?)?;
    Some((u16::from_be_bytes([slice[0], slice[1]]), u16::from_be_bytes([slice[2], slice[3]])))
}

/// Walk the answer section looking for the first Type A record and return its 4 RDATA
/// bytes as an IPv4 address, tolerating truncated / malformed sections.
pub fn first_a_record(dns_data: &[u8], name_end: usize) -> Option<u32> {
    let mut cursor = name_end.checked_add(5)?;
    let mut ptr = cursor;

    while cursor < dns_data.len() {
        ptr = cursor;
        // skip this record's NAME
        while ptr < dns_data.len() {
            let lbl_len = dns_data[ptr];
            if lbl_len & 0xc0 != 0 {
                ptr += 2; // compression pointer
                break;
            }
            if lbl_len == 0 {
                ptr += 1;
                break;
            }
            ptr += lbl_len as usize + 1;
        }

        // need Type(2)+Class(2)+TTL(4)+RdLen(2)
        if ptr + 10 > dns_data.len() {
            break;
        }
        if dns_data[ptr] == 0x00 && dns_data[ptr + 1] == 0x01 {
            break; // Type A
        }
        let rd_len = u16::from_be_bytes([dns_data[ptr + 8], dns_data[ptr + 9]]) as usize;
        cursor = ptr + 10 + rd_len;
    }

    // A RDATA = name-end(ptr) + type(2) + class(2) + ttl(4) + rdlen(2)
    let rdata = dns_data.get(ptr.checked_add(10)?..ptr.checked_add(14)?)?;
    Some(u32::from_be_bytes([rdata[0], rdata[1], rdata[2], rdata[3]]))
}

/// Most CNAME targets read from one response. A real chain is one or two hops; this bounds what a
/// crafted response can make the sensor check.
pub const MAX_CNAMES: usize = 8;

/// A domain name at `offset`, compression pointers followed, lower-cased; None if it is malformed,
/// loops, or is not plain ASCII (which no trail name is).
fn read_name(dns_data: &[u8], mut offset: usize) -> Option<String> {
    let mut name = String::new();
    let mut jumps = 0;
    loop {
        let len = *dns_data.get(offset)? as usize;
        if len & 0xc0 == 0xc0 {
            // A pointer, always backwards in a well-formed message; the jump cap stops a loop.
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            offset = ((len & 0x3f) << 8) | *dns_data.get(offset + 1)? as usize;
            continue;
        }
        if len & 0xc0 != 0 {
            return None; // the reserved 0x40/0x80 label types
        }
        if len == 0 {
            break;
        }
        let label = dns_data.get(offset + 1..offset + 1 + len)?;
        if !label.is_ascii() || name.len() + len + 1 > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
        offset += 1 + len;
    }
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Calls `f(type, rdata_offset, rdlength)` for each record of the answer section until it
/// returns false.
///
/// The question is skipped from `name_end` exactly as `first_a_record` does (one question, the
/// only shape a resolver answers); answers are walked by their RDLENGTH and ANCOUNT bounds the
/// walk, so a truncated or hostile message ends it rather than being misread.
fn each_answer(dns_data: &[u8], name_end: usize, mut f: impl FnMut(u16, usize, usize) -> bool) {
    let Some(ancount) = dns_data.get(6..8).map(|b| u16::from_be_bytes([b[0], b[1]])) else { return };
    let Some(mut cursor) = name_end.checked_add(5) else { return };
    for _ in 0..ancount {
        // the owner NAME: labels up to a zero byte, or a compression pointer
        loop {
            let Some(&len) = dns_data.get(cursor) else { return };
            if len & 0xc0 == 0xc0 {
                cursor += 2;
                break;
            }
            cursor += 1 + len as usize;
            if len == 0 {
                break;
            }
        }
        // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
        let Some(fixed) = dns_data.get(cursor..cursor + 10) else { return };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let rdata = cursor + 10;
        if rdata + rdlen > dns_data.len() || !f(rtype, rdata, rdlen) {
            return;
        }
        cursor = rdata + rdlen;
    }
}

/// The CNAME targets in a response's answer section, at most `MAX_CNAMES`.
pub fn cname_targets(dns_data: &[u8], name_end: usize) -> Vec<String> {
    let mut out = Vec::new();
    each_answer(dns_data, name_end, |rtype, rdata, _| {
        if rtype == 5 {
            if let Some(target) = read_name(dns_data, rdata) {
                if !out.contains(&target) {
                    out.push(target);
                }
            }
        }
        out.len() < MAX_CNAMES
    });
    out
}

/// Most A/AAAA addresses read from one response.
pub const MAX_ADDRS: usize = 16;

/// Calls `f` for each A and AAAA address in a response's answer section, at most `MAX_ADDRS`.
pub fn for_each_addr(dns_data: &[u8], name_end: usize, mut f: impl FnMut(crate::addr::Ip)) {
    let mut seen = 0;
    each_answer(dns_data, name_end, |rtype, rdata, rdlen| {
        let bytes = &dns_data[rdata..rdata + rdlen];
        match (rtype, rdlen) {
            (1, 4) => f(crate::addr::Ip::V4(u32::from_be_bytes(bytes.try_into().unwrap()))),
            (28, 16) => f(crate::addr::Ip::V6(u128::from_be_bytes(bytes.try_into().unwrap()))),
            _ => return true,
        }
        seen += 1;
        seen < MAX_ADDRS
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Named, deterministic offset-overflow contract.
    ///
    /// The fuzz suite catches this class, but only by chance of input; these pin the exact boundary
    /// values forever. Both functions take a caller-supplied `name_end` and must return `None`
    /// rather than overflow — a debug build panicked on `start + 4` here, and release wrapped it
    /// into an empty range, which is a correctness property that must not depend on the profile.
    #[test]
    fn hostile_name_end_offsets_never_overflow() {
        let data = [0u8; 64];
        for offset in [usize::MAX, usize::MAX - 1, usize::MAX - 4, usize::MAX - 5, usize::MAX - 6] {
            assert_eq!(question_type_class(&data, offset), None, "question_type_class({offset})");
            assert_eq!(first_a_record(&data, offset), None, "first_a_record({offset})");
        }
        // A sane offset past the end is also None, not a panic.
        assert_eq!(question_type_class(&data, 1_000), None);
        assert_eq!(first_a_record(&data, 1_000), None);
        // ... and a valid offset still works, so the guards did not break the happy path.
        let query =
            super::super::dns::question(&crate::testkit::dns_query("evil.com", 1, 1, 0x0100)).expect("question");
        assert_eq!(query.name, "evil.com");
    }

    fn query_message(name: &str, qtype: u16, qclass: u16, flags: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0x1234u16.to_be_bytes());
        v.extend_from_slice(&flags.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0);
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&qclass.to_be_bytes());
        v
    }

    #[test]
    fn decodes_a_query() {
        let m = query_message("evil.com", 1, 1, 0x0100);
        assert_eq!(qdcount(&m), Some(1));
        let q = question(&m).unwrap();
        assert_eq!(q.name, "evil.com");
        assert!(!q.truncated);
        assert_eq!(question_type_class(&m, q.name_end), Some((1, 1)));
        assert_eq!(flags_high(&m), Some(0x01));
        // standard query test: flags_high & 0xfa == 0
        assert_eq!(flags_high(&m).unwrap() & 0xfa, 0x00);
    }

    #[test]
    fn lowercases_the_name() {
        let m = query_message("EVIL.CoM", 1, 1, 0x0100);
        assert_eq!(question(&m).unwrap().name, "evil.com");
    }

    #[test]
    fn question_name_follows_a_compression_pointer() {
        // header, then a QNAME that is only a pointer to a name stored after QTYPE/QCLASS
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1]);
        m.extend_from_slice(b"\x04evil\x03com\x00");
        let q = question(&m).unwrap();
        assert_eq!((q.name.as_str(), q.truncated), ("evil.com", false));
        assert_eq!(question_type_class(&m, q.name_end), Some((1, 1)), "QTYPE right after the pointer");
        // a pointer loop ends, truncated, instead of spinning
        let mut l = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        l.extend_from_slice(&[0xc0, 12]);
        assert!(question(&l).unwrap().truncated);
        // a loop of long labels stops one label past the pointer, not after 16 laps of the packet
        let mut big = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        while big.len() < 1400 {
            big.push(63);
            big.extend_from_slice(&[b'a'; 63]);
        }
        big.extend_from_slice(&[0xc0, 12]);
        let q = question(&big).unwrap();
        assert!(q.truncated && q.name.len() < big.len() + 64, "{} bytes", q.name.len());
    }

    #[test]
    fn truncated_question_keeps_trailing_dot() {
        // header claims a question, body cut short -> the trailing '.' stays, so the
        // name fails VALID_DNS_NAME_REGEX and the packet is dropped
        let mut m = query_message("evil.com", 1, 1, 0x0100);
        m.truncate(12 + 5); // "\x04evil"
        let q = question(&m).unwrap();
        assert!(q.truncated);
        assert_eq!(q.name, "evil.");
        assert!(question_type_class(&m, q.name_end).is_none());
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0, 1, 2],
            query_message("evil.com", 1, 1, 0x0100)[..12].to_vec(),
            {
                let mut v = query_message("evil.com", 1, 1, 0x0100)[..12].to_vec();
                v.push(0x3f); // label length 63 overruns the buffer
                v.extend_from_slice(b"AAAAA");
                v
            },
            {
                let mut v = query_message("evil.com", 1, 1, 0x0100)[..12].to_vec();
                v.push(0xc0); // taken as a 192-byte label
                v.push(0x0c);
                v
            },
        ];
        for m in cases {
            let _ = qdcount(&m);
            if let Some(q) = question(&m) {
                let _ = question_type_class(&m, q.name_end);
                let _ = first_a_record(&m, q.name_end);
            }
        }
    }

    #[test]
    fn invalid_utf8_labels_become_replacement_chars() {
        let mut m = query_message("x", 1, 1, 0x0100)[..12].to_vec();
        m.push(2);
        m.extend_from_slice(&[0xff, 0xfe]);
        m.push(0);
        m.extend_from_slice(&[0, 1, 0, 1]);
        let q = question(&m).unwrap();
        assert!(q.name.contains('\u{fffd}'), "{:?}", q.name);
    }

    #[test]
    fn finds_an_a_record_with_an_uncompressed_answer_name() {
        let mut m = query_message("evil.com", 1, 1, 0x8080);
        let name_end = question(&m).unwrap().name_end;
        // answer: uncompressed name, type A, class IN, ttl, rdlen 4, 1.2.3.4
        m.extend_from_slice(b"\x04evil\x03com\x00");
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(first_a_record(&m, name_end), Some(0x0102_0304));
    }

    #[test]
    fn finds_an_a_record_after_a_cname_with_a_compression_pointer() {
        let mut m = query_message("evil.com", 1, 1, 0x8080);
        let name_end = question(&m).unwrap().name_end;
        // CNAME record (skipped), then an A record
        m.extend_from_slice(&[0xc0, 0x0c]);
        m.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c]);
        m.extend_from_slice(&[0xc0, 0x0c]);
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9]);
        assert_eq!(first_a_record(&m, name_end), Some(0x0909_0909));
    }

    #[test]
    fn empty_answer_section_returns_none() {
        // a response with an empty answer section must not crash
        let m = query_message("evil.com", 1, 1, 0x8080);
        let name_end = question(&m).unwrap().name_end;
        assert_eq!(first_a_record(&m, name_end), None);
    }
}
