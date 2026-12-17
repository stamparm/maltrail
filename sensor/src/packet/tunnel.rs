//! Finding the inner packet inside an encapsulated one.
//!
//! A SPAN feed at a datacentre or corporate border is usually an overlay. The addresses in the
//! outer header are tunnel endpoints - the operator's own infrastructure - and every host that
//! actually matters is inside. Matching only the outer header means no inner IP, no port, no DNS
//! name, no HTTP host and no TLS SNI for any of them, which is not a coverage gap so much as
//! being deployed in the wrong place.
//!
//! What this does NOT do is replace the outer packet with the inner one. The outer header is
//! processed exactly as before and the inner is then processed as well, so nothing that used to
//! match stops matching - a tunnel endpoint that is itself a listed address still fires. The cost
//! is that a tunnelled packet is seen as two connections, which is what it is.
//!
//! Depth is capped. Tunnels nest in real deployments (GRE inside IPsec inside a VXLAN fabric is
//! ordinary), but a packet that claims to nest forever is a way to make the parser work
//! arbitrarily hard for one frame, so the walk stops and the rest is left unparsed.

use crate::packet::dlt;
use crate::packet::IpHeader;

/// IANA's VXLAN port.
const VXLAN_PORT: u16 = 4789;
/// Linux chose 8472 before IANA assigned 4789 and it is still the default in a lot of deployed
/// kit, so a sensor that only knows the standard port is blind on half the fabrics in the field.
const VXLAN_LINUX_PORT: u16 = 8472;
/// GENEVE (RFC 8926).
const GENEVE_PORT: u16 = 6081;
/// GTPv1-U (3GPP TS 29.281): the user plane of a mobile core (S1-U, S5/S8, N3, Gn/Gp).
const GTPU_PORT: u16 = 2152;
/// G-PDU, the only GTP-U message that carries a user packet (echo, error indication and end
/// marker do not).
const GTPU_GPDU: u8 = 0xff;

const IPPROTO_IPIP: u8 = 4;
const IPPROTO_IPV6: u8 = 41;
const IPPROTO_GRE: u8 = 47;
const IPPROTO_UDP: u8 = 17;

const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
/// Transparent Ethernet Bridging - the payload is a whole Ethernet frame.
const ETH_P_TEB: u16 = 0x6558;
/// ERSPAN types I and II (told apart by GRE's sequence-number flag) and type III, as carried over
/// GRE by switch SPAN sessions.
const ETH_P_ERSPAN2: u16 = 0x88be;
const ETH_P_ERSPAN3: u16 = 0x22eb;
const ETH_P_MPLS_UC: u16 = 0x8847;
const ETH_P_MPLS_MC: u16 = 0x8848;

/// How many encapsulations to unwrap for one packet.
pub const MAX_TUNNEL_DEPTH: usize = 3;

/// Could a packet with this protocol be carrying another one? Cheap enough to run per packet.
#[inline]
pub fn may_encapsulate(protocol: u8) -> bool {
    matches!(protocol, IPPROTO_IPIP | IPPROTO_IPV6 | IPPROTO_GRE | IPPROTO_UDP)
}

/// Offset of the IP header *inside* the packet at `ip_offset`, or `None` if it is not a tunnel.
///
/// `header` is the already-parsed outer header, so this never re-parses what the caller has.
pub fn inner_ip_offset(packet: &[u8], ip_offset: usize, header: &IpHeader) -> Option<usize> {
    let payload = ip_offset.checked_add(header.header_len)?;

    match header.protocol {
        // IP-in-IP and 6-in-4: the inner header starts immediately.
        IPPROTO_IPIP | IPPROTO_IPV6 => at_ip_header(packet, payload),
        IPPROTO_GRE => gre_inner(packet, payload),
        IPPROTO_UDP => {
            // sport, dport, length, checksum
            let dport = u16::from_be_bytes([*packet.get(payload + 2)?, *packet.get(payload + 3)?]);
            let body = payload.checked_add(8)?;
            match dport {
                VXLAN_PORT | VXLAN_LINUX_PORT => {
                    // 8-byte header, then a complete Ethernet frame
                    at_ethernet(packet, body.checked_add(8)?)
                }
                GENEVE_PORT => geneve_inner(packet, body),
                GTPU_PORT => gtpu_inner(packet, body),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Confirm there really is an IP header at `off` before claiming a tunnel.
///
/// Without this an ordinary UDP packet to 4789 that is NOT VXLAN - a scan of the port, say -
/// would have 16 arbitrary bytes read as addresses and reported as a detection on whatever they
/// happened to spell.
fn at_ip_header(packet: &[u8], off: usize) -> Option<usize> {
    match packet.get(off)? >> 4 {
        4 | 6 => Some(off),
        _ => None,
    }
}

/// An inner Ethernet frame at `off`; `dlt::ip_offset` walks its VLAN tags and PPPoE for us.
fn at_ethernet(packet: &[u8], off: usize) -> Option<usize> {
    let ip = dlt::ip_offset(dlt::DLT_EN10MB, packet, off.checked_add(14)?)?;
    at_ip_header(packet, ip)
}

/// GRE (RFC 2784 + 2890). The optional checksum/key/sequence words make the header variable, and
/// mismeasuring it lands the parse in the middle of the payload.
fn gre_inner(packet: &[u8], off: usize) -> Option<usize> {
    let flags = u16::from_be_bytes([*packet.get(off)?, *packet.get(off + 1)?]);
    let proto = u16::from_be_bytes([*packet.get(off + 2)?, *packet.get(off + 3)?]);

    // Version 1 is PPTP, whose payload is PPP rather than an IP packet; leave it alone.
    if flags & 0x0007 != 0 {
        return None;
    }

    let mut len = 4usize;
    if flags & 0x8000 != 0 {
        len += 4; // checksum + reserved1
    }
    if flags & 0x2000 != 0 {
        len += 4; // key
    }
    if flags & 0x1000 != 0 {
        len += 4; // sequence
    }
    let body = off.checked_add(len)?;

    match proto {
        ETH_P_IPV4 | ETH_P_IPV6 => at_ip_header(packet, body),
        ETH_P_TEB => at_ethernet(packet, body),
        // ERSPAN type I has no header of its own and no GRE sequence number; type II always has
        // one, then an 8-byte header. Wireshark's packet-erspan.c tells them apart the same way.
        ETH_P_ERSPAN2 if flags & 0x1000 == 0 => at_ethernet(packet, body),
        ETH_P_ERSPAN2 => at_ethernet(packet, body.checked_add(8)?),
        // Type III: 12 bytes, then an 8-byte platform-specific sub-header when the O flag - bit 0
        // of the header's last byte (Linux include/net/erspan.h, Wireshark packet-erspan.c) - is set.
        ETH_P_ERSPAN3 => {
            let sub_header = packet.get(body.checked_add(11)?)? & 0x01 != 0;
            at_ethernet(packet, body.checked_add(if sub_header { 20 } else { 12 })?)
        }
        ETH_P_MPLS_UC | ETH_P_MPLS_MC => dlt::mpls_ip_offset(packet, body),
        _ => None,
    }
}

/// GENEVE: an 8-byte base header, then `opt_len` 4-byte words of options, then the payload named
/// by the protocol type. The option length is attacker-influenced, so it is added with a checked
/// add and the result still has to look like a header.
fn geneve_inner(packet: &[u8], off: usize) -> Option<usize> {
    let ver_optlen = *packet.get(off)?;
    if ver_optlen >> 6 != 0 {
        return None; // version != 0
    }
    let opt_bytes = usize::from(ver_optlen & 0x3f) * 4;
    let proto = u16::from_be_bytes([*packet.get(off + 2)?, *packet.get(off + 3)?]);
    let body = off.checked_add(8)?.checked_add(opt_bytes)?;

    match proto {
        ETH_P_IPV4 | ETH_P_IPV6 => at_ip_header(packet, body),
        ETH_P_TEB => at_ethernet(packet, body),
        _ => None,
    }
}

/// GTPv1-U, as Wireshark's packet-gtp.c reads it. An 8-byte header (flags, message type, length,
/// TEID), then a 4-byte block (sequence, N-PDU, next extension type) when any of E/S/PN is set,
/// then the extension headers when E is: each is `length` 4-byte words with the next type in its
/// last byte. 5G's N3 puts a PDU Session Container (0x85) on nearly every packet, so the chain is
/// the common case, not an edge one. Every header advances at least 4 bytes and is bounds-checked,
/// so a hostile chain ends at the end of the packet.
///
/// On a mobile core tap the outer addresses are base stations and gateways; the subscribers, and
/// any C2 tunnelled through a PDP context (LightBasin, GTPDoor's GTP-U variant), are inside.
fn gtpu_inner(packet: &[u8], off: usize) -> Option<usize> {
    let flags = *packet.get(off)?;
    // version 1 with PT 1 (GTP, not GTP'), and a G-PDU
    if flags & 0xf0 != 0x30 || *packet.get(off + 1)? != GTPU_GPDU {
        return None;
    }
    let mut body = off.checked_add(8)?;
    if flags & 0x07 != 0 {
        // the next-type byte is present whenever the block is, but only means something with E
        let mut next = if flags & 0x04 != 0 { *packet.get(body.checked_add(3)?)? } else { 0 };
        body = body.checked_add(4)?;
        while next != 0 {
            let len = usize::from(*packet.get(body)?) * 4;
            if len == 0 {
                return None; // Wireshark gives up here too: a zero length cannot advance
            }
            next = *packet.get(body.checked_add(len - 1)?)?;
            body = body.checked_add(len)?;
        }
    }
    // A T-PDU is IP, or for a 5G Ethernet PDU session an Ethernet frame with nothing in the
    // header saying which. Only IP is claimed: guessing would read arbitrary bytes as addresses.
    at_ip_header(packet, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ip;
    use crate::testkit::{erspan, eth, geneve, gre, gtpu, ipv4, ipv6, mpls, tcp, udp, vxlan};

    /// Parse the outer header the way `process_packet` does, then ask where the inner one starts.
    fn inner(packet: &[u8]) -> Option<usize> {
        let header = parse_ip(packet).ok()?;
        inner_ip_offset(packet, 0, &header)
    }

    /// The inner header must be found at an offset that really parses as one.
    fn inner_src(packet: &[u8]) -> Option<String> {
        let off = inner(packet)?;
        let h = parse_ip(packet.get(off..)?).ok()?;
        Some(h.src.render().as_str().to_string())
    }

    fn payload() -> Vec<u8> {
        ipv4(6, "10.1.1.5", "10.2.2.2", &tcp(1234, 80, 0x02, b""))
    }

    #[test]
    fn vxlan_on_both_ports_is_unwrapped() {
        let frame = eth(&payload(), 0x0800, None);
        assert_eq!(inner_src(&vxlan("192.0.2.1", "192.0.2.2", 42, &frame)).as_deref(), Some("10.1.1.5"));

        // Linux's pre-IANA 8472 carries just as much real traffic as 4789.
        let mut p = vxlan("192.0.2.1", "192.0.2.2", 42, &frame);
        let udp_off = 20;
        p[udp_off + 2..udp_off + 4].copy_from_slice(&8472u16.to_be_bytes());
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "port 8472 must be unwrapped too");
    }

    #[test]
    fn a_vlan_tag_inside_the_tunnel_is_followed() {
        // an overlay carrying tagged frames is ordinary; dlt::ip_offset does the walking
        let frame = eth(&payload(), 0x0800, Some(100));
        assert_eq!(inner_src(&vxlan("192.0.2.1", "192.0.2.2", 1, &frame)).as_deref(), Some("10.1.1.5"));
    }

    #[test]
    fn geneve_options_shift_the_payload() {
        let frame = eth(&payload(), 0x0800, None);
        for opt_bytes in [0usize, 4, 8, 32] {
            let p = geneve("192.0.2.1", "192.0.2.2", ETH_P_TEB, opt_bytes, &frame);
            assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "opt_len {opt_bytes} mis-measured");
        }
        // and the bare-IP variant, which has no Ethernet header at all
        let p = geneve("192.0.2.1", "192.0.2.2", ETH_P_IPV4, 8, &payload());
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"));
    }

    /// GTP-U: the optional block and the extension chain are what move the payload.
    #[test]
    fn gtpu_g_pdus_are_unwrapped_whatever_the_optional_fields() {
        let pdu_session: &[u8] = &[0x00, 0x09]; // 5G PDU Session Container: UL PDU, QFI 9
        for (flags, ext) in [
            (0x00, vec![]),                                               // the bare 8-byte header
            (0x02, vec![]),                                               // S: the 4-byte block, no chain
            (0x01, vec![]),                                               // PN alone also brings the block
            (0x04, vec![(0x85, pdu_session)]),                            // N3's usual shape
            (0x06, vec![(0x85, pdu_session), (0xc0, &[0x12, 0x34][..])]), // a chain of two (PDCP SN)
            (0x04, vec![(0x85, &[0u8; 9][..])]),                          // a longer one: 12 bytes
        ] {
            let p = gtpu("192.0.2.1", "192.0.2.2", flags, &ext, &payload());
            assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "flags {flags:#04x} ext {ext:?} mis-measured");
        }
        let v6 = ipv6(6, "2001:db8::5", "2001:db8::1", &tcp(1234, 80, 0x02, b""));
        assert_eq!(
            inner_src(&gtpu("192.0.2.1", "192.0.2.2", 0x04, &[(0x85, pdu_session)], &v6)).as_deref(),
            Some("2001:db8::5")
        );
    }

    #[test]
    fn gtpu_messages_that_carry_no_user_packet_are_left_alone() {
        let p = gtpu("192.0.2.1", "192.0.2.2", 0x02, &[], &payload());
        let gtp = 28; // IPv4 20 + UDP 8
        for (at, value, what) in [
            (gtp + 1, 0x01u8, "echo request"),
            (gtp + 1, 0x1a, "error indication"),
            (gtp + 1, 0xfe, "end marker"),
            (gtp, 0x22, "PT 0 is GTP', the charging protocol"),
            (gtp, 0x52, "version 2 is GTP-C v2"),
        ] {
            let mut q = p.clone();
            q[at] = value;
            assert_eq!(inner(&q), None, "{what} was taken for a G-PDU");
        }
    }

    #[test]
    fn a_hostile_gtpu_extension_chain_ends_in_none() {
        let pdu_session: &[u8] = &[0x00, 0x09];
        let p = gtpu("192.0.2.1", "192.0.2.2", 0x04, &[(0x85, pdu_session)], &payload());
        let ext = 28 + 12; // IPv4 + UDP + GTP header + optional block
        let mut zero = p.clone();
        zero[ext] = 0; // a zero length would never advance
        assert_eq!(inner(&zero), None);
        let mut long = p.clone();
        long[ext] = 0xff; // 1020 bytes, past the end of the packet
        assert_eq!(inner(&long), None);
        // cut anywhere: no panic, and nothing claimed before the inner header (at 44) is there.
        // A short INNER header is the caller's parse to refuse, as for every tunnel here.
        for cut in 28..p.len() {
            let found = inner(&p[..cut]);
            assert!(cut > 44 || found.is_none(), "truncated at {cut}: {found:?}");
        }
    }

    /// The variable-length GRE header is the whole difficulty of GRE.
    #[test]
    fn every_gre_flag_combination_lands_on_the_inner_header() {
        for (csum, key, seq) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, false),
            (true, true, true),
        ] {
            let p = gre("192.0.2.1", "192.0.2.2", ETH_P_IPV4, csum, key, seq, &payload());
            assert_eq!(
                inner_src(&p).as_deref(),
                Some("10.1.1.5"),
                "GRE csum={csum} key={key} seq={seq}: header length mismeasured"
            );
        }
    }

    #[test]
    fn gre_transparent_ethernet_and_erspan_are_unwrapped() {
        let frame = eth(&payload(), 0x0800, None);
        let p = gre("192.0.2.1", "192.0.2.2", ETH_P_TEB, false, false, false, &frame);
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "transparent Ethernet bridging");

        assert_eq!(
            inner_src(&erspan("192.0.2.1", "192.0.2.2", false, &frame)).as_deref(),
            Some("10.1.1.5"),
            "ERSPAN II"
        );
        assert_eq!(
            inner_src(&erspan("192.0.2.1", "192.0.2.2", true, &frame)).as_deref(),
            Some("10.1.1.5"),
            "ERSPAN III"
        );
    }

    /// ERSPAN type III with the O flag (bit 0 of byte 11) set carries an 8-byte platform-specific
    /// sub-header before the frame; read as a fixed 12 bytes, every such session was invisible.
    fn erspan_iii(o: bool, frame: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 12];
        h[0] = 0x20; // version 2
        h[11] = 0x0e | u8::from(o); // D and Gra set too: only bit 0 may decide
        if o {
            h.extend_from_slice(&[0x0c, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef]); // platform id 3, info
        }
        h.extend_from_slice(frame);
        gre("192.0.2.1", "192.0.2.2", ETH_P_ERSPAN3, false, false, true, &h)
    }

    #[test]
    fn erspan_iii_platform_sub_header_is_skipped_when_o_is_set() {
        let frame = eth(&payload(), 0x0800, None);
        assert_eq!(inner_src(&erspan_iii(false, &frame)).as_deref(), Some("10.1.1.5"), "O=0");
        assert_eq!(inner_src(&erspan_iii(true, &frame)).as_deref(), Some("10.1.1.5"), "O=1");
    }

    #[test]
    fn erspan_type_i_has_no_header_and_no_sequence_number() {
        // 0x88be without GRE's S flag: the mirrored frame starts right after the 4-byte GRE header
        let frame = eth(&payload(), 0x0800, None);
        let p = gre("192.0.2.1", "192.0.2.2", ETH_P_ERSPAN2, false, false, false, &frame);
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "ERSPAN I");
        // and the S flag still means type II with its 8-byte header
        assert_eq!(inner_src(&erspan("192.0.2.1", "192.0.2.2", false, &frame)).as_deref(), Some("10.1.1.5"));
    }

    #[test]
    fn mpls_inside_gre_is_unwrapped() {
        let p = gre("192.0.2.1", "192.0.2.2", 0x8847, false, false, false, &mpls(&[16], &payload()));
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "one label");
        let p = gre("192.0.2.1", "192.0.2.2", 0x8847, false, true, false, &mpls(&[16, 17], &payload()));
        assert_eq!(inner_src(&p).as_deref(), Some("10.1.1.5"), "two labels, GRE key");
        // a label stack over something that is not IP or a pseudowire is not a tunnel
        let p = gre("192.0.2.1", "192.0.2.2", 0x8847, false, false, false, &mpls(&[16], &[0xa5; 64]));
        assert_eq!(inner(&p), None);
    }

    #[test]
    fn truncated_erspan_and_mpls_return_none_not_a_panic() {
        let frame = eth(&payload(), 0x0800, None);
        for full in [
            erspan_iii(true, &frame),
            gre("192.0.2.1", "192.0.2.2", ETH_P_ERSPAN2, false, false, false, &frame),
            gre("192.0.2.1", "192.0.2.2", 0x8847, false, false, false, &mpls(&[16, 17], &payload())),
        ] {
            assert!(inner(&full).is_some(), "the untruncated packet must unwrap, or this tests nothing");
            for n in 0..full.len() {
                let _ = inner(&full[..n]);
            }
        }
    }

    #[test]
    fn gre_version_1_is_left_alone() {
        // PPTP carries PPP, not IP; reading it as a tunnel walks into the middle of a payload
        let mut p = gre("192.0.2.1", "192.0.2.2", ETH_P_IPV4, false, false, false, &payload());
        p[20] |= 0x00;
        p[21] |= 0x01; // version = 1
        assert_eq!(inner(&p), None);
    }

    #[test]
    fn ip_in_ip_is_unwrapped() {
        assert_eq!(inner_src(&ipv4(4, "192.0.2.1", "192.0.2.2", &payload())).as_deref(), Some("10.1.1.5"));
    }

    /// The check that stops this becoming a source of invented detections.
    #[test]
    fn ordinary_traffic_is_never_mistaken_for_a_tunnel() {
        // A scan of the VXLAN port is a real thing, and its payload is not a VXLAN header. Without
        // the "does this look like an IP header" check, 16 arbitrary bytes would be read as source
        // and destination addresses and reported as a detection on whatever they spelled.
        let junk = vec![0xa5u8; 64];
        assert_eq!(inner(&ipv4(17, "198.51.100.1", "198.51.100.2", &udp(1234, 4789, &junk))), None);
        assert_eq!(inner(&ipv4(17, "198.51.100.1", "198.51.100.2", &udp(1234, 6081, &junk))), None);

        // ordinary TCP and UDP are not tunnels
        assert_eq!(inner(&ipv4(6, "1.2.3.4", "5.6.7.8", &tcp(1, 2, 0x02, b"hello"))), None);
        assert_eq!(inner(&ipv4(17, "1.2.3.4", "5.6.7.8", &udp(1, 53, b"hello"))), None);
        assert!(!may_encapsulate(6), "TCP must not even be considered");
    }

    #[test]
    fn truncated_and_hostile_encapsulations_return_none_not_a_panic() {
        // every prefix of a well-formed tunnel: none may panic
        let full = vxlan("192.0.2.1", "192.0.2.2", 1, &eth(&payload(), 0x0800, None));
        for n in 0..full.len() {
            let _ = inner(&full[..n]);
        }
        let full = gre("192.0.2.1", "192.0.2.2", ETH_P_TEB, true, true, true, &eth(&payload(), 0x0800, None));
        for n in 0..full.len() {
            let _ = inner(&full[..n]);
        }

        // a GENEVE option length claiming far more than the packet holds
        let mut p = geneve("192.0.2.1", "192.0.2.2", ETH_P_IPV4, 0, &payload());
        p[28] = 0x3f; // opt_len = 63 words = 252 bytes
        assert_eq!(inner(&p), None);

        // GRE claiming every optional word on a header that has none of them
        let mut p = ipv4(47, "192.0.2.1", "192.0.2.2", &[0xb0, 0x00, 0x08, 0x00]);
        assert_eq!(inner(&p), None);
        p.truncate(21);
        assert_eq!(inner(&p), None);
    }
}
