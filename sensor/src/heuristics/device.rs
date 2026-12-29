//! "This device looks infected": the signs one device of ours gave, taken together.
//!
//! One sign alone is weak. A beacon can be an app, a sweep a tool of the admin, a failed name a typo. Two different ones
//! from the same device within a day are not chance: in 58 days of a home network with 70 devices that was a workstation
//! attacking servers on the internet with Nmap and Nikto, on four days, and nothing else.
//!
//! What only a DNS question shows does not count for a DNS server of the network, which asks for everybody. A device
//! needs at least one sign that is a connection, for a DNS server that this sensor cannot tell from a client.

use crate::addr::Ip;
use crate::fasthash::{FastMap, FastSet};

const DAY: u64 = 24 * 3600;
/// Devices watched at once, and DNS servers known.
const MAX_DEVICES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Contact with listed malware.
    Listed,
    Beacon,
    /// One port on many hosts, or many ports of one.
    Sweep,
    /// An exploit sent to a server that is not ours.
    Attack,
    Tunnel,
    /// Names that do not exist: random ones, or one again and again.
    Names,
}

struct Seen {
    kind: Kind,
    /// More than a DNS question.
    connected: bool,
    at: u64,
    /// Whom it was sent to: a request to a listed server with an exploit in it is one fact, not two.
    peer: String,
    what: String,
}

#[derive(Default)]
struct Device {
    signs: Vec<Seen>,
    told: Vec<Kind>,
    told_at: u64,
}

#[derive(Default)]
pub struct Devices {
    devices: FastMap<Ip, Device>,
    resolvers: FastSet<Ip>,
}

impl Devices {
    /// `ip` answers the DNS questions of others.
    pub fn is_resolver(&mut self, ip: Ip) {
        if self.resolvers.len() < MAX_DEVICES {
            self.resolvers.insert(ip);
        }
    }

    pub fn resolves(&self, ip: Ip) -> bool {
        self.resolvers.contains(&ip)
    }

    /// Record a sign. The list of all of them when it is the one that makes two, or adds to them; once a day for each.
    pub fn observe(
        &mut self,
        src: Ip,
        kind: Kind,
        connected: bool,
        peer: &str,
        what: &str,
        sec: u64,
    ) -> Option<String> {
        if !connected && self.resolves(src) {
            return None;
        }
        if self.devices.len() >= MAX_DEVICES && !self.devices.contains_key(&src) {
            self.devices.retain(|_, d| d.signs.iter().any(|s| sec.saturating_sub(s.at) < DAY));
            if self.devices.len() >= MAX_DEVICES {
                return None;
            }
        }
        let device = self.devices.entry(src).or_default();
        device.signs.retain(|s| sec.saturating_sub(s.at) < DAY);
        if sec.saturating_sub(device.told_at) >= DAY {
            device.told.clear();
        }
        match device.signs.iter_mut().find(|s| s.kind == kind) {
            Some(seen) => {
                seen.at = sec;
                if connected && !seen.connected {
                    seen.connected = true;
                    seen.peer = peer.to_string();
                    seen.what = what.to_string();
                }
            }
            None => {
                device.signs.push(Seen { kind, connected, at: sec, peer: peer.to_string(), what: what.to_string() })
            }
        }
        if !device.signs.iter().any(|s| s.peer != device.signs[0].peer)
            || !device.signs.iter().any(|s| s.connected)
            || device.told.contains(&kind)
        {
            return None;
        }
        device.told = device.signs.iter().map(|s| s.kind).collect();
        device.told_at = sec;
        Some(device.signs.iter().map(|s| s.what.as_str()).collect::<Vec<_>>().join(", "))
    }
}

/// What sign, if any, an event of a device of ours is: `(kind, connected, words)`. `outside`: it went to the internet.
pub fn sign(event: &crate::event::Event, trail: &str, outside: bool) -> Option<(Kind, bool, String)> {
    let info = event.info.as_str();
    let what = plain(trail);
    if event.reference != "(heuristic)" {
        let question = event.trail_type == crate::event::trail_type::DNS && event.dst_port.as_plain() == "53";
        // its own address on a list says what others saw
        let own = what.trim_start_matches('[').strip_prefix(event.src_ip.as_str());
        return (info.contains("malware") && !own.is_some_and(|rest| rest.is_empty() || rest.starts_with([':', ']'])))
            .then(|| (Kind::Listed, !question, format!("{}: {what}", info.split(" (").next().unwrap_or(info))));
    }
    let says = |text: &str| info.contains(text);
    if says("periodic beaconing") {
        // a timer that other devices have too is an app
        let question = event.trail_type == crate::event::trail_type::DNS;
        return (!trail.contains(OTHERS)).then(|| match question {
            true => (Kind::Names, false, format!("keeps asking for {what}, which does not exist")),
            false => (Kind::Beacon, true, format!("beacon to {what}")),
        });
    }
    if says("potential infection") {
        return Some((Kind::Sweep, true, format!("port {what} on many hosts")));
    }
    if says("potential dga") {
        return Some((Kind::Names, false, format!("random names such as {what}")));
    }
    if says("dns tunneling") {
        return Some((Kind::Tunnel, false, format!("dns tunnel to {}", what.rsplit('/').next().unwrap_or(&what))));
    }
    if !outside {
        return None;
    }
    if says("icmp tunneling") {
        return Some((Kind::Tunnel, true, format!("icmp tunnel to {what}")));
    }
    if says("port scanning") {
        return Some((Kind::Sweep, true, format!("port scan of {}", event.dst_ip.as_plain())));
    }
    if ["injection", "traversal", "code execution", "iot-malware download"].iter().any(|attack| says(attack)) {
        let name = info.split(" (").next().unwrap_or(info).trim_start_matches("potential ");
        return Some((Kind::Attack, true, format!("{name} against {}", event.dst_ip.as_plain())));
    }
    None
}

/// In a beacon's trail when other devices went to the same address (process.rs).
pub const OTHERS: &str = " (also ";

/// A trail without what the sensor noted around it, and without brackets: they hold the text of the verdict.
fn plain(trail: &str) -> String {
    let text = trail.split(" (").next().unwrap_or(trail);
    text.chars().filter(|c| !matches!(c, '(' | ')' | ',' | '\\')).take(60).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_kinds_of_sign_make_a_verdict() {
        let mut d = Devices::default();
        let ip = Ip::V4(0x0a00_0005);
        assert_eq!(d.observe(ip, Kind::Beacon, true, "Beacon", "beacon", 1000), None);
        assert_eq!(
            d.observe(ip, Kind::Beacon, true, "Beacon", "another beacon", 1001),
            None,
            "twice the same is one sign"
        );
        assert_eq!(d.observe(ip, Kind::Sweep, true, "Sweep", "sweep", 1002).as_deref(), Some("beacon, sweep"));
        assert_eq!(d.observe(ip, Kind::Sweep, true, "Sweep", "sweep", 1003), None, "told once");
        assert!(d.observe(ip, Kind::Names, false, "Names", "names", 1004).is_some(), "a third sign is news");
        assert!(d.observe(ip, Kind::Beacon, true, "Beacon", "beacon", 1004 + DAY - 1).is_none());
        assert!(d.observe(ip, Kind::Sweep, true, "Sweep", "sweep", 1004 + DAY).is_some(), "and again on the next day");
        // the first sign is a day old: one left
        assert_eq!(d.observe(Ip::V4(7), Kind::Beacon, true, "Beacon", "beacon", 1000), None);
        assert_eq!(d.observe(Ip::V4(7), Kind::Sweep, true, "Sweep", "sweep", 1000 + DAY), None);
    }

    #[test]
    fn one_request_is_one_sign() {
        let mut d = Devices::default();
        assert_eq!(d.observe(Ip::V4(1), Kind::Listed, true, "203.0.113.9", "listed", 10), None);
        assert_eq!(d.observe(Ip::V4(1), Kind::Attack, true, "203.0.113.9", "attack", 10), None);
        assert!(d.observe(Ip::V4(1), Kind::Sweep, true, "198.51.100.1", "sweep", 11).is_some());
    }

    #[test]
    fn only_its_own_address_is_no_sign() {
        use crate::event::{trail_type, Event};
        for (src, trail, is_sign) in [
            ("10.0.0.1", "10.0.0.1", false),
            ("10.0.0.1", "10.0.0.1:443 (www.example.com)", false),
            ("2001:db8::1", "[2001:db8::1]:443", false),
            ("10.0.0.1", "10.0.0.10", true),
            ("10.0.0.1", "10.0.0.1.evil.example", true),
        ] {
            let e = Event::new(
                1,
                0,
                src,
                1u16,
                "203.0.113.9",
                443u16,
                "TCP",
                trail_type::IP,
                trail,
                "x (malware)",
                "(static)",
            );
            assert_eq!(sign(&e, trail, true).is_some(), is_sign, "{src} {trail}");
        }
    }

    #[test]
    fn a_dns_server_asks_for_everybody() {
        let mut d = Devices::default();
        let (server, unknown) = (Ip::V4(1), Ip::V4(2));
        d.is_resolver(server);
        for (ip, last) in [(server, None), (unknown, Some("names, beacon"))] {
            assert_eq!(d.observe(ip, Kind::Names, false, "Names", "names", 10), None);
            assert_eq!(d.observe(ip, Kind::Listed, false, "Listed", "listed", 11), None, "questions only");
            let got = d.observe(ip, Kind::Beacon, true, "Beacon", "beacon", 12);
            assert_eq!(got.is_some(), last.is_some(), "{got:?}");
        }
    }
}
