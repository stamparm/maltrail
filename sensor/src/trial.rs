//! `-T`: would this sensor say anything? A listed name and a listed address go through the capture filter, the
//! whitelist, the ignore rules and the detector, and nothing is written. `IGNORE_EVENTS_REGEX .` or
//! `CAPTURE_FILTER host 1.2.3.4` left a sensor that found nothing and passed every check.

use std::sync::Arc;

use crate::config::Config;
use crate::ignore::IgnoreRules;
use crate::output::{EventSink, OutputConfig};
use crate::process::{process_packet, release_held};
use crate::state::WorkerState;
use crate::testkit::{dns_query, eth, ipv4, tcp, udp};
use crate::trails::{TrailDb, TrailStore, TrailView};
use crate::whitelist::Whitelist;

/// Tried before a setting is blamed: any one of them may be whitelisted on purpose.
const TRIES: usize = 24;
const NOW: u64 = 1_700_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The trails that came out.
    Heard(Vec<String>),
    /// Heard, but only from the addresses that `CAPTURE_FILTER` names.
    OnlyFor(String),
    /// What was not heard, and the setting that swallowed it. The flag: neither the name nor the address was.
    Swallowed(Vec<(&'static str, String)>, bool),
    /// No trail here that a DNS lookup or a connection could be tried with.
    Nothing,
}

/// One detector with these settings.
struct Rig(WorkerState);

impl Rig {
    fn new(cfg: &Arc<Config>, store: &Arc<TrailStore>, whitelist: &Arc<Whitelist>, ignore: IgnoreRules) -> Rig {
        let output = OutputConfig { ignore, whitelist: whitelist.clone(), ..OutputConfig::default() };
        let mut sink = EventSink::new(Arc::new(output));
        sink.tried = Some(Vec::new());
        Rig(WorkerState::new(0, cfg.clone(), whitelist.clone(), TrailView::new(store.clone()), sink))
    }

    fn hears(&mut self, (kind, trail): (Kind, &str), source: &str) -> bool {
        process_packet(&mut self.0, &frame(kind, trail, source, None), NOW, 0, 14);
        release_held(&mut self.0, u64::MAX, true);
        self.0.sink.flush_condensed();
        // An address has its outcome behind it: "1.2.3.4 (no answer)".
        self.0.sink.tried.replace(Vec::new()).is_some_and(|heard| heard.iter().any(|t| t.starts_with(trail)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Name,
    Address,
}

/// `source` asks for a listed name, or connects to a listed address.
fn frame(kind: Kind, trail: &str, source: &str, vlan: Option<u16>) -> Vec<u8> {
    let packet = match kind {
        Kind::Name => ipv4(17, source, "9.9.9.9", &udp(40000, 53, &dns_query(trail, 1, 1, 0x0100))),
        Kind::Address => ipv4(6, source, trail, &tcp(40000, 443, 2, b"")),
    };
    eth(&packet, 0x0800, vlan)
}

fn source(i: usize) -> String {
    [format!("192.168.1.{}", 2 + i), format!("10.0.0.{}", 2 + i), format!("172.16.0.{}", 2 + i)][i % 3].clone()
}

/// The updater leaves out what DISABLED_TRAILS_INFO_REGEX matches: would anything be left?
pub fn disabled_all(cfg: &Config, db: &TrailDb) -> bool {
    let Some(crate::config::Value::Str(regex)) = cfg.raw.get("DISABLED_TRAILS_INFO_REGEX") else { return false };
    let Ok(regex) = crate::pyre::build_fancy(regex) else { return false };
    let mut infos = db.keys().take(1000).filter_map(|key| db.get(key)).map(|trail| trail.info).peekable();
    infos.peek().is_some() && infos.all(|info| regex.is_match(info).unwrap_or(false))
}

pub fn run(cfg: &Config, whitelist: &Arc<Whitelist>, db: TrailDb) -> Verdict {
    // The compiled patterns: '-T' comes before the start that builds them.
    crate::settings::init(cfg.root.clone());
    let is_name = |t: &str| {
        t.contains('.') && t.len() < 64 && t.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
    };
    let is_address = |t: &str| t.parse::<std::net::Ipv4Addr>().is_ok();
    // The table is in hash order, so these are of all kinds.
    let names: Vec<String> =
        db.keys().take(20_000).filter(|t| is_name(t) && !is_address(t)).take(TRIES).map(str::to_string).collect();
    let addresses: Vec<String> = db.addresses().take(TRIES).map(|ip| ip.to_string()).collect();
    let store = Arc::new(TrailStore::new(db));
    let cfg = Arc::new(Config { log_dir: std::path::PathBuf::new(), ..cfg.clone() });

    // Without any setting in the way: what is not heard even then is no fair try.
    let mut bare = Rig::new(&cfg, &store, &Arc::new(Whitelist::default()), IgnoreRules::default());
    let mut fair = |kind, trails: &[String]| -> Vec<(Kind, String, String)> {
        let tries = trails.iter().enumerate().map(|(i, trail)| (kind, trail.clone(), source(i)));
        tries.filter(|(kind, trail, source)| bare.hears((*kind, trail), source)).collect()
    };
    let kinds: Vec<Vec<(Kind, String, String)>> =
        [fair(Kind::Name, &names), fair(Kind::Address, &addresses)].into_iter().filter(|k| !k.is_empty()).collect();

    let rules = |lists: bool, regex: bool| {
        let root = if lists { cfg.root.as_path() } else { std::path::Path::new("") };
        let user = cfg.user_ignorelist.as_deref().filter(|_| lists);
        IgnoreRules::load(root, user, if regex { &cfg.ignore_events_regex } else { "" })
    };
    let all_whitelisted = Arc::new(Whitelist::default());
    let filter = pcap::Capture::dead(pcap::Linktype::ETHERNET).and_then(|cap| cap.compile(&cfg.capture_filter, true));
    let passes = |frame: &[u8]| filter.as_ref().map_or(true, |program| crate::capture::passes(program, frame));
    let mut real = Rig::new(&cfg, &store, whitelist, rules(true, true));

    let (mut heard, mut lost, mut only) = (Vec::new(), Vec::new(), None);
    for tries in &kinds {
        let mut open = |(kind, trail, source): &&(Kind, String, String)| {
            passes(&frame(*kind, trail, source, None)) && real.hears((*kind, trail), source)
        };
        if let Some((_, trail, _)) = tries.iter().find(&mut open) {
            heard.push(trail.clone());
            continue;
        }
        let (kind, trail, source) = &tries[0];
        let culprit = if tries.iter().all(|(kind, trail, source)| !passes(&frame(*kind, trail, source, None))) {
            // A filter for a network of one's own, or a VLAN: right for those, and blind for the rest.
            let named = named_in(&cfg.capture_filter);
            if let Some((source, _)) = named.iter().find(|(s, vlan)| passes(&frame(*kind, trail, s, *vlan))) {
                only = Some(source.clone());
                continue;
            }
            "CAPTURE_FILTER"
        } else {
            let without = |whitelist: &Arc<Whitelist>, lists: bool, regex: bool| {
                Rig::new(&cfg, &store, whitelist, rules(lists, regex)).hears((*kind, trail), source)
            };
            if without(whitelist, true, false) {
                "IGNORE_EVENTS_REGEX"
            } else if without(whitelist, false, true) {
                "USER_IGNORELIST"
            } else if without(&all_whitelisted, true, true) {
                "USER_WHITELIST"
            } else {
                "IGNORE_EVENTS_REGEX, USER_IGNORELIST and USER_WHITELIST together"
            }
        };
        lost.push((culprit, format!("the trail '{trail}'")));
    }
    // The loader left all of them out already.
    let some = ["1.2.3.4", "91.2.3.4", "200.2.3.4"];
    if addresses.is_empty() && some.iter().all(|ip| whitelist.check_whitelisted(ip)) {
        lost.push(("USER_WHITELIST", "any address".to_string()));
    }
    match (kinds.is_empty(), lost.is_empty(), only.clone()) {
        (true, ..) => Verdict::Nothing,
        (_, false, _) => Verdict::Swallowed(lost, heard.is_empty() && only.is_none()),
        (_, _, Some(source)) => Verdict::OnlyFor(source),
        _ => Verdict::Heard(heard),
    }
}

/// The addresses (or one inside of each network) and the VLANs in a filter, as (source, VLAN) to try.
fn named_in(filter: &str) -> Vec<(String, Option<u16>)> {
    let words: Vec<&str> = filter.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '/'))).collect();
    let mut sources = vec![source(0)];
    for word in &words {
        let host = word.split('/').next().unwrap_or_default();
        let mut parts: Vec<&str> = host.split('.').collect();
        if !(2..=4).contains(&parts.len()) || parts.iter().any(|p| p.parse::<u8>().is_err()) {
            continue;
        }
        if parts.len() == 4 && parts[3] == "0" {
            parts[3] = "9";
        }
        parts.resize(4, "9");
        sources.push(parts.join("."));
    }
    let vlan =
        words.iter().position(|w| *w == "vlan").map(|i| words.get(i + 1).and_then(|id| id.parse().ok()).unwrap_or(1));
    let vlans: Vec<Option<u16>> = if vlan.is_some() { vec![None, vlan] } else { vec![None] };
    vlans.into_iter().flat_map(|vlan| sources.iter().map(move |s| (s.clone(), vlan))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(settings: &str) -> Verdict {
        let dir = std::env::temp_dir().join(format!("mt-trial-{:?}", std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in [
            ("all", "*;*;*;*\n"),
            ("some", "192.168.1.2;*;*;*\n"),
            ("world", "0.0.0.0/0\n"),
            ("lan", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n"),
        ] {
            std::fs::write(dir.join(name), content).unwrap();
        }
        let path = dir.join("settings.json");
        std::fs::write(&path, settings.replace("DIR", &dir.to_str().unwrap().replace('\\', "/"))).unwrap(); // Windows, in JSON
        let cfg = Config::load(&path).unwrap();
        crate::settings::init(cfg.root.clone());
        let mut trails = vec![("evil.example".to_string(), "malware (test)", "(static)")];
        for i in 0..40 {
            trails.push((format!("host{i}.evilcontrol.org"), "malware (test)", "(static)"));
            trails.push((format!("198.51.100.{i}"), "malware (test)", "(static)"));
        }
        let trails: Vec<_> = trails.iter().map(|(t, i, r)| (t.as_str(), *i, *r)).collect();
        let whitelist = Arc::new(Whitelist::load(&cfg.root, cfg.user_whitelist.as_deref()));
        let trails: Vec<_> = trails.into_iter().filter(|(t, ..)| !whitelist.check_whitelisted(t)).collect(); // the loader
        let verdict = run(&cfg, &whitelist, crate::testkit::build_db(&trails));
        let _ = std::fs::remove_dir_all(&dir);
        verdict
    }

    fn culprits(settings: &str) -> (Vec<&'static str>, bool) {
        match verdict(settings) {
            Verdict::Swallowed(lost, deaf) => (lost.into_iter().map(|(culprit, _)| culprit).collect(), deaf),
            other => panic!("{settings}: {other:?}"),
        }
    }

    #[test]
    fn a_healthy_sensor_is_heard() {
        for settings in [
            "{}",
            r#"{"CAPTURE_FILTER": ""}"#,
            r#"{"CAPTURE_FILTER": "ip or ip6"}"#,
            r#"{"IGNORE_EVENTS_REGEX": "sql injection|host1\\."}"#,
            r#"{"USER_IGNORELIST": "DIR/some"}"#,
            r#"{"USE_HEURISTICS": "false"}"#,
        ] {
            assert!(matches!(verdict(settings), Verdict::Heard(heard) if heard.len() == 2), "{settings}");
        }
    }

    #[test]
    fn the_setting_that_swallows_everything_is_named() {
        assert_eq!(culprits(r#"{"IGNORE_EVENTS_REGEX": "."}"#), (vec!["IGNORE_EVENTS_REGEX"; 2], true));
        assert_eq!(culprits(r#"{"USER_IGNORELIST": "DIR/all"}"#), (vec!["USER_IGNORELIST"; 2], true));
        assert_eq!(culprits(r#"{"USER_WHITELIST": "DIR/world"}"#), (vec!["USER_WHITELIST"], false));
        assert_eq!(culprits(r#"{"USER_WHITELIST": "DIR/lan"}"#), (vec!["USER_WHITELIST"], false));
        assert_eq!(culprits(r#"{"CAPTURE_FILTER": "tcp"}"#), (vec!["CAPTURE_FILTER"], false));
        assert_eq!(culprits(r#"{"CAPTURE_FILTER": "port 81"}"#), (vec!["CAPTURE_FILTER"; 2], true));
    }

    #[test]
    fn a_regex_that_disables_every_trail_is_seen() {
        let db = crate::testkit::build_db(&[("a.org", "malware (test)", "(static)"), ("1.2.3.4", "tor", "(static)")]);
        let path = std::env::temp_dir().join(format!("mt-trial-disabled-{}.json", std::process::id()));
        for (regex, all) in [("", false), ("tor", false), (".", true), ("(", false)] {
            std::fs::write(&path, format!(r#"{{"DISABLED_TRAILS_INFO_REGEX": "{regex}"}}"#)).unwrap();
            assert_eq!(disabled_all(&Config::load(&path).unwrap(), &db), all, "{regex}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_filter_for_some_hosts_or_a_vlan_is_no_failure() {
        for (filter, source) in [
            ("host 1.2.3.4", "1.2.3.4"),
            ("net 192.168.55.0/24", "192.168.55.9"),
            ("net 10.77", "10.77.9.9"),
            ("vlan 10 and ip", "192.168.1.2"),
        ] {
            let settings = format!(r#"{{"CAPTURE_FILTER": "{filter}"}}"#);
            assert_eq!(verdict(&settings), Verdict::OnlyFor(source.to_string()), "{filter}");
        }
    }
}
