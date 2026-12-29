//! Event emission — daily log file, `LOG_SERVER` datagrams, CEF/syslog, Logstash JSON,
//! condensing and log throttling. A direct port of `core/log.py`.
//!
//! The Maltrail server parses these lines, so the formats are a compatibility surface rather than an
//! implementation detail. CEF escaping is asserted byte-for-byte against `core/log.py` by
//! `tests/vectors.rs`, over fixtures `tools/gen_vectors.py` generates from it; the rest is covered
//! by this module's own tests. (This used to claim every rendering was pinned in a
//! `tests/serialization.rs` - a file that does not exist and never did.)

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::addr::parse_host_port;
use crate::event::{local_date_string, local_time_string, syslog_time_string, Event, Field};
use crate::ignore::IgnoreRules;
use crate::settings;
use crate::whitelist::Whitelist;

/// Immutable, shared output configuration.
/// `MTS1 <32 hex chars> <payload>` - the authenticated framing for a LOG_SERVER datagram.
///
/// The listener on the other end is otherwise open by protocol design: anything that can reach the
/// port can append to the log an operator reasons from. This is the sending half of closing that;
/// `core/log.py:mts_open` is the receiving half and the two are pinned together by generated
/// vectors, because a MAC that disagrees across the two implementations fails as silent data loss -
/// the server simply drops every event this sensor sends, and nothing says why.
///
/// HMAC-SHA256 truncated to 128 bits (RFC 2104 section 5), hex-encoded so the datagram stays
/// greppable text like everything else on this path.
pub fn mts_sign(secret: &str, payload: &[u8]) -> Vec<u8> {
    use hmac::{Mac, SimpleHmac};
    let mut mac =
        SimpleHmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts a key of any length");
    mac.update(payload);
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(5 + 32 + 1 + payload.len());
    out.extend_from_slice(b"MTS1 ");
    for byte in &tag[..16] {
        out.push(HEX[(byte >> 4) as usize]);
        out.push(HEX[(byte & 0x0f) as usize]);
    }
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod mts_tests {
    use super::mts_sign;

    /// Vectors computed by core/log.py's mts_sign. A MAC that disagrees between the two
    /// implementations does not error anywhere - the server just drops every event this sensor
    /// sends, and the operator sees a sensor that looks healthy and a log that stays empty. That
    /// failure mode is why these are pinned rather than left to a round-trip test on one side.
    #[test]
    fn macs_match_the_python_sender() {
        let cases: &[(&str, &[u8], &str)] = &[
            (
                "s3cr3t",
                b"1767261603 \"2026-01-01 10:00:03.123456\" box 10.0.0.8 6666 5.5.5.5 80 TCP IP 5.5.5.5 \"malware (test)\" (static)\n",
                "157a86bdbdf4940dccfd73668f1e74e3",
            ),
            ("k", b"", "8bb990c40a7d61cb97597a942125025b"),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                b"short",
                "c67f8c6d0fec3da7b0fd48be37f06a9d",
            ),
            // a key longer than SHA-256's block is hashed first by HMAC; a payload that is not
            // ASCII must be signed as the bytes it is, not as text
            ("čž secret", "unicode payload čž\n".as_bytes(), "2b576daf9cbbebe124c8320c8a19fedb"),
        ];

        for (secret, payload, expected_mac) in cases {
            let out = mts_sign(secret, payload);
            assert!(out.starts_with(b"MTS1 "), "frame prefix missing");
            let mac = std::str::from_utf8(&out[5..37]).expect("hex is ascii");
            assert_eq!(mac, *expected_mac, "MAC disagrees with core/log.py for secret {secret:?}");
            assert_eq!(&out[37..38], b" ", "one space between MAC and payload");
            assert_eq!(&out[38..], *payload, "payload must be carried byte-for-byte");
        }
    }
}

#[derive(Default)]
pub struct OutputConfig {
    pub sensor_name: String,
    pub log_dir: PathBuf,
    pub trails_file: PathBuf,
    pub disable_local_log_storage: bool,
    /// `LOCAL_LOG_FORMAT json`: write the event log as one JSON object per line.
    pub local_log_json: bool,
    pub console: bool,
    pub log_server: Option<String>,
    /// `LOG_SERVER_SECRET`: shared secret authenticating every LOG_SERVER datagram. `None` sends
    /// them unsigned, which is what every deployment did before this existed.
    pub log_server_secret: Option<String>,
    /// Every endpoint named by `SYSLOG_SERVER` / `LOGSTASH_SERVER`. One option may name several,
    /// so a sensor can feed redundant collectors; empty means the sink is off.
    pub syslog_server: Vec<String>,
    pub logstash_server: Vec<String>,
    pub severity_regex: Option<fancy_regex::Regex>,
    /// Event-log throttling (see `crate::throttle` for why this is a redesign rather than a
    /// port). `legacy_divisor` is set from the ACTUAL worker count, which is what `core/log.py`'s
    /// PROCESS_COUNT stands for.
    pub throttle: crate::throttle::ThrottleConfig,
    pub hostname: String,
    pub ignore: IgnoreRules,
    pub whitelist: Arc<Whitelist>,
    pub show_debug: bool,
}

impl OutputConfig {
    /// `core/log.py:log_event()` console fallback condition.
    fn console_output(&self) -> bool {
        (self.disable_local_log_storage && self.log_server.is_none() && self.syslog_server.is_empty()) || self.console
    }
}

/// What `EventSink::admit` decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admit {
    Write,
    /// Past the throttle's budget: in the next summary.
    Throttled(Arc<crate::throttle::Answers>),
    /// Ignored, whitelisted or condensed.
    Drop,
}

/// Per-worker event sink. Owns its own file handle, throttle window, condense buffer and
/// datagram sockets, so the emit path never contends with another worker.
pub struct EventSink {
    cfg: Arc<OutputConfig>,
    log_path: Option<PathBuf>,
    log_file: Option<File>,
    /// When `log_file` was last compared with what its name leads to.
    log_checked: Instant,
    /// The last write was cut short (a full disk): the next one ends that line first.
    log_cut: bool,
    condensed: HashMap<(String, String, String), Vec<Event>>,
    throttle: crate::throttle::Throttle,
    last_condense_flush: Instant,
    /// One CONNECTED socket per remote endpoint. Connected, because only then does the kernel hand
    /// back the ICMP port-unreachable a closed server port answers with: an unconnected `send_to`
    /// "succeeded" into a stopped server forever, and the loss was invisible on both ends.
    remotes: HashMap<String, Remote>,
    signature_id: Option<(String, Instant)>,
    pub events: u64,
    /// Events in the event log (without one: sent to every server). It used to count attempts: 45 lines
    /// lost to a full disk were 45 "written".
    pub events_written: u64,
    /// Events that did not reach the log, or a server they are sent to.
    pub events_unwritten: u64,
    /// The outage of the event log going on: events lost, the time of the first and the last, why.
    outage: Option<(u64, String, String, String)>,
    /// Why the last write to the event log failed.
    log_failure: String,
    /// `-T`: the trails of the events that would have been written. Nothing is.
    pub tried: Option<Vec<String>>,
    /// Local event-log open/write failures. Non-zero means detections were produced and LOST.
    pub log_write_errors: u64,
    /// Remote-sink (LOG_SERVER / SYSLOG_SERVER / LOGSTASH_SERVER) delivery failures: an endpoint
    /// that would not resolve, a socket that would not bind, or a datagram that would not send.
    /// With DISABLE_LOCAL_LOG_STORAGE these are detections LOST, and nothing else reports them.
    pub remote_log_errors: u64,
    pub events_ignored: u64,
    pub events_throttled: u64,
    pub events_condensed: u64,
    /// Condense groups refused at `MAX_CONDENSED_KEYS`; those events were written unaggregated.
    pub condense_saturations: u64,
}

/// Total events emitted across all workers (metrics only; never read on the hot path).
pub static EVENTS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Event datagrams this process has tried to send to `LOG_SERVER`, carried in every heartbeat. A
/// loss the sender cannot see - a server restart window, a full receive buffer, a lossy path - is
/// then a gap the server can compute: this, less what it received.
pub static LOG_SERVER_SENT: AtomicU64 = AtomicU64::new(0);

/// A remote endpoint's socket, and how many sends have failed since it last delivered.
struct Remote {
    addr: SocketAddr,
    sock: Option<UdpSocket>,
    failed: u64,
}

fn connected_socket(addr: SocketAddr) -> Option<UdpSocket> {
    let sock = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).ok()?;
    sock.connect(addr).ok()?;
    Some(sock)
}

impl EventSink {
    pub fn new(cfg: Arc<OutputConfig>) -> EventSink {
        let throttle = crate::throttle::Throttle::new(cfg.throttle);
        EventSink {
            cfg,
            log_path: None,
            log_file: None,
            log_checked: Instant::now(),
            log_cut: false,
            condensed: HashMap::new(),
            throttle,
            last_condense_flush: Instant::now(),
            remotes: HashMap::new(),
            signature_id: None,
            events: 0,
            events_written: 0,
            events_unwritten: 0,
            outage: None,
            log_failure: String::new(),
            tried: None,
            log_write_errors: 0,
            remote_log_errors: 0,
            events_ignored: 0,
            events_throttled: 0,
            events_condensed: 0,
            condense_saturations: 0,
        }
    }

    /// `core/log.py:log_event()`. `skip_write` mirrors the plugin-only pre-pass and
    /// `skip_condensing` the re-entry from the condense flush.
    pub fn log_event(&mut self, event: &Event, skip_write: bool, skip_condensing: bool) {
        if self.admit(event, skip_write, skip_condensing) == Admit::Write {
            self.write_line(event);
        }
    }

    /// Would the settings keep this event out of the log?
    pub fn ignores(&self, event: &Event) -> bool {
        self.cfg.ignore.ignore_event(event) || self.whitelisted(event)
    }

    /// DNS requests/responses can't be whitelisted based on src_ip/dst_ip.
    fn whitelisted(&self, event: &Event) -> bool {
        event.trail_type != crate::event::trail_type::DNS
            && (self.cfg.whitelist.check_whitelisted(&event.src_ip)
                || (self.cfg.whitelist.check_whitelisted(&event.dst_ip.as_plain()) && !self.names_a_bad_site(event)))
    }

    /// Everything `log_event` decides (ignore rules, whitelist, condensing, throttle), without the write:
    /// `Admit::Write` when the event is to be written - by `write_admitted`, later and possibly by another
    /// worker.
    pub fn admit_event(&mut self, event: &Event) -> Admit {
        self.admit(event, false, false)
    }

    /// Writes an event `admit_event` let through, as it is now.
    pub fn write_admitted(&mut self, event: &Event) {
        self.write_line(event);
    }

    fn admit(&mut self, event: &Event, skip_write: bool, skip_condensing: bool) -> Admit {
        self.events += 1;
        EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);

        if self.cfg.ignore.ignore_event(event) {
            self.events_ignored += 1;
            if self.cfg.show_debug {
                crate::cprintln!(
                    "[i] ignore_event src_ip={}, src_port={}, dst_ip={}, dst_port={}",
                    event.src_ip,
                    event.src_port.as_plain(),
                    event.dst_ip.as_plain(),
                    event.dst_port.as_plain()
                );
            }
            return Admit::Drop;
        }

        if self.whitelisted(event) {
            return Admit::Drop;
        }

        if skip_write {
            return Admit::Drop;
        }

        if !skip_condensing && self.cfg.condense_on_info(&event.info) {
            // info too: a listed scanner's port scan has the feed hit's trail (its own address),
            // and condensed together the line carried only the feed's info (#782)
            let key = (event.src_ip.clone(), event.trail.as_plain(), event.info.clone());
            // Each BUCKET was capped, but the number of KEYS was not: the map only shrinks on
            // the flush period, so between flushes an attacker choosing source addresses and
            // trails could add keys without limit, each costing two Strings plus a Vec.
            //
            // At the cap, fall through to the normal throttled write instead of condensing.
            // Dropping the event is not an option — this is a detection — and evicting an
            // existing bucket would discard already-collected evidence. The event still gets
            // written; it simply is not aggregated with its siblings.
            if self.condensed.len() >= settings::MAX_CONDENSED_KEYS && !self.condensed.contains_key(&key) {
                self.condense_saturations += 1;
            } else {
                collect(self.condensed.entry(key).or_default(), event);
                self.events_condensed += 1;
                return Admit::Drop;
            }
        }

        // Event-log throttling. See `crate::throttle`: a small burst is written verbatim, the
        // rest of the window is held and comes out as one aggregated line, so a flood is bounded
        // WITHOUT losing the fact that it happened.
        let (decision, due) = self.throttle.admit(event);
        for summary in due {
            self.write_line(&summary);
        }
        if let crate::throttle::Decision::Suppress(answers) = decision {
            self.events_throttled += 1;
            // the legacy mode discards; only a summarized event is still going on in the log
            return answers.map_or(Admit::Drop, Admit::Throttled);
        }

        Admit::Write
    }

    /// A listed "good.com/bad.exe" is about that site, not about the address it is served from: on GitHub, Apple
    /// or a CDN that one is whitelisted.
    fn names_a_bad_site(&self, event: &Event) -> bool {
        if event.trail_type != crate::event::trail_type::URL || event.reference == "(heuristic)" {
            return false;
        }
        let trail = event.trail.as_plain();
        // "(good.com)/bad.exe" is a hit on the path alone
        let site = trail.split(['/', ':']).next().unwrap_or("");
        !site.starts_with('(') && !self.cfg.whitelist.check_whitelisted(site)
    }

    /// Render and emit one event line to every configured sink.
    fn write_line(&mut self, event: &Event) {
        if let Some(tried) = &mut self.tried {
            return tried.push(event.trail.as_plain());
        }
        let localtime = local_time_string(event.sec, event.usec);
        let line = event.render_line(&self.cfg.sensor_name, localtime.as_str());

        let mut stored = true;
        if !self.cfg.disable_local_log_storage {
            // LOCAL_LOG_FORMAT json writes the same object LOGSTASH_SERVER sends, plus "time" -
            // without which the file would lose the microseconds every text line records. Only
            // the FILE changes; every other sink below keeps its own format.
            if self.cfg.local_log_json {
                let severity = self.severity_of(event);
                let mut json = local_json_line(event, severity, &self.cfg.sensor_name, localtime.as_str());
                json.push('\n');
                stored = self.write_event_log(event.sec, &json);
            } else {
                stored = self.write_event_log(event.sec, &line);
            }
            self.note_outage(stored, localtime.as_str());
        }
        let mut sent = true;

        if let Some(endpoint) = self.cfg.log_server.clone() {
            let payload = format!("{} {}", event.sec, line);
            LOG_SERVER_SENT.fetch_add(1, Ordering::Relaxed);
            match self.cfg.log_server_secret.as_deref() {
                Some(secret) => {
                    let framed = mts_sign(secret, payload.as_bytes());
                    sent &= self.send_datagram(&endpoint, &framed);
                }
                None => sent &= self.send_datagram(&endpoint, payload.as_bytes()),
            }
        }

        if !self.cfg.syslog_server.is_empty() || !self.cfg.logstash_server.is_empty() {
            let severity = self.severity_of(event);
            // Rendered once and sent to each collector, rather than re-rendered per endpoint.
            if !self.cfg.syslog_server.is_empty() {
                let payload = self.cef_line(event, severity);
                for endpoint in self.cfg.syslog_server.clone() {
                    sent &= self.send_datagram(&endpoint, payload.as_bytes());
                }
            }
            if !self.cfg.logstash_server.is_empty() {
                let payload = logstash_line(event, severity, &self.cfg.hostname);
                for endpoint in self.cfg.logstash_server.clone() {
                    sent &= self.send_datagram(&endpoint, payload.as_bytes());
                }
            }
        }

        if self.cfg.console_output() {
            // core/log.py writes the event to stderr, and core/colorized.py wraps stderr too,
            // so the console stream is coloured the same way.
            let painted = crate::colorized::colorize(&line);
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(painted.as_bytes());
            let _ = stderr.flush();
        }

        // Written is what the evidence is in: the log, or without one the servers.
        self.events_written += u64::from(if self.cfg.disable_local_log_storage { sent } else { stored });
        self.events_unwritten += u64::from(!(stored && sent));
    }

    /// Counts what an event log that cannot be written loses, and says it once writing works again: the
    /// error at its start tells nobody that 45 events are missing.
    fn note_outage(&mut self, stored: bool, at: &str) {
        let at = at.split('.').next().unwrap_or(at);
        if !stored {
            let reason = std::mem::take(&mut self.log_failure);
            let (count, _, last, why) = self.outage.get_or_insert((0, at.to_string(), String::new(), String::new()));
            *count += 1;
            *last = at.to_string();
            *why = reason;
        } else if let Some((count, first, last, why)) = self.outage.take() {
            log_error(&format!("{count} events were not written between {first} and {last} ({why})"), false);
        }
    }

    fn write_event_log(&mut self, sec: u64, line: &str) -> bool {
        let path = day_log(&self.cfg.log_dir, sec);
        // A day's log renamed or deleted under us (logrotate, an operator's `rm`) took every event until
        // midnight, into a file nobody finds. At most once a second, as `core/log.py` does.
        #[cfg(unix)]
        if self.log_checked.elapsed() >= Duration::from_secs(1) {
            self.log_checked = Instant::now();
            if let Some(Ok(open)) = self.log_file.as_ref().map(File::metadata) {
                if !std::fs::metadata(&path).is_ok_and(|named| (named.dev(), named.ino()) == (open.dev(), open.ino())) {
                    self.log_path = None;
                }
            }
        }
        if self.log_path.as_deref() != Some(path.as_path()) {
            let mut opened = open_log(&path);
            // LOG_DIR itself was deleted: every event was lost until somebody restarted the sensor
            if matches!(&opened, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                && std::fs::create_dir_all(&self.cfg.log_dir).is_ok()
            {
                opened = open_log(&path);
            }
            match opened {
                Ok(f) => {
                    self.log_cut = false;
                    self.log_file = Some(f);
                    self.log_path = Some(path);
                }
                Err(e) => {
                    self.log_write_errors += 1;
                    self.log_failure = e.to_string();
                    log_error(&format!("unable to open event log '{}' ({e})", path.display()), true);
                    return false;
                }
            }
        }
        if let Some(file) = self.log_file.as_mut() {
            // ONE write(2) per event, deliberately — not `write_all`.
            //
            // The guarantee that matters with several workers appending to one file is that each
            // event line lands whole: O_APPEND makes the kernel pick the append offset and perform
            // the copy atomically *per system call*, so one call per line means workers interleave
            // whole records. `write_all` loops on a short write, which would split a line across
            // two calls and let another worker's line land in the middle of it.
            //
            // (An earlier comment here justified this with PIPE_BUF. That was wrong: PIPE_BUF
            // bounds atomic writes to PIPES, not regular files. The property being relied on is
            // O_APPEND's atomic offset-plus-write, which has no such size bound in practice but is
            // also not unlimited — hence treating a short write as an error rather than looping.)
            //
            // After a short one this event would be glued to the cut line and neither could be read.
            // The newline goes into the same call, and only the sink that was cut short knows of it:
            // looking at the end of the file would race with the other workers.
            let ended;
            let line = if self.log_cut {
                ended = format!("\n{line}");
                &ended
            } else {
                line
            };
            match file.write(line.as_bytes()) {
                Ok(n) if n == line.len() => {
                    self.log_cut = false;
                    return true;
                }
                Ok(n) => {
                    self.log_cut = true;
                    self.log_write_errors += 1;
                    self.log_failure = "a line was cut short, is the disk full?".to_string();
                    log_error(
                        &format!(
                            "short write to the event log ({n} of {} bytes); the record may be truncated",
                            line.len()
                        ),
                        true,
                    )
                }
                Err(e) => {
                    self.log_write_errors += 1;
                    self.log_failure = e.to_string();
                    log_error(&format!("unable to write event log ({e})"), true)
                }
            }
        }
        false
    }

    /// `severity_for` for a whole event: a request that came from outside says that somebody tries, not that
    /// anything of ours is infected, so the name of a malware in it is at most medium, unless the server
    /// answered with a 2xx. As core/verdict.py:severity and engine.js:severityOfRow.
    pub fn severity_of(&self, event: &Event) -> Severity {
        match self.severity_for(&event.info, &event.reference) {
            Severity::High if tried(event) => Severity::Medium,
            severity => severity,
        }
    }

    /// Matched against "<info> <reference>". Whether a verdict was corroborated lives in the
    /// reference, and REMOTE_SEVERITY_REGEX has to see it to rank a heuristic guess below a feed
    /// hit the way the dashboard does - `core/log.py:severity_of()` does the same.
    pub fn severity_for(&self, info: &str, reference: &str) -> Severity {
        let Some(re) = &self.cfg.severity_regex else {
            return Severity::Medium;
        };
        match re.captures(&format!("{info} {reference}")) {
            Ok(Some(caps)) => {
                for name in ["low", "medium", "high"] {
                    if caps.name(name).is_some() {
                        return match name {
                            "low" => Severity::Low,
                            "high" => Severity::High,
                            _ => Severity::Medium,
                        };
                    }
                }
                Severity::Medium
            }
            _ => Severity::Medium,
        }
    }

    /// `core/log.py:_trails_signature_id()` — the trails file's ctime date, refreshed at
    /// most every 5 minutes.
    fn trails_signature_id(&mut self) -> String {
        let stale = match &self.signature_id {
            None => true,
            Some((_, at)) => at.elapsed().as_secs() >= 300,
        };
        if stale {
            let value = trails_ctime_date(&self.cfg.trails_file);
            self.signature_id = Some((value, Instant::now()));
        }
        self.signature_id.as_ref().map(|(v, _)| v.clone()).unwrap_or_default()
    }

    fn cef_line(&mut self, event: &Event, severity: Severity) -> String {
        let signature_id = self.trails_signature_id();
        let extension = format!(
            "src={} spt={} dst={} dpt={} trail={} ref={}",
            event.src_ip,
            event.src_port.as_plain(),
            event.dst_ip.as_plain(),
            event.dst_port.as_plain(),
            cef_escape(&event.trail.as_plain(), true),
            cef_escape(&event.reference, true)
        );
        format!(
            "{syslog_time} {host} CEF:0|{vendor}|{product}|{version}|{signature_id}|{name}|{severity}|{extension}",
            syslog_time = syslog_time_string(event.sec),
            host = self.cfg.hostname,
            vendor = settings::NAME,
            product = "sensor",
            version = settings::VERSION,
            signature_id = signature_id,
            name = cef_escape(&event.info_text(), false),
            severity = severity.cef_value(),
            extension = extension
        )
    }

    /// Address for `endpoint`, or None while its name is not known yet.
    ///
    /// Never looked up here: getaddrinfo blocks for the whole resolver timeout, and this is the
    /// capture thread. Started with DNS down, the sensor wrote 3 of 900 events, locally too.
    ///
    /// Known-good addresses live in `resolved()`, which `spawn_resolver` refreshes off the capture
    /// thread. Each sink used to keep its own copy for the life of the process: when the server's
    /// address changed, heartbeats (resolved fresh) reached the new one and showed the sensor
    /// alive, while every event went to the old one - and a UDP send to it still succeeded.
    fn endpoint_addr(&mut self, endpoint: &str) -> Option<SocketAddr> {
        if let Some(addr) = resolved_endpoint(endpoint) {
            return Some(addr);
        }
        if let Some(addr) = parse_endpoint_ip(endpoint) {
            publish_endpoint(endpoint, addr);
            return Some(addr);
        }
        log_error(&format!("the address of '{endpoint}' is not known (yet), so events do not reach it"), true);
        None
    }

    /// False when an event was lost: this one, or the one before it that this one was told about.
    fn send_datagram(&mut self, endpoint: &str, data: &[u8]) -> bool {
        let Some(addr) = self.endpoint_addr(endpoint) else {
            self.remote_log_errors += 1;
            return false;
        };

        let remote = self.remotes.entry(endpoint.to_string()).or_insert(Remote { addr, sock: None, failed: 0 });
        if remote.addr != addr {
            // `spawn_resolver` moved the endpoint: a connected socket only ever talks to one peer.
            remote.addr = addr;
            remote.sock = None;
        }
        if remote.sock.is_none() {
            remote.sock = connected_socket(addr);
        }
        let Some(s) = remote.sock.as_ref() else {
            // A socket that will not bind used to be swallowed by `.ok()` and an early return.
            log_error(&format!("unable to open a remote logging socket for '{endpoint}'"), true);
            self.remote_log_errors += 1;
            return false;
        };
        match s.send(data) {
            Ok(_) => {
                if remote.failed > 0 {
                    log_error(
                        &format!(
                            "sending to remote logging endpoint '{endpoint}' again after {} failed send(s)",
                            remote.failed
                        ),
                        false,
                    );
                    remote.failed = 0;
                }
                true
            }
            Err(e) => {
                // On a connected socket the usual error is ECONNREFUSED: the ICMP port-unreachable
                // for an EARLIER datagram, which nothing was listening for. That one is lost, so it
                // is counted - while it was invisible, a stopped server cost every event and
                // `events_written` kept climbing. This datagram was not sent: retry it once on a
                // fresh socket, exactly like `_send_datagram`.
                self.remote_log_errors += 1;
                if remote.failed == 0 {
                    // Once per outage, not per event; the recovery line above closes it.
                    log_error(&format!("unable to send to remote logging endpoint '{endpoint}' ({e})"), false);
                }
                remote.failed += 1;
                remote.sock = connected_socket(addr);
                let retried = remote.sock.as_ref().is_some_and(|f| f.send(data).is_ok());
                if !retried {
                    self.remote_log_errors += 1;
                }
                false
            }
        }
    }

    /// `core/log.py:flush_condensed_events()`
    pub fn flush_condensed(&mut self) {
        if self.condensed.is_empty() {
            self.last_condense_flush = Instant::now();
            return;
        }
        let snapshot: Vec<Vec<Event>> = self.condensed.drain().map(|(_, v)| v).collect();
        self.last_condense_flush = Instant::now();

        for events in snapshot {
            if let Some(merged) = merge_events(&events) {
                self.log_event(&merged, false, true);
            }
        }
    }

    /// Flush the condense buffer if `CONDENSED_EVENTS_FLUSH_PERIOD` has elapsed. Called from the
    /// worker loop on a coarse counter, so the hot path pays nothing per packet.
    pub fn maybe_flush_condensed(&mut self) {
        if self.condensed.is_empty() {
            return;
        }
        if self.last_condense_flush.elapsed().as_secs() >= settings::CONDENSED_EVENTS_FLUSH_PERIOD {
            self.flush_condensed();
        }
    }

    /// Emit throttle summaries whose window has closed. `now` is the sensor's current second
    /// (packet clock while replaying, wall clock while live), so a burst that simply STOPS is
    /// still reported instead of sitting in the buffer until shutdown.
    pub fn flush_throttled(&mut self, now: u64) {
        for summary in self.throttle.flush_due(now) {
            self.write_line(&summary);
        }
    }

    /// Emit every held summary, window or no window (shutdown).
    pub fn flush_throttled_all(&mut self) {
        for summary in self.throttle.flush_all() {
            self.write_line(&summary);
        }
    }

    /// Events held back by the throttle, and summary lines emitted for them.
    /// Distinct condense groups currently buffered (bounded by `MAX_CONDENSED_KEYS`).
    pub fn condensed_len(&self) -> usize {
        self.condensed.len()
    }

    pub fn throttle_stats(&self) -> (u64, u64, usize, u64) {
        (self.throttle.suppressed, self.throttle.summaries, self.throttle.tracked_keys(), self.throttle.evicted)
    }
}

/// The event log of the day `sec` is in.
pub fn day_log(log_dir: &Path, sec: u64) -> PathBuf {
    log_dir.join(format!("{}.log", local_date_string(sec).as_str()))
}

/// Opens an event log for appending, making it when it is not there.
///
/// ONE atomic open. The previous exists()-then-File::create() sequence was a race between workers: each has
/// its own sink, so two could both find the file missing at a day boundary and the second `File::create`
/// would TRUNCATE events the first had already written. `create(true).append(true)` with the mode set in the
/// same call cannot truncate, and gives core/log.py's 0644 on creation without a second syscall.
pub fn open_log(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    // Unix extensions; on Windows the file inherits the directory's ACL and there is no mode to request.
    // Whoever owns LOG_DIR could point a root sensor at any file, hence no links.
    #[cfg(unix)]
    options.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    options.open(path)
}

/// Adds `event` to a group that becomes one line. Past `MAX_CONDENSED_EVENTS` only its time and its count are
/// kept, on the last one.
pub fn collect(group: &mut Vec<Event>, event: &Event) {
    let full = group.len() >= settings::MAX_CONDENSED_EVENTS;
    match group.last_mut() {
        Some(last) if full => {
            (last.sec, last.usec) = (event.sec, event.usec);
            last.count += event.count;
        }
        _ => group.push(event.clone()),
    }
}

/// Collapse several events for one `(src_ip, trail)` into a single event, the way
/// `core/log.py:flush_condensed_events()` does: fields that differ across the group become a
/// comma-joined, sorted list IN PLACE. The line keeps its eleven columns, so nothing downstream
/// (the Maltrail server, `fail2ban`, a SIEM) needs to know that aggregation happened.
///
/// Returns `None` for an empty group.
pub fn merge_events(events: &[Event]) -> Option<Event> {
    let first = events.first()?;
    let mut merged = first.clone();
    merged.count = events.iter().map(|e| e.count).sum();
    let mut sets: [std::collections::BTreeSet<Field>; 4] = Default::default();
    let mut condensed = false;

    for current in events.iter().skip(1) {
        for (j, set) in sets.iter_mut().enumerate() {
            let (cur, base) = match j {
                0 => (&current.src_port, &merged.src_port),
                1 => (&current.dst_ip, &merged.dst_ip),
                2 => (&current.dst_port, &merged.dst_port),
                _ => (&current.proto, &merged.proto),
            };
            if cur != base {
                condensed = true;
                if set.is_empty() {
                    set.insert(base.clone());
                }
                set.insert(cur.clone());
            }
        }
    }

    if condensed {
        for (j, set) in sets.iter().enumerate() {
            if set.is_empty() {
                continue;
            }
            // ','.join(str(_) for _ in sorted(set))
            // A set may mix int and str (e.g. an ICMP '-' port beside a numeric one); the Field
            // ordering used here is total, so the record is still emitted.
            let joined = set.iter().map(|f| f.as_plain()).collect::<Vec<_>>().join(",");
            let field = Field::Text(joined);
            match j {
                0 => merged.src_port = field,
                1 => merged.dst_ip = field,
                2 => merged.dst_port = field,
                _ => merged.proto = field,
            }
        }
    }
    Some(merged)
}

impl OutputConfig {
    fn condense_on_info(&self, info: &str) -> bool {
        settings::statics().condense_on_info.is_match(info)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    fn cef_value(self) -> u8 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
        }
    }
}

/// `core/log.py:_cef_escape()`
pub fn cef_escape(value: &str, extension: bool) -> String {
    let mut out = value.replace('\\', "\\\\");
    out = if extension { out.replace('=', "\\=") } else { out.replace('|', "\\|") };
    out.replace(crate::event::is_control, " ")
}

/// `json.dumps(OrderedDict(...))` with CPython's default separators and `ensure_ascii`.
/// The on-disk form: `logstash_line()` plus `time`, which carries the microseconds.
///
/// Byte-identical to `core/log.py:event_json(..., localtime)`, pinned by `tests/vectors.rs`.
fn tried(event: &Event) -> bool {
    let ours = |ip: &str| crate::addr::parse_canonical_ip(ip).map(|ip| ip.is_local());
    matches!(event.trail_type, "URL" | "HTTP" | "UA" | "PATH")
        && !event.reference.contains("custom")
        && !event.trail.as_plain().contains(" (HTTP 2")
        && event.src_ip.split(',').all(|ip| ours(ip) == Some(false))
        && event.dst_ip.as_plain().split(',').all(|ip| ip == "\u{2026}" || ours(ip) == Some(true))
}

pub fn local_json_line(event: &Event, severity: Severity, sensor: &str, localtime: &str) -> String {
    json_event(event, severity, sensor, Some(localtime))
}

pub fn logstash_line(event: &Event, severity: Severity, hostname: &str) -> String {
    json_event(event, severity, hostname, None)
}

fn json_event(event: &Event, severity: Severity, sensor: &str, localtime: Option<&str>) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    json_kv_raw(&mut out, "timestamp", &event.sec.to_string(), true);
    if let Some(localtime) = localtime {
        json_kv_str(&mut out, "time", localtime, false);
    }
    json_kv_str(&mut out, "sensor", sensor, false);
    json_kv_str(&mut out, "severity", severity.label(), false);
    json_kv_str(&mut out, "src_ip", &event.src_ip, false);
    json_kv_field(&mut out, "src_port", &event.src_port);
    json_kv_field(&mut out, "dst_ip", &event.dst_ip);
    json_kv_field(&mut out, "dst_port", &event.dst_port);
    json_kv_field(&mut out, "proto", &event.proto);
    json_kv_str(&mut out, "type", event.trail_type, false);
    json_kv_field(&mut out, "trail", &event.trail);
    json_kv_str(&mut out, "info", &event.info_text(), false);
    json_kv_str(&mut out, "reference", &event.reference, false);
    out.push('}');
    out
}

fn json_kv_raw(out: &mut String, key: &str, raw: &str, first: bool) {
    if !first {
        out.push_str(", ");
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\": ");
    out.push_str(raw);
}

fn json_kv_str(out: &mut String, key: &str, value: &str, first: bool) {
    if !first {
        out.push_str(", ");
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\": ");
    json_escape(out, value);
}

fn json_kv_field(out: &mut String, key: &str, field: &Field) {
    out.push_str(", \"");
    out.push_str(key);
    out.push_str("\": ");
    match field {
        Field::Int(i) => out.push_str(&i.to_string()),
        Field::Text(s) => json_escape(out, s),
    }
}

fn json_escape(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x80 => out.push(c),
            // ensure_ascii=True: non-ASCII is escaped, with surrogate pairs above BMP
            c => {
                let cp = c as u32;
                if cp <= 0xffff {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    let v = cp - 0x10000;
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff)));
                }
            }
        }
    }
    out.push('"');
}

fn trails_ctime_date(path: &Path) -> String {
    // Unix ctime is inode-change time, which is what "when did this trail set last change" means
    // here. Windows has no equivalent, so modification time answers the same question there - it
    // moves whenever the updater rewrites the file, which is the only way the set changes.
    #[cfg(unix)]
    fn changed_at(md: &std::fs::Metadata) -> Option<u64> {
        Some(md.ctime() as u64)
    }
    #[cfg(not(unix))]
    fn changed_at(md: &std::fs::Metadata) -> Option<u64> {
        md.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
    }

    let sec = std::fs::metadata(path)
        .ok()
        .and_then(|md| changed_at(&md))
        .unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    local_date_string(sec).as_str().to_string()
}

// --- liveness heartbeat ----------------------------------------------------------
//
// A stopped sensor and a sensor with nothing to report are the same thing on the server: neither
// sends anything. That is maltrail issue #19627 - a sensor broken by an update went unnoticed for
// weeks, because "no alerts lately" is also what a healthy quiet link looks like. So say so
// periodically, on the channel that is already configured, already resolved and already
// authenticated when `LOG_SERVER_SECRET` is set.
//
// `core/log.py:heartbeat_event()` is the receiving half.

/// The payload: `<epoch_sec> !HB <sensor> <version> <uptime_s> <sent> <captured> <dropped>`,
/// `<sent>` being `LOG_SERVER_SENT` and the last two libpcap's received and dropped counts
/// (kernel + interface) since start, summed over workers - so the server can see a sensor that is
/// up but losing packets. Each was added at the end so an older server still reads the sensor,
/// version and liveness; it reads the uptime as unknown, since its last field is no longer a number.
/// Then `key=value` fields in any order (`Beat`), of which a server takes the ones it knows.
///
/// It must lead with the epoch second, because `mts_open` refuses to verify a signed payload that
/// does not - which gives a heartbeat the same replay bound an event gets. `!HB` cannot collide
/// with an event: the token after the second is a quoted local timestamp there.
///
/// The sensor name comes from `SENSOR_NAME` (`$HOSTNAME` by default), so it can contain anything a
/// hostname can. A space would shift every field after it, so the name is reduced to the
/// characters the receiver keeps anyway rather than sent as-is and silently misparsed.
fn heartbeat_name(sensor: &str) -> String {
    let name: String = sensor.chars().filter(|c| c.is_alphanumeric() || ".:@+-_".contains(*c)).take(64).collect();
    if name.is_empty() {
        "-".to_string()
    } else {
        name
    }
}

/// What a sensor says of itself in a heartbeat: is it capturing, on every interface, with trails, and does
/// what it finds get anywhere. A sensor that failed at one of these was "online" all the same.
#[derive(Debug, Clone, Copy, Default)]
pub struct Beat {
    pub captured: u64,
    pub dropped: u64,
    pub unwritten: u64,
    pub workers_alive: usize,
    pub workers: usize,
    pub trails: u64,
    /// Seconds (`trailupdate::trails_age_secs`); left out without a trails file.
    pub trails_age: Option<u64>,
    /// Of ours, in a day (`state::Seen`); 0 when none has a private address, and left out then.
    pub devices: u64,
}

pub fn heartbeat_payload(sensor: &str, now: u64, uptime: u64, sent: u64, beat: Beat) -> Vec<u8> {
    let name = heartbeat_name(sensor);
    let Beat { captured, dropped, unwritten, workers_alive, workers, trails, trails_age, devices } = beat;
    let age = trails_age.map(|age| format!(" trails_age={age}")).unwrap_or_default();
    let devices = if devices > 0 { format!(" devices={devices}") } else { String::new() };
    format!(
        "{now} !HB {name} {} {uptime} {sent} {captured} {dropped} unwritten={unwritten} \
         workers={workers_alive}/{workers} trails={trails}{age}{devices}",
        settings::VERSION
    )
    .into_bytes()
}

/// Announce this sensor to `LOG_SERVER` every `period` seconds. Without a `LOG_SERVER` - the
/// single-host install, where the server reads the same `LOG_DIR` - the beat is written to
/// `LOG_DIR/<sensor>.heartbeat` instead; that install used to have no liveness at all, so a dead
/// local sensor looked exactly like a quiet network. `HEARTBEAT_PERIOD 0` switches both off.
pub fn spawn_heartbeat(
    cfg: Arc<OutputConfig>,
    period: u64,
    shutdown: Arc<AtomicBool>,
    beat: impl Fn() -> Beat + Send + 'static,
) {
    let endpoint = cfg.log_server.clone();
    if period == 0 || (endpoint.is_none() && cfg.disable_local_log_storage) {
        return;
    }

    std::thread::Builder::new()
        .name("heartbeat".into())
        .spawn(move || {
            let started = Instant::now();
            // Beat once at startup rather than after the first period: a sensor that comes up and
            // dies inside five minutes would otherwise never have said it existed at all.
            let mut next = Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(500));
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if Instant::now() < next {
                    continue;
                }
                next = Instant::now() + Duration::from_secs(period);
                match &endpoint {
                    Some(endpoint) => send_heartbeat(&cfg, endpoint, started.elapsed().as_secs(), beat()),
                    None => write_heartbeat(&cfg, started.elapsed().as_secs(), beat()),
                }
            }
        })
        .ok();
}

/// One heartbeat into `LOG_DIR/<sensor>.heartbeat`, via a rename so the server never reads half of
/// it. The server takes the file's mtime as last seen (same host, same clock). Failure is silent for
/// the same reason a lost datagram is: it shows on the server as the silence it is.
fn write_heartbeat(cfg: &OutputConfig, uptime: u64, beat: Beat) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let payload = heartbeat_payload(&cfg.sensor_name, now, uptime, 0, beat);
    let path = cfg.log_dir.join(format!("{}.heartbeat", heartbeat_name(&cfg.sensor_name)));
    let tmp = path.with_extension("heartbeat.tmp");
    // create_new, and what is there goes first: a link left under this name is not followed.
    let _ = std::fs::remove_file(&tmp);
    let written =
        OpenOptions::new().write(true).create_new(true).open(&tmp).and_then(|mut f| f.write_all(payload.as_ref()));
    if written.is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// One heartbeat, on its own short-lived socket.
///
/// A fresh socket per beat costs a syscall every few minutes and removes the whole class of
/// problems `EventSink` has to handle on the event path - a cached address gone stale, a socket
/// surviving a network change. Failure is deliberately silent: the only thing a heartbeat that
/// cannot be delivered proves is that the server will not see this sensor, which is precisely
/// what the server is meant to notice.
fn send_heartbeat(cfg: &OutputConfig, endpoint: &str, uptime: u64, beat: Beat) {
    let Some(addr) = resolve_endpoint(endpoint) else { return };
    // Events follow the address the heartbeat just reached, so the two cannot disagree.
    publish_endpoint(endpoint, addr);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let payload = heartbeat_payload(&cfg.sensor_name, now, uptime, LOG_SERVER_SENT.load(Ordering::Relaxed), beat);
    let data = match &cfg.log_server_secret {
        Some(secret) => mts_sign(secret, &payload),
        None => payload,
    };
    let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    if let Ok(sock) = UdpSocket::bind(bind) {
        let _ = sock.send_to(&data, addr);
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::{heartbeat_payload, Beat};

    const BEAT: Beat = Beat {
        captured: 1000,
        dropped: 12,
        unwritten: 45,
        workers_alive: 1,
        workers: 2,
        trails: 88109,
        trails_age: Some(3600),
        devices: 42,
    };
    const FACTS: &str = "1000 12 unwritten=45 workers=1/2 trails=88109 trails_age=3600 devices=42";

    /// The shape `core/log.py:heartbeat_event()` parses, and `mts_open()` requires. A payload that
    /// does not lead with the epoch second is refused outright when the channel is signed, and a
    /// sensor name carrying a space would shift the version and uptime into the wrong fields -
    /// both of which fail as a sensor that looks fine and is simply never listed.
    #[test]
    fn the_payload_is_what_the_server_parses() {
        let payload = heartbeat_payload("box-1", 1786091293, 4242, 17, BEAT);
        let text = String::from_utf8(payload).unwrap();
        assert_eq!(text, format!("1786091293 !HB box-1 {} 4242 17 {FACTS}", crate::settings::VERSION));

        let fields: Vec<&str> = text.split(' ').collect();
        assert_eq!(fields.len(), 13);
        assert!(
            fields[0].chars().all(|c| c.is_ascii_digit()),
            "mts_open refuses a payload without a leading epoch second"
        );
        assert_eq!(fields[1], "!HB");
    }

    /// The whole path, on a real socket: an announcement arrives without waiting out a period,
    /// and it is signed the way the server demands when `LOG_SERVER_SECRET` is set. A heartbeat
    /// that failed the MAC check would be dropped in silence at the other end - which looks
    /// exactly like the dead sensor this feature exists to reveal.
    #[test]
    fn a_heartbeat_reaches_the_log_server_signed() {
        use std::net::UdpSocket;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let server = UdpSocket::bind("127.0.0.1:0").expect("bind a listener");
        server.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
        let endpoint = server.local_addr().unwrap().to_string();

        let cfg = Arc::new(super::OutputConfig {
            sensor_name: "e2e-probe".to_string(),
            log_dir: std::env::temp_dir(),
            trails_file: std::env::temp_dir().join("trails.csv"),
            disable_local_log_storage: false,
            local_log_json: false,
            console: false,
            log_server: Some(endpoint),
            log_server_secret: Some("s3cret".to_string()),
            syslog_server: Vec::new(),
            logstash_server: Vec::new(),
            severity_regex: None,
            throttle: crate::throttle::ThrottleConfig::default(),
            hostname: "harness".to_string(),
            ignore: crate::ignore::IgnoreRules::default(),
            whitelist: Arc::new(crate::whitelist::Whitelist::default()),
            show_debug: false,
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        // A long period: what is under test is that the FIRST beat does not wait for it.
        super::spawn_heartbeat(cfg, 3600, shutdown.clone(), || BEAT);

        let mut buf = [0u8; 512];
        let (n, _) = server.recv_from(&mut buf).expect("no heartbeat arrived");
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);

        let datagram = &buf[..n];
        assert!(datagram.starts_with(b"MTS1 "), "an unsigned heartbeat is dropped by a server with a secret");
        let payload = &datagram[38..];
        assert_eq!(super::mts_sign("s3cret", payload), datagram, "the MAC does not cover the payload sent");

        let text = String::from_utf8(payload.to_vec()).unwrap();
        let fields: Vec<&str> = text.split(' ').collect();
        assert_eq!(fields.len(), 13, "unexpected heartbeat shape: {text}");
        assert_eq!(fields[6..].join(" "), FACTS, "capture counts not carried: {text}");
        assert_eq!(fields[1], "!HB");
        assert_eq!(fields[2], "e2e-probe");
        assert_eq!(fields[3], crate::settings::VERSION);
    }

    /// No LOG_SERVER: the single-host install. The beat goes to LOG_DIR, where the server reads it.
    #[test]
    fn without_a_log_server_the_heartbeat_is_a_file_in_log_dir() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("mt-hb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = |disabled: bool, name: &str| {
            Arc::new(super::OutputConfig {
                sensor_name: name.to_string(),
                log_dir: dir.clone(),
                trails_file: dir.join("trails.csv"),
                disable_local_log_storage: disabled,
                local_log_json: false,
                console: false,
                log_server: None,
                log_server_secret: None,
                syslog_server: Vec::new(),
                logstash_server: Vec::new(),
                severity_regex: None,
                throttle: crate::throttle::ThrottleConfig::default(),
                hostname: "harness".to_string(),
                ignore: crate::ignore::IgnoreRules::default(),
                whitelist: Arc::new(crate::whitelist::Whitelist::default()),
                show_debug: false,
            })
        };
        // a link under the name it writes first, as whoever owns LOG_DIR could leave for a root sensor
        #[cfg(unix)]
        {
            std::fs::write(dir.join("victim"), "untouched").unwrap();
            let _ = std::os::unix::fs::symlink(dir.join("victim"), dir.join("localbox.heartbeat.tmp"));
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        super::spawn_heartbeat(cfg(false, "local box"), 3600, shutdown.clone(), || BEAT);
        super::spawn_heartbeat(cfg(true, "nowhere"), 3600, shutdown.clone(), || BEAT);

        let file = dir.join("localbox.heartbeat");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !file.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        let text = std::fs::read_to_string(&file).expect("no heartbeat file was written");
        let fields: Vec<&str> = text.split(' ').collect();
        assert_eq!((fields.len(), fields[1], fields[2]), (13, "!HB", "localbox"), "unexpected heartbeat: {text}");
        assert_eq!(&fields[6..8], ["1000", "12"]);
        #[cfg(unix)]
        assert_eq!(std::fs::read_to_string(dir.join("victim")).unwrap(), "untouched");
        assert!(!dir.join("nowhere.heartbeat").exists(), "no local storage, no LOG_DIR to write to");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hostname_cannot_shift_the_fields() {
        // SENSOR_NAME is $HOSTNAME by default, so it is whatever the host is called.
        let text = String::from_utf8(heartbeat_payload("two words\tand a tab", 1, 0, 0, BEAT)).unwrap();
        assert_eq!(text.split(' ').count(), 13, "a name with spaces must not add fields");
        assert!(text.contains("!HB twowordsandatab "));

        let text = String::from_utf8(heartbeat_payload("", 1, 0, 0, BEAT)).unwrap();
        assert!(text.contains("!HB - "), "an empty name must still occupy its field: {text}");

        let long = String::from_utf8(heartbeat_payload(&"n".repeat(500), 1, 0, 0, BEAT)).unwrap();
        assert_eq!(long.split(' ').nth(2).unwrap().len(), 64, "the name must be capped, not sent whole");
    }
}

/// Remote endpoint addresses, shared by every sink and kept current by `spawn_resolver`.
fn resolved() -> &'static std::sync::RwLock<HashMap<String, SocketAddr>> {
    static RESOLVED: OnceLock<std::sync::RwLock<HashMap<String, SocketAddr>>> = OnceLock::new();
    RESOLVED.get_or_init(Default::default)
}

fn resolved_endpoint(endpoint: &str) -> Option<SocketAddr> {
    resolved().read().ok()?.get(endpoint).copied()
}

fn publish_endpoint(endpoint: &str, addr: SocketAddr) {
    if let Ok(mut map) = resolved().write() {
        if map.get(endpoint) != Some(&addr) {
            map.insert(endpoint.to_string(), addr);
        }
    }
}

/// How often `spawn_resolver` looks the remote endpoints up again.
const RESOLVE_PERIOD: Duration = Duration::from_secs(60);
const RESOLVE_RETRY: Duration = Duration::from_secs(5);

/// Re-resolve every remote endpoint (`LOG_SERVER`, `SYSLOG_SERVER`, `LOGSTASH_SERVER`) every
/// `RESOLVE_PERIOD`, on this thread rather than a capture thread: getaddrinfo blocks, for the
/// whole resolver timeout during a DNS outage. Every few seconds until all are
/// known. A failed lookup keeps the last good address - a DNS blip should not stop delivery to a
/// server that has not moved.
pub fn spawn_resolver(cfg: Arc<OutputConfig>, shutdown: Arc<AtomicBool>, wait: bool) {
    let endpoints: Vec<String> =
        cfg.log_server.iter().chain(cfg.syslog_server.iter()).chain(cfg.logstash_server.iter()).cloned().collect();
    if endpoints.is_empty() {
        return;
    }
    // A replay is over before a lookup on the side would be.
    for endpoint in endpoints.iter().filter(|_| wait) {
        if let Some(addr) = resolve_endpoint(endpoint) {
            publish_endpoint(endpoint, addr);
        }
    }
    std::thread::Builder::new()
        .name("resolver".into())
        .spawn(move || {
            let mut next = Instant::now();
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if Instant::now() >= next {
                    for endpoint in &endpoints {
                        if let Some(addr) = resolve_endpoint(endpoint) {
                            publish_endpoint(endpoint, addr);
                        }
                    }
                    let known = endpoints.iter().all(|e| resolved_endpoint(e).is_some());
                    next = Instant::now() + if known { RESOLVE_PERIOD } else { RESOLVE_RETRY };
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        })
        .ok();
}

/// The address of an endpoint given as one.
fn parse_endpoint_ip(endpoint: &str) -> Option<SocketAddr> {
    let (host, port) = parse_host_port(endpoint);
    Some(SocketAddr::new(host.split('%').next()?.parse().ok()?, port?))
}

fn resolve_endpoint(endpoint: &str) -> Option<SocketAddr> {
    let (host, port) = parse_host_port(endpoint);
    let port = port?;
    if host.is_empty() {
        return None;
    }
    // Strip a scope-id suffix ("fe80::1%eno1"), which ToSocketAddrs cannot parse.
    let host = host.split('%').next().unwrap_or(&host);
    let all: Vec<SocketAddr> = (host, port).to_socket_addrs().ok()?.collect();
    ipv4_first(&all)
}

/// A server listens on IPv4 by default, and for a name with both kinds of address everything went to IPv6.
fn ipv4_first(all: &[SocketAddr]) -> Option<SocketAddr> {
    all.iter().find(|a| a.is_ipv4()).or(all.first()).copied()
}

// --- error log -------------------------------------------------------------------

struct ErrorLog {
    path: PathBuf,
    file: Option<File>,
    seen: std::collections::HashSet<String>,
    show_debug: bool,
}

static ERROR_LOG: OnceLock<Mutex<ErrorLog>> = OnceLock::new();

/// `core/log.py:get_error_log_handle()` — must run before workers start.
/// Free bytes available to an unprivileged process on the filesystem holding `path`.
///
/// Maltrail is an IDS: its event logs are evidence, and the sensor deliberately never deletes
/// them. That makes a full disk a real operating condition rather than a hypothetical, and a
/// full disk is the worst kind of sensor failure — appends start failing, detections are lost,
/// and the only outward sign is that alerts stopped, which looks exactly like a quiet network.
///
/// So the free space is measured and exported, and the operator is expected to alert on it
/// LONG before it matters. `f_bavail`, not `f_bfree`: the root-reserved blocks are not available
/// to the `maltrail` user the shipped unit runs as.
/// Free space on the volume holding `path`.
///
/// Event logs are evidence and the sensor never deletes them, so a full disk loses detections
/// while the process still looks healthy. Returning None here - the first answer, on the grounds
/// that it needed a Windows API crate - traded that warning away for nothing: `-T` on Windows
/// printed "free space could not be determined" and the disk check never ran. GetDiskFreeSpaceExW
/// lives in kernel32, which is linked already.
#[cfg(windows)]
pub fn free_bytes(path: &Path) -> Option<u64> {
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }

    // The path has to exist as a directory for the call to resolve a volume, and it is UTF-16 and
    // NUL-terminated. A path with an interior NUL cannot name a file, so it is rejected here
    // rather than truncated into a different path.
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);

    let mut free_to_caller: u64 = 0;
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call, and each out
    // parameter points at a live u64. The two we do not need are passed as null, which the API
    // documents as permitted.
    let ok =
        unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_to_caller, std::ptr::null_mut(), std::ptr::null_mut()) }
            != 0;
    // Deliberately the caller's quota rather than the volume total: on a disk with a quota it is
    // the number that decides whether the next event log can be written, which is the question
    // this is asked.
    if ok {
        Some(free_to_caller)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn free_bytes(path: &Path) -> Option<u64> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: `c_path` is a valid NUL-terminated string and `st` is a correctly sized,
    // zero-initialised statvfs that the call fills in.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    // f_frsize is the fragment size the block counts are expressed in. The casts are u64->u64
    // on the 64-bit targets we ship, but statvfs uses c_ulong: they are load-bearing for anyone
    // building from source on a 32-bit platform.
    #[allow(clippy::unnecessary_cast)]
    (st.f_frsize as u64).checked_mul(st.f_bavail as u64)
}

fn open_error_log(path: &Path) -> Option<File> {
    #[cfg(unix)]
    let file = {
        // Never through a link: the folder belongs to the service's user, and this may run as root.
        let file =
            OpenOptions::new().append(true).create(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(path).ok();
        if let (Some(file), Some(log_dir)) = (&file, path.parent()) {
            share_error_log(file, log_dir);
        }
        file
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().append(true).create(true).open(path).ok();
    file
}

pub fn init_error_log(log_dir: &Path, show_debug: bool) {
    let path = log_dir.join("error.log");
    let file = open_error_log(&path);
    let _ = ERROR_LOG.set(Mutex::new(ErrorLog { path, file, seen: Default::default(), show_debug }));
}

/// Rotated or deleted: every later message went to the old file.
#[cfg(unix)]
fn is_moved(file: &File, path: &Path) -> bool {
    match (file.metadata(), path.symlink_metadata()) {
        (Ok(ours), Ok(there)) => (ours.dev(), ours.ino()) != (there.dev(), there.ino()),
        _ => true,
    }
}

/// error.log is shared with the server, which writes the same file and may run as another user.
/// It used to be created 0666 for that, so any local account could append forged lines to it or
/// fill the disk through it. Now 0644, owned by whoever owns the log directory (the account both
/// run as); a root process hands its file over instead of leaving the other one locked out. An
/// existing world-writable file is tightened the same way. `core/log.py` does the same.
#[cfg(unix)]
fn share_error_log(file: &File, log_dir: &Path) {
    // SAFETY: geteuid() has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        if let Ok(dir) = std::fs::metadata(log_dir) {
            let _ = std::os::unix::fs::fchown(file, Some(dir.uid()), Some(dir.gid()));
        }
    }
    if let Ok(meta) = file.metadata() {
        if meta.mode() & 0o002 != 0 {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o755));
        }
    }
}

/// `core/log.py:log_error()`
pub fn log_error(msg: &str, single: bool) {
    let Some(lock) = ERROR_LOG.get() else {
        crate::ceprintln!("[!] {msg}");
        return;
    };
    let Ok(mut state) = lock.lock() else { return };
    if single && !state.seen.insert(msg.to_string()) {
        return;
    }
    if state.show_debug {
        crate::ceprintln!("[!] {msg}");
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let stamp = local_time_string(now, 0);
    let stamp = &stamp.as_str()[..19]; // TIME_FORMAT has no microseconds
    let show_debug = state.show_debug;
    #[cfg(unix)]
    if state.file.as_ref().is_some_and(|f| is_moved(f, &state.path)) {
        state.file = open_error_log(&state.path);
    }
    match state.file.as_mut() {
        // A full disk refuses this file too, and that is the one thing it had to say.
        Some(file) => {
            if file.write_all(format!("{stamp} {msg}\n").as_bytes()).is_err() && !show_debug {
                crate::ceprintln!("[!] {msg}");
            }
        }
        // Not ours to write (error.log belongs to the account the server runs as): stderr, which
        // a service manager keeps, rather than nowhere.
        None if !show_debug => crate::ceprintln!("[!] {msg}"),
        None => {}
    }
}

/// `core/log.py:create_log_directory()`
pub fn create_log_directory(log_dir: &Path) -> std::io::Result<()> {
    if !log_dir.is_dir() {
        std::fs::create_dir_all(log_dir)?;
        #[cfg(unix)]
        let _ = std::fs::set_permissions(log_dir, std::fs::Permissions::from_mode(0o755));
    }
    crate::cprintln!("[i] log folder: '{}'", log_dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{proto, trail_type};

    /// The same cases as tests/test_severity_parity.py:REQUESTS, which compares the two lists.
    #[test]
    fn a_request_from_outside_is_no_infection() {
        for (kind, src, dst, trail, reference, severity) in [
            (
                "URL",
                "45.146.55.185",
                "192.168.0.200",
                "(a.example)/systembc/password.php (HTTP 404)",
                "(static)",
                Severity::Medium,
            ),
            ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php", "(static)", Severity::Medium),
            (
                "URL",
                "172.71.247.142,2a02:8388::9",
                "10.0.0.1,10.0.0.2",
                "/systembc/password.php (HTTP 500)",
                "(static)",
                Severity::Medium,
            ),
            ("UA", "2a02:8388::9", "fd00::1", "evil agent", "(static)", Severity::Medium),
            ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php (HTTP 200)", "(static)", Severity::High),
            ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php (HTTP 404)", "(custom)", Severity::High),
            ("URL", "192.168.0.7", "45.146.55.185", "/systembc/password.php (HTTP 404)", "(static)", Severity::High),
            ("URL", "192.168.0.7", "192.168.0.200", "/systembc/password.php (HTTP 404)", "(static)", Severity::High),
            ("URL", "45.146.55.185", "8.8.8.8", "/systembc/password.php (HTTP 404)", "(static)", Severity::High),
            ("DNS", "45.146.55.185", "192.168.0.200", "evil.example", "(static)", Severity::High),
            ("IP", "45.146.55.185", "192.168.0.200", "45.146.55.185", "(static)", Severity::High),
            ("URL", "-", "192.168.0.200", "/systembc/password.php", "(static)", Severity::High),
        ] {
            let info = "systembc (malware)";
            let event = Event::new(1, 0, src, 1u16, dst, 80u16, "TCP", kind, trail, info, reference);
            assert_eq!(tried(&event), severity == Severity::Medium, "{kind} {src} {dst} {trail} {reference}");
        }
    }

    fn sample() -> Event {
        Event::new(
            1700000000,
            123456,
            "10.0.0.5",
            50000u16,
            "66.66.66.66",
            443u16,
            proto::TCP,
            trail_type::IP,
            "66.66.66.66",
            "malware (test)",
            "(static)",
        )
    }

    #[cfg(unix)]
    #[test]
    fn a_rotated_error_log_is_noticed() {
        let path = std::env::temp_dir().join(format!("mt-error-log-{}", std::process::id()));
        let file = open_error_log(&path).unwrap();
        assert!(!is_moved(&file, &path));
        let rotated = path.with_extension("1");
        std::fs::rename(&path, &rotated).unwrap();
        assert!(is_moved(&file, &path), "gone");
        let again = open_error_log(&path).unwrap();
        assert!(is_moved(&file, &path) && !is_moved(&again, &path), "another one in its place");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&rotated).unwrap();
    }

    #[test]
    fn cef_escaping() {
        assert_eq!(cef_escape("a|b", false), "a\\|b");
        assert_eq!(cef_escape("a=b", true), "a\\=b");
        assert_eq!(cef_escape("a\\b", false), "a\\\\b");
        assert_eq!(cef_escape("a\nb", false), "a b");
        // header escaping leaves '=' alone, extension escaping leaves '|' alone
        assert_eq!(cef_escape("a=b", false), "a=b");
        assert_eq!(cef_escape("a|b", true), "a|b");
    }

    #[test]
    fn logstash_field_order_and_types() {
        let line = logstash_line(&sample(), Severity::Medium, "box");
        assert_eq!(
            line,
            r#"{"timestamp": 1700000000, "sensor": "box", "severity": "medium", "src_ip": "10.0.0.5", "src_port": 50000, "dst_ip": "66.66.66.66", "dst_port": 443, "proto": "TCP", "type": "IP", "trail": "66.66.66.66", "info": "malware (test)", "reference": "(static)"}"#
        );
    }

    #[test]
    fn logstash_escapes_non_ascii_like_python() {
        let mut e = sample();
        e.info = "naïve \"quote\"".into();
        let line = logstash_line(&e, Severity::High, "box");
        assert!(line.contains(r#""info": "na\u00efve \"quote\"""#), "{line}");
    }

    #[cfg(unix)]
    #[test]
    fn the_event_log_survives_a_cut_line_and_a_deleted_file() {
        // The file size limit that stands in for a full disk is the whole process's: a child of its own.
        if std::env::var_os("MALTRAIL_TEST_CUT_LINE").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "output::tests::the_event_log_survives_a_cut_line_and_a_deleted_file"])
                .env("MALTRAIL_TEST_CUT_LINE", "1")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        let limit = |bytes: libc::rlim_t| unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let mut l = std::mem::zeroed::<libc::rlimit>();
            libc::getrlimit(libc::RLIMIT_FSIZE, &mut l);
            l.rlim_cur = bytes.min(l.rlim_max);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &l), 0);
        };
        let dir = std::env::temp_dir().join(format!("maltrail-event-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut sink = EventSink::new(Arc::new(OutputConfig {
            sensor_name: "log".to_string(),
            log_dir: dir.clone(),
            trails_file: dir.join("trails.csv"),
            disable_local_log_storage: false,
            local_log_json: false,
            console: false,
            log_server: None,
            log_server_secret: None,
            syslog_server: Vec::new(),
            logstash_server: Vec::new(),
            severity_regex: None,
            throttle: crate::throttle::ThrottleConfig::default(),
            hostname: "harness".to_string(),
            ignore: crate::ignore::IgnoreRules::default(),
            whitelist: Arc::new(crate::whitelist::Whitelist::default()),
            show_debug: false,
        }));
        let path = dir.join(format!("{}.log", local_date_string(1700000000).as_str()));
        limit(40);
        sink.write_line(&sample()); // cut short
        sink.write_line(&sample()); // refused
        limit(libc::RLIM_INFINITY);
        sink.write_line(&sample());
        sink.write_line(&sample());
        let text = std::fs::read_to_string(&path).unwrap();
        let whole = |text: &str| text.lines().filter(|l| l.starts_with('"') && l.ends_with("(static)")).count();
        assert_eq!((text.lines().count(), whole(&text)), (3, 2), "{text}");
        std::fs::remove_file(&path).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        sink.write_line(&sample());
        assert_eq!(whole(&std::fs::read_to_string(&path).expect("written into the deleted file")), 1);
        std::fs::remove_dir_all(&dir).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        sink.write_line(&sample());
        assert_eq!(whole(&std::fs::read_to_string(&path).expect("LOG_DIR was not made again")), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_sink_follows_a_server_that_moves() {
        // A name that cannot resolve, so the address is only ever what the resolver published -
        // here, two listeners standing in for the server before and after its address changed.
        let endpoint = "log-server-moves.invalid:8337";
        let before = UdpSocket::bind("127.0.0.1:0").unwrap();
        let after = UdpSocket::bind("127.0.0.1:0").unwrap();
        for s in [&before, &after] {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        }
        let cfg = Arc::new(OutputConfig {
            sensor_name: "moves".to_string(),
            log_dir: std::env::temp_dir(),
            trails_file: std::env::temp_dir().join("trails.csv"),
            disable_local_log_storage: true,
            local_log_json: false,
            console: false,
            log_server: Some(endpoint.to_string()),
            log_server_secret: None,
            syslog_server: Vec::new(),
            logstash_server: Vec::new(),
            severity_regex: None,
            throttle: crate::throttle::ThrottleConfig::default(),
            hostname: "harness".to_string(),
            ignore: crate::ignore::IgnoreRules::default(),
            whitelist: Arc::new(crate::whitelist::Whitelist::default()),
            show_debug: false,
        });
        let mut sink = EventSink::new(cfg);
        let mut buf = [0u8; 2048];

        publish_endpoint(endpoint, before.local_addr().unwrap());
        sink.log_event(&sample(), false, true);
        assert!(before.recv_from(&mut buf).is_ok(), "the first event did not reach the published address");

        publish_endpoint(endpoint, after.local_addr().unwrap());
        // A different event, so the throttle cannot fold it into the first.
        let moved = Event::new(
            1700000001,
            0,
            "10.0.0.6",
            50001u16,
            "66.66.66.67",
            443u16,
            proto::TCP,
            trail_type::IP,
            "66.66.66.67",
            "malware (test)",
            "(static)",
        );
        sink.log_event(&moved, false, true);
        assert!(after.recv_from(&mut buf).is_ok(), "after the address changed, events still went to the old one");
    }

    /// Every reader goes line by line, and all events of a day were on one: none of them was seen.
    #[test]
    fn json_events_are_written_one_per_line() {
        let dir = std::env::temp_dir().join(format!("maltrail-json-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Arc::new(OutputConfig {
            sensor_name: "json".to_string(),
            log_dir: dir.clone(),
            trails_file: dir.join("trails.csv"),
            disable_local_log_storage: false,
            local_log_json: true,
            console: false,
            log_server: None,
            log_server_secret: None,
            syslog_server: Vec::new(),
            logstash_server: Vec::new(),
            severity_regex: None,
            throttle: crate::throttle::ThrottleConfig::default(),
            hostname: "harness".to_string(),
            ignore: crate::ignore::IgnoreRules::default(),
            whitelist: Arc::new(crate::whitelist::Whitelist::default()),
            show_debug: false,
        });
        let mut sink = EventSink::new(cfg);
        sink.write_line(&sample());
        sink.write_line(&sample());
        let text =
            std::fs::read_to_string(dir.join(format!("{}.log", local_date_string(sample().sec).as_str()))).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(text.lines().filter(|line| line.starts_with('{') && line.ends_with('}')).count(), 2, "{text}");
    }

    /// A stopped server used to cost every event in silence: an unconnected `send_to` succeeds
    /// whether or not anything listens. Connected, the port-unreachable comes back as an error.
    /// Not on Windows: Wine (CI's Windows runner) never surfaces it on send, so there a stopped
    /// server stays as silent as it always was.
    #[cfg(not(windows))]
    #[test]
    fn a_closed_server_port_is_counted_and_recovery_is_seen() {
        let cfg = Arc::new(OutputConfig {
            sensor_name: "closed".to_string(),
            log_dir: std::env::temp_dir(),
            trails_file: std::env::temp_dir().join("trails.csv"),
            disable_local_log_storage: true,
            local_log_json: false,
            console: false,
            log_server: None,
            log_server_secret: None,
            syslog_server: Vec::new(),
            logstash_server: Vec::new(),
            severity_regex: None,
            throttle: crate::throttle::ThrottleConfig::default(),
            hostname: "harness".to_string(),
            ignore: crate::ignore::IgnoreRules::default(),
            whitelist: Arc::new(crate::whitelist::Whitelist::default()),
            show_debug: false,
        });
        let mut sink = EventSink::new(cfg);
        let mut buf = [0u8; 64];

        // Positive control: a listening port costs nothing and receives everything.
        let open = UdpSocket::bind("127.0.0.1:0").unwrap();
        open.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let endpoint = open.local_addr().unwrap().to_string();
        for _ in 0..5 {
            sink.send_datagram(&endpoint, b"event");
        }
        for _ in 0..5 {
            assert!(open.recv_from(&mut buf).is_ok(), "an event to a listening port did not arrive");
        }
        assert_eq!(sink.remote_log_errors, 0, "a listening server must not count as a failure");

        // The same port, now closed: every datagram after the first is refused by the time the
        // next one is sent (on loopback the ICMP is generated inside the send itself).
        drop(open);
        for _ in 0..5 {
            sink.send_datagram(&endpoint, b"event");
        }
        assert_eq!(sink.remote_log_errors, 4, "a closed server port was not reported");
        assert_eq!(sink.remotes[&endpoint].failed, 4);

        // Recovery: the server comes back on the same port. The first send still reports the
        // refusal of the last datagram sent while it was down; the next one delivers and closes the
        // outage.
        let back = UdpSocket::bind(endpoint.as_str()).unwrap();
        back.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sink.send_datagram(&endpoint, b"event");
        sink.send_datagram(&endpoint, b"event");
        assert_eq!(sink.remote_log_errors, 5);
        assert_eq!(sink.remotes[&endpoint].failed, 0, "delivery resumed but the outage was not closed");
        for _ in 0..2 {
            assert!(back.recv_from(&mut buf).is_ok(), "the restarted server did not receive");
        }
    }

    #[test]
    fn endpoint_resolution() {
        assert_eq!(resolve_endpoint("127.0.0.1:8337"), Some("127.0.0.1:8337".parse().unwrap()));
        assert_eq!(resolve_endpoint("[::1]:514"), Some("[::1]:514".parse().unwrap()));
        assert_eq!(resolve_endpoint("127.0.0.1"), None);
        let (six, four) = ("[::1]:514".parse().unwrap(), "127.0.0.1:514".parse().unwrap());
        assert_eq!((ipv4_first(&[six, four]), ipv4_first(&[six]), ipv4_first(&[])), (Some(four), Some(six), None));
        // the capture thread asks this one only: a name must not be looked up there
        for endpoint in ["127.0.0.1:8337", "[::1]:514"] {
            assert_eq!(parse_endpoint_ip(endpoint), resolve_endpoint(endpoint));
        }
        assert_eq!(parse_endpoint_ip("localhost:8337"), None);
        assert_eq!(parse_endpoint_ip("127.0.0.1"), None);
    }
}
