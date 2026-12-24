//! The sensor must REFRESH `trails.csv` itself, at startup and every `UPDATE_PERIOD`.
//!
//! Two tests here need a backdated mtime and one needs SIGHUP, so they are `#[cfg(unix)]`. That
//! leaves their fixtures unused on Windows, which is expected rather than rot.
#![cfg_attr(not(unix), allow(dead_code))]
//!
//! This suite exists because of a real miss: the sensor originally only ever *read* the trails
//! file, so it silently ran on a four-week-old snapshot and detected a live asyncrat domain
//! (`511mon.kozow.com`) merely as its dynamic-DNS parent — the IOC had been added to
//! `trails/static/malware/asyncrat.txt` two weeks after that file was generated.
//!
//! These tests drive the real release binary, because the behaviour under test is a startup
//! side effect (spawning Maltrail's own updater), not a library call.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// The sensor binary cargo built alongside this test, found next to the test executable (which
/// lives in `<target>/<profile>/deps/`). It used to be looked up under `sensor/target/`, which is
/// wrong whenever the target directory is elsewhere (`CARGO_TARGET_DIR`, `build.target-dir`): the
/// suite then exercised whatever stale binary happened to sit there, or skipped. Returns `None`
/// only when the binary is genuinely absent.
fn sensor_binary() -> Option<PathBuf> {
    // Cargo builds the binary for integration tests and says where; the test's own directory is
    // not a guide (Rust 1.100 moved test executables out of target/<profile>/deps).
    let path = PathBuf::from(env!("CARGO_BIN_EXE_maltrail-sensor"));
    path.is_file().then_some(path)
}

struct Fixture {
    dir: PathBuf,
    config: PathBuf,
    trails: PathBuf,
}

impl Fixture {
    fn new(name: &str, extra: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("mt-trail-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        let trails = dir.join("trails.csv");
        let config = dir.join("sensor.conf");
        std::fs::write(
            &config,
            format!(
                "MONITOR_INTERFACE any\n\
                 CAPTURE_BUFFER 1MB\n\
                 PROCESS_COUNT 1\n\
                 UPDATE_PERIOD 86400\n\
                 USE_FEED_UPDATES false\n\
                 DISABLE_CHECK_SUDO true\n\
                 USE_HEURISTICS true\n\
                 USE_CONDENSED_STORAGE false\n\
                 SENSOR_NAME update-test\n\
                 LOG_DIR {}\n\
                 TRAILS_FILE {}\n\
                 {extra}\n",
                dir.join("logs").display(),
                trails.display()
            ),
        )
        .unwrap();
        Fixture { dir, config, trails }
    }

    /// Seed the static-trail cache from a content checkout.
    ///
    /// Static trails are their own repository now and reach a deployment as one assembled file, so
    /// an offline run reads the cache beside TRAILS_FILE rather than a directory in this tree.
    /// Returns false when there is no checkout to assemble from - the caller skips rather than
    /// asserting against a trail set that was never going to be built.
    fn seed_static_cache(&self) -> bool {
        let Some(dir) = static_trails_dir() else { return false };
        let cache = format!("{}.static", self.trails.display());
        let status = Command::new("python3")
            .current_dir(repo_root())
            .arg("-m")
            .arg("core.assemble")
            .arg("--root")
            .arg(&dir)
            .arg("--out")
            .arg(&cache)
            .status();
        matches!(status, Ok(s) if s.success())
            && std::fs::metadata(&cache).map(|m| m.len() > 1_000_000).unwrap_or(false)
    }

    /// Replay one pcap and return the sensor's stdout+stderr.
    fn run(&self, pcap: &Path) -> String {
        let binary = sensor_binary().expect("binary");
        let output = Command::new(binary)
            .current_dir(repo_root())
            .arg("-r")
            .arg(pcap)
            .arg("-c")
            .arg(&self.config)
            .arg("--offline")
            .output()
            .expect("run the sensor");
        let mut text = String::from_utf8_lossy(&output.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        text
    }

    fn events(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(self.dir.join("logs")) else { return out };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.extension().map(|e| e == "log").unwrap_or(false)
                && path.file_name().map(|n| n != "error.log").unwrap_or(false)
            {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    out.extend(text.lines().map(|l| l.to_string()));
                }
            }
        }
        out
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A DNS query for a name that is present in the repository's static trails but would be absent
/// from any stale trails file.
fn dns_query_pcap(dir: &Path, name: &str) -> PathBuf {
    use maltrail_sensor::testkit::{dns_query, eth, ipv4, udp};
    let packet = eth(&ipv4(17, "10.13.13.2", "1.1.1.1", &udp(45857, 53, &dns_query(name, 1, 1, 0x0100))), 0x0800, None);
    let path = dir.join("query.pcap");
    let mut data: Vec<u8> = Vec::new();
    data.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    data.extend_from_slice(&0i32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&65535u32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    data.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    data.extend_from_slice(&packet);
    std::fs::write(&path, data).unwrap();
    path
}

/// A trail that exists in the static trail files, with the info the CSV should carry for it.
/// Chosen to be the exact case that was missed in the field.
const STATIC_TRAIL: &str = "511mon.kozow.com";
const STATIC_TRAIL_INFO: &str = "asyncrat (malware)";
/// Its dynamic-DNS parent, which is what a stale sensor matches instead.
const PARENT_INFO: &str = "dynamic domain (suspicious)";

/// Push a file's mtime into the past, so it looks like the snapshot it is standing in for.
/// (`File::set_modified` would need Rust 1.75; the crate's MSRV is 1.74, so use `utimes`.)
///
/// That MSRV is also why this is Unix-only: the portable API is the one we cannot use yet, and
/// `SetFileTime` is more Windows plumbing than a test helper warrants. The two tests that need a
/// backdated mtime are gated with it.
#[cfg(unix)]
fn backdate(path: &Path, secs: u64) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let when = libc::timeval { tv_sec: (now - secs) as libc::time_t, tv_usec: 0 };
    let times = [when, when];
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `c_path` is NUL-terminated and `times` is a two-element array, as utimes(2) wants.
    let rc = unsafe { libc::utimes(c_path.as_ptr(), times.as_ptr()) };
    assert_eq!(rc, 0, "utimes({}) failed", path.display());
}

/// Where the static trail content lives now that it is its own repository: `MALTRAIL_TRAILS_DIR`,
/// a sibling checkout, or a pre-split tree.
fn static_trails_dir() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("MALTRAIL_TRAILS_DIR") {
        candidates.push(std::path::PathBuf::from(dir));
    }
    if let Some(parent) = repo_root().parent() {
        candidates.push(parent.join("trails"));
    }
    candidates.push(repo_root().join("trails").join("static"));
    candidates.into_iter().find(|p| p.is_dir())
}

fn static_trail_is_in_the_repository() -> bool {
    // Before the split this read trails/static/malware/asyncrat.txt and `unwrap_or(false)`d, so the
    // caller printed "[skip]" and passed. With the content in another repository that would have
    // become a PERMANENT silent skip of the one test that pins the field miss it was written for -
    // a stale trails file failing to pick up a newly added static IOC. It now says which knob makes
    // it runnable instead of quietly reporting success.
    let Some(dir) = static_trails_dir() else {
        println!(
            "[skip] no static trail content found - set MALTRAIL_TRAILS_DIR to a checkout of the trails repository"
        );
        return false;
    };
    let path = dir.join("malware").join("asyncrat.txt");
    std::fs::read_to_string(&path).map(|t| t.lines().any(|l| l.trim() == STATIC_TRAIL)).unwrap_or_else(|_| {
        println!("[skip] {} is not readable", path.display());
        false
    })
}

#[test]
fn a_missing_trails_file_is_built_at_startup() {
    let Some(_) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    let fixture = Fixture::new("missing", "");
    if !fixture.seed_static_cache() {
        println!("[skip] no static trail content to assemble - set MALTRAIL_TRAILS_DIR to a checkout of the trails repository");
        return;
    }
    assert!(!fixture.trails.exists());
    let pcap = dns_query_pcap(&fixture.dir, "example.org");
    let output = fixture.run(&pcap);
    assert!(fixture.trails.is_file(), "the sensor must build TRAILS_FILE at startup.\n{output}");
    let size = std::fs::metadata(&fixture.trails).unwrap().len();
    assert!(size > 1_000_000, "the built trails file looks too small ({size} bytes)\n{output}");
}

#[test]
#[cfg(unix)]
fn a_stale_trails_file_is_refreshed_and_new_static_iocs_are_detected() {
    // THE regression test for the field miss. A trails file that predates a static IOC must be
    // refreshed, and the IOC must then be detected with its own info - not merely as its parent.
    let Some(_) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    if !static_trail_is_in_the_repository() {
        println!("[skip] {STATIC_TRAIL} is no longer in malware/asyncrat.txt");
        return;
    }

    let fixture = Fixture::new("stale", "");
    // The refresh pulls static trails from the assembled aggregate, so an offline run needs the
    // cache seeded - otherwise the file is "refreshed" into one with no static content at all and
    // the miss this test exists to catch would look exactly like a pass that found nothing.
    if !fixture.seed_static_cache() {
        println!("[skip] no static trail content to assemble - set MALTRAIL_TRAILS_DIR to a checkout of the trails repository");
        return;
    }
    // Reproduce the field situation: a trails file generated weeks ago that knows the dynamic-DNS
    // parent but not the newer IOC. The age matters — `core.update.update_trails()` rebuilds when
    // the file is older than UPDATE_PERIOD or older than any trail file, so a freshly written
    // stand-in would (correctly) be left alone.
    std::fs::write(&fixture.trails, format!("kozow.com,{PARENT_INFO},(static)\n")).unwrap();
    backdate(&fixture.trails, 30 * 86400);
    let stale_len = std::fs::metadata(&fixture.trails).unwrap().len();

    let pcap = dns_query_pcap(&fixture.dir, STATIC_TRAIL);
    let output = fixture.run(&pcap);

    let fresh_len = std::fs::metadata(&fixture.trails).unwrap().len();
    assert!(fresh_len > stale_len, "the stale trails file was not refreshed\n{output}");

    let events = fixture.events();
    assert_eq!(events.len(), 1, "expected exactly one detection, got {events:?}\n{output}");
    assert!(
        events[0].contains(STATIC_TRAIL) && events[0].contains(STATIC_TRAIL_INFO),
        "the refreshed trails must detect {STATIC_TRAIL} as {STATIC_TRAIL_INFO:?}, got:\n{}\n{output}",
        events[0]
    );
    assert!(
        !events[0].contains(PARENT_INFO),
        "matching only the dynamic-DNS parent means the trails were stale:\n{}",
        events[0]
    );
}

#[test]
fn disabling_updates_is_honoured_and_flagged() {
    let Some(_) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    let fixture = Fixture::new("disabled", "DISABLE_TRAIL_UPDATES true");
    std::fs::write(&fixture.trails, "kozow.com,dynamic domain (suspicious),(static)\n").unwrap();
    let before = std::fs::metadata(&fixture.trails).unwrap().len();

    let pcap = dns_query_pcap(&fixture.dir, STATIC_TRAIL);
    let output = fixture.run(&pcap);

    assert_eq!(
        std::fs::metadata(&fixture.trails).unwrap().len(),
        before,
        "DISABLE_TRAIL_UPDATES must leave the trails file alone\n{output}"
    );
    assert!(output.contains("trail updates disabled"), "the operator must be told\n{output}");
}

#[test]
#[cfg(unix)]
fn an_old_trails_file_is_reported_as_stale() {
    // With updates disabled and an old file, the sensor must say so: an old trails file looks
    // perfectly healthy while quietly missing everything added since.
    let Some(_) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    let fixture = Fixture::new("stale-warn", "DISABLE_TRAIL_UPDATES true\nUPDATE_PERIOD 3600");
    std::fs::write(&fixture.trails, "kozow.com,dynamic domain (suspicious),(static)\n").unwrap();
    backdate(&fixture.trails, 30 * 86400);

    let pcap = dns_query_pcap(&fixture.dir, "example.org");
    let output = fixture.run(&pcap);
    assert!(
        output.contains("day(s) old") && output.contains("NOT being detected"),
        "a month-old trails file must be flagged loudly\n{output}"
    );
}

#[test]
fn the_updater_uses_maltrails_own_code() {
    // Guards against the update logic being reimplemented (and therefore drifting) in Rust.
    let script = repo_root().join("sensor").join("tools").join("update_trails.py");
    let text = std::fs::read_to_string(script).expect("tools/update_trails.py");
    assert!(text.contains("from core.update import update_ipcat, update_trails"));
    assert!(
        text.contains("update_trails(force=options.force, offline=True)"),
        "offline mode must rebuild from static trails"
    );
    assert!(text.contains("check_connection"), "offline fallback when there is no connectivity");
}

// --- `-T` / --test-config -------------------------------------------------------------------

/// The configuration test must be usable as a deployment gate: exit 0 when a configuration would
/// work, non-zero when it would not, and never modify anything.
#[test]
fn config_test_passes_a_good_configuration_and_changes_nothing() {
    let Some(binary) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    let fixture = Fixture::new("selftest-ok", "DISABLE_TRAIL_UPDATES true");
    std::fs::write(&fixture.trails, "evil.example,malware (test),(static)\n").unwrap();
    let before = std::fs::metadata(&fixture.trails).unwrap().len();

    let out = Command::new(binary).current_dir(repo_root()).arg("-T").arg("-c").arg(&fixture.config).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "a workable configuration must pass:\n{text}");
    assert!(text.contains("configuration test PASSED"), "{text}");
    assert!(text.contains("capture filter") && text.contains("whitelist") && text.contains("trails"), "{text}");
    assert_eq!(
        std::fs::metadata(&fixture.trails).unwrap().len(),
        before,
        "a configuration TEST must not rewrite the trails file"
    );
}

#[test]
fn config_test_fails_a_broken_configuration() {
    let Some(binary) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    // Missing trails file + a log directory that does not exist: both fatal for detection.
    let fixture = Fixture::new("selftest-bad", "DISABLE_TRAIL_UPDATES true\nLOG_DIR /nonexistent/maltrail-logs");
    let out = Command::new(binary).current_dir(repo_root()).arg("-T").arg("-c").arg(&fixture.config).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a broken configuration must exit non-zero:\n{text}");
    assert!(text.contains("configuration test FAILED"), "{text}");
    assert!(text.contains("log directory"), "the unusable log directory must be named:\n{text}");
    assert!(text.contains("detect NOTHING"), "the missing trails file must be called out:\n{text}");
}

/// `maltrail-sensor -T`: (did it pass, what it said).
fn config_test(fixture: &Fixture) -> (bool, String) {
    let binary = sensor_binary().expect("cargo builds it for this test");
    let out = Command::new(binary).current_dir(repo_root()).arg("-T").arg("-c").arg(&fixture.config).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

/// `sudo maltrail-sensor` once by hand leaves root's log of today: a new file can be made in the folder, and
/// every event of the day is lost.
#[test]
#[cfg(unix)]
fn config_test_fails_when_todays_log_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: reads the process's own credentials.
    if unsafe { libc::geteuid() } == 0 {
        println!("[skip] root can write anything");
        return;
    }
    let fixture = Fixture::new("selftest-day", "DISABLE_TRAIL_UPDATES true");
    std::fs::write(&fixture.trails, "evil.example,malware (test),(static)\n").unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let day = maltrail_sensor::output::day_log(&fixture.dir.join("logs"), now);
    std::fs::write(&day, "").unwrap();
    assert!(config_test(&fixture).0, "our own log of today");
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o444)).unwrap();
    let (passed, text) = config_test(&fixture);
    assert!(!passed && text.contains("[x] today's log"), "{text}");
}

#[test]
fn config_test_rejects_an_invalid_capture_filter() {
    let Some(binary) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    // A BPF filter that does not compile would otherwise only surface at capture time.
    let fixture = Fixture::new("selftest-bpf", "DISABLE_TRAIL_UPDATES true\nCAPTURE_FILTER not a valid filter !!!");
    std::fs::write(&fixture.trails, "evil.example,malware (test),(static)\n").unwrap();
    let out = Command::new(binary).current_dir(repo_root()).arg("-T").arg("-c").arg(&fixture.config).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an uncompilable filter must fail the test:\n{text}");
    assert!(text.contains("does not compile"), "{text}");
}

/// SIGHUP must not kill the sensor.
///
/// Its default disposition is *terminate*, so before a handler existed `kill -HUP` — the reflex
/// for "reload your config" on any daemon — took the sensor down mid-capture. The handler requests
/// a trail reload instead. (The reload itself is consumed by the reload thread, which only runs
/// for live capture; the reload path it shares is covered by `tests/trails.rs`.)
#[test]
#[cfg(unix)]
fn sighup_requests_a_reload_instead_of_killing_the_sensor() {
    let Some(binary) = sensor_binary() else {
        println!("[skip] build the sensor first (cargo build --release)");
        return;
    };
    let fixture = Fixture::new("sighup", "DISABLE_TRAIL_UPDATES true");
    std::fs::write(&fixture.trails, "evil.example,malware (test),(static)\n").unwrap();

    // A FIFO fed a complete pcap and then held open: the sensor finishes startup (so its signal
    // handlers are installed) and stays running instead of hitting EOF.
    let fifo = fixture.dir.join("feed.fifo");
    let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a NUL-terminated path and a valid mode; failure is reported through the return value.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo");

    let pcap = dns_query_pcap(&fixture.dir, "example.org");
    let bytes = std::fs::read(pcap).unwrap();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&fifo) {
            let _ = f.write_all(&bytes);
            let _ = f.flush();
            std::thread::sleep(std::time::Duration::from_secs(6));
        }
    });

    let mut child = Command::new(binary)
        .current_dir(repo_root())
        .args(["-r", fixture.dir.join("feed.fifo").to_str().unwrap()])
        .arg("-c")
        .arg(&fixture.config)
        .arg("--offline")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the sensor");

    std::thread::sleep(std::time::Duration::from_secs(2));
    // SAFETY: `child.id()` is this process's own child, still alive at this point.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    std::thread::sleep(std::time::Duration::from_millis(800));

    let still_running = child.try_wait().expect("try_wait").is_none();
    // SAFETY: same child pid.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let _ = child.wait();
    let _ = writer.join();

    assert!(still_running, "SIGHUP must not terminate the sensor — its default action would");
}

/// A trails.csv cut to a tenth was loaded without a word at the next start, and the updater left it for a
/// day because it was new. The store beside it still has the last good set.
#[test]
#[cfg(unix)]
fn a_damaged_trails_file_does_not_replace_the_last_good_set() {
    let fixture = Fixture::new("damaged", "DISABLE_TRAIL_UPDATES true");
    let rows: Vec<String> = (0..1000).map(|i| format!("name{i}.evilcontrol.org,malware (test),(static)\n")).collect();
    std::fs::write(&fixture.trails, rows.concat()).unwrap();
    let pcap = dns_query_pcap(&fixture.dir, "name5.evilcontrol.org");
    let count = |events: Vec<String>| events.iter().filter(|line| line.contains("name5.evilcontrol.org")).count();
    fixture.run(&pcap);
    assert_eq!(count(fixture.events()), 1, "the control: a whole file");

    for damage in [rows[900..].concat(), "<html>log in, please, here</html>\n".repeat(5000), String::new()] {
        std::fs::write(&fixture.trails, damage).unwrap();
        let before = count(fixture.events());
        let (passed, text) = config_test(&fixture);
        assert!(text.contains("[x] trails:") && text.contains("the last good one had 1000"), "{text}");
        assert!(passed, "it is no reason not to start: there are good trails to use\n{text}");
        let text = fixture.run(&pcap);
        assert!(text.contains("1,000 trails loaded"), "{text}");
        assert_eq!(count(fixture.events()), before + 1, "{text}");
        let log = std::fs::read_to_string(fixture.dir.join("logs").join("error.log")).unwrap();
        assert!(log.contains("it is damaged"), "{log}");
        assert!(config_test(&fixture).1.contains("[x] trails:"), "the store was made to match the damaged file");
    }

    // Meant to be this small.
    std::fs::write(&fixture.trails, rows[900..].concat()).unwrap();
    let mut config = std::fs::read_to_string(&fixture.config).unwrap();
    config.push_str("TRAIL_RELOAD_MIN_RATIO 0.05\n");
    std::fs::write(&fixture.config, config).unwrap();
    let text = fixture.run(&pcap);
    assert!(text.contains("[i] 100 trails loaded"), "{text}");
}

/// What the sensor asks for then: the updater leaves a file younger than UPDATE_PERIOD alone.
#[test]
fn a_damaged_trails_file_is_built_anew_whatever_its_age() {
    let fixture = Fixture::new("force", "");
    std::fs::write(format!("{}.static", fixture.trails.display()), "a.evil.org,b,(static)\nc.evil.org,d,(static)\n")
        .unwrap();
    std::fs::write(&fixture.trails, "c.evil.org,d,(static)\n").unwrap();
    let update = |force: &[&str]| {
        let out = Command::new("python3")
            .current_dir(repo_root())
            .args(["sensor/tools/update_trails.py", "--offline", "-c"])
            .arg(&fixture.config)
            .args(force)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        std::fs::read_to_string(&fixture.trails).unwrap().contains("a.evil.org")
    };
    assert!(!update(&[]), "the control: it is a minute old");
    assert!(update(&["--force"]));
}

/// `IGNORE_EVENTS_REGEX .` found nothing and passed every check.
#[test]
fn config_test_tries_the_detection() {
    let trails = "evilcontrol.org,malware (test),(static)\n5.6.7.8,malware (test),(static)\n";
    for (setting, passes, said) in [
        ("", true, "[o] detection: works, tried with 'evilcontrol.org' and '5.6.7.8'"),
        (
            "IGNORE_EVENTS_REGEX .",
            false,
            "[x] detection: the trail 'evilcontrol.org' would not be reported, because of",
        ),
        ("CAPTURE_FILTER tcp", true, "[x] detection: the trail 'evilcontrol.org' would not be reported, because of"),
        ("IGNORE_EVENTS_REGEX (a", true, "[x] ignore rules:"),
    ] {
        let fixture = Fixture::new("trial", &format!("DISABLE_TRAIL_UPDATES true\n{setting}"));
        std::fs::write(&fixture.trails, trails).unwrap();
        let (passed, text) = config_test(&fixture);
        assert_eq!((passed, text.contains(said)), (passes, true), "{setting}\n{text}");
        assert_eq!(fixture.events(), Vec::<String>::new());
    }
}
