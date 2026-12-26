//! Trail updating.
//!
//! The sensor MUST refresh `TRAILS_FILE` itself, on startup and every `UPDATE_PERIOD`. Skipping it is not a cosmetic difference: static trails are added to
//! this repository continuously, so a sensor that only ever *reads* a trails file silently stops
//! detecting everything added since that file was written. (A four-week-old file cost a live
//! asyncrat domain: `511mon.kozow.com` entered `trails/static/malware/asyncrat.txt` two weeks
//! after the file was generated, so the sensor matched only its dynamic-DNS parent.)
//!
//! The update itself is **not** reimplemented. `sensor/tools/update_trails.py` is a thin wrapper around
//! `core.update.update_trails()`, so there is exactly one trail-update mechanism in the
//! repository and the sensor and the server share it. That also means feeds, `UPDATE_SERVER`,
//! `USE_FEED_UPDATES`, `DISABLED_FEEDS`, `IP_MINIMUM_FEEDS`, `CUSTOM_TRAILS_DIR` and the rest
//! keep working with no duplicated logic.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::Config;

/// Where `sensor/tools/update_trails.py` lives, relative to the repository root.
pub fn updater_script(root: &Path) -> PathBuf {
    root.join("sensor").join("tools").join("update_trails.py")
}

/// The oldest Python the updater runs on, tested in CI rather than asserted.
///
/// This used to be 3.7 for exactly one reason - `core/update.py` called `str.isascii()` - which
/// wrote off every distribution whose default `python3` is 3.6: RHEL 8, CentOS 7, openSUSE Leap 15
/// / SLE 15, Amazon Linux 2. `_is_ascii()` now has a 3.6 path, so the floor is 3.6, and the whole
/// server test suite plus a full offline trail build run on 3.6.15 in CI.
pub const MIN_PYTHON: (u32, u32) = (3, 6);

/// What a candidate interpreter turned out to be.
pub struct PythonProbe {
    pub command: String,
    /// `None` when the command could not be run or its version could not be parsed.
    pub version: Option<(u32, u32, u32)>,
}

impl PythonProbe {
    pub fn is_supported(&self) -> bool {
        matches!(self.version, Some((major, minor, _)) if (major, minor) >= MIN_PYTHON)
    }

    pub fn version_string(&self) -> String {
        match self.version {
            Some((a, b, c)) => format!("{a}.{b}.{c}"),
            None => "unknown".to_string(),
        }
    }
}

/// Is this command actually there to be run?
///
/// A `Command::new()` that ends in ENOENT still costs a fork and an exec, and the candidate list
/// below is eleven names long: on a host whose only interpreter is `python3` — RHEL 8, CentOS 7,
/// Leap 15, Amazon Linux 2, i.e. exactly the ones the 3.6 floor exists for — probing used to fork
/// nine doomed processes on every sensor start and every update cycle before reaching it. A stat
/// per PATH entry answers the same question for nothing.
///
/// Unknowable ("no PATH in the environment") means yes: the fork is the fallback, never the
/// silent skip.
fn on_path(command: &str) -> bool {
    match std::env::var_os("PATH") {
        Some(path) => on_path_in(&path, command),
        // No PATH at all: let the exec attempt be the answer rather than refusing here.
        None => true,
    }
}

/// The executable suffixes to try for a bare command name.
///
/// Empty on Unix, where the name on disk is the name typed. On Windows `python` is a file called
/// `python.exe`, so testing `dir.join("python").is_file()` there found nothing on a machine with
/// Python installed - every candidate was rejected before it was ever run, and the sensor reported
/// "no python3 found; trail updates would be unavailable" on every Windows host. PATHEXT is what
/// the shell consults, so this consults it too, with the documented default as the fallback.
fn executable_suffixes() -> Vec<String> {
    #[cfg(not(windows))]
    {
        vec![String::new()]
    }
    #[cfg(windows)]
    {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        // The bare name first: an extensionless file that is already executable wins, and it is
        // also what an explicit `MALTRAIL_PYTHON=...\python.exe` reduces to here.
        let mut out = vec![String::new()];
        out.extend(pathext.split(';').filter(|e| !e.is_empty()).map(|e| e.to_string()));
        out
    }
}

/// `on_path`, with the search path passed in so it can be tested without mutating the environment.
fn on_path_in(path: &std::ffi::OsStr, command: &str) -> bool {
    // An explicit path is checked directly rather than searched for. Windows spells one with a
    // backslash, which the original '/' test missed - so `MALTRAIL_PYTHON=C:\Python\python.exe`
    // was treated as a bare command name and looked up in every PATH directory instead.
    let explicit = command.contains('/') || (cfg!(windows) && command.contains('\\'));
    if explicit {
        return executable_suffixes().iter().any(|suffix| Path::new(&format!("{command}{suffix}")).is_file());
    }
    let suffixes = executable_suffixes();
    std::env::split_paths(path)
        .any(|dir| suffixes.iter().any(|suffix| dir.join(format!("{command}{suffix}")).is_file()))
}

/// Ask one interpreter what it is. Cheap: `-c` neither reads config nor touches the network.
fn probe(command: &str) -> Option<PythonProbe> {
    if !on_path(command) {
        return None;
    }
    let out =
        Command::new(command).args(["-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.trim().split('.').map(|p| p.parse::<u32>());
    let version = match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) => Some((a, b, c)),
        _ => None,
    };
    Some(PythonProbe { command: command.to_string(), version })
}

/// The interpreter to drive the updater with. `MALTRAIL_PYTHON` overrides everything.
///
/// Returns the first candidate that is actually **new enough**, and falls back to the newest
/// unsuitable one it found so the caller can say what is wrong instead of "no python3".
///
/// Version-checking here is not pedantry, even now that the floor is 3.6: a host whose `python3`
/// is 3.5 or 2.7 (or a `python3` shim that is not Python at all) would otherwise pass a
/// "does it run" probe, report "updater and interpreter present" from `-T`, and then fail inside
/// `core/update.py` - leaving a sensor with an empty trail set, which detects nothing. Preferring
/// a versioned `python3.N` off PATH fixes such a host outright, because a usable interpreter is
/// usually installed alongside the unusable default.
pub fn python_probe() -> Option<PythonProbe> {
    if let Ok(value) = std::env::var("MALTRAIL_PYTHON") {
        if !value.is_empty() {
            // An explicit choice is honoured verbatim, right or wrong; reporting its version is
            // still useful when it turns out to be the wrong one.
            return Some(probe(&value).unwrap_or(PythonProbe { command: value, version: None }));
        }
    }
    // Newest first, then the unversioned names. A box whose `python3` is too old very often has
    // a newer `python3.11` sitting next to it.
    const CANDIDATES: &[&str] = &[
        "python3.14",
        "python3.13",
        "python3.12",
        "python3.11",
        "python3.10",
        "python3.9",
        "python3.8",
        "python3.7",
        "python3.6",
        "python3",
        "python",
        // rc(8) starts services with PATH=/sbin:/bin:/usr/sbin:/usr/bin, and on FreeBSD (and
        // OPNsense) every Python is in /usr/local/bin: without this the sensor started by
        // `service` had no interpreter, no trails, and exited.
        "/usr/local/bin/python3",
    ];
    let mut fallback: Option<PythonProbe> = None;
    for candidate in CANDIDATES {
        let Some(found) = probe(candidate) else { continue };
        if found.is_supported() {
            return Some(found);
        }
        if fallback.as_ref().map_or(true, |best| found.version > best.version) {
            fallback = Some(found);
        }
    }
    fallback
}

/// The interpreter to drive it with, or `None` when there is no usable one.
pub fn python_interpreter() -> Option<String> {
    python_probe().filter(|p| p.is_supported()).map(|p| p.command)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Updated,
    Disabled,
    Unavailable(String),
    Failed(String),
}

/// Run one update cycle, streaming the updater's own progress output to the console.
///
/// `offline` maps to `--offline`: no network, but the trails file is still *rebuilt* from the
/// bundled static and custom trails — which is exactly why `--offline` still picks up newly
/// added static IOCs.
/// `background`: the sensor is already running, so the updater's progress is not shown (see
/// `worth_showing`), only what it warns about.
///
/// `force`: `TRAILS_FILE` is damaged, so build it anew whatever its age.
pub fn run(cfg: &Config, background: bool, force: bool) -> Outcome {
    if cfg.disable_trail_updates {
        return Outcome::Disabled;
    }
    let script = updater_script(&cfg.root);
    if !script.is_file() {
        return Outcome::Unavailable(format!("missing '{}'", script.display()));
    }
    // Say WHICH interpreter is unusable and why. A bare "no python3 on PATH" is wrong and
    // misleading on a host that has one but too old to run the updater; that host gets an empty
    // trail set, and the only clue used to be an AttributeError from deep inside core/update.py.
    let python = match python_probe() {
        Some(found) if found.is_supported() => found.command,
        Some(found) => {
            let (major, minor) = MIN_PYTHON;
            return Outcome::Unavailable(format!(
                "'{}' is Python {}, but the updater needs {major}.{minor}+ (set MALTRAIL_PYTHON to a newer one)",
                found.command,
                found.version_string()
            ));
        }
        None => return Outcome::Unavailable("no python3 interpreter on PATH (set MALTRAIL_PYTHON)".to_string()),
    };

    let mut command = Command::new(&python);
    // Only chdir somewhere that exists. `chdir("")` fails with ENOENT and Rust reports it as if
    // the interpreter were missing, which sent me looking for a Python that was there all along.
    if cfg.root.is_dir() {
        command.current_dir(&cfg.root);
    }
    command.arg(&script).arg("-c").arg(&cfg.config_file);
    if cfg.offline {
        command.arg("--offline");
    }
    if force {
        command.arg("--force");
    }
    die_with_parent(&mut command);
    if background {
        command.env("PYTHONUNBUFFERED", "1").stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return Outcome::Failed(format!("unable to run {python}: {e}")),
    };
    if let Some(out) = child.stdout.take() {
        forward(out, false);
    }
    if let Some(err) = child.stderr.take() {
        forward(err, true);
    }
    match wait_with_deadline(child, UPDATER_DEADLINE) {
        Ok(Some(status)) if status.success() => Outcome::Updated,
        Ok(Some(status)) => Outcome::Failed(match status.code() {
            Some(code) => format!("{python} exited with status {code}"),
            None => format!("{python} was terminated by a signal"),
        }),
        Ok(None) => Outcome::Failed(format!("{python} was killed after running {}s", UPDATER_DEADLINE.as_secs())),
        Err(e) => Outcome::Failed(format!("unable to wait for {python}: {e}")),
    }
}

/// A line of the updater's output worth showing while the sensor runs. Its progress (" [o] '<feed>'"
/// per feed, "[i] ...", "[?] progress: N/M" redrawn with '\r' on a terminal and a line per step
/// through a pipe) came out after "[^] running..." - some 40 lines ending on "reloaded N
/// trails", and a sensor busy detecting looked stalled. Warnings, errors and anything unexpected (a
/// traceback, the missing-STATIC_TRAILS_URL banner) still come through.
pub fn worth_showing(line: &str) -> bool {
    let t = line.trim();
    !(t.is_empty() || t.starts_with("[o]") || t.starts_with("[i]") || t.starts_with("[?] progress"))
}

/// Pass the lines `worth_showing` through, until the stream closes. Not joined: a pipe held open
/// by anything the updater left behind must not stall the reload thread past the deadline.
fn forward(stream: impl std::io::Read + Send + 'static, to_stderr: bool) {
    let _ = std::thread::Builder::new().name("updater-output".into()).spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stream);
        let mut buf = Vec::new();
        while reader.read_until(b'\n', &mut buf).map(|n| n > 0).unwrap_or(false) {
            // progress lines redraw themselves with '\r': each piece is a line of its own
            for part in String::from_utf8_lossy(&buf).split(['\r', '\n']) {
                if worth_showing(part) {
                    if to_stderr {
                        crate::ceprintln!("{}", part.trim_end());
                    } else {
                        crate::cprintln!("{}", part.trim_end());
                    }
                }
            }
            buf.clear();
        }
    });
}

/// Longest a trail update may run. A full update is minutes; one that has run an hour is hung -
/// a feed host that accepts the connection and never answers, a stuck DNS lookup urllib's timeout
/// does not cover - and it was waited for forever, with the reload thread (mtime reloads, SIGHUP)
/// stuck behind it.
const UPDATER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3600);

/// A sensor stopped by `kill` left the updater running, and the next sensor started a second one
/// writing the same trails.csv beside it. The kernel now tells the child when its parent goes -
/// SIGINT, so Python unwinds through KeyboardInterrupt and removes its temp files.
///
/// PDEATHSIG fires when the spawning THREAD exits, not the process; the caller blocks in
/// wait_with_deadline() for the child's whole life, so that cannot happen early.
fn die_with_parent(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: prctl, signal, getppid and _exit are async-signal-safe and touch no memory of ours.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGINT) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // An ignored SIGINT survives exec - a shell's `&` job has one - and Python then never
                // installs its handler, so the death signal above would be ignored too.
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                // the parent may have died between fork and prctl
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

/// The child's exit status, or `None` once `deadline` has passed and it has been killed.
fn wait_with_deadline(
    mut child: std::process::Child,
    deadline: std::time::Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let until = std::time::Instant::now() + deadline;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if std::time::Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// How old the trail CONTENT is, in seconds: the older of `TRAILS_FILE` and the static cache
/// beside it (`<TRAILS_FILE>.static`, whose mtime is the last successful static refresh). Every
/// rebuild rewrites `TRAILS_FILE`, also one around a cache that could not be refreshed, so its
/// mtime alone reported months-old content as fresh. When the file is not built here
/// (`UPDATE_SERVER`, `DISABLE_TRAIL_UPDATES`) no cache is refreshed here either, and a leftover one
/// (the installer seeds it) must not count: it is `TRAILS_FILE` alone. `core/doctor.py` applies the
/// same rule. `None` when there is no `TRAILS_FILE`.
pub fn trails_age_secs(path: &Path, built_here: bool) -> Option<u64> {
    let mut modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    if built_here {
        let cache = format!("{}.static", path.display());
        if let Ok(cached) = std::fs::metadata(cache).and_then(|m| m.modified()) {
            modified = modified.min(cached);
        }
    }
    // dated in the future: the clock was wrong then or is now. That is not "no file"
    Some(std::time::SystemTime::now().duration_since(modified).map_or(0, |d| d.as_secs()))
}

/// How long to wait before the next update: until `TRAILS_FILE` is one `period` old. The updater
/// skips a file younger than that, and the file is written minutes after the update starts, so a
/// period counted from the start found it "not due" every other time: a daily update ran every 48h.
/// A file already older than `period` means the update just failed: try again in a full period.
pub fn until_next_update(path: &Path, period: std::time::Duration) -> std::time::Duration {
    let age = std::fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok());
    match age {
        Some(age) if age < period => period - age + std::time::Duration::from_secs(1),
        _ => period,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_next_update_finds_the_file_due() {
        let path = std::env::temp_dir().join(format!("maltrail-next-update-{}", std::process::id()));
        let day = std::time::Duration::from_secs(86400);
        let wait_at_age = |secs: u64| {
            let written = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
            let since_epoch = written.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            std::fs::write(&path, "x").unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            // File::set_modified is Rust 1.75; the floor is 1.74
            let time = libc::timespec { tv_sec: since_epoch as libc::time_t, tv_nsec: 0 };
            use std::os::fd::AsRawFd;
            // SAFETY: a valid descriptor and an array of two timespecs, as futimens requires.
            assert_eq!(unsafe { libc::futimens(file.as_raw_fd(), [time, time].as_ptr()) }, 0);
            until_next_update(&path, day).as_secs()
        };
        // written 3 minutes into the update, or skipped 3 minutes short of due: due when it fires
        for age in [180, 86400 - 180] {
            let wait = wait_at_age(age);
            assert!(wait + age >= 86400 && wait + age <= 86402, "age {age}: waits {wait}");
        }
        // still old after an update: it failed, and is not retried every second
        assert_eq!(wait_at_age(2 * 86400), 86400);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(until_next_update(&path, day), day);
    }

    #[test]
    fn background_update_shows_warnings_not_progress() {
        for quiet in [
            " [o] 'https://lists.blocklist.de/lists/all.txt'",
            "[i] updating trails (this might take a while)...",
            " [o] '(custom)'                    ",
            "[?] progress: 21/31 (67%)",
            "",
            "   ",
        ] {
            assert!(!worth_showing(quiet), "{quiet:?} shown");
        }
        for loud in [
            "[!] no indicators from 'https://sblam.com/blacklist.txt'",
            "[x] unable to retrieve the static trails",
            "Traceback (most recent call last):",
            "!!  NO STATIC TRAIL SOURCE CONFIGURED",
        ] {
            assert!(worth_showing(loud), "{loud:?} hidden");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_hung_updater_is_killed_at_its_deadline() {
        let started = std::time::Instant::now();
        let child = Command::new("sleep").arg("30").spawn().expect("spawn sleep");
        let outcome = wait_with_deadline(child, std::time::Duration::from_millis(300)).unwrap();
        assert!(outcome.is_none(), "a child past its deadline was waited for");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "the deadline was not enforced");

        // The control: one that finishes in time reports its status.
        let child = Command::new("true").spawn().expect("spawn true");
        let status = wait_with_deadline(child, std::time::Duration::from_secs(10)).unwrap();
        assert!(status.is_some_and(|s| s.success()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_updater_dies_with_the_thread_that_ran_it() {
        use std::os::unix::process::ExitStatusExt;
        // the spawning thread exits without waiting, as it does when the sensor is killed
        let spawn = |guarded: bool| {
            std::thread::spawn(move || {
                let mut command = Command::new("sleep");
                command.arg("30");
                if guarded {
                    die_with_parent(&mut command);
                }
                command.spawn().expect("spawn sleep")
            })
            .join()
            .unwrap()
        };
        // launched from a shell's `&` job, the sensor starts with SIGINT ignored, and so would this
        // SAFETY: swaps a disposition for the duration of one spawn and puts it back
        let previous = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let child = spawn(true);
        unsafe { libc::signal(libc::SIGINT, previous) };
        let status = wait_with_deadline(child, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(status.and_then(|s| s.signal()), Some(libc::SIGINT), "the orphan kept running");

        // The control: without it the child outlives its parent, which is the bug.
        let status = wait_with_deadline(spawn(false), std::time::Duration::from_millis(500)).unwrap();
        assert!(status.is_none(), "an unguarded child died on its own, so the test above proves nothing");
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    /// A bare command name must be found under the name the platform actually stores it as.
    ///
    /// On Windows that is `python.exe`, and this looked for a file called `python`: every
    /// candidate interpreter was rejected before being run, so a Windows host with Python
    /// installed was told "no python3 found; trail updates would be unavailable" and never
    /// updated its trails. The search path is passed in rather than set in the environment,
    /// because these tests run in parallel with others that read PATH.
    #[test]
    fn a_bare_command_is_found_under_its_platform_name() {
        let dir = std::env::temp_dir().join(format!("maltrail-onpath-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");

        // Named the way the platform names an executable, and nothing else in the directory.
        let stored_as = if cfg!(windows) { "mt_probe.exe" } else { "mt_probe" };
        std::fs::write(dir.join(stored_as), b"").expect("write the fake executable");

        let path = std::ffi::OsString::from(dir.display().to_string());
        assert!(on_path_in(&path, "mt_probe"), "'mt_probe' was not found as {stored_as:?} in {dir:?}");
        assert!(!on_path_in(&path, "mt_probe_absent"), "a name that is not there was reported present");

        // An explicit path is checked directly, and on Windows it is spelled with a backslash -
        // which the original test for "is this an explicit path" did not accept.
        let explicit = dir.join(stored_as);
        assert!(
            on_path_in(&std::ffi::OsString::new(), &explicit.display().to_string()),
            "an explicit path was not honoured: {explicit:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_updater_script_ships_with_the_repository() {
        let script = updater_script(&repo_root());
        assert!(script.is_file(), "missing {}", script.display());
        let text = std::fs::read_to_string(&script).unwrap();
        // It must delegate to Maltrail's own updater rather than reimplement anything.
        assert!(text.contains("from core.update import"), "the updater must call core.update");
        assert!(text.contains("update_trails"));
    }

    #[test]
    fn a_python_interpreter_is_discoverable() {
        // The Rust sensor lives in the Maltrail repository, so python3 is a reasonable
        // expectation; if it is missing the sensor warns loudly rather than silently skipping.
        assert!(python_interpreter().is_some(), "no python3 found; trail updates would be unavailable");
    }

    #[test]
    fn the_discovered_interpreter_is_new_enough_to_run_the_updater() {
        // An interpreter below the floor builds NO trails and the sensor detects nothing, so
        // probing that `python3 -V` merely runs is not enough - it has to be identified.
        let python = python_probe().expect("some python must be discoverable");
        assert!(
            python.is_supported(),
            "discovered {} (Python {}), below the {:?} floor",
            python.command,
            python.version_string(),
            MIN_PYTHON
        );
        let (major, minor, _) = python.version.expect("a supported probe has a version");
        assert!((major, minor) >= MIN_PYTHON);
    }

    #[test]
    fn version_support_is_decided_by_the_floor_not_by_running() {
        let probe = |v: Option<(u32, u32, u32)>| PythonProbe { command: "python3".into(), version: v };
        // 3.6 is the floor: RHEL 8 / CentOS 7 / Leap 15 / Amazon Linux 2 ship it as `python3`,
        // and core/update.py runs there (tests/run.sh + a full offline trail build, in CI).
        assert!(probe(Some((3, 6, 15))).is_supported(), "3.6 is the documented floor");
        assert!(!probe(Some((3, 5, 10))).is_supported(), "3.5 is below the floor");
        assert!(!probe(Some((2, 7, 18))).is_supported());
        assert!(probe(Some((3, 7, 0))).is_supported());
        assert!(probe(Some((3, 12, 3))).is_supported());
        // An interpreter we could not identify is not assumed to be fine.
        assert!(!probe(None).is_supported());
        assert_eq!(probe(None).version_string(), "unknown");
        assert_eq!(probe(Some((3, 11, 9))).version_string(), "3.11.9");
    }

    #[test]
    fn trails_age_is_reported() {
        let dir = std::env::temp_dir().join("mt-trailupdate-age");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trails.csv");
        std::fs::write(&path, "x,y,z\n").unwrap();
        let age = trails_age_secs(&path, true).expect("age");
        assert!(age < 60, "a just-written file should be young, got {age}s");
        assert!(trails_age_secs(Path::new("/nonexistent/trails.csv"), true).is_none());
        #[cfg(unix)]
        {
            // the clock went back: it is there, and "no trails file" was not true
            let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            let ahead = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 86400;
            let times = [libc::timespec { tv_sec: ahead as libc::time_t, tv_nsec: 0 }; 2];
            // SAFETY: a valid path and an array of two timespecs, as utimensat requires.
            assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) }, 0);
            assert_eq!(trails_age_secs(&path, true), Some(0));
        }
    }

    #[cfg(unix)]
    #[test]
    fn trails_age_is_the_age_of_the_static_cache_it_was_built_from() {
        let dir = std::env::temp_dir().join(format!("mt-trailupdate-static-age-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trails.csv");
        let cache = dir.join("trails.csv.static");
        std::fs::write(&path, "x,y,z\n").unwrap();
        std::fs::write(&cache, "x,y,z\n").unwrap();
        // positive control: both fresh
        assert!(trails_age_secs(&path, true).unwrap() < 60);
        // a rebuild around a cache that could not be refreshed: fresh trails.csv, 90-day-old cache
        // (File::set_modified needs Rust 1.75; the MSRV is 1.74)
        let old = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 90 * 86400;
        let c = std::ffi::CString::new(cache.to_str().unwrap()).unwrap();
        let times = [libc::timespec { tv_sec: old as libc::time_t, tv_nsec: 0 }; 2];
        assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) }, 0);
        let age = trails_age_secs(&path, true).unwrap();
        assert!(age >= 90 * 86400 - 60, "the old cache must set the age, got {age}s");
        // not built here (UPDATE_SERVER, DISABLE_TRAIL_UPDATES): a leftover cache does not count
        assert!(trails_age_secs(&path, false).unwrap() < 60);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
