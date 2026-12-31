//! `maltrail-sensor` — the Rust sensor entry point.
//!
//! Command-line surface: `-c`, `-r`, `-q/--quiet`, `--console`, `--offline`, `--debug`,
//! `--version`, plus the capture options listed by `--help`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use maltrail_sensor::capture::{fanout, CaptureError, Handle};
use maltrail_sensor::colorized;
use maltrail_sensor::config::{self, Config, FanoutMode, TimestampSource};
use maltrail_sensor::ignore::IgnoreRules;
use maltrail_sensor::metrics::Registry;
use maltrail_sensor::output::{self, OutputConfig};
use maltrail_sensor::settings;
use maltrail_sensor::trails::{self, TrailStore};
use maltrail_sensor::trailupdate;
use maltrail_sensor::whitelist::Whitelist;
use maltrail_sensor::worker::{self, WorkerContext};
use maltrail_sensor::{ceprintln, cprintln};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// Set when the settings changed: stop as for a SIGTERM, then start over in the same process.
static RESTART: AtomicBool = AtomicBool::new(false);
/// Asked to end by a signal, which wins over RESTART: a sensor that starts over instead is killed later,
/// with what it was holding.
static TERMINATED: AtomicBool = AtomicBool::new(false);
/// Set by SIGHUP: reload the trails now instead of waiting for the next poll.
static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);

struct Args {
    config_file: PathBuf,
    pcap_files: Vec<PathBuf>,
    console: bool,
    quiet: bool,
    offline: bool,
    debug: bool,
    timestamps: Option<TimestampSource>,
    version: bool,
    help: bool,
    test_config: bool,
    verify_trail_store: bool,
}

impl Default for Args {
    fn default() -> Args {
        Args {
            config_file: PathBuf::new(),
            pcap_files: Vec::new(),
            console: false,
            quiet: false,
            offline: false,
            debug: false,
            timestamps: None,
            version: false,
            help: false,
            test_config: false,
            verify_trail_store: false,
        }
    }
}

const USAGE: &str = "\
Usage: maltrail-sensor [options]

Options:
  --version             show program's version number and exit
  -h, --help            show this help message and exit
  -T, --test-config     check everything the sensor needs and say what is wrong, then exit
                        (0 = it would work, 1 = it would not)
  -c CONFIG_FILE        use this file instead of the settings shared with the dashboard
  -r PCAP_FILE          read captured traffic from a file instead of the network
                        (several: separate with commas or repeat)
  --console             print events on the screen too
  --debug               print technical details at start, and events and errors on the screen
  -q, --quiet           print only problems
  --offline             do not download trails, use what is already on this machine
  --timestamps SOURCE   with -r, the time of an event: 'pcap' is when the packet was captured
                        (default), 'wallclock' is now
  --verify-trail-store  check the file with the prepared trails (<TRAILS_FILE>.store) for damage,
                        then exit (0 = fine, 1 = damaged or missing)

Settings are changed in the dashboard or with 'maltrail set'. 'maltrail test' checks that a
running sensor detects something.
";

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut i = 0usize;
    while i < argv.len() {
        let arg = argv[i].clone();
        macro_rules! value_for {
            ($name:expr) => {{
                i += 1;
                match argv.get(i) {
                    Some(v) => v.clone(),
                    None => return Err(format!("{} option requires an argument", $name)),
                }
            }};
        }
        match arg.as_str() {
            "--version" => args.version = true,
            "-h" | "--help" => args.help = true,
            "-q" | "--quiet" => args.quiet = true,
            "--console" => args.console = true,
            "--offline" => args.offline = true,
            "--debug" => args.debug = true,
            "-T" | "--test-config" => args.test_config = true,
            "--verify-trail-store" => args.verify_trail_store = true,
            "-c" => args.config_file = PathBuf::from(value_for!("-c")),
            "-r" | "-i" => {
                if arg == "-i" {
                    cprintln!("[x] option '-i' was renamed to '-r'");
                }
                let list = value_for!("-r");
                for part in list.split(',') {
                    if !part.is_empty() {
                        args.pcap_files.push(PathBuf::from(part));
                    }
                }
                // any existing files that follow -r/-i are taken as further pcap files
                while let Some(next) = argv.get(i + 1) {
                    if Path::new(next).is_file() {
                        args.pcap_files.push(PathBuf::from(next));
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "--timestamps" => {
                let value = value_for!("--timestamps");
                args.timestamps = match value.as_str() {
                    "pcap" => Some(TimestampSource::Pcap),
                    "wallclock" => Some(TimestampSource::Wallclock),
                    other => return Err(format!("invalid --timestamps value '{other}'")),
                };
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    Ok(args)
}

// See the `mimalloc` entry in Cargo.toml.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let mut code = run();

    // This ends with _exit(), not exit(), because a capture worker can be parked inside
    // libpcap's blocking read, holding the lock of the underlying stdio stream. glibc's exit()
    // flushes and closes every FILE stream on the way out, so it would block on that lock and
    // the process would never terminate - even after the shutdown grace period expired and the
    // final metrics were printed. Our own buffers are flushed here, explicitly, because _exit()
    // skips all of that.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    if RESTART.load(Ordering::Relaxed) && !TERMINATED.load(Ordering::Relaxed) {
        start_over();
        code = 1; // still here, so it failed: a service manager starts a failed service again, not one that ended well
    }
    // SAFETY: _exit() terminates the process immediately without running atexit handlers or
    // destructors, which is precisely the intent.
    unsafe { libc::_exit(code) }
}

/// This program's own file, also after an upgrade replaced it (Linux then calls it "... (deleted)").
fn own_binary() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?;
    let text = path.to_str()?;
    Some(PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(text)))
}

/// The same process, privileges and arguments with the new settings: nothing outside notices, whatever
/// started the sensor. Returns only when that is not possible, and then the sensor just ends.
fn start_over() {
    #[cfg(unix)]
    if let Some(exe) = own_binary() {
        use std::os::unix::process::CommandExt;
        let error = std::process::Command::new(exe).args(std::env::args_os().skip(1)).exec();
        ceprintln!("[!] cannot start over with the new settings ({error})");
    }
}

/// Why the new settings are not used, for the Settings page, where the change was made. A new file every
/// time and never one that is there: a sensor running as root must not write through somebody's link.
fn note_refusal(settings: &Path, problem: Option<&str>) {
    if !config::is_settings(settings) {
        return;
    }
    let note = settings.with_file_name("refused.sensor");
    std::fs::remove_file(&note).ok();
    if let Some(problem) = problem {
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).create_new(true).open(&note) {
            file.write_all(problem.as_bytes()).ok();
        }
    }
}

/// Restart when the settings change. The new ones are tried first with '-T' in a process of its own:
/// a capture filter that does not compile must not cost the detection that is running.
fn watch_settings(cfg: Arc<Config>, given: Option<PathBuf>, usual: Option<PathBuf>, shutdown: Arc<AtomicBool>) {
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    // No time at first, so the first round compares what runs with what the file says now: building the
    // first trails takes minutes, and somebody who just installed this is changing settings meanwhile.
    let mut seen = (cfg.config_file.clone(), None);
    // Refused ones are tried again: what was wrong can also be put right outside of the settings.
    let mut refused: Option<(String, Instant)> = None;
    let check = move || loop {
        std::thread::sleep(Duration::from_secs(1));
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let path = config::choose_file(given.clone(), usual.clone());
        let now = (path.clone(), modified(&path));
        let again = refused.as_ref().is_some_and(|(_, when)| when.elapsed() > Duration::from_secs(120));
        if now.1.is_none() || (now == seen && !again) {
            continue;
        }
        seen = now;
        let problem = match config::read_settings(&path) {
            None => continue,
            Some(Err(e)) => e.to_string(),
            Some(Ok(raw)) if config::same_for_the_sensor(&raw, &cfg.raw) => {
                note_refusal(&path, None);
                refused = None;
                continue;
            }
            Some(Ok(_)) => {
                let tried = own_binary().map(|exe| {
                    std::process::Command::new(exe)
                        .args(["-T".as_ref(), "-c".as_ref(), path.as_os_str()])
                        .stdin(std::process::Stdio::null())
                        .output()
                });
                match tried {
                    // Saved again meanwhile, so these are not the ones that were tried: next round.
                    _ if modified(&path) != seen.1 => continue,
                    Some(Ok(result)) if result.status.success() => {
                        cprintln!("[i] the settings changed, starting over with them");
                        RESTART.store(true, Ordering::Relaxed);
                        SHUTDOWN.store(true, Ordering::Relaxed);
                        break;
                    }
                    Some(Ok(result)) => {
                        let mut text = String::from_utf8_lossy(&result.stdout).into_owned();
                        text.push_str(&String::from_utf8_lossy(&result.stderr));
                        // '-T' marks what is wrong with [x]; without one it stopped at an error, a [!]
                        let said = |mark| -> Vec<&str> {
                            text.lines().filter_map(|l| l.trim().strip_prefix(mark)).map(str::trim).collect()
                        };
                        let failed = Some(said("[x]")).filter(|f| !f.is_empty()).unwrap_or_else(|| said("[!]"));
                        if result.status.code() == Some(1) {
                            failed.join("; ")
                        } else {
                            // killed (out of memory) or crashed, it did not get to say why
                            format!("trying them out ended with {}", result.status)
                        }
                    }
                    Some(Err(e)) => e.to_string(),
                    None => "the sensor's own file is gone".to_string(),
                }
            }
        };
        note_refusal(&path, Some(&problem));
        if refused.as_ref().map(|(said, _)| said) != Some(&problem) {
            output::log_error(&format!("new settings NOT used, detecting with the previous ones: {problem}"), true);
        }
        refused = Some((problem, Instant::now()));
    };
    std::thread::Builder::new().name("settings".into()).spawn(check).ok();
}

fn run() -> i32 {
    // Rust ignores SIGPIPE, so writing to a closed pipe raises EPIPE and the default panic
    // handler prints a backtrace — `maltrail-sensor --version | head -1` would panic instead of
    // exiting quietly. Restore the Unix default: die silently when the reader goes away.
    // SAFETY: setting a signal disposition to SIG_DFL has no preconditions.
    // Windows has no SIGPIPE at all - a closed pipe surfaces as a write error, which is already
    // handled - so there is nothing to restore there.
    #[cfg(not(windows))]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    maltrail_sensor::worker::install_panic_hook();

    // Decide colouring first: core/colorized.py installs its stream wrapper at import time,
    // before anything is printed.
    colorized::init(None);

    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            ceprintln!("[!] {e}\n{USAGE}");
            return 1;
        }
    };

    if !args.quiet {
        cprintln!("{} (sensor) #v{} {{{}}}\n", settings::NAME, settings::VERSION, settings::HOMEPAGE);
    }
    if args.version {
        return 0;
    }
    if args.help {
        cprintln!("{USAGE}");
        return 0;
    }

    if !args.quiet {
        cprintln!("[*] starting @ {}\n", now_clock());
    }

    let given = Some(args.config_file.clone())
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| std::env::var_os("MALTRAIL_CONFIG").filter(|p| !p.is_empty()).map(PathBuf::from));
    let usual_file = installed_config_file();
    let config_file = config::choose_file(given.clone(), usual_file.clone());

    let mut cfg = match Config::load(&config_file) {
        Ok(c) => c,
        Err(e) => {
            ceprintln!("[!] {e}");
            return 1;
        }
    };

    cfg.pcap_files = args.pcap_files.clone();
    cfg.console = args.console;
    cfg.quiet = args.quiet;
    cfg.offline = args.offline;
    cfg.debug = args.debug;
    if args.debug {
        cfg.console = true;
        cfg.show_debug = true;
    }
    if let Some(source) = args.timestamps {
        cfg.offline_timestamps = source;
    }

    for path in &cfg.pcap_files {
        // exists(), not is_file(): a FIFO is a perfectly good `-r` source (it lets traffic be
        // streamed in), and an is_file() check would reject it for no good reason.
        if !path.exists() {
            ceprintln!("[!] missing pcap file '{}'", path.display());
            return 1;
        }
    }
    if !cfg.pcap_files.is_empty() && !args.quiet {
        let names: Vec<String> = cfg.pcap_files.iter().map(|p| p.display().to_string()).collect();
        cprintln!("[i] using pcap file(s) '{}'", names.join(","));
    }

    // `-T`: validate everything that can be validated without capturing, then exit. Runs before
    // the privilege check (a configuration test needs no privileges) and before the trail refresh
    // (a test must not mutate the deployment).
    if args.test_config {
        return maltrail_sensor::selftest::run(&cfg);
    }

    // `--verify-trail-store`: every checksum of the prebuilt store, which a start deliberately does
    // not read (it would cost the whole file every time). Read-only, like `-T`.
    if args.verify_trail_store {
        let path = trails::store::store_path(&cfg.trails_file);
        return match trails::store::verify(&path) {
            Ok(summary) => {
                cprintln!("[o] trail store '{}': {summary}", path.display());
                0
            }
            Err(e) => {
                ceprintln!("[x] trail store '{}': {e}", path.display());
                ceprintln!("[?] it is a cache: delete it and the sensor rebuilds it on the next start");
                1
            }
        };
    }

    // Offline replay reads a file: no privileges are involved, so nothing is demanded. Live
    // capture needs CAP_NET_RAW, which is not the same thing as root. DISABLE_CHECK_SUDO remains
    // the documented escape hatch.
    if !cfg.disable_check_sudo && !cfg.is_offline_replay() && !have_capture_privileges() {
        ceprintln!("[!] no permission to capture packets ('CAP_NET_RAW' is required)");
        ceprintln!(
            "[?] grant it to the binary once, and the sensor never needs root again:\n\
             [?]     sudo setcap cap_net_raw,cap_net_admin=eip {}\n\
             [?] (cap_net_admin is only needed for promiscuous mode and PACKET_FANOUT)\n\
             [?] or run it as root, or set 'DISABLE_CHECK_SUDO true' to skip this check",
            std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "maltrail-sensor".into())
        );
        return 1;
    }

    if let Err(e) = output::create_log_directory(&cfg.log_dir) {
        ceprintln!("[!] unable to create log directory '{}' ({e})", cfg.log_dir.display());
        return 1;
    }
    output::init_error_log(&cfg.log_dir, cfg.show_debug);
    if let Some(note) = &cfg.settings_note {
        ceprintln!("[x] {note}");
        output::log_error(note, true);
    }

    // Compiling the heuristic regexes and building the Aho-Corasick automata costs ~75 ms and
    // depends on nothing but the repository root, while the two things that follow — forking the
    // Python updater and loading 90 MB of trails — spend most of a second not using this core.
    // Overlap them. `settings::init()` is a `OnceLock`, so the join below is what publishes it,
    // and every consumer of `statics()` runs after that point.
    let statics_root = cfg.root.clone();
    let statics_build =
        std::thread::Builder::new().name("statics".into()).spawn(move || settings::init(statics_root)).ok();

    let whitelist = Arc::new(Whitelist::load(&cfg.root, cfg.user_whitelist.as_deref()));
    if whitelist.is_empty() {
        ceprintln!(
            "[!] the whitelist is empty, so harmless names and addresses are reported too: there is no '{}'. Set MALTRAIL_ROOT to the folder of Maltrail",
            cfg.root.join("data").join("whitelist.txt").display()
        );
    }
    let ignore = IgnoreRules::load(&cfg.root, cfg.user_ignorelist.as_deref(), &cfg.ignore_events_regex);

    if !args.quiet {
        let mut msg = format!("[i] trails file: '{}'", cfg.trails_file.display());
        if let Ok(md) = std::fs::metadata(&cfg.trails_file) {
            if let Ok(mtime) = md.modified() {
                msg.push_str(&format!(" (from {})", local_stamp(mtime)));
            }
        }
        cprintln!("{msg}");
    }

    // Refresh the trails BEFORE loading them only when there is nothing usable to load. With a
    // trails.csv already on disk, a live sensor loads it and starts capturing, and the reload
    // thread runs the update straight away and swaps the result in: the update can take minutes
    // (every feed, after a reboot or an outage), and the sensor used to detect nothing for all of
    // it, on every start. An offline replay still updates first, so its result is the same
    // however long the update takes.
    let have_trails = std::fs::metadata(&cfg.trails_file).map(|m| m.len() > 0).unwrap_or(false);
    let mut update_in_background = have_trails && !cfg.is_offline_replay() && !cfg.disable_trail_updates;
    if update_in_background {
        warn_if_trails_are_stale(&cfg);
    } else {
        refresh_trails(&cfg, args.quiet, true, false);
    }

    // before the load: a file replaced during it is for the reload thread
    let loaded_mtime = std::fs::metadata(&cfg.trails_file).and_then(|m| m.modified()).ok();
    let options = load_options(&cfg, false);
    let whitelist_hash = options.store.as_ref().map(|s| s.whitelist_hash);
    let (db, stats) = match trails::load_with(&cfg.trails_file, &whitelist, options) {
        Ok(v) => v,
        Err(e) => {
            ceprintln!("[!] cannot read the trails file '{}' ({e})", cfg.trails_file.display());
            return 1;
        }
    };
    // Fail closed. A sensor holding zero trails starts cleanly, answers its metrics endpoint,
    // reports itself healthy — and detects nothing. That is strictly worse than not starting,
    // because nobody investigates a sensor that looks fine. Heuristics alone are not a
    // substitute: they find behaviour, not the known-bad indicators that are the whole point.
    if db.is_empty() && !cfg.allow_empty_trails {
        ceprintln!(
            "[!] the list of trails is EMPTY ('{}'), so this sensor would detect nothing",
            cfg.trails_file.display()
        );
        if stats.whitelisted > 0 {
            ceprintln!("[?] the whitelist removed {} trails, is it too broad?", stats.whitelisted);
        }
        ceprintln!("[?] download them with 'sudo maltrail trails update', or set 'ALLOW_EMPTY_TRAILS true' if you want it like this");
        return 1;
    }
    if !args.quiet {
        cprintln!("[i] {} trails loaded", thousands(db.len() as u64));
    }
    let damaged = stats.shrunk.is_some();
    if let Some(shrunk) = &stats.shrunk {
        let message = shrunk.message(&cfg.trails_file, cfg.disable_trail_updates);
        ceprintln!("[x] {message}");
        output::log_error(&message, true);
        update_in_background = !cfg.is_offline_replay() && !cfg.disable_trail_updates;
    }
    if let Some(note) = &stats.store_note {
        // A rejected or unwritable store is not fatal - the CSV was parsed as before - but a store
        // that never gets used costs every start a full parse, and that should be visible.
        ceprintln!("[i] trail store: {note}. This start took a little longer");
    }

    let statics = match statics_build {
        // Everything in `Statics::build()` either succeeds or `expect()`s, so a failed join means
        // the thread never started rather than that the work is unavailable — do it here instead.
        Some(handle) => handle.join().unwrap_or_else(|_| settings::init(cfg.root.clone())),
        None => settings::init(cfg.root.clone()),
    };

    let trail_summary = format!(
        "ipv4={} ipv4:port={} ipv6={} wildcard-regex={} whitelisted={} malformed={} memory={:.1} MB{}",
        thousands(db.ip4_count() as u64),
        thousands(db.ip4_port_count() as u64),
        thousands(db.ip6_count() as u64),
        db.regex().len(),
        thousands(stats.whitelisted as u64),
        stats.malformed,
        db.memory_bytes() as f64 / (1024.0 * 1024.0),
        if db.is_prebuilt() {
            " (prebuilt store)"
        } else if db.is_file_backed() {
            " (file-backed)"
        } else {
            ""
        }
    );
    let skipped_regexes: Vec<String> = db.regex().skipped().to_vec();
    let repaired_regexes: usize = db.regex().repaired().len();
    let trail_count = db.len() as u64;
    let store = Arc::new(TrailStore::new(db));

    let severity_regex = if cfg.remote_severity_regex.is_empty() {
        None
    } else {
        maltrail_sensor::pyre::build_fancy(&cfg.remote_severity_regex).ok()
    };

    let cfg = Arc::new(cfg);

    // --- open capture handles ---------------------------------------------------
    let mut handles: Vec<(Handle, String, Option<u16>)> = Vec::new();
    if cfg.is_offline_replay() {
        for path in &cfg.pcap_files {
            match Handle::open_offline(path) {
                Ok(h) => handles.push((h, path.display().to_string(), None)),
                Err(e) => {
                    ceprintln!("[!] unable to open pcap file '{}' ({e})", path.display());
                    return 1;
                }
            }
        }
    } else {
        let interfaces = cfg.monitor_interfaces();
        if interfaces.is_empty() {
            ceprintln!("[!] no network interface to listen on, set 'MONITOR_INTERFACE'");
            return 1;
        }
        let devices: Vec<String> =
            pcap::Device::list().map(|list| list.into_iter().map(|d| d.name).collect()).unwrap_or_default();

        // `any` is a Linux pseudo-device; elsewhere it is substituted with the real interface
        // names.
        let (interfaces, expanded) = maltrail_sensor::capture::resolve_interfaces(&interfaces, &devices);
        if !expanded && cfg.monitor_interfaces().iter().any(|name| !interfaces.contains(name)) {
            ceprintln!("[!] {}", maltrail_sensor::capture::ANY_IS_ALL);
        }
        if expanded && !args.quiet {
            cprintln!("[i] listening on all {} network interfaces of this machine", interfaces.len());
        }

        for (index, interface) in interfaces.iter().enumerate() {
            if !expanded && interface.to_lowercase() != "any" && !devices.is_empty() && !devices.contains(interface) {
                ceprintln!("[!] there is no network interface '{interface}' on this machine");
                ceprintln!("[?] set 'MONITOR_INTERFACE' to one of: {}", devices.join(", "));
                return 1;
            }
            let workers = cfg.capture_workers.max(1);
            // One worker joins a group of its own when defrag is on, because PACKET_FANOUT_FLAG_DEFRAG
            // is the only way to have the kernel reassemble IPv4 for a packet socket. Without it
            // the sensor dropped every non-first fragment, so a ClientHello, an HTTP request or a
            // DNS query split into IP fragments - a standard evasion - was never inspected. The
            // group id is per process (pid + interface), so it is shared with nothing.
            let defrag_only =
                workers == 1 && cfg.capture_fanout <= 1 && cfg.capture_fanout_defrag && cfg!(target_os = "linux");
            let group = if workers > 1 || cfg.capture_fanout > 1 || defrag_only {
                Some(cfg.capture_fanout_group.unwrap_or_else(|| fanout::default_group(index)))
            } else {
                None
            };
            let mut opened = 0usize;
            for _ in 0..workers {
                match Handle::open_live(&cfg, interface, group) {
                    Ok((h, _info)) => {
                        handles.push((h, interface.clone(), group));
                        opened += 1;
                    }
                    // Reassembly is worth having, not worth refusing to capture over.
                    Err(CaptureError::Fanout(e)) if defrag_only => {
                        ceprintln!(
                            "[!] packets that arrive in pieces (IP fragments) are not inspected on '{interface}' ({e})"
                        );
                        match Handle::open_live(&cfg, interface, None) {
                            Ok((h, _info)) => {
                                handles.push((h, interface.clone(), None));
                                opened += 1;
                            }
                            Err(e) => {
                                ceprintln!("[!] unable to open capture on '{interface}': {e}");
                                return 1;
                            }
                        }
                    }
                    Err(CaptureError::Fanout(e)) if opened == 0 && workers > 1 => {
                        // The kernel refused PACKET_FANOUT for this device. Run a SINGLE worker
                        // instead: falling back to `workers` independent sockets would deliver
                        // every packet to every one of them and multiply detections.
                        ceprintln!(
                            "[!] '{interface}' cannot be shared by several workers ({e}), going on with 1 worker"
                        );
                        ceprintln!(
                            "[?] with EVENT_THROTTLE_MODE legacy a single worker also throttles the event \
                             log {workers}x harder than {workers} would, because that mode keeps its bucket \
                             per worker; the default 'summarize' mode aggregates instead and loses nothing"
                        );
                        match Handle::open_live(&cfg, interface, None) {
                            Ok((h, _info)) => {
                                handles.push((h, interface.clone(), None));
                                break;
                            }
                            Err(e) => {
                                ceprintln!("[!] unable to open capture on '{interface}': {e}");
                                return 1;
                            }
                        }
                    }
                    // One of the adapters that substituting `any` happened to include. A machine
                    // has plenty that cannot be captured on - down, virtual, or held exclusively -
                    // and refusing to start because of one would make the substituted default
                    // worse than having none. `handles.is_empty()` below still refuses if NONE of
                    // them opened.
                    Err(e) if expanded => {
                        ceprintln!("[!] skipping '{interface}': {e}");
                        break;
                    }
                    Err(e) => {
                        ceprintln!("[!] unable to open capture on '{interface}': {e}");
                        if group.is_some() && !defrag_only {
                            ceprintln!(
                                "[?] {workers} workers cannot share this interface (PACKET_FANOUT), and each of them \
                                 would report everything again. Set 'CAPTURE_WORKERS 1'"
                            );
                        }
                        return 1;
                    }
                }
            }
        }
    }

    // How many WORKERS will run, which is not the number of handles: an offline replay drives
    // every `-r` file through one worker so their detection state accumulates (see run_all).
    let worker_count = if cfg.is_offline_replay() { 1 } else { handles.len() };

    if handles.is_empty() {
        ceprintln!("[!] nothing to listen on, no network interface could be opened");
        return 1;
    }

    // The log throttle keeps its state PER WORKER, and `core/log.py` divides by PROCESS_COUNT
    // on the assumption that PROCESS_COUNT is the number of workers. Dividing by the actual
    // worker count keeps the aggregate rate independent of the worker count - a single worker
    // dividing by 16 would write 1/16 of the lines it should for the same traffic.
    let output_cfg = Arc::new(OutputConfig {
        sensor_name: cfg.sensor_name.clone(),
        log_dir: cfg.log_dir.clone(),
        trails_file: cfg.trails_file.clone(),
        disable_local_log_storage: cfg.disable_local_log_storage,
        local_log_json: cfg.local_log_json,
        console: cfg.console,
        log_server: non_empty(&cfg.log_server),
        log_server_secret: non_empty(&cfg.log_server_secret),
        syslog_server: maltrail_sensor::config::split_endpoints(&cfg.syslog_server)
            .iter()
            .map(|s| s.to_string())
            .collect(),
        logstash_server: maltrail_sensor::config::split_endpoints(&cfg.logstash_server)
            .iter()
            .map(|s| s.to_string())
            .collect(),
        severity_regex,
        throttle: maltrail_sensor::throttle::ThrottleConfig {
            mode: cfg.event_throttle_mode,
            window: cfg.event_throttle_window,
            burst: cfg.event_throttle_burst,
            max_keys: cfg.event_throttle_max_keys,
            legacy_divisor: worker_count.max(1) as u32,
        },
        hostname: maltrail_sensor::config::hostname(),
        ignore,
        whitelist: whitelist.clone(),
        show_debug: cfg.show_debug,
    });

    if !args.quiet {
        print_diagnostics(
            &cfg,
            &handles,
            &trail_summary,
            &skipped_regexes,
            repaired_regexes,
            whitelist.as_ref(),
            statics,
        );
    }

    install_signal_handlers();

    let registry = Arc::new(
        Registry::new(worker_count)
            // Free space only means something when this sensor is the one writing the evidence.
            .with_log_dir(if cfg.disable_local_log_storage { None } else { Some(cfg.log_dir.clone()) })
            .with_trails_file(cfg.trails_file.clone(), cfg.trails_built_here),
    );
    registry.trail_count.store(trail_count, Ordering::Relaxed);
    registry.trail_generation.store(store.generation(), Ordering::Relaxed);

    let shutdown = Arc::new(AtomicBool::new(false));

    if !cfg.is_offline_replay() && cfg!(unix) {
        watch_settings(cfg.clone(), given, usual_file, shutdown.clone());
    }

    // --- trail reload thread ---------------------------------------------------
    if !cfg.is_offline_replay() {
        let store_reload = store.clone();
        let cfg_reload = cfg.clone();
        let wl_reload = whitelist.clone();
        let reg_reload = registry.clone();
        let shutdown_reload = shutdown.clone();
        std::thread::Builder::new()
            .name("trail-reload".into())
            .spawn(move || {
                let mut last_mtime = loaded_mtime;
                // Two jobs: run the trail UPDATE every UPDATE_PERIOD, and notice a trails file
                // refreshed by anyone else (the Maltrail server, a cron job) in between. The mtime
                // poll is cheap, so it runs every minute while the update keeps the configured
                // period.
                // One second, not `UPDATE_PERIOD`: the tick only does a `stat()`, and it bounds how
                // quickly a trails.csv refreshed by anyone else (the server, cron) is picked up.
                // At `UPDATE_PERIOD` that was up to a minute.
                let tick = Duration::from_secs(1);
                let update_period = Duration::from_secs(cfg_reload.update_period.max(1));
                let mut next_update = if update_in_background {
                    Instant::now()
                } else {
                    Instant::now() + trailupdate::until_next_update(&cfg_reload.trails_file, update_period)
                };
                // A damaged file is young, so the updater would leave it for a day.
                let mut force = damaged;
                loop {
                    std::thread::sleep(tick);
                    if shutdown_reload.load(Ordering::Relaxed) {
                        break;
                    }
                    if Instant::now() >= next_update {
                        force &= !refresh_trails(&cfg_reload, cfg_reload.quiet, false, force);
                        let wait = trailupdate::until_next_update(&cfg_reload.trails_file, update_period);
                        next_update = Instant::now() + if force { wait.min(Duration::from_secs(3600)) } else { wait };
                        // Pruned on the update cycle: off the packet path and a no-op under
                        // budget, so it costs a COUNT(*) per period.
                        prune_condensed_store(&cfg_reload);
                    }
                    // SIGHUP forces a reload even when the mtime is unchanged.
                    let forced = RELOAD_REQUESTED.swap(false, Ordering::Relaxed);
                    if forced && !cfg_reload.quiet {
                        cprintln!("[i] asked to load the trails again (SIGHUP)");
                    }
                    let mtime = std::fs::metadata(&cfg_reload.trails_file).and_then(|m| m.modified()).ok();
                    if mtime == last_mtime && !forced {
                        continue;
                    }
                    last_mtime = mtime;
                    let mut options = load_options(&cfg_reload, true);
                    if let (Some(store), Some(hash)) = (options.store.as_mut(), whitelist_hash) {
                        store.whitelist_hash = hash; // of the whitelist in use, not of the file as it is now
                    }
                    match trails::load_with(&cfg_reload.trails_file, &wl_reload, options) {
                        Ok((db, stats)) => {
                            // A reload that loses most of the trail set is far more likely to be a
                            // half-written or truncated file than a real change, and publishing it
                            // would blind the sensor without any error ever occurring. Keep the
                            // last known-good store: detection continues on slightly stale trails,
                            // which beats continuing on almost none.
                            let current = reg_reload.trail_count.load(Ordering::Relaxed);
                            let incoming = stats.shrunk.map_or(db.len(), |shrunk| shrunk.now) as u64;
                            let floor = (current as f64 * cfg_reload.trail_reload_min_ratio) as u64;
                            let below = cfg_reload.trail_reload_min_ratio > 0.0 && current > 0 && incoming < floor;
                            if stats.shrunk.is_some() || below {
                                reg_reload.reloads_rejected.fetch_add(1, Ordering::Relaxed);
                                output::log_error(
                                    &format!(
                                        "trail reload REJECTED: {} trails would replace {} (below the \
                                         {:.0}% floor); keeping the current set. If this drop is meant, \
                                         lower 'TRAIL_RELOAD_MIN_RATIO'",
                                        thousands(incoming),
                                        thousands(current),
                                        cfg_reload.trail_reload_min_ratio * 100.0
                                    ),
                                    true,
                                );
                            } else {
                                reg_reload.trail_count.store(incoming, Ordering::Relaxed);
                                store_reload.publish(db);
                                reg_reload.trail_generation.store(store_reload.generation(), Ordering::Relaxed);
                                reg_reload.reloads_ok.fetch_add(1, Ordering::Relaxed);
                                // Said as the state the sensor is in: ending on "reloaded N trails",
                                // a sensor busy detecting looked stalled.
                                if !cfg_reload.quiet {
                                    cprintln!(
                                        "[^] running... ({} trails, reloaded{})",
                                        thousands(incoming),
                                        if stats.from_store { " from the prebuilt store" } else { "" }
                                    );
                                }
                                if let Some(note) = &stats.store_note {
                                    output::log_error(&format!("trail store: {note}"), true);
                                }
                            }
                        }
                        Err(e) => {
                            reg_reload.reloads_failed.fetch_add(1, Ordering::Relaxed);
                            output::log_error(&format!("trail reload failed ({e})"), true);
                        }
                    }
                }
            })
            .ok();
    }

    // --- Prometheus endpoint ---------------------------------------------------
    // Opt-in, and never fatal: a sensor that cannot bind its metrics port must still detect.
    if !cfg.stats_address.is_empty() {
        match maltrail_sensor::stats::spawn(&cfg.stats_address, registry.clone(), Instant::now()) {
            Ok(bound) => {
                if !args.quiet {
                    cprintln!("[i] metrics for Prometheus: http://{bound}/metrics");
                }
            }
            Err(e) => {
                ceprintln!("[!] no metrics for Prometheus, 'STATS_ADDRESS' does not work: {e}");
                output::log_error(&format!("stats endpoint disabled: {e}"), true);
            }
        }
    }

    // --- liveness heartbeat ----------------------------------------------------
    // Offline replay has no server to report to and no ongoing existence to announce.
    let shared = Arc::new(maltrail_sensor::state::Shared { own: own_public_addresses(&cfg), ..Default::default() });
    if !cfg.is_offline_replay() {
        let reg_heartbeat = registry.clone();
        let shared_heartbeat = shared.clone();
        output::spawn_heartbeat(output_cfg.clone(), cfg.heartbeat_period, shutdown.clone(), move || {
            let t = reg_heartbeat.total();
            output::Beat {
                captured: t.capture_received,
                dropped: t.capture_dropped + t.capture_ifdropped,
                unwritten: t.events_unwritten,
                workers_alive: reg_heartbeat.workers_alive(),
                workers: reg_heartbeat.slots.len(),
                trails: reg_heartbeat.trail_count.load(Ordering::Relaxed),
                trails_age: reg_heartbeat
                    .trails_file
                    .as_ref()
                    .and_then(|path| trailupdate::trails_age_secs(path, reg_heartbeat.trails_built_here)),
                devices: shared_heartbeat.seen.count(),
            }
        });
    }
    // Keeps remote endpoint addresses current (an offline replay still forwards its events).
    output::spawn_resolver(output_cfg.clone(), shutdown.clone(), cfg.is_offline_replay());

    // --- metrics thread --------------------------------------------------------
    if cfg.metrics_interval > 0 && !cfg.is_offline_replay() {
        let reg_metrics = registry.clone();
        let shutdown_metrics = shutdown.clone();
        let interval = Duration::from_secs(cfg.metrics_interval);
        std::thread::Builder::new()
            .name("metrics".into())
            .spawn(move || {
                let mut next = Instant::now() + interval;
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    if shutdown_metrics.load(Ordering::Relaxed) {
                        break;
                    }
                    if Instant::now() >= next {
                        next = Instant::now() + interval;
                        cprintln!("[i] metrics: {}", reg_metrics.summary());
                    }
                }
            })
            .ok();
    }

    // --- run the workers -------------------------------------------------------
    if !args.quiet {
        cprintln!("[^] running...");
    }
    let started = Instant::now();
    // Offline replay is ONE worker over every file, in order. Giving each `-r` file its own
    // worker also gave it its own detection state, so evidence split across a capture set never
    // accumulated and the result depended on how the threads interleaved. A replay has to be
    // deterministic and has to behave like the single stream the analyst captured.
    //
    // Live capture keeps one worker per handle — that is exactly what PACKET_FANOUT parallelises.
    // Offline: one worker over every file, each labelled so it can be reported on individually.
    // Live: one worker per handle, and no label - there is no file to attribute anything to.
    let mut worker_handles: Vec<Vec<(Handle, String)>> = if cfg.is_offline_replay() {
        vec![handles.into_iter().map(|(h, label, _)| (h, label)).collect()]
    } else {
        handles.into_iter().map(|(h, _, _)| vec![(h, String::new())]).collect()
    };

    // When the last worker actually finished. The join loop below only looks every 50 ms, so
    // timing the run from there rounded every replay up to the next 50 ms step - 3,740 packets
    // "took" 0.050 s, and any per-packet figure taken from the line printed below was wrong by
    // up to 50 ms divided by the packet count.
    let finished: Arc<std::sync::Mutex<Option<Instant>>> = Arc::default();
    let mut threads = Vec::with_capacity(worker_handles.len());
    for (id, group) in worker_handles.drain(..).enumerate() {
        let finished = finished.clone();
        let ctx = WorkerContext {
            id,
            cfg: cfg.clone(),
            whitelist: whitelist.clone(),
            store: store.clone(),
            output: output_cfg.clone(),
            slot: registry.slots[id].clone(),
            shutdown: shutdown.clone(),
            shared: shared.clone(),
        };
        threads.push(
            std::thread::Builder::new()
                .name(format!("capture-{id}"))
                .spawn(move || {
                    let result = worker::run_all(group, ctx);
                    if let Ok(mut last) = finished.lock() {
                        *last = Some(Instant::now());
                    }
                    result
                })
                .expect("spawn capture worker"),
        );
    }

    // Watch for a signal while the workers run.
    let watcher_shutdown = shutdown.clone();
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || loop {
            if SHUTDOWN.load(Ordering::Relaxed) {
                watcher_shutdown.store(true, Ordering::Relaxed);
                break;
            }
            if watcher_shutdown.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        })
        .ok();

    // Wait for the workers. Offline replay ends at EOF; live capture runs until a signal, so
    // there is NO deadline until a shutdown has actually been requested. (An earlier version
    // started the deadline here, which made a healthy live sensor "stop" after 10 seconds.)
    // Once shutdown IS requested, the wait is bounded so a wedged capture handle cannot stop
    // the process from exiting and printing its final metrics.
    // Join results are INSPECTED, not discarded. A capture worker that dies while the sensor is
    // supposed to be monitoring is a detection outage: the process must exit non-zero so
    // `Restart=on-failure` fires, instead of exiting 0 and leaving the host unmonitored with a
    // green systemd unit.
    let mut pending: Vec<Option<std::thread::JoinHandle<WorkerResult>>> = threads.into_iter().map(Some).collect();
    let mut failures: Vec<String> = Vec::new();
    let mut grace_deadline: Option<Instant> = None;
    let mut stuck = 0usize;
    loop {
        for (id, slot) in pending.iter_mut().enumerate() {
            if let Some(handle) = slot.take() {
                if handle.is_finished() {
                    let shutting_down = shutdown.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed);
                    let expected = shutting_down || cfg.is_offline_replay();
                    if let Some(failure) = worker_failure(handle.join().ok(), expected) {
                        let failure = format!("worker {id}: {failure}");
                        // The others end as well. With one of two interfaces gone the sensor went on, "up" and
                        // blind on that one for good; a restart opens it again.
                        if !expected {
                            ceprintln!("[!] {failure}, stopping");
                            shutdown.store(true, Ordering::Relaxed);
                        }
                        failures.push(failure);
                    }
                } else {
                    *slot = Some(handle);
                }
            }
        }
        let remaining = pending.iter().filter(|slot| slot.is_some()).count();
        if remaining == 0 {
            break;
        }
        if shutdown.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed) {
            match grace_deadline {
                None => {
                    grace_deadline = Some(Instant::now() + Duration::from_secs(10));
                    // A fold of the condensed store in progress would hold the workers' last windows
                    // behind it past the grace: interrupted, it is rolled back and redone next cycle.
                    maltrail_sensor::meta::request_stop();
                }
                Some(deadline) if Instant::now() >= deadline => {
                    stuck = remaining;
                    break;
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if stuck > 0 {
        ceprintln!("[i] {stuck} worker(s) still waited for a packet after 10 seconds, ending without them");
    }
    shutdown.store(true, Ordering::Relaxed);

    // A worker that failed while the sensor was meant to be capturing is a monitoring outage.
    // Say so on stderr (journald) and exit non-zero, which is what makes `Restart=on-failure`
    // meaningful; exiting 0 here would leave the unit green and the network unwatched.
    if !failures.is_empty() {
        for failure in &failures {
            ceprintln!("[!] {failure}");
        }
        if cfg.is_offline_replay() {
            ceprintln!("[!] the replay did NOT complete, so events may be missing");
        } else {
            ceprintln!(
                "[!] {} of {} capture worker(s) failed — this host was NOT being monitored",
                failures.len(),
                registry.slots.len()
            );
        }
    }

    let elapsed = finished.lock().ok().and_then(|last| *last).map(|t| t - started).unwrap_or_else(|| started.elapsed());
    if !args.quiet {
        cprintln!("\r[i] cleaning up...");
        let total = registry.total();
        cprintln!("[i] metrics: {}", registry.summary());
        if elapsed.as_secs_f64() > 0.0 && total.packets_processed > 0 {
            cprintln!(
                "[i] processed {} packet(s) in {:.3}s ({:.0} pps, {:.0} ns/packet of packet-path time, \
                 sampled over {} packet(s))",
                thousands(total.packets_processed),
                elapsed.as_secs_f64(),
                total.packets_processed as f64 / elapsed.as_secs_f64(),
                if total.processing_samples > 0 {
                    total.processing_nanos as f64 / total.processing_samples as f64
                } else {
                    0.0
                },
                thousands(total.processing_samples)
            );
        }
        cprintln!("\n[*] ending @ {}", now_clock());
    }
    if failures.is_empty() {
        0
    } else {
        1
    }
}

/// The heuristics whose evidence is counted PER SOURCE, and which fanout therefore dilutes.
/// `dns_exhaustion` is per domain, from every source, so its state is shared (state.rs:Shared) instead.
/// This machine's addresses outside private space, for a server that watches itself. Not in a replay: the
/// capture may be from anywhere.
fn own_public_addresses(cfg: &Config) -> Vec<maltrail_sensor::addr::Ip> {
    use maltrail_sensor::addr::Ip;
    if cfg.is_offline_replay() {
        return Vec::new();
    }
    let addresses = pcap::Device::list().unwrap_or_default().into_iter().flat_map(|d| d.addresses);
    let ips = addresses.map(|a| match a.addr {
        std::net::IpAddr::V4(v) => Ip::V4(v.into()),
        std::net::IpAddr::V6(v) => Ip::V6(v.into()),
    });
    ips.filter(|ip| !ip.is_local()).collect()
}

fn scan_heuristics_enabled(cfg: &Config) -> bool {
    ["port_scanning", "udp_scanning", "infection", "web_scanning"].iter().any(|h| cfg.heuristic_enabled(h))
}

#[allow(clippy::too_many_arguments)]
fn print_diagnostics(
    cfg: &Config,
    handles: &[(Handle, String, Option<u16>)],
    trail_summary: &str,
    skipped_regexes: &[String],
    repaired_regexes: usize,
    whitelist: &Whitelist,
    statics: &settings::Statics,
) {
    // What a person wants to know at a start. How it is done is for --debug.
    let details = cfg.show_debug;
    if cfg.is_offline_replay() {
        let names: Vec<&str> = handles.iter().map(|(_, s, _)| s.as_str()).collect();
        cprintln!("[i] reading: {}", names.join(", "));
        if cfg.offline_timestamps == TimestampSource::Wallclock {
            cprintln!("[i] events get the time of now, not of the captured packet");
        }
    } else {
        // The names actually opened, not the configured string. Those differ wherever `any` had
        // to be substituted, and printing the config value there said "interface(s): any" about a
        // machine that has no such device.
        let mut names: Vec<&str> = Vec::new();
        for (_, name, _) in handles {
            if !names.contains(&name.as_str()) {
                names.push(name.as_str());
            }
        }
        let workers =
            if handles.len() > names.len() { format!(" with {} workers", handles.len()) } else { String::new() };
        cprintln!("[i] listening on: {}{workers}", names.join(", "));
        let group = handles.first().and_then(|(_, _, g)| *g);
        match group {
            _ if !details && cfg.capture_workers <= 1 => {}
            Some(_) if handles.len() == 1 && cfg.capture_workers.max(1) == 1 => {
                cprintln!("[i] PACKET_FANOUT: single capture socket, joined alone for IP fragment reassembly")
            }
            Some(g) => cprintln!(
                "[i] PACKET_FANOUT: enabled (group {}, mode {}, defrag {}) across {} worker socket(s)",
                g,
                cfg.capture_fanout_mode.label(),
                if cfg.capture_fanout_defrag { "on" } else { "off" },
                handles.len()
            ),
            None => cprintln!("[i] PACKET_FANOUT: disabled (single capture socket)"),
        }
        if details {
            cprintln!(
                "[i] capture: snaplen={} buffer={:.0} MB timeout={}ms immediate={} datalink={}",
                cfg.capture_snaplen,
                cfg.capture_buffer_size as f64 / (1024.0 * 1024.0),
                cfg.capture_timeout_ms,
                cfg.capture_immediate,
                handles[0].0.datalink()
            );
            cprintln!(
                "[i] capture filter: {}",
                if cfg.capture_filter.is_empty() { "(none)" } else { cfg.capture_filter.as_str() }
            );
        }
        if maltrail_sensor::selftest::filter_hides_answers(&cfg.capture_filter) {
            cprintln!("[!] the capture filter {}", maltrail_sensor::selftest::HIDDEN_ANSWERS);
        }
    }
    // PACKET_FANOUT_HASH splits traffic by FLOW; the scan heuristics count by SOURCE, and a scan
    // is many flows. So each worker sees a fraction of one scanner's probes and a threshold needs
    // roughly N times more of them. Measured on the corpus (tests/multi_worker_parity.rs): 91% of
    // heuristic alerts survive at 2 workers, 86% at 4, 65% at 8. Exact trail matching is per
    // packet and stateless, so IOC detection is unaffected at any worker count — the same test
    // asserts that. `source` (the multi-worker default) keeps every packet of a host on one worker
    // and loses none of them, so the warning is only for the modes that split a source.
    if cfg.capture_workers > 1
        && cfg.capture_fanout_mode != FanoutMode::Source
        && cfg.use_heuristics
        && scan_heuristics_enabled(cfg)
    {
        cprintln!(
            "[!] {} workers with 'CAPTURE_FANOUT_MODE {}' miss some port scans (about a third with 8 \
             workers), because each sees only a part of one scanner. 'CAPTURE_FANOUT_MODE source' \
             does not. Matching of trails is not affected.",
            handles.len(),
            cfg.capture_fanout_mode.label()
        );
    }
    if details {
        cprintln!("[i] trails: {trail_summary}");
    }
    if details && repaired_regexes > 0 {
        // Feeds ship patterns truncated in transit; the intact alternatives are kept and the
        // dangling fragment is dropped (see trails::regexset::repair_truncated). Without the repair
        // these indicators would be dropped entirely, so this is a detection gain, not a problem.
        cprintln!("[i] repaired {repaired_regexes} wildcard trail pattern(s) truncated in the feed");
    }
    if !skipped_regexes.is_empty() {
        // Only patterns that could not be salvaged at all. Truncated to keep the line readable -
        // these can be hundreds of characters long.
        let preview: Vec<String> = skipped_regexes
            .iter()
            .map(|pattern| {
                let head: String = pattern.chars().take(60).collect();
                if pattern.chars().count() > 60 {
                    format!("{head}...")
                } else {
                    head
                }
            })
            .collect();
        cprintln!(
            "[!] {} trail(s) with a wildcard are broken and NOT used: {}",
            skipped_regexes.len(),
            preview.join(", ")
        );
    }
    if !cfg.use_heuristics {
        cprintln!("[!] heuristics are off, only trails are detected ('USE_HEURISTICS')");
    } else if !cfg.disabled_heuristics.is_empty() {
        cprintln!("[i] heuristics are on, except: {}", cfg.disabled_heuristics.join(", "));
    }
    if details {
        cprintln!("[i] whitelist: {} entries, {} networks", thousands(whitelist.len() as u64), whitelist.range_count());
        cprintln!(
            "[i] features: scan_window={}s check_host_domains={} check_missing_host={} \
             user_agent_patterns={} sni_extraction={}",
            cfg.scan_window,
            cfg.check_host_domains,
            cfg.check_missing_host,
            if statics.suspicious_ua.is_some() { "loaded" } else { "unavailable" },
            if cfg.check_tls_sni { "on (TLS/QUIC SNI)" } else { "off" }
        );
    }
    match cfg.event_throttle_mode {
        maltrail_sensor::throttle::ThrottleMode::Summarize if !details => {}
        maltrail_sensor::throttle::ThrottleMode::Summarize => cprintln!(
            "[i] event throttle: summarize ({} event(s) per {}s per (ip, trail), then one \
             aggregated line)",
            cfg.event_throttle_burst,
            cfg.event_throttle_window
        ),
        maltrail_sensor::throttle::ThrottleMode::Legacy => cprintln!(
            "[i] event throttle: legacy ('sec // {}' bucket, matching core/log.py; suppressed events \
             are discarded, not summarized)",
            handles.len().max(1)
        ),
        maltrail_sensor::throttle::ThrottleMode::Off => {
            cprintln!("[!] 'EVENT_THROTTLE_MODE off' writes an event for EVERY packet, a busy threat can fill the disk")
        }
    }
    let mut sinks = Vec::new();
    if !cfg.disable_local_log_storage {
        sinks.push(format!("'{}'", cfg.log_dir.display()));
    }
    if !cfg.log_server.is_empty() {
        sinks.push(format!("the Maltrail server {}", cfg.log_server));
    }
    if !cfg.syslog_server.is_empty() {
        sinks.push(format!("syslog {}", cfg.syslog_server));
    }
    if !cfg.logstash_server.is_empty() {
        sinks.push(format!("Logstash {}", cfg.logstash_server));
    }
    if cfg.console {
        sinks.push("the screen".to_string());
    }
    if sinks.is_empty() {
        cprintln!("[!] events are written NOWHERE, set 'LOG_SERVER' or 'DISABLE_LOCAL_LOG_STORAGE false'");
    } else {
        cprintln!("[i] events go to: {}", sinks.join(", "));
    }
    if details && cfg.use_condensed_storage {
        cprintln!("[i] network memory: '{}'", maltrail_sensor::meta::meta_db_path(&cfg.log_dir).display());
    }
}

/// Budget-triggered eviction of the condensed observable store, run on the trail-update cycle.
///
/// Never fatal and never noisy on success: this is an auxiliary index, and an operator does not
/// need a line per hour saying nothing was over budget. A failure IS reported, because a store
/// that cannot be pruned will grow without bound.
fn prune_condensed_store(cfg: &Config) {
    if !cfg.use_condensed_storage {
        return;
    }
    let path = maltrail_sensor::meta::meta_db_path(&cfg.log_dir);
    match maltrail_sensor::meta::prune(&path, maltrail_sensor::settings::META_MAX_ROWS) {
        Ok(0) => {}
        Ok(deleted) => {
            if !cfg.quiet {
                cprintln!(
                    "[i] network memory: forgot the {deleted} least important names and addresses, it keeps {}",
                    maltrail_sensor::settings::META_MAX_ROWS
                );
            }
        }
        Err(e) => output::log_error(&format!("network memory: old entries could not be removed ({e})"), true),
    }
}

/// One trail-update cycle plus the reporting around it.
///
/// `startup` distinguishes the synchronous refresh before the first load from the periodic one.
/// A failure is never fatal: the sensor continues with whatever trails it already has, but says
/// so loudly, because running on stale trails means silently missing detections.
/// True when the updater ran to its end.
fn refresh_trails(cfg: &Config, quiet: bool, startup: bool, force: bool) -> bool {
    if !quiet && !startup && !cfg.disable_trail_updates {
        cprintln!("[i] updating trails in the background, detecting with the current ones meanwhile");
    }
    let outcome = trailupdate::run(cfg, !startup, force);
    let updated = matches!(outcome, trailupdate::Outcome::Updated);
    match outcome {
        trailupdate::Outcome::Updated => {}
        trailupdate::Outcome::Disabled => {
            if !quiet && startup {
                cprintln!(
                    "[i] trail updates disabled ('DISABLE_TRAIL_UPDATES'), using '{}' as it is",
                    cfg.trails_file.display()
                );
                warn_if_trails_are_stale(cfg);
            }
        }
        trailupdate::Outcome::Unavailable(reason) => {
            ceprintln!("[!] cannot update trails: {reason}");
            ceprintln!(
                "[?] without updates, nothing that was listed after '{}' was made is detected",
                cfg.trails_file.display()
            );
            output::log_error(&format!("trail update unavailable: {reason}"), true);
            warn_if_trails_are_stale(cfg);
        }
        trailupdate::Outcome::Failed(reason) => {
            ceprintln!("[!] trail update failed ({reason}), going on with the trails from before");
            // Not deduplicated: this runs once per UPDATE_PERIOD, and an update that keeps failing
            // must keep saying so - once per process lifetime read as a single blip.
            output::log_error(&format!("trail update failed: {reason}"), false);
            warn_if_trails_are_stale(cfg);
        }
    }
    updated
}

/// Loudly flag a trails file older than one update period — the failure mode that cost a live
/// detection: an old file looks perfectly healthy while the sensor quietly misses new IOCs.
fn warn_if_trails_are_stale(cfg: &Config) {
    let Some(age) = trailupdate::trails_age_secs(&cfg.trails_file, cfg.trails_built_here) else {
        ceprintln!("[!] there is no trails file '{}', so the sensor detects NOTHING", cfg.trails_file.display());
        return;
    };
    if age > cfg.update_period.max(1) {
        let days = age as f64 / 86400.0;
        let message = format!(
            "the trails in '{}' are {:.1} day(s) old, what was listed since then is NOT being detected",
            cfg.trails_file.display(),
            days
        );
        ceprintln!("[!] {message}");
        output::log_error(&message, false);
    }
}

/// Loader options taken from the configuration.
fn load_options(cfg: &Config, reload: bool) -> trails::LoadOptions {
    cfg.trail_load_options(reload)
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// The maltrail.conf above the binary: the one in the installation. In a container the binary is not in
/// the tree, so a mounted one is found from the working directory.
fn installed_config_file() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("maltrail.conf"))
        .find(|path| path.is_file())
        .or_else(|| Some(std::env::current_dir().ok()?.join("maltrail.conf")).filter(|path| path.is_file()))
}

/// Can this process actually capture packets?
///
/// Not `geteuid() == 0`, which asks the wrong question in two directions: it would refuse to
/// replay a pcap file (which needs no privileges whatsoever) and refuse to run under
/// capabilities, which is how a packet-capture process *should* be deployed. Opening an
/// `AF_PACKET` socket needs `CAP_NET_RAW`, so that is what is checked — granted by file
/// capabilities (`setcap`), an ambient set (systemd `AmbientCapabilities=`), or being root.
fn have_capture_privileges() -> bool {
    !matches!(maltrail_sensor::selftest::capture_privileges(), maltrail_sensor::selftest::Privileges::None)
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    // Only atomic stores: this must stay async-signal-safe.
    TERMINATED.store(true, Ordering::Relaxed);
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[cfg(not(windows))]
extern "C" fn handle_reload_signal(_sig: libc::c_int) {
    // Only an atomic store: this must stay async-signal-safe.
    RELOAD_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: `handle_signal` is an extern "C" fn performing a single relaxed atomic
        // store, which is async-signal-safe.
        unsafe {
            libc::signal(sig, handle_signal as *const () as libc::sighandler_t);
        }
    }
    // SIGHUP = reload the trails now. Standard for a daemon, and the alternative after pushing a
    // fresh trails.csv is waiting for the poll or restarting the sensor and losing its capture
    // ring. SIGHUP's default action is to TERMINATE, so without this a reload attempt kills the
    // sensor.
    // Windows has no SIGHUP. SIGINT and SIGTERM above do exist in its CRT, so shutdown works;
    // an on-demand reload there has to come from the mtime poll, which it already does.
    // SAFETY: as above — the handler performs a single relaxed atomic store.
    #[cfg(not(windows))]
    unsafe {
        libc::signal(libc::SIGHUP, handle_reload_signal as *const () as libc::sighandler_t);
    }
}

fn now_clock() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let stamp = maltrail_sensor::event::local_time_string(now, 0);
    let text = stamp.as_str();
    // "%X /%Y-%m-%d/"
    format!("{} /{}/", &text[11..19], &text[..10])
}

fn local_stamp(time: std::time::SystemTime) -> String {
    let secs = time.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let stamp = maltrail_sensor::event::local_time_string(secs, 0);
    stamp.as_str()[..19].to_string()
}

fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

type WorkerResult = Result<worker::WorkerExit, worker::WorkerError>;

/// Why a worker that ended was not meant to; `None` when it was. `result` is `None` for a thread that
/// unwound past the per-packet catch_unwind, `expected` that ending was asked for, or the pcap is over.
fn worker_failure(result: Option<WorkerResult>, expected: bool) -> Option<String> {
    match result {
        None => Some(worker::WorkerError::Panic.to_string()),
        Some(Err(e)) => Some(e.to_string()),
        Some(Ok(worker::WorkerExit::OfflineEof)) => None,
        // A live worker leaving its loop when nobody asked it to means the capture ended on its own.
        // There is no benign reading of that.
        Some(Ok(worker::WorkerExit::Shutdown)) => (!expected).then(|| "capture stopped unexpectedly".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_python_cli() {
        let args = parse_args(&["-c".into(), "x.conf".into(), "-r".into(), "a.pcap,b.pcap".into(), "--console".into()])
            .unwrap();
        assert_eq!(args.config_file, PathBuf::from("x.conf"));
        assert_eq!(args.pcap_files.len(), 2);
        assert!(args.console);
        assert!(!args.quiet);

        let args = parse_args(&["--quiet".into(), "--offline".into(), "--debug".into()]).unwrap();
        assert!(args.quiet && args.offline && args.debug);

        assert!(parse_args(&["--nope".into()]).is_err());
        assert!(parse_args(&["-c".into()]).is_err());
        assert!(parse_args(&["--timestamps".into(), "bogus".into()]).is_err());
        assert_eq!(
            parse_args(&["--timestamps".into(), "wallclock".into()]).unwrap().timestamps,
            Some(TimestampSource::Wallclock)
        );
    }

    /// One of several interfaces gone is the end of the sensor, which systemd then starts again.
    #[test]
    fn a_worker_that_ends_by_itself_is_a_failure() {
        use worker::{WorkerError, WorkerExit};
        assert!(worker_failure(None, false).is_some());
        assert!(worker_failure(Some(Err(WorkerError::Panic)), true).is_some(), "an error is one also at the stop");
        assert!(worker_failure(Some(Ok(WorkerExit::Shutdown)), false).is_some());
        assert_eq!(worker_failure(Some(Ok(WorkerExit::Shutdown)), true), None);
        assert_eq!(worker_failure(Some(Ok(WorkerExit::OfflineEof)), true), None);
    }

    #[test]
    fn thousands_separators() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1505267), "1,505,267");
    }
}
