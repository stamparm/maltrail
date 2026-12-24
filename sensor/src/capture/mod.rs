//! Packet capture: libpcap live handles (with Linux `PACKET_FANOUT`) and offline pcap
//! replay.

pub mod fanout;
pub mod srcfanout;

#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::Path;

use crate::config::{Config, FanoutMode};

/// One capture source owned by exactly one worker.
pub enum Handle {
    Live(Box<pcap::Capture<pcap::Active>>),
    Offline(Box<pcap::Capture<pcap::Offline>>),
}

/// A captured packet: the pcap timestamp plus a borrowed view of the bytes.
pub struct Captured<'a> {
    pub sec: u64,
    pub usec: u32,
    pub caplen: u32,
    pub len: u32,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub enum CaptureError {
    Pcap(pcap::Error),
    Fanout(fanout::FanoutError),
    /// The requested interface, and the names that DO exist when they could be enumerated.
    NoSuchDevice(String, Vec<String>),
    Permission(String),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaptureError::Pcap(e) => write!(f, "{e}"),
            CaptureError::Fanout(e) => write!(f, "{e}"),
            CaptureError::NoSuchDevice(d, have) if have.is_empty() => write!(f, "no such device '{d}'"),
            CaptureError::NoSuchDevice(d, have) => {
                write!(f, "no such device '{}' (have: {})", d, have.join(","))
            }
            CaptureError::Permission(m) => write!(f, "permission problem occurred ('{m}')"),
        }
    }
}

impl std::error::Error for CaptureError {}

impl From<pcap::Error> for CaptureError {
    fn from(e: pcap::Error) -> CaptureError {
        let text = e.to_string();
        if text.contains("permitted") || text.contains("Permission denied") {
            CaptureError::Permission(text)
        } else if text.contains("No such device") {
            CaptureError::NoSuchDevice(text, Vec::new())
        } else {
            CaptureError::Pcap(e)
        }
    }
}

/// What actually happened while opening a live handle, for the startup diagnostics.
pub struct LiveHandleInfo {
    pub datalink: i32,
    pub fanout_group: Option<u16>,
    pub fanout_mode: FanoutMode,
    pub fanout_flags: u32,
}

/// Turn a configured interface list into names this machine actually has.
///
/// `any` is a Linux pseudo-device. Everywhere else it does not exist, so the shipped
/// `MONITOR_INTERFACE any` could not capture at all, so there it is replaced by the real
/// interface names.
///
/// Only when the platform does not provide `any` itself: on Linux libpcap enumerates it, so this
/// is a no-op there and the kernel keeps doing the merging, which is cheaper and loses no
/// information about which interface a packet arrived on.
///
/// Returns the resolved list and whether any expansion happened - the caller needs to know,
/// because a name the OPERATOR typed that will not open is an error, while one of a dozen
/// adapters that `any` happened to include is not.
///
/// Beside a real `any`, the named interfaces are dropped (`ANY_IS_ALL`).
pub fn resolve_interfaces(wanted: &[String], devices: &[String]) -> (Vec<String>, bool) {
    let platform_has_any = devices.iter().any(|d| d.eq_ignore_ascii_case("any"));
    // 'any' already has what a named interface sees: beside it, every event was logged twice.
    if let (true, Some(any)) = (platform_has_any, wanted.iter().find(|w| w.eq_ignore_ascii_case("any"))) {
        return (vec![any.clone()], false);
    }
    let mut out: Vec<String> = Vec::new();
    let mut expanded = false;
    for want in wanted {
        if want.eq_ignore_ascii_case("any") && !platform_has_any && !devices.is_empty() {
            expanded = true;
            for device in devices {
                if !out.contains(device) {
                    out.push(device.clone());
                }
            }
        } else if !out.contains(want) {
            out.push(want.clone());
        }
    }
    (out, expanded)
}

pub const ANY_IS_ALL: &str =
    "'MONITOR_INTERFACE' has 'any' and other names; 'any' is all of them, so the others are left out";

/// Should promiscuous mode be requested for this interface?
///
/// Not for Linux's `any`: it is not a real interface and already receives what the kernel gives
/// it. libpcap 1.10.5 does not ignore the request either, it refuses activation outright with
/// "Promiscuous mode not supported on the \"any\" device" - and the release binary links exactly
/// that version statically. A sensor installed from a release therefore could not capture at all
/// with the shipped `MONITOR_INTERFACE any`, while a developer build against the system libpcap
/// (1.10.4 here) tolerated it and looked healthy. `-T` cannot catch this: it never opens a handle.
pub fn wants_promisc(interface: &str) -> bool {
    !interface.eq_ignore_ascii_case("any")
}

impl Handle {
    /// Open one live capture handle and, when requested, join it to the fanout group.
    ///
    /// A requested-but-unavailable fanout is a hard error: falling back to independent
    /// sockets would deliver every packet to every worker (duplicate detections), which is
    /// worse than refusing to start.
    pub fn open_live(
        cfg: &Config,
        interface: &str,
        fanout_group: Option<u16>,
    ) -> Result<(Handle, LiveHandleInfo), CaptureError> {
        // Refuse a name the platform does not have, BEFORE libpcap does, so the message says
        // which names exist. libpcap's own is a bare OS error - on Windows, opening the
        // Linux-only `any` reports "volume label syntax is incorrect (123)".
        if let Ok(devices) = pcap::Device::list() {
            if !devices.is_empty() && !devices.iter().any(|d| d.name == interface) {
                return Err(CaptureError::NoSuchDevice(
                    interface.to_string(),
                    devices.into_iter().map(|d| d.name).collect(),
                ));
            }
        }
        // Promiscuous mode is meaningless on Linux's `any`: it is not a real interface, and it
        // already gets what the kernel gives it. libpcap 1.10.5 does not merely ignore the
        // request, it REFUSES it -
        //
        // ```text
        // Promiscuous mode not supported on the "any" device
        // ```
        //
        // - and the release binary links exactly that version statically. So a sensor installed
        // from a release could not capture at all with the shipped `MONITOR_INTERFACE any`, while
        // a build against the system libpcap tolerated it and looked fine. `-T` never caught it
        // because `-T` does not open a capture handle.
        let promisc = wants_promisc(interface);

        let build = |promisc: bool| -> Result<pcap::Capture<pcap::Active>, pcap::Error> {
            let mut builder = pcap::Capture::from_device(pcap::Device::from(interface))?
                .snaplen(cfg.capture_snaplen as i32)
                .promisc(promisc)
                .timeout(cfg.capture_timeout_ms);
            if cfg.capture_buffer_size > 0 {
                builder = builder.buffer_size(cfg.capture_buffer_size.min(i32::MAX as u64) as i32);
            }
            if cfg.capture_immediate {
                builder = builder.immediate_mode(true);
            }
            builder.open()
        };

        let mut cap = match build(promisc) {
            Ok(cap) => cap,
            // Other devices refuse promiscuous mode too - virtual adapters, and interfaces the
            // operator is not permitted to put into it. Capturing without it is worth far more
            // than refusing to start, so retry once and say what changed.
            Err(e) if promisc && e.to_string().to_lowercase().contains("promiscuous") => {
                crate::ceprintln!("[!] '{interface}' refused promiscuous mode ({e}); capturing without it");
                build(false)?
            }
            Err(e) => return Err(e.into()),
        };

        // libpcap leaves its socket open across an exec. A trail updater still running when the sensor
        // started over with new settings kept the old one, a member of the same fanout group (named after
        // the process id, which stays): the kernel gave it half of the traffic, which nobody read.
        #[cfg(unix)]
        // SAFETY: a valid descriptor, owned by `cap`.
        unsafe {
            libc::fcntl(cap.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let mut flags = 0u32;
        if cfg.capture_fanout_defrag {
            flags |= fanout::PACKET_FANOUT_FLAG_DEFRAG;
        }
        // A fanout group is a Linux packet-socket concept, and the descriptor it needs comes from
        // a Unix-only trait. config.rs already refuses the option elsewhere; this keeps the call
        // out of the non-Linux builds entirely.
        #[cfg(target_os = "linux")]
        if let Some(group) = fanout_group {
            fanout::join(cap.as_raw_fd(), group, cfg.capture_fanout_mode, flags).map_err(CaptureError::Fanout)?;
        }
        #[cfg(not(target_os = "linux"))]
        if let Some(group) = fanout_group {
            return Err(CaptureError::Fanout(fanout::join(0, group, cfg.capture_fanout_mode, flags).unwrap_err()));
        }

        if !cfg.capture_filter.is_empty() {
            // optimize=true
            if or_unfiltered(&cfg.capture_filter, |filter| cap.filter(filter, true))?.1 {
                eprintln!(
                    "[i] 'CAPTURE_FILTER' is too long for the libpcap of this system, looking at all packets instead"
                );
            }
        }

        let datalink = cap.get_datalink().0;
        // Non-blocking reads + an explicit poll() in the worker. A BLOCKING pcap_next_ex can
        // park inside libpcap well past the configured timeout (the TPACKET_V3 block-retire
        // timeout does not bound every code path), which would stop a worker from ever noticing
        // a shutdown request - the sensor would then have to be SIGKILLed and would lose its
        // final metrics and condensed-event flush.
        let cap = cap.setnonblock()?;
        Ok((
            Handle::Live(Box::new(cap)),
            LiveHandleInfo { datalink, fanout_group, fanout_mode: cfg.capture_fanout_mode, fanout_flags: flags },
        ))
    }

    /// Open a pcap file for offline replay.
    pub fn open_offline(path: &Path) -> Result<Handle, CaptureError> {
        let cap = pcap::Capture::from_file(path)?;
        Ok(Handle::Offline(Box::new(cap)))
    }

    pub fn datalink(&self) -> i32 {
        match self {
            Handle::Live(c) => c.get_datalink().0,
            Handle::Offline(c) => c.get_datalink().0,
        }
    }

    pub fn is_offline(&self) -> bool {
        matches!(self, Handle::Offline(_))
    }

    /// Apply a BPF filter. Startup applies `CAPTURE_FILTER` to live handles only; this works on
    /// offline handles too, so a replay can be filtered the same way when asked to.
    pub fn set_filter(&mut self, filter: &str) -> Result<(), CaptureError> {
        match self {
            Handle::Live(c) => c.filter(filter, true)?,
            Handle::Offline(c) => c.filter(filter, true)?,
        }
        Ok(())
    }

    /// Blocking read of the next packet. `Ok(None)` means a capture timeout (live) or
    /// end-of-file (offline); use [`Handle::stats`] to tell them apart.
    #[cfg(target_os = "openbsd")]
    pub fn next_packet(&mut self) -> Result<Option<Captured<'_>>, pcap::Error> {
        // OpenBSD's packet header has 32-bit times. The pcap crate reads it with 64-bit ones, so the time was
        // nonsense and the length was whatever lay behind the header.
        #[repr(C)]
        struct Header {
            sec: u32,
            usec: u32,
            caplen: u32,
            len: u32,
        }
        extern "C" {
            fn pcap_next_ex(p: *mut libc::c_void, header: *mut *const Header, data: *mut *const u8) -> libc::c_int;
            fn pcap_geterr(p: *mut libc::c_void) -> *const libc::c_char;
        }
        let p: *mut libc::c_void = match self {
            Handle::Live(c) => c.as_ptr().cast(),
            Handle::Offline(c) => c.as_ptr().cast(),
        };
        let (mut header, mut data) = (std::ptr::null(), std::ptr::null());
        // SAFETY: `p` is the open handle behind `self`. On 1 libpcap has filled in both pointers, and they stay
        // valid until the next call, which needs the `&mut self` that the returned value borrows.
        unsafe {
            match pcap_next_ex(p, &mut header, &mut data) {
                1 => {
                    let h: &Header = &*header;
                    Ok(Some(Captured {
                        sec: h.sec as u64,
                        usec: h.usec,
                        caplen: h.caplen,
                        len: h.len,
                        data: std::slice::from_raw_parts(data, h.caplen as usize),
                    }))
                }
                -1 => {
                    let error = std::ffi::CStr::from_ptr(pcap_geterr(p));
                    Err(pcap::Error::PcapError(error.to_string_lossy().into_owned()))
                }
                _ => Ok(None), // a timeout, or the end of the file
            }
        }
    }

    #[cfg(not(target_os = "openbsd"))]
    pub fn next_packet(&mut self) -> Result<Option<Captured<'_>>, pcap::Error> {
        let packet = match self {
            Handle::Live(c) => c.next_packet(),
            Handle::Offline(c) => c.next_packet(),
        };
        match packet {
            Ok(p) => Ok(Some(Captured {
                sec: p.header.ts.tv_sec as u64,
                usec: p.header.ts.tv_usec as u32,
                caplen: p.header.caplen,
                len: p.header.len,
                data: p.data,
            })),
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The selectable descriptor of a live handle, for `poll(2)`.
    ///
    /// Needed because a blocking `pcap_next_ex` can park inside libpcap for far longer than the
    /// configured timeout on some kernels, which would keep a worker from ever noticing a
    /// shutdown request. The worker therefore runs the handle non-blocking and waits on this
    /// descriptor itself.
    ///
    /// Npcap hands out a Windows event HANDLE rather than a selectable descriptor, so there is
    /// nothing to poll there and this returns None - which the worker already treats as "no
    /// readiness signal available" and falls back to a timed read. The non-blocking-plus-poll
    /// arrangement is an optimisation over that, not a requirement. `i32` rather than `RawFd` so
    /// the signature is the same on both.
    pub fn selectable_fd(&self) -> Option<i32> {
        #[cfg(unix)]
        match self {
            Handle::Live(c) => Some(c.as_raw_fd()),
            Handle::Offline(_) => None,
        }
        #[cfg(not(unix))]
        None
    }

    /// Live capture statistics `(received, dropped, if_dropped)`.
    pub fn stats(&mut self) -> Option<(u32, u32, u32)> {
        match self {
            Handle::Live(c) => c.stats().ok().map(|s| (s.received, s.dropped, s.if_dropped)),
            Handle::Offline(_) => None,
        }
    }
}

/// Does this frame pass the filter? Not known on OpenBSD, where the pcap crate hands over a header of the wrong
/// layout and every frame "fails" (see `next_packet`): taken as passed.
pub fn passes(program: &pcap::BpfProgram, frame: &[u8]) -> bool {
    cfg!(target_os = "openbsd") || program.filter(frame)
}

/// Apply the filter, or none where this system's libpcap cannot hold it (then the flag is true). OpenBSD's has
/// 16 registers and loses one per arithmetic operation: it refused the shipped filter on every interface, and
/// the sensor detected nothing there. Without a filter it only has more packets to look at.
pub fn or_unfiltered<T>(
    filter: &str,
    mut apply: impl FnMut(&str) -> Result<T, pcap::Error>,
) -> Result<(T, bool), pcap::Error> {
    match apply(filter) {
        Err(e) if e.to_string().contains("too many registers") => Ok((apply("")?, true)),
        other => Ok((other?, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn write_tiny_pcap(path: &Path, linktype: u32, packets: &[(u32, Vec<u8>)]) {
        use std::io::Write;
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(&0xa1b2c3d4u32.to_le_bytes()).unwrap();
        f.write_all(&2u16.to_le_bytes()).unwrap();
        f.write_all(&4u16.to_le_bytes()).unwrap();
        f.write_all(&0i32.to_le_bytes()).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        f.write_all(&65535u32.to_le_bytes()).unwrap();
        f.write_all(&linktype.to_le_bytes()).unwrap();
        for (ts, data) in packets {
            f.write_all(&ts.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
            f.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
            f.write_all(data).unwrap();
        }
    }

    #[test]
    fn a_filter_too_long_for_libpcap_is_left_out_and_a_wrong_one_is_refused() {
        let openbsd = |f: &str| match f {
            "" => Ok(()),
            _ => Err(pcap::Error::PcapError("too many registers needed to evaluate expression".into())),
        };
        assert_eq!(or_unfiltered("tcp[13] & 1 != 0", openbsd), Ok(((), true)));
        let dead = || pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        assert!(!or_unfiltered("udp", |f| dead().compile(f, true)).unwrap().1);
        assert!(or_unfiltered("udp and (", |f| dead().compile(f, true)).is_err());
        assert!(dead().compile("", true).unwrap().filter(&[0u8; 60]), "an empty filter passes everything");
    }

    #[test]
    fn offline_replay_reads_timestamps_and_bytes() {
        let dir = std::env::temp_dir().join("mt-capture-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tiny.pcap");
        let pkt = vec![0xaa; 32];
        write_tiny_pcap(&path, 1, &[(1700000000, pkt.clone()), (1700000001, pkt.clone())]);

        let mut h = Handle::open_offline(&path).unwrap();
        assert_eq!(h.datalink(), 1);
        assert!(h.is_offline());
        let first = h.next_packet().unwrap().expect("one packet");
        assert_eq!(first.sec, 1700000000);
        assert_eq!(first.data.len(), 32);
        let second = h.next_packet().unwrap().expect("two packets");
        assert_eq!(second.sec, 1700000001);
        assert!(h.next_packet().unwrap().is_none(), "EOF");
        assert!(h.stats().is_none());
    }

    #[test]
    fn missing_pcap_file_is_an_error() {
        assert!(Handle::open_offline(Path::new("/nonexistent/none.pcap")).is_err());
    }

    #[test]
    fn offline_handles_support_bpf_filters() {
        let dir = std::env::temp_dir().join("mt-capture-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("filter.pcap");
        write_tiny_pcap(&path, 1, &[(1, vec![0u8; 60])]);
        let mut h = Handle::open_offline(&path).unwrap();
        assert!(h.set_filter("ip").is_ok());
        assert!(h.set_filter("not a valid filter !!!").is_err());
    }
}
