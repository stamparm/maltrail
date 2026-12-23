<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg"><img src="docs/logo.svg" alt="Maltrail" width="300"></picture>
  <br>
  <strong>Malicious traffic detection system</strong>
</p>

<div align="center">

[![CI](https://github.com/stamparm/maltrail/actions/workflows/ci.yml/badge.svg)](https://github.com/stamparm/maltrail/actions/workflows/ci.yml)
[![Sensor](https://img.shields.io/badge/sensor-Rust%201.74%2B-orange.svg)](sensor/)
[![Server](https://img.shields.io/badge/server-Python%203.6%2B-blue.svg)](server.py)
[![Trails](https://img.shields.io/badge/trails-%3E1.5M-brightgreen.svg)](#trails)
[![License](https://img.shields.io/badge/license-MIT-red.svg)](#license)
[![X](https://img.shields.io/badge/X-%40maltrail-black.svg)](https://x.com/maltrail)

</div>

Maltrail is a network traffic detection system that identifies communication with known malicious
infrastructure and reports selected traffic anomalies. It matches domains, URLs, IP addresses,
`IP:port` pairs, and User-Agent values observed on the network against a set of indicators called
_trails_.

A detection is recorded as a single event containing the source, destination, protocol, matched
trail, classification, and trail source:

```text
"2026-08-07 09:14:22.117034" gw 10.13.13.2 57809 1.1.1.1 53 UDP DNS malware.bakewithdavid.com "asyncrat (malware)" (static)
```

Maltrail is designed for indicator-based network monitoring. Its heuristic detections supplement
trail matching, but it is not a replacement for endpoint telemetry or a general-purpose intrusion
prevention system.

## Features

- A full trail build combining the static trail set (over 3,000 curated files, fetched from
  [stamparm/trails](https://github.com/stamparm/trails)), 38 public-feed integrations, and optional
  operator-supplied trails.
- A multithreaded Rust sensor using libpcap, with optional Linux `PACKET_FANOUT` capture workers.
- A Python server providing the reporting interface, event intake, and HTTP API.
- Plain-text custom trails and whitelists that can be reviewed and version-controlled.
- Heuristics for scanning, DNS exhaustion, DGA-like lookups, suspicious downloads, proxy probes,
  suspicious User-Agent values, and related network activity.
- Local event logging, remote Maltrail logging, CEF over syslog, and Logstash JSON output.
- Deployment validation with `maltrail-sensor -T` and optional Prometheus metrics.

## Contents

- [Architecture](#architecture)
- [Reporting interface](#reporting-interface)
- [Performance](#performance)
  - [Sizing a link](#sizing-a-link)
  - [Live capture](#live-capture)
  - [One core, offline](#one-core-offline)
- [Installation](#installation)
  - [Installer](#installer)
  - [Building from source](#building-from-source)
  - [Systemd](#systemd)
  - [Docker](#docker)
- [Configuration](#configuration)
- [Trails](#trails)
- [Events and API](#events-and-api)
- [Operations](#operations)
  - [Monitoring](#monitoring)
  - [Event retention](#event-retention)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Project](#project)
  - [License](#license)
  - [Maintainers](#maintainers)
  - [Sponsors](#sponsors)
  - [Presentations and publications](#presentations-and-publications)
  - [Third-party integrations](#third-party-integrations)
  - [Acknowledgements](#acknowledgements)

## Architecture

Maltrail has two independently deployable processes that can run on the same host or on separate
hosts: the **sensor** detects suspicious traffic, while the **server** stores and exposes events for
reporting and API access.

```mermaid
flowchart LR
    Traffic(("<b>Network traffic</b>"))

    subgraph Maltrail ["Maltrail System"]
        direction LR
        Sensor["<b>Sensor</b><br/>Rust / libpcap<br/>Capture & detection<br/>Trail matching & heuristics"]
        Logs[("<b>Event logs</b><br/>LOG_DIR")]
        Server["<b>Server</b><br/>Python<br/>Event intake & access<br/>Reporting UI & API"]
    end

    Browser(("<b>Browser</b><br/>Reporting interface"))
    Syslog["<b>Syslog / SIEM</b><br/>CEF"]
    Logstash["<b>Logstash</b><br/>JSON"]

    Traffic --> Sensor
    Sensor -->|local events| Logs
    Sensor -->|remote events / LOG_SERVER| Server
    Server -->|stores remote events| Logs
    Logs -->|reads daily logs| Server
    Sensor -->|SYSLOG_SERVER| Syslog
    Sensor -->|LOGSTASH_SERVER| Logstash
    Server <-->|HTTP / SSE| Browser
```

The sensor captures network traffic, performs trail matching and heuristic analysis, and produces
events. It can write events locally to `LOG_DIR`, send them to a remote Maltrail server through
`LOG_SERVER`, or do both. It can also emit CEF over syslog with `SYSLOG_SERVER` and JSON to
Logstash with `LOGSTASH_SERVER`.

The server accepts remote events, stores them in the event logs, reads locally available daily logs,
and provides the HTTP API and browser-based reporting interface. The sensor does not depend on the
reporting interface and can be deployed independently when events are forwarded to another system.

## Reporting interface

Maltrail includes a browser-based reporting interface for exploring detected traffic, with live
updates, field-aware search, retro hunting, geographic views, triage, sensor status, saved views and
export.

![Maltrail reporting interface](https://i.imgur.com/bqCErCK.png)

The interface is served by `server.py` at `HTTP_ADDRESS:HTTP_PORT`. It is plain JavaScript with a
single third-party runtime dependency (PapaParse, for CSV parsing) and no build step. One day is
viewed at a time, selected with a date picker that also acts as an event-density grid over the
available daily logs. Events are streamed from `/events` and aggregated in the browser into
*threats* — one row per distinct `(source, trail)` — shown in a sortable grid with a detail panel.

| Feature | Notes |
| --- | --- |
| Live mode | Appended events arrive over Server-Sent Events (`/live`) and are merged into the current view. When SSE is unavailable, or the stream cannot serve the session, the interface falls back to polling byte ranges of the daily log. New high-severity threats can raise desktop and audible alerts; both can be muted |
| Raw view | Every event line as it arrives, like `--console`, in place of the grid (toggle with the backquote key). `/tail` returns the end of one day — at most 2,000 lines, so memory does not grow with the day — and new lines are polled from a byte offset. An optional grep (all words, `-word` to exclude) runs on the server after the session's network scope and custom-trail masking |
| Search | Field-aware queries support `src:`, `dst:`, `port:`, `proto:`, `type:`, `trail:`, `info:`, `family:`, `tag:`, `uid:`, `sev:`, `dir:` and `status:` selectors, plus exclusions, wildcards, CIDR matching and numeric comparisons. Active filters appear as removable chips |
| Retro hunt | `/hunt` searches all retained daily logs for one indicator rather than only the selected day. It also lists every device that contacted it, with the first and the last time, from before it was listed too. Searches are bounded by configurable limits |
| World map | `/geo` shows per-country event density for the selected day using the external endpoint of each event. Unattributable events remain unmapped rather than being guessed. Set your location to draw a line from each attacker to you |
| Triage | Per-threat status (new / investigating / resolved / false positive), free-text notes, tags and hiding. Whitelist rules and OSINT pivots are available from the row context menu |
| Threat details | Which devices contacted the same name or address and when (`/contacts`), its last 30 days, raw events, related threats, and what the answer or connection says about the outcome |
| Sensor status | **Test detection** asks for a harmless name and waits for its event. `/sensors` shows which sensors are reporting, the version each runs, how long ago it last checked in and how many of its events never arrived (`lost`) |
| Saved views | Named filter presets |
| Export | The current filtered view as CSV, JSON, or defanged indicators |
| Appearance | Dark and light themes, with discrete text-size steps |

Search terms separated by spaces are combined as **AND**. Prefix a term with `-` to exclude it, use
`*` for wildcards, use CIDR notation such as `src:10.0.0.0/8`, and use numeric ranges or comparisons
such as `port:>1024` and `count:>=100`. `family:interlock` also includes `interlock-1` and
`interlock-2`, the labels older trail sets gave the shards that family is split into.

Retro hunts are bounded by a day limit, a wall-clock budget and a sample cap. If the time budget cuts
a day short, that day is reported separately rather than counted as a completed day. Only lines
that can contain the indicator are parsed, so a day of non-matching lines is read at disk speed.

Sensor liveness is tracked separately from event activity: a failed sensor and a healthy sensor on a
quiet link can both produce no events. Sensors therefore announce themselves over the `LOG_SERVER`
channel every `HEARTBEAT_PERIOD` seconds. When `LOG_SERVER_SECRET` is configured, heartbeats are
signed in the same way as events.

Triage status, notes, tags, hidden threats, device names and whitelist rules are kept per account on
the server (`LOG_DIR/triage.sqlite`), so they follow an analyst to another browser. Changes merge per
item, so two open tabs do not undo each other. They are not shared between analysts. Saved views and
appearance settings stay in the browser.

Sessions restricted with a network filter see only events from their own networks. The same
restriction also applies to the counts, map and blacklist endpoints, not only to the event list.

Country and ASN enrichment for individual addresses is looked up at `stat.ripe.net` by the
**server**, cached there, and exposed to the interface through Maltrail's own `/ripe` endpoint. The
browser talks to nothing but Maltrail. Set `DISABLE_RIPE_LOOKUPS` to disable outbound lookups
entirely. Without RIPE lookups — including on hosts without internet access — flags fall back to the
local RIR table and the rest of the interface continues to work offline.

## Performance

**TL;DR:** Capturing live from a virtual network interface on a 12-core desktop processor, with the
shipped configuration and 1.6 million trails loaded, one sensor worker inspected 3.6 million packets
per second without loss, two workers 7.35 million and three 10.2 million. The test traffic is DNS,
connection setups, TLS handshakes, HTTP requests and ICMP, so every one of those packets went
through the full packet path. Three workers keep up with a fully loaded 10 Gbps link once its
frames average 100 bytes or more, two once they average 150 bytes and one once they average 330.
These figures include fingerprinting every TLS handshake, which refnet's test trail set asks for
and a real install's does not. Without it one worker took 4.8 million. On a real link the capture filter also drops bulk transfer data in the
kernel, which only lowers the load. The commands to reproduce it are below.

Performance depends on processor, traffic composition, trail-set size, capture driver, and network
interface. Every figure below was measured on one AMD Ryzen 9 5900X (12 cores) with the release
binary, the default settings (capture filter, heuristics and condensed store as shipped) and
refnet's 1.6 million-row trail set. Refnet is the synthetic reference network the detection figures
come from (`sensor/tools/refnet.py`): DNS, TCP handshakes, TLS ClientHellos, ICMP and planted
malicious traffic, 85 bytes per packet on average.

### Sizing a link

What a sensor has to keep up with is the number of **packets its capture filter lets through**, not
the link's bandwidth. The shipped `CAPTURE_FILTER` keeps DNS, ICMP, TCP SYNs and their answers, TLS and QUIC
handshakes, HTTP requests and other UDP. It drops bulk transfer data, which is most of a busy link's
packets, in the kernel before a worker sees it. To find that rate on your own link, run tcpdump with
the shipped filter for a minute and divide its `packets received by filter` count by 60:

```bash
sudo timeout 60 tcpdump -i eth0 -w /dev/null "$(maltrail get CAPTURE_FILTER)"
```

Then compare it with what the workers took in the [live measurements](#live-capture) below: 3.6
million filtered packets per second for one worker, 7.35 million for two and 10.2 million for three. For scale, with 24 bytes
of Ethernet framing (preamble, inter-frame gap, FCS) per frame:

| Mirrored traffic | Packets per second, 85-byte frames | Packets per second, 1,500-byte frames |
| ---: | ---: | ---: |
| 1 Gbps | 1.15 million | 82,000 |
| 2.5 Gbps | 2.87 million | 205,000 |
| 5 Gbps | 5.73 million | 410,000 |
| 10 Gbps | 11.5 million | 820,000 |

The 85-byte column is refnet's own traffic at line rate, every packet passing the filter. Minimum-size
frames come to more, 14.88 million per second at 10 Gbps, but that is a flood, and a SYN flood is
also the cheapest traffic to inspect, at under half the cost of refnet's average packet. At 10
Gbps, frames averaging 330 bytes or more come to fewer than 3.6 million per second, so one worker
would keep up with refnet's mix of traffic even if the filter let every packet through. At 150
bytes or more, two workers would, and at 100 bytes or more, three.
Traffic the filter drops does not reach the workers at all. In the run with bulk traffic below, one
worker took 3.39 million filtered packets per second while the filter dropped 47.4 Gbps of
full-size frames beside them, without loss.

### Live capture

`sensor/tools/live_bench.py` runs the sensor capturing on one end of a Linux `veth` pair and replays
refnet into the other, on separate cores, for 60 seconds per run. Loss is packets sent minus packets
the workers received, so a drop anywhere in between counts. Every run must report the same trail
indicators as an offline replay of the same capture, or the tool fails. All of refnet's traffic
passes the shipped capture filter, so every packet counted here went through the packet path.

| Workers | Refnet packets per second | Packets lost | Busiest worker |
| ---: | ---: | ---: | ---: |
| 1 | 3.60 million | 0 of 216 million | 100% |
| 2 | 7.35 million | 0 of 441 million | 52% |
| 3 | 10.23 million | 0 of 614 million | 35% |
| 4 | 10.40 million, as fast as the generators went | 0 of 624 million | 27% |
| 6 | 10.49 million, as fast as the generators went | 0 of 629 million | 20% |
| 1, beside 3.96 million packets per second (47.4 Gbps) of bulk TLS the filter dropped | 3.39 million | 0 of 203 million | 100% |

Workers add up. The busiest of three ran at about 3.6 million, what one worker takes alone. With
four and six workers the busiest carried 2.8 and 2.1 million, so they had capacity to spare, and the
limit was the machine sending the traffic. Its six generator cores push 15.6 million packets per
second into the pair when nothing captures. A veth pair also runs the kernel's half of capture
(filter, fanout, ring copy) on the sending core, which brings them to about 10.5 million. The
sensor's cores do the workers' work, as on a host whose network interrupts are handled on other
cores.

When offered more than they can take, workers drop the excess and keep going. Offered over 7.5
million packets per second for a minute, one worker took 3.73 million and two 7.45 million, and
every run still reported every indicator.

Refnet's trail set holds one JA3 and one JA4 trail, so the sensor fingerprints every TLS ClientHello.
The trail set a real install downloads holds none, and the sensor then skips that work. With those
two trails removed, one worker took 4.8 million packets per second without loss (0 of 288 million),
and 4.99 million when offered more.

The last column shows how the load splits. With more than one worker, the sensor distributes
packets by source address (`CAPTURE_FANOUT_MODE source`), so each scanner stays on one worker and the
scan heuristics keep all their alerts. A DNS answer goes by its destination instead, to the worker of
the client that asked, so a resolver's answers spread with its clients. In refnet the resolver sends
a quarter of all packets. Plain flow hashing (`hash`) splits a scanner across workers. In the
documented test it kept 91% of single-worker heuristic alerts at two workers, 87% at four and 66% at
eight. Exact trail matching is unaffected either way.

One worker is the default. Add workers when the capture-drop metrics show that one is not keeping
up.

Results from physical 10 GbE and faster links are welcome.

```bash
cargo build --release --manifest-path sensor/Cargo.toml
sudo python3 sensor/tools/live_bench.py --workers 1,2,3,6 --rate 3.6,7.35,0,0
# without refnet's two fingerprint trails
mkdir -p nofp && ln -sf ../refnet-run/network.pcap nofp/
grep -vE '^([0-9a-f]{32}|[^,]*_[0-9a-f]{12}_[0-9a-f]{12}),' refnet-run/trails.csv > nofp/trails.csv
sudo python3 sensor/tools/live_bench.py --refnet nofp --workers 1 --rate 4.8
```

### One core, offline

Offline replays measure the packet path alone (libpcap read, link layer, packet path and event
writing), with one worker pinned to one core, trail loading excluded and 2,000,000 packets per row.
They apply no capture filter, so the bulk TLS row is work a live sensor with the shipped filter
never does.

| Traffic | Time per packet | Packets per second |
| --- | ---: | ---: |
| ICMP echo, 94 bytes | 66 ns | 15.0 million |
| TCP SYN, 54 bytes | 136 ns | 7.3 million |
| TLS ClientHello, 126 bytes | 487 ns | 2.1 million |
| Bulk TLS, 1,473 bytes | 263 ns | 3.8 million |
| DNS query with a warm cache, 71 bytes | 205 ns | 4.9 million |
| DNS query with a unique name, 72 bytes | 400 ns | 2.5 million |
| HTTP request, 159 bytes | 504 ns | 2.0 million |
| Refnet mix, 85-byte average | 301 ns | 3.3 million |

Every row is cut out of refnet, and the tool says how each row was built. The ClientHello row
includes computing JA3 and JA4 for refnet's two fingerprint trails. Without them, as with a real
install's trail set, a ClientHello takes 205 ns (4.9 million per second) and the mix 222 ns (4.5
million). Figures in this README before October 2026 were read off a timer quantized to 50 ms and
are not comparable.

```bash
python3 sensor/tools/perf_table.py
python3 sensor/tools/perf_table.py --refnet nofp
```

Detection itself is asserted separately. Every case of the replay corpus in
`sensor/tests/corpus/` declares the events it must produce, and `sensor/tests/replay.rs` checks
them on every test run. The packet-path benchmarks are `cargo bench --bench hotpath` (see
[`sensor/README.md`](sensor/README.md)), and live `PACKET_FANOUT` distribution is checked with
`sensor/tools/fanout_check.py`.

## Installation

### Installer

The installer is verified on twelve Linux distributions, counting releases (Debian 12 and 13,
Ubuntu 22.04 and 24.04, Fedora 41 and 44, Rocky, AlmaLinux, Arch, openSUSE Leap and Tumbleweed,
and Alpine), plus FreeBSD, NetBSD, OpenBSD and macOS. The matrix is re-run weekly and whenever the installer changes,
with the full result recorded in [`docs/compat`](docs/compat). Raspberry Pi OS and other
64-bit ARM systems use the `aarch64` build. On 32-bit ARM, the Pi 2 and later use a static ARMv7
build with NEON (`armv7-unknown-linux-musleabihf`), and the Pi 1, the Zero and any ARMv7 CPU
without NEON, VFPv4 and hardware divide use a static ARMv6 build (`arm-unknown-linux-musleabihf`).
The installer picks the right one, and the sensor fits in a 256 MB Pi.

```bash
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh
```

It installs dependencies, creates a managed checkout of the latest release under `/opt/maltrail`, verifies the checksum
of the prebuilt sensor, creates an unprivileged `maltrail` account, installs systemd units, prepares
the log and state directories, and starts the sensor and server. Re-running the installer upgrades
the managed checkout.

Review the script before running it with elevated privileges. From an existing checkout, the dry
run shows the commands without changing the system:

```bash
sh install.sh --dry-run
```

Common installer options (with the one-liner, pass them after `sh -s --`, e.g.
`curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh -s -- --role sensor`):

```bash
sh install.sh --role sensor      # Install only the sensor
sh install.sh --ref master       # Track master instead of the latest release
sh install.sh --no-service       # Install without changing systemd
sh install.sh --dry-run          # Print commands without applying them
sh install.sh --uninstall        # Remove the managed installation; keep logs and state
```

It ends with a link. Open it, choose a name and a password, and you are the admin. The link works
once, for 7 days, and `sudo maltrail setup` prints another one. The dashboard answers on every
interface (`HTTP_ADDRESS 0.0.0.0`), and nothing in it can be read or changed before an admin exists.
Turn on HTTPS under Settings, General before the host is on an untrusted network.

Coming from 3.7? Run the same command. [Upgrading to 4.0](docs/upgrading.md) says what happens.

The services start at boot, so an unattended-upgrades reboot does not leave the sensor down.

The initial trail build can take several minutes. The sensor does not detect trail matches until a
valid trail set is available. The systemd unit runs the sensor's `-T` validation before startup so
that missing privileges, an unwritable log directory, or an invalid trail set causes startup to
fail visibly.

The installer test harness covers twelve distributions, and "it installed" is not the assertion: in
each one the server is started and asked for `/ping`, the sensor is asked to validate itself with
`-T`, the units are checked for paths that resolve, the installer is re-run to prove an upgrade
keeps operator configuration, and `--uninstall` is run. Every result is recorded per platform in
[`docs/compat`](docs/compat), and the page there is generated from those rows rather than written
by hand.

Alpine and other musl systems get a `-musl` sensor build. They used to be told the prebuilt binary
was glibc-linked and to compile their own; the sensor builds and runs on musl natively, so that was
a missing artifact rather than a platform limit.

### Building from source

The sensor requires Rust 1.74 or newer, libpcap development headers, and the system's capability
tools. The server and trail updater require Python 3.6 or newer.

Install the distribution packages:

```bash
# Debian / Ubuntu / Raspberry Pi OS
sudo apt-get install cargo libpcap-dev libcap2-bin python3

# RHEL / Fedora
sudo dnf install cargo libpcap-devel libcap python3

# openSUSE / SLES
sudo zypper install cargo rust libpcap-devel libcap-progs python311
```

Then build and validate the sensor:

```bash
git clone --depth 1 https://github.com/stamparm/maltrail.git
cd maltrail

cargo build --release --manifest-path sensor/Cargo.toml

sudo setcap cap_net_raw,cap_net_admin=eip \
  sensor/target/release/maltrail-sensor

sudo install -d -o "$USER" -g "$(id -gn)" -m 750 /var/log/maltrail

sensor/target/release/maltrail-sensor -T
sensor/target/release/maltrail-sensor
```

Start the server in another terminal or on another host:

```bash
python3 server.py
```

Prebuilt sensor binaries are attached to current releases with SHA-256 checksums: Linux `x86_64`
and `aarch64` against both glibc and musl, 32-bit ARM (`armv6`/`armv7`, static musl), macOS on Apple
silicon and Intel, FreeBSD `amd64`, and Windows `x86_64`.

A binary is not a complete sensor on its own. Install with `install.sh` (or `install.ps1` on
Windows), which downloads the right binary for you.

The glibc builds link libpcap statically and target glibc 2.28, so the C library is the only thing
they need — nothing to install, on RHEL 8+, Debian 10+, Ubuntu 20.04+ and Leap 15.6 alike. The musl
builds are fully static, so Alpine needs nothing at all. The Windows build is 64-bit and needs Windows 10 or later plus
[Npcap](https://npcap.com) installed before it will start — `wpcap.dll` is a load-time dependency,
so without it the loader refuses the executable rather than failing at capture. The archive says so
too. From a checkout, `install.ps1` does the rest:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

It refuses to install without Npcap, puts the binary, configuration and support tree under
`%ProgramFiles%\Maltrail`, keeps logs and the trail set in `%ProgramData%\Maltrail`, seeds the trail
set from the release, runs the sensor's own `-T` preflight, and starts it at boot as SYSTEM via a
scheduled task. `-Uninstall` removes the task and the program directory and keeps everything under
`%ProgramData%`.

Binaries from **3.1.1 and earlier** did not: they linked libpcap dynamically, and asked for it by
the name their AlmaLinux build host uses. Debian and Ubuntu ship the identical library under the
older name `libpcap.so.0.8`, so those binaries stop before they start —

```
./maltrail-sensor: error while loading shared libraries: libpcap.so.1: cannot open shared object file
```

— on a machine that has libpcap installed. `install.sh` links the missing name for you. By hand:

```bash
# adjust the directory for your architecture: aarch64-linux-gnu, or /usr/lib64 on RPM distributions
sudo ln -sf /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 /usr/lib/x86_64-linux-gnu/libpcap.so.1
sudo ldconfig
```

### Systemd

The supplied `packaging/systemd/` units run both processes as the
unprivileged `maltrail` user. Systemd creates `/var/log/maltrail` and `/var/lib/maltrail`, restricts
filesystem access, and grants the sensor `CAP_NET_RAW` and `CAP_NET_ADMIN`.

The installer configures these units automatically. For an existing source installation, follow
the manual service procedure in [`sensor/docs/INSTALL.md`](sensor/docs/INSTALL.md).

Check service state and logs with:

```bash
systemctl status maltrail-sensor maltrail-server
journalctl -u maltrail-sensor -f
```

### Docker

Start the supplied Compose deployment with:

```bash
docker compose -f docker/docker-compose.yml up -d
```

`docker logs maltrail-server` then shows the link for creating the first admin. Storage, privileges, and health checks are documented in
[`docker/README.md`](docker/README.md).

## Configuration

Everything is set in the dashboard, behind the gear: users, alerts, sensors, trails, integrations, backup.
A change is checked before it is saved, and the server and the sensor on that machine take it over by
themselves. When the dashboard gets a new address, the old one comes back unless you confirm it from there.

Changing something always needs an admin, also where everybody may look without a login.

![Settings](docs/settings.png)

The command `maltrail` does the same without a browser, for scripts and for the day somebody is locked out:

```bash
sudo maltrail settings                        # every setting with its value
sudo maltrail set MONITOR_INTERFACE eth1      # on a box fed by a mirror port
sudo maltrail user invite ana                 # prints a link where ana chooses a password
sudo maltrail undo                            # the settings before the last change
```

* [All settings](docs/settings.md)
* [The command line](docs/command-line.md), and [I locked myself out](docs/command-line.md#i-locked-myself-out)
* [Alerts](docs/alerts.md) to email, Slack, Teams, Telegram, Discord or a webhook
* [Behind a reverse proxy](docs/reverse-proxy.md)
* [Upgrading to 4.0](docs/upgrading.md)

A sensor on another machine has settings of its own, and two commands connect it. On the server,
`sudo maltrail set UDP_ADDRESS 0.0.0.0` accepts events from other machines. On the sensor,
`sudo maltrail set LOG_SERVER 192.0.2.10:8337` sends them there. The server's firewall has to let UDP port
8337 in.

To check a sensor:

```bash
sudo maltrail-sensor -T
```

This validates the settings, trails, whitelist entries, capture filter, privileges, log
storage, update support, and worker settings. A successful check includes positive trail and
whitelist counts rather than only confirming that files exist.

## Trails

A trail is one indicator — a domain, URL, IP address, `IP:port` pair, User-Agent, JA3/JA4
fingerprint or certificate hash — together with what it means and where it came from. The updater
merges five sources into `TRAILS_FILE`, in this order:

| source | where it comes from |
| --- | --- |
| Feeds | `feeds/*.py`, fetched directly by your deployment from each publisher, e.g. [IPnoise](https://ipnoise.sekuripy.hr/) |
| Custom | `CUSTOM_TRAILS_DIR`, your own indicators (`*.txt` files directly in that folder) |
| Static | the assembled set from [stamparm/trails](https://github.com/stamparm/trails), fetched from `STATIC_TRAILS_URL`; [separately licensed](https://github.com/stamparm/trails/blob/main/LICENSE.md) |
| Engine lists | `data/mass_scanner.txt`, shipped here because it changes rarely |
| Remote custom | `CUSTOM_TRAILS_URL`, merged last; it does not override custom or static entries |

Feeds are fetched by your own deployment rather than bundled here, so each is as current as its
publisher keeps it. [IPnoise](https://ipnoise.sekuripy.hr/), for example, publishes the addresses
caught attacking a distributed network of honeypot sensors — hosts running no legitimate service,
so every connection reaching them is hostile by construction — and `feeds/ipnoise.py` pulls its
7-day list.

The static trails live in their own repository. Detection content changes tens of times a
day; the engine does not, and keeping them together meant updating detection required pulling code
and made this repository's history unusable. `STATIC_TRAILS_URL` points at the newest published
set:

```text
STATIC_TRAILS_URL https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz
```

Point it at a specific `content-YYYYMMDD-HHMM` release instead to pin a version, so a bad publish
is not immediately global. The set is cached next to `TRAILS_FILE`, which is what makes an offline
or air-gapped rebuild work; the published `sha256` is checked before downloading, so a deployment
that updates more often than the content changes transfers 65 bytes rather than 11 MB, and a
payload that does not match its digest is refused in favor of the cache.

`update_trails()` publishes a new `TRAILS_FILE` atomically and only after a successful build. Feeds
that return nothing are reported by name, so a deployment does not silently depend on a source that
has quietly retired.

Add your own indicators under `CUSTOM_TRAILS_DIR`, and anything that must never raise an event to
`USER_WHITELIST`. Keep both outside the installation directory so an upgrade cannot overwrite them.

Static trail contributions go to [stamparm/trails](https://github.com/stamparm/trails); new feeds
go here. A TLS fingerprint in a static file says what it is, one per line, so a hash is never read
as a name:

```text
ja3:8527da8b8a640065e72ec6b6f99764f3
ja4:t13d1313h1_f57a46bbacb6_7f0f34a4126d
cert:9d30e06354c3c7c4cc83fd3cab5801df8385a776
cert:78b3ed83ebf4cd28c547d16bda7590577ec9b7ca24295f12bab651de65aee470
```

`cert:` takes the SHA-1 or the SHA-256 of the DER certificate.

Either way, an indicator needs a classification and a source somebody can check — see
[Contributing](#contributing).

## Events and API

Maltrail records one whitespace-separated event per detection, using CSV quoting where a value
contains spaces:

```text
"<time>" <sensor> <src_ip> <src_port> <dst_ip> <dst_port> <proto> <type> <trail> "<info>" <reference>
```

The `type` field identifies what matched, including `DNS`, `IP`, `IPORT`, `URL`, `PATH`, `HTTP`,
`UA`, `PORT`, `CERT`, `JA3`, and `JA4`. The `info` field contains the trail classification, and
`reference` identifies the static list, feed, custom source, or heuristic that produced it. The
`JA3`/`JA4` types fire on TLS *client* fingerprints, over TCP and QUIC alike: an implant's TLS
stack survives every address and domain rotation, so its hello hash keeps matching after everything
else has burned. `CERT` fires on a server certificate's
SHA-1 or SHA-256, which TLS 1.2 and older send in the clear.

### Indicator lookup

Use `/check` to query one domain, IP address, or URL:

```bash
curl 'http://127.0.0.1:8338/check?q=www.sub.evil.example'
```

```json
{
  "query": "www.sub.evil.example",
  "found": true,
  "trail": "evil.example",
  "info": "asyncrat (malware)",
  "reference": "(static)",
  "confidence": 100
}
```

The `confidence` field (0-100, or `null` when unavailable) says how strongly the sources back the
listing: 40 for a single feed, +15 per additional feed agreeing independently up to 100, and full
marks for the operator's own custom and static entries. It is computed at trail-update time from
feed agreement into a `trails.confidence` sidecar next to `trails.csv`; a server pulling trails
from an `UPDATE_SERVER` has no provenance to score and reports `null`. Use it to prioritize
triage - a single-feed listing at 40 deserves a second look before it earns a firewall rule.

A subdomain lookup can match its listed parent. URL lookups check `host/path` before checking the
host alone. The server reads the memory-mapped trail database and observes trail updates without a
restart.

Public static and feed trails are available without authentication, consistent with the `/trails`
endpoint used by remote sensors. Custom trails require an authorized session; an unauthorized
custom-only lookup is reported as a miss. Event data remains authenticated.

## Operations

### Monitoring

Use `maltrail-sensor -T` as a deployment and configuration gate. The supplied systemd unit runs it
as `ExecStartPre`.

To confirm that detection works, press **Test detection** in the Sensors window of the dashboard, or run:

```bash
sudo maltrail test
```

The server asks for a harmless name that is on the list of trails and waits for its event. That takes a few seconds and
covers the running sensor from the network card to the log. When nothing arrives it says why. It also prints a command
to run on another device, for a sensor that watches a different part of the network.

To try every kind of detection without the network, for example after a build from source:

```bash
cd /opt/maltrail && python3 server.py --detect-test
```

It replays a crafted pcap of emulated malicious traffic (trail hits on a DNS query, an IP, an
`IP:port`, a URL path and a `Host` header, plus the SQL-injection, traversal, RCE, XSS, proxy-probe,
sinkhole, missing-`Host` and port/web/infection-scanning heuristics) through the installed sensor
and asserts that every expected detection fires. It needs no root, no interface and no trail set of
its own. A healthy install prints `27/27 detection(s) fired`.

When `STATS_ADDRESS` is configured, monitor at least these Prometheus metrics:

| Metric | Operational meaning |
| --- | --- |
| `maltrail_up == 0` | Not every capture worker is running |
| Increasing `maltrail_capture_dropped_total` | The capture ring is dropping packets |
| Increasing `maltrail_events_unwritten_total` | Events were found that did not reach the log or a server |
| Increasing `maltrail_local_log_errors_total` | Events were produced but could not be written locally |
| Increasing `maltrail_remote_log_errors_total` | Events could not be delivered to a remote sink; with `DISABLE_LOCAL_LOG_STORAGE` they are lost |
| `maltrail_trail_generation` not advancing | The active trail set is not being refreshed |
| `maltrail_log_dir_free_bytes` | Remaining capacity for local event storage |
| Increasing `maltrail_state_saturations_total` | A heuristic state limit was reached |
| Increasing `maltrail_throttle_evictions_total` | The event-throttle table is at its cap, so events are aggregated earlier than configured |

State saturation affects the corresponding heuristic; exact trail matching remains active.

Send `SIGHUP` or use `systemctl reload maltrail-sensor` to request a trail reload. Trail files
updated by another process are detected automatically and published to workers without restarting
the sensor.

The condensed observable store (`USE_CONDENSED_STORAGE`, `meta.sqlite`) supports the server's
novelty and retro-hunt views. It also powers retro events. When a trail update lists a domain or
address that this network had already contacted, an ordinary event is written for it, with
`(retro, seen since <date>)` in its info, one for each device that contacted it. It reaches the dashboard, the alerts and every
remote sink like any other detection. Low severity trails (scanners, reputation lists) are left out. What the sensor reads and writes, every detection, and its design
decisions and limitations are documented in [`sensor/docs/BEHAVIOUR.md`](sensor/docs/BEHAVIOUR.md).

### Event retention

Maltrail does not rotate or delete event logs. Operators are responsible for defining retention,
archival, and deletion according to storage requirements and organizational policy.

Recommended practices:

- Send the durable event copy to a remote Maltrail server or SIEM with `LOG_SERVER`,
  `SYSLOG_SERVER`, or `LOGSTASH_SERVER`.
- Alert on `maltrail_log_dir_free_bytes` with enough headroom for the expected event rate.
- Rotate, archive, or remove local daily logs using external tooling.
- Keep files needed by the reporting interface uncompressed in `LOG_DIR`; archive compressed files
  elsewhere.

When the log filesystem is full, the sensor cannot append events. Event logs may also contain IP
addresses and domains that are regulated as personal data in some jurisdictions; retention policy
should account for the applicable requirements.

### Synthetic traffic

To check that detection and the dashboard both still work, without waiting for real traffic:

```bash
python3 server.py --detect-test                      # assert every detection fires, then exit
python3 server.py --detect-test --keep DIR --serve   # ...and keep the events, serving them on :8338
```

`--keep` also replays `sensor/tests/corpus/` into the same log and prints which of the shapes the
dashboard renders differently have an event behind them, so a missing icon, color or glyph is
visible rather than assumed. Timestamps are shifted so the newest day is today. A sensor binary is
required (`cargo build --release --manifest-path sensor/Cargo.toml`).

The public demo's data is regenerated from such a run:

```bash
python3 sensor/tools/gen_demo_js.py --from DIR/logs   # tops up html/js/demo.js
```

## Documentation

| Document | Contents |
| --- | --- |
| [`sensor/docs/INSTALL.md`](sensor/docs/INSTALL.md) | Installation, privileges, configuration, and troubleshooting |
| [`sensor/docs/ARCHITECTURE.md`](sensor/docs/ARCHITECTURE.md) | Sensor internals and data flow |
| [`sensor/docs/BEHAVIOUR.md`](sensor/docs/BEHAVIOUR.md) | Inputs and outputs, detections, design decisions, limitations |
| [`SekuriPy Labs`](https://www.sekuripy.hr/labs/maltrail/) | Engineering notes, benchmarks and write-ups |

## Contributing

Trail additions, feed maintenance, bug reports, documentation, and sensor improvements are welcome.
Trail submissions should include a reliable source and should use the narrowest appropriate
classification.

Run the relevant checks before submitting code. The complete sensor gate is:

```bash
bash sensor/tools/check.sh
```

It runs formatting, Clippy with warnings denied, and the debug and release test suites. Run the
Python server suite with:

```bash
bash tests/run.sh python3
```

The Windows build can be exercised from Linux, which is where its bugs have been found:

```bash
sh sensor/tools/check_windows.sh
```

It cross-compiles the sensor with mingw-w64, extracts Npcap's userspace library from its installer
(an NSIS archive, so nothing is installed), and runs the result under Wine — the whole unit suite,
`-T` against the shipped configuration, the pcap corpus compared byte for byte against the native
binary, and the server answering `/ping` under a Windows Python. Live capture is the one thing it
cannot cover; that needs Npcap's kernel driver and a real Windows machine. Prerequisites are
`gcc-mingw-w64-x86-64`, `wine`, and `p7zip-full`.

## Project

### License

**TL;DR:** Maltrail is MIT-licensed, but the Maltrail Trails dataset has separate terms. Independent IOC lookup/reference is fine; systematic use of Trails as an intelligence source in a commercial product or service requires permission/licensing.

Maltrail is distributed under the MIT License. See [`LICENSE`](LICENSE).

That is the engine. The static trail set is separate work under separate terms: free for internal
defensive use, research and teaching, but a commercial product, service, MSSP or MDR offering, or a
redistributed feed needs a license. An MIT engine does not make the content free to sell — see
[`LICENSE.md`](https://github.com/stamparm/trails/blob/main/LICENSE.md) in
[stamparm/trails](https://github.com/stamparm/trails) before shipping it in something you charge
for.

### Maintainers

- Miroslav Stampar ([@stamparm](https://github.com/stamparm))
- Mikhail Kasimov ([@MikhailKasimov](https://github.com/MikhailKasimov))

### Sponsors

- [Sansec](https://sansec.io/) (2024–2025)
- [Sansec](https://sansec.io/) (2020–2021)

### Presentations and publications

- 47th TF-CSIRT Meeting, Prague, 2016
  ([slides](https://web.archive.org/web/20161109135211/https://www.terena.org/activities/tf-csirt/meeting47/M.Stampar-Maltrail.pdf))
- _Detect attacks on your network with Maltrail_, Linux Magazine, 2022
  ([article](https://www.linux-magazine.com/Issues/2022/258/Maltrail))
- _Best Cyber Threat Intelligence Feeds_, Silent Push, 2022
  ([review](https://www.silentpush.com/blog/best-cyber-threat-intelligence-feeds))
- _Research on Network Malicious Traffic Detection System Based on Maltrail_, Nanotechnology
  Perceptions, 2024
  ([paper](https://nano-ntp.com/index.php/nano/article/view/1915/1497))

### Third-party integrations

- [FreeBSD Port](https://www.freshports.org/security/maltrail)
- [OPNsense Gateway Plugin](https://github.com/opnsense/plugins/pull/1257)
- [D4 Project](https://www.d4-project.org/2019/09/25/maltrail-integration.html)
- [BlackArch Linux](https://github.com/BlackArch/blackarch/blob/master/packages/maltrail/PKGBUILD)
- [Validin](https://x.com/ValidinLLC/status/1719666086390517762)
- [Maltrail Add-on for Splunk](https://splunkbase.splunk.com/app/7211)
- [Maltrail decoder and rules for Wazuh](integrations/wazuh/)
- [GScan](https://github.com/grayddq/GScan) (trails only)
- [MalwareWorld](https://www.malwareworld.com/) (trails only)
- [oisd domain blocklist](https://oisd.nl/?p=inc) (trails only)
- [NextDNS](https://github.com/nextdns/metadata/blob/e0c9c7e908f5d10823b517ad230df214a7251b13/security/threat-intelligence-feeds.json) (trails only)
- [NoTracking](https://github.com/notracking/hosts-blocklists/blob/master/SOURCES.md) (trails only)
- [OWASP Mobile Audit](https://github.com/mpast/mobileAudit/pull/182/changes/1e9faad9a3dfd8ce9b656e05bfc955a7d6f20bef) (trails only)
- [Mobile Security Framework MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF/commit/822123826b4bc800554f0f7b4be49967db506b03) (trails only)
- [pfBlockerNG-devel](https://github.com/pfBlockerNG/pfBlockerNG/commit/6765a139c6470cbeaf89cb5d2c03c8598544b31f) (trails only)
- [Sansec eComscan](https://sansec.io/kb/about-ecomscan/ecomscan-license) (trails only)
- [Palo Alto Networks Cortex XSOAR](https://xsoar.pan.dev/docs/reference/integrations/github-maltrail-feed) (trail connector)

### Acknowledgements

- Thomas Kristner
- Eduardo Arcusa Les
- James Lay
- Ladislav Baco (@laciKE)
- John Kristoff (@jtkdpu)
- Michael M&uuml;nz (@mimugmail)
- David Brush
- @Godwottery
- Chris Wild (@briskets)
- Keith Irwin (@ki9us)
- Simon Szustkowski (@simonszu)
