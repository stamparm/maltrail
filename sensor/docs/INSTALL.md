# Sensor guide

**TL;DR:** Most people do not need this page. [The installer](../../docs/installation.md) sets everything up. Read on
to build the sensor yourself, to tune it for a busy network, or when something does not work.

What the sensor detects, reads and writes is in [`BEHAVIOUR.md`](BEHAVIOUR.md).

- [1. What you need](#1-what-you-need)
- [2. Build](#2-build)
- [3. Run](#3-run)
- [4. What it prints](#4-what-it-prints)
- [5. Busy networks](#5-busy-networks)
- [6. Privileges](#6-privileges)
- [7. Checking before you trust it](#7-checking-before-you-trust-it)
- [8. Trail updates](#8-trail-updates)
- [9. Small machines](#9-small-machines)
- [10. As a service, by hand](#10-as-a-service-by-hand)
- [11. When something does not work](#11-when-something-does-not-work)

## 1. What you need

- Rust 1.74 or newer. The packages of openSUSE Leap 15 are new enough.
- libpcap with its headers.
- Python 3.6 or newer. The sensor uses it to download the trails.
- On Linux `setcap`, so that the sensor does not have to run as root.

```bash
# Debian, Ubuntu, Raspberry Pi OS
sudo apt-get install cargo libpcap-dev libcap2-bin python3
# RHEL, Fedora
sudo dnf install cargo libpcap-devel libcap python3
# openSUSE, SLES
sudo zypper install cargo rust libpcap-devel libcap-progs python3
```

If your distribution has an older Rust, get it from [rustup.rs](https://rustup.rs). On openSUSE do not install `rustup`
beside the `rust` package, the two are in each other's way.

When `python3` is too old or missing, name another one:

```bash
export MALTRAIL_PYTHON=/usr/bin/python3.11
```

## 2. Build

```bash
git clone --depth 1 https://github.com/stamparm/maltrail.git
cd maltrail
cargo build --release --manifest-path sensor/Cargo.toml
```

The sensor is then `sensor/target/release/maltrail-sensor`. It uses the libpcap of your system.

## 3. Run

From the folder `maltrail`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip sensor/target/release/maltrail-sensor
sudo install -d -o "$USER" -g "$(id -gn)" -m 750 /var/log/maltrail

python3 server.py
```

It prints a link for creating the admin. Then, in another terminal and as the same user, start the sensor:

```bash
sensor/target/release/maltrail-sensor -T      # check
sensor/target/release/maltrail-sensor         # run
```

The first start downloads the trails, which takes a few minutes. After `[^] running...` try it with
`python3 maltrail test`.

The server and the sensor share their settings. For a copy you start by hand they are in `~/.maltrail/settings.json`.
Change them in the dashboard or with `python3 maltrail set NAME VALUE`, without `sudo`. A running sensor takes a change
over by itself.

Some more ways to start it:

```bash
maltrail-sensor --console                     # print events on the screen too
maltrail-sensor --debug                       # print technical details, for a problem report
maltrail-sensor -r capture.pcap --offline     # read recorded traffic, download nothing
maltrail-sensor -c /etc/my-maltrail.conf      # use this file, not the shared settings
```

A file given with `-c` has the format of [`maltrail.conf`](../../maltrail.conf). `MALTRAIL_ROOT` names the Maltrail
folder when the sensor is started from somewhere else.

## 4. What it prints

```text
[i] settings: '/var/lib/maltrail/settings.json'
[i] log folder: '/var/log/maltrail'
[i] trails file: '/var/lib/maltrail/trails.csv' (from 2026-12-24 17:27:23)
[i] 2,015,336 trails loaded
[i] listening on: eth0
[i] events go to: '/var/log/maltrail'
[^] running...
```

From `[^] running...` on it detects. `[i]` is information, `[!]` a warning and `[x]` something that does not work.
Messages also go to the journal (`journalctl -u maltrail-sensor`), and problems to `error.log` in the log folder.

Once an hour (`METRICS_INTERVAL`) and at the end it prints a line with its numbers. The most important one is
`capture_drops`, the packets it could not look at. It should be 0.

## 5. Busy networks

One capture thread is enough for most networks. [Performance](../../docs/performance.md) says what one can take and how
to measure your own traffic. When `capture_drops` or `maltrail_capture_dropped_total` grows, do this in this order:

1. More memory for short peaks: `sudo maltrail set CAPTURE_BUFFER_SIZE 512MB`
2. More threads: `sudo maltrail set CAPTURE_WORKERS 4`. `auto` takes one for each processor core.

Traffic is divided by the source address (`CAPTURE_FANOUT_MODE source`). Each device then stays with one thread, and
that thread sees all of a scan. Other ways of dividing miss scans: with `hash`, 91% of the behaviour alerts were left at
2 threads, 87% at 4 and 66% at 8. Trails are always detected.

Several threads need `PACKET_FANOUT` of the Linux kernel. If it does not work the sensor stops, because otherwise every
event would be reported by every thread. This test shows whether the threads share the traffic:

```bash
sudo python3 sensor/tools/fanout_check.py --interface eth0 --workers 4
```

The other settings for this are in [All settings](../../docs/settings.md#packet-capture). Their defaults are fine for nearly
everybody.

## 6. Privileges

On Linux the sensor needs two capabilities and no root:

| Capability | What for |
| --- | --- |
| `CAP_NET_RAW` | reading packets |
| `CAP_NET_ADMIN` | seeing the traffic of others at a mirror port (promiscuous mode), and `PACKET_FANOUT` |

```bash
sudo setcap cap_net_raw,cap_net_admin=eip sensor/target/release/maltrail-sensor
```

Do this again after each build, as the file is a new one. The log folder has to be writable for the user who runs the
sensor. Reading a file with `-r` needs no privileges.

On macOS and the BSDs the sensor runs as root, or as a user who may read `/dev/bpf*`.

## 7. Checking before you trust it

```bash
sudo maltrail-sensor -T
```

This checks everything the sensor needs without watching any traffic, and changes nothing:

```text
[o] log directory: '/var/log/maltrail' is writable
[o] log storage: 244.5 GB free on '/var/log/maltrail'
[o] capture filter: valid
[o] capture privileges: running as root
[o] interface: eth0
[o] workers: 1, enough for most networks
[o] memory for capturing: 256 MB
[o] whitelist: 3955 entries, 18 networks
[o] trails: 2015336 loaded
[o] trails age: 5 minutes
[o] detection: works, tried with 'secure.clinchstar.com' and '167.71.44.159'
[o] trail updates: on (python3, version 3.12.3)
[o] user-agent patterns: loaded
[o] heuristics: on
[o] network memory: on ('/var/log/maltrail/meta.sqlite')

[i] configuration test PASSED
```

A line with `[x]` comes with `fix:` and what to do. The exit code is 0 when the sensor would work and 1 when it would
not. The service runs this check at every start, so a sensor that could not work does not pretend to.

To see a running sensor detect something, use `sudo maltrail test`. To try every kind of detection, use
`python3 server.py --detect-test`. For numbers to watch, see [Operations](../../docs/operations.md#metrics).

## 8. Trail updates

The sensor updates the trails when it starts and then every day (`UPDATE_PERIOD`). It runs Maltrail's own updater in
Python, so a Python is needed on its machine. Without one it says so and goes on with the trails it has.

When something else writes the trails file, for example a server with `USE_SERVER_UPDATE_TRAILS`, set
`DISABLE_TRAIL_UPDATES true`. The sensor then warns when the file gets old, because what was listed in the meantime is not
detected.

A new trails file is noticed within a second, whoever wrote it, and is taken over without a restart. `SIGHUP` asks for it
at once.

With `--offline` nothing is downloaded. The trails are built from the last download and your own.

## 9. Small machines

The sensor runs on a Raspberry Pi with 256 MB of memory, without changing a setting. This is what makes it possible:

- **It keeps the prepared trails.** The first start writes them to `trails.csv.store` beside the trails file. Later
  starts only map that file. On a Pi Zero a start takes 1.9 seconds, not 40. The file is made again whenever the trails,
  the whitelist or the version of the sensor change. You can delete it at any time, but do not edit it.
  `maltrail-sensor --verify-trail-store` checks it for damage.
- **It updates the trails in small pieces** when memory is short. That takes about 70 MB, not 230 MB, and up to twice
  the time.
- **The capture buffer fits the machine.** With less than 1 GB of memory it is 10% of it.

A running sensor with 1.9 million trails holds about 32 MB of memory of its own, and 25 MB more while it takes over new
trails. This was measured on x86-64, and a 32-bit Pi needs less.

Leave `TRAIL_STORE_CACHE` on where the disk is an SD card. Without it, each start on a machine with less than 2 GB of
memory writes about 1.9 GB.

## 10. As a service, by hand

The installer does this for you. For a copy you built in `/opt/maltrail`:

```bash
sudo groupadd --system maltrail
sudo useradd --system --gid maltrail --no-create-home --shell /usr/sbin/nologin maltrail

sudo cp /opt/maltrail/packaging/systemd/maltrail-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now maltrail-server maltrail-sensor
```

The services create `/var/lib/maltrail` for settings and trails and `/var/log/maltrail` for events. They run as the user
`maltrail` and may do nothing else on the machine. If Maltrail is in another folder, change `WorkingDirectory`,
`ExecStartPre` and `ExecStart` in both files.

The command line for such an installation has to use the same settings and the same user:

```bash
sudo -u maltrail env MALTRAIL_STATE_DIR=/var/lib/maltrail python3 /opt/maltrail/maltrail setup
```

## 11. When something does not work

Start with these two. They find most problems and say what to do:

```bash
sudo maltrail doctor
sudo maltrail-sensor -T
```

| What you see | What to do |
| --- | --- |
| No events at all | Run `sudo maltrail test`. If that works, the sensor does not see the traffic you expect. Check `MONITOR_INTERFACE`, and whether the mirror port sends anything: `sudo tcpdump -ni eth1` |
| Only events of the sensor's own machine | It is not at a place where other traffic passes. See [What it sees](../../README.md#what-it-sees) |
| The DNS server is the source of all events | The sensor sits behind it and sees only its questions. Move the sensor to where the devices ask |
| `no permission to capture packets` | Run the `setcap` line that is printed with it |
| `unable to open capture on 'ethX'` | Is the name right? `ip link` lists all. For a missing permission see the line above |
| `log directory: '...' is NOT writable` or `does not exist` | Run the line after `fix:` |
| `'MONITOR_INTERFACE' has to be set and is missing` | The file after `-c` is not a complete `maltrail.conf` |
| `there is no setting 'X', so it is ignored` | A typo. `maltrail settings` lists all names |
| `N trail(s) with a wildcard are broken and NOT used` | A feed sent something damaged. The others are used |
| `cannot update trails: no python3 interpreter on PATH` | Install Python 3.6 or newer, or name one with `MALTRAIL_PYTHON` |
| `the trails in '...' are N day(s) old` | The updates do not work. `sudo maltrail doctor` says why |
| Several workers, and the sensor stops because of `PACKET_FANOUT` | The kernel refuses it. `sudo maltrail set CAPTURE_WORKERS 1` works everywhere |
| `capture_drops` grows | See [Busy networks](#5-busy-networks) |
| `error while loading shared libraries: libpcap.so` | A sensor you built, on a machine without libpcap: install it. A download of version 3.1.1 or older: run the installer, it repairs this |
| `rustfmt: command not found` from `check.sh` | That script is for developers. To use the sensor, `cargo build --release` is enough |

If it still does not work, [open an issue](https://github.com/stamparm/maltrail/issues) with the output of `maltrail doctor`
and `maltrail-sensor --debug`. Remove names and addresses you do not want to show.
