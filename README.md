<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png"><img src="docs/logo.png" alt="Maltrail" width="360"></picture>
  <br>
  <strong>Malicious traffic detection system</strong>
</p>

<div align="center">

[![CI](https://github.com/stamparm/maltrail/actions/workflows/ci.yml/badge.svg)](https://github.com/stamparm/maltrail/actions/workflows/ci.yml)
[![Sensor](https://img.shields.io/badge/sensor-Rust%201.74%2B-orange.svg)](sensor/)
[![Server](https://img.shields.io/badge/server-Python%203.6%2B-blue.svg)](server.py)
[![Trails](https://img.shields.io/badge/trails-%3E1M-brightgreen.svg)](#trails)
[![License](https://img.shields.io/badge/license-MIT-red.svg)](#license)
[![X](https://img.shields.io/badge/X-%40maltrail-black.svg)](https://x.com/maltrail)

</div>

Maltrail watches network traffic and tells you when a device contacts something known to be malicious: a
domain, URL, IP address, `IP:port` pair or User-Agent value from a list of more than a million _trails_. It also
reports suspicious behaviour that is on no list, such as port scans, tunnels and infected devices looking for others.

It needs no cloud and no account. Your traffic is never sent anywhere, and events leave the machine only for what you set up
yourself, such as an alert. Trails come from GitHub and from the feeds of other publishers. To show who owns an address,
the server looks that one address up in DNS and at the public service RIPEstat, which you can turn off.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png"><img src="docs/dashboard-light.png" alt="Maltrail dashboard"></picture>

## Quick start

**1. Install it.** This installs the server and the sensor, or upgrades them:

```bash
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh
```

**2. Open the link** it prints at the end. Choose a name and a password, and you are the admin.

**3. Check that it detects.** The first download of the trails takes a few minutes. Then run:

```bash
sudo maltrail test
```

It asks for a harmless name that is on the list and waits until the event arrives. If nothing arrives, it says why.
**Test detection** in the dashboard's Sensors window does the same.

That is all. The dashboard is at `http://<your machine>:8338`, and the trails update themselves twice a day.

**Other ways to install:** [Docker](docker/README.md), [Windows](docs/installation.md#windows),
[only a sensor](docs/installation.md#a-sensor-on-another-machine), [from source](sensor/docs/INSTALL.md).
**Updating later:** `sudo maltrail update`. The dashboard says when there is a new version.

**Coming from 3.7 or older?** Run the same command and read [Upgrading to 4.0](docs/upgrading.md).

The installer is verified on twelve Linux distributions, counting releases (Debian 12 and 13, Ubuntu 22.04 and 24.04,
Fedora 41 and 44, Rocky, AlmaLinux, Arch, openSUSE Leap and Tumbleweed, and Alpine), plus FreeBSD, NetBSD,
OpenBSD and macOS. It is tried on them again every week, see [the results](docs/compat). It also runs on a Raspberry Pi,
down to the Zero.

## What it sees

A sensor sees the traffic that reaches its network card. Where you put it decides what it can detect:

| Where it runs | What it sees |
| --- | --- |
| On one computer or server | only the traffic of that machine |
| On the router or firewall | everything between your network and the internet |
| On a machine at a mirror (SPAN) port of the switch, or at a network tap | everything that passes there |

For a mirror port, tell the sensor which network card it is: `sudo maltrail set MONITOR_INTERFACE eth1`.

If your network has its own DNS server, all names are asked for by that server. A sensor between it and the internet
shows the DNS server as the source. Put the sensor where it sees the devices asking, and events name the device.

Maltrail reports, it does not block. It finds known indicators, so it does not replace an antivirus or a full
intrusion prevention system.

## How it works

The **sensor** reads the traffic, compares it with the trails and writes an event for each match. The **server** shows
the events in the dashboard. Both run on one machine, or one server collects the events of many sensors.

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

    %% room on the right for GitHub's zoom buttons, they covered the last boxes
    Room["#8195;#8195;#8195;#8195;#8195;#8195;#8195;#8195;"]
    Logstash ~~~ Room
    style Room fill:none,stroke:none
```

An event says when, which sensor, who contacted whom, what matched, why it is listed and by whom:

```text
"2026-08-07 09:14:22.117034" gw 10.13.13.2 57809 1.1.1.1 53 UDP DNS malware.bakewithdavid.com "asyncrat (malware)" (static)
```

The dashboard groups them into threats, one for each device and trail. From there you can:

- see **which other devices** contacted the same name or address, and when,
- search up to a year of earlier days with **Retro-hunt**, also for something that was listed only today,
- watch events **live**, on a map, or as raw lines,
- filter, add notes, mark a threat as resolved or a false positive, and export the result.

You get **alerts** by email, Slack, Teams, Telegram, Discord or a webhook. Events also go to a SIEM as CEF over syslog
or as JSON to Logstash. When a trail is added later, Maltrail tells you which devices had already contacted it.

The sensor is written in Rust. In a lab test with generated traffic, one capture thread inspected 3.6 million
packets per second without loss on a desktop processor, see [Performance](docs/performance.md).

## What it is not

Maltrail recognises where a device goes and how it behaves. It does not look inside files or decrypt anything, and it blocks
nothing by itself, though a firewall can use [what it finds](docs/events-and-api.md). It goes well with other tools:

| You have | What Maltrail adds |
| --- | --- |
| Pi-hole, AdGuard Home or another DNS filter | connections made without DNS, attacks from outside, infected devices, and what happened before something was listed |
| CrowdSec or fail2ban | they protect a server from outside. Maltrail watches what your own devices contact |
| Suricata, Snort or Zeek | they look deeper, into payloads and protocols, and need more hardware and care. Maltrail runs beside them, or alone where they are too much |

A name inside encrypted DNS is seen only when the device then connects, and with Encrypted Client Hello not even then. The
address still is.

## Settings

Everything is set in the dashboard, behind the gear: users, alerts, sensors, trails, integrations and backup. Changes
are checked before they are saved, and work without a restart. Changing a setting always needs an admin, also where
everybody may look without a login.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/settings-dark.png"><img src="docs/settings-light.png" alt="Settings"></picture>

The command `maltrail` does the same in a terminal:

```bash
sudo maltrail settings                        # every setting with its value
sudo maltrail set MONITOR_INTERFACE eth1      # change one
sudo maltrail user invite ana                 # prints a link where ana chooses a password
sudo maltrail undo                            # the settings before the last change
sudo maltrail doctor                          # checks everything and says what is wrong
```

Turn on HTTPS under Settings, General before the dashboard can be reached from a network you do not trust.

## Trails

A trail is one indicator, with what it means and where it comes from. Maltrail downloads its own list,
[stamparm/trails](https://github.com/stamparm/trails) with over 3,000 reviewed files, and combines it with feeds of other
publishers. It knows 28 of them, and most are on from the start. You can add your own trails, and a whitelist of what is never reported.

[Trails](docs/trails.md) explains the sources, your own lists and pinning a version.

## Documentation

| I want to | Page |
| --- | --- |
| install, upgrade or remove it, or add a sensor | [Installation](docs/installation.md), [Docker](docker/README.md), [Upgrading to 4.0](docs/upgrading.md) |
| find my way in the dashboard, search and hunt | [The dashboard](docs/dashboard.md) |
| change something | [All settings](docs/settings.md), [The command line](docs/command-line.md) |
| get in again | [I locked myself out](docs/command-line.md#i-locked-myself-out) |
| be told about threats | [Alerts](docs/alerts.md) |
| put it behind nginx, Caddy or Traefik | [Behind a reverse proxy](docs/reverse-proxy.md) |
| add my own indicators, or silence something | [Trails](docs/trails.md) |
| use the events in a script, a firewall or a SIEM | [Events and API](docs/events-and-api.md), [ready-made integrations](integrations/) |
| see what other networks saw, and help to improve the trails | [The Maltrail community](docs/community.md) |
| keep it running well | [Operations](docs/operations.md), [Performance](docs/performance.md) |
| build the sensor, tune it, fix a problem | [Sensor guide](sensor/docs/INSTALL.md) |
| know exactly what is detected and how | [Sensor behaviour](sensor/docs/BEHAVIOUR.md), [Sensor architecture](sensor/docs/ARCHITECTURE.md) |

The [wiki](https://github.com/stamparm/maltrail/wiki) describes the classes and the format of the trails.
[SekuriPy Labs](https://www.sekuripy.hr/labs/maltrail/) has engineering notes and write-ups.

## Contributing

Bug reports, trails, feeds, documentation and code are welcome. [Contributing](.github/CONTRIBUTING.md) says how. New
trails go to [stamparm/trails](https://github.com/stamparm/trails) and need a source that others can check.
Please report security problems as described in [SECURITY.md](SECURITY.md).

These have to pass before a change of the code goes in:

```bash
bash sensor/tools/check.sh       # sensor: format, lints, all tests
bash tests/run.sh python3        # server and dashboard
sh sensor/tools/check_windows.sh # the Windows build, tried on Linux with Wine
```

## Project

### License

**TL;DR:** The program is free for everything. The trails are free for defending your own network, for research and for
teaching. To use them in something you sell, you need a license.

The program is distributed under the MIT License, see [`LICENSE`](LICENSE). The list of trails is separate work under
[its own terms](https://github.com/stamparm/trails/blob/main/LICENSE.md). A commercial product or service, an MSSP or
MDR offering, or a feed that passes the trails on needs a license for them.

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

- [FreeBSD Port](https://www.freshports.org/security/maltrail) and [OPNsense Gateway Plugin](https://github.com/opnsense/plugins/pull/1257) (a much older version)
- [D4 Project](https://www.d4-project.org/2019/09/25/maltrail-integration.html)
- [BlackArch Linux](https://github.com/BlackArch/blackarch/blob/master/packages/maltrail/PKGBUILD)
- [Validin](https://x.com/ValidinLLC/status/1719666086390517762)
- [Maltrail Add-on for Splunk](https://splunkbase.splunk.com/app/7211)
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
