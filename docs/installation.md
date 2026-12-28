# Installation

**TL;DR:** This installs Maltrail on Linux, macOS or a BSD, and also upgrades it:

```bash
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh
```

For [Windows](#windows) and [Docker](../docker/README.md) there are other ways.

## What the installer does

1. It installs what is missing, such as Python, git and libpcap.
2. It puts the latest release into `/opt/maltrail`.
3. It downloads the sensor for your processor and checks its checksum.
4. It creates the user `maltrail`. On Linux neither the server nor the sensor runs as root.
5. It starts both as services, which also start after a reboot. Without systemd see [below](#where-things-are).
6. It prints a link. Open it, choose a name and a password, and you are the admin.

The link works once, for 7 days. `sudo maltrail setup` prints another one. Nothing in the dashboard can be read or
changed before there is an admin.

The first list of trails takes a few minutes. Until it is there nothing is detected. Then check that it works:

```bash
sudo maltrail test
```

To read the script before you run it, download it first. `--dry-run` shows every command and changes nothing:

```bash
curl -fsSLO https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh
less install.sh
sudo sh install.sh --dry-run
```

## Options

| Option | What it does |
| --- | --- |
| `--role sensor` | only the sensor. `--role server` only the server. An upgrade keeps what is installed |
| `--ref 3.7` | this version, not the latest release. `--ref master` is the newest code |
| `--no-service` | does not install or start services |
| `--conf FILE` | the first time, takes over the settings of this `maltrail.conf`. Later use `sudo maltrail import FILE` |
| `--dry-run` | shows the commands, changes nothing |
| `--uninstall` | removes the program. Events, settings and trails stay |

With the one-line command, options go after `sh -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh -s -- --role sensor
```

## A sensor on another machine

One server can collect the events of many sensors.

1. On the server, accept events from other machines:

   ```bash
   sudo maltrail set UDP_ADDRESS 0.0.0.0
   sudo maltrail set LOG_SERVER_SECRET 'a long random text'
   ```

   Let UDP port 8337 through its firewall.
2. On the other machine, install only the sensor, with `--role sensor` as above.
3. Tell it where to send events, with the same secret. `192.0.2.10` stands for the address of your server:

   ```bash
   sudo maltrail set LOG_SERVER 192.0.2.10:8337
   sudo maltrail set LOG_SERVER_SECRET 'a long random text'
   ```

The sensor also keeps its events in its own `/var/log/maltrail`. If its disk is small, turn that off with
`sudo maltrail set DISABLE_LOCAL_LOG_STORAGE true`. Events are then lost while the server cannot be reached.

After at most five minutes the sensor appears in the dashboard's Sensors window. The secret is optional. With it, the
server refuses events that do not come from your sensors. The clocks of both machines have to be right for that.

## Upgrading

```bash
sudo maltrail update
```

This gets the newest release and restarts what was running. Settings, users, own trails and events stay. At the end it
checks that the dashboard and the sensor run with the new version. When something cannot be downloaded, nothing changes.
Do it on every machine with a sensor too.

`maltrail update check` only looks. The dashboard shows admins when there is a new version and how to get it. Closed, the note
comes back after two weeks. For that the server asks
GitHub once a day which release is the newest, and sends nothing about itself. `sudo maltrail set CHECK_NEW_VERSION false`
turns it off.

To never think about it again:

```bash
sudo maltrail update auto on
```

It then looks every day at a random time, and updates to releases that are at least two days old. It uses a systemd timer,
a launchd job on macOS, or cron. `sudo maltrail update auto off` stops it, and so does removing Maltrail.

Not every copy can update itself. In these cases `maltrail update` shows the right commands and changes nothing:

| Maltrail came | Update it |
| --- | --- |
| as a container | see [Docker](../docker/README.md#a-new-version) |
| as a package of FreeBSD or a plugin of OPNsense | the way the system updates its packages. They are far behind at the moment, so on FreeBSD the installer is the better way |
| as a git checkout | with `git pull`, then run `sudo sh install.sh` in it again if it was installed that way |

Version 3.7 and older do not have the command. Run the installer again and see [Upgrading to 4.0](upgrading.md).

## Where things are

| Path | What it is |
| --- | --- |
| `/opt/maltrail` | the program |
| `/var/lib/maltrail` | settings, users and trails |
| `/var/log/maltrail` | events, one file per day, and `error.log` |
| `/usr/local/bin/maltrail` | [the command line](command-line.md) |

On Linux with systemd, the services are `maltrail-server` and `maltrail-sensor`:

```bash
systemctl status maltrail-server maltrail-sensor
journalctl -u maltrail-sensor -f
```

On FreeBSD and macOS the installer sets the services up and prints the commands that start them, now and at every
boot. Run them once. On NetBSD, OpenBSD
and Linux without systemd it prints how to start both by hand.

## Which systems

The installer is tried every week on all systems of [this list](compat/README.md). There it starts the server, lets the
sensor check itself, upgrades, and uninstalls.

There is a finished sensor for each of these:

| System | Processor | Needs |
| --- | --- | --- |
| Linux with glibc 2.28 or newer (RHEL 8, Debian 10, Ubuntu 20.04, openSUSE Leap 15.6) | x86-64, ARM 64-bit | nothing |
| Alpine and others with musl | x86-64, ARM 64-bit | nothing |
| Raspberry Pi 2 and later with a 32-bit system | ARMv7 | nothing |
| Raspberry Pi 1 and Zero | ARMv6 | nothing |
| macOS | Apple silicon, Intel | nothing |
| FreeBSD | x86-64 | nothing |
| Windows 10 or newer | x86-64 | [Npcap](https://npcap.com) and Python 3 |

The installer picks the right one. For anything else, [build it](../sensor/docs/INSTALL.md#2-build). The server needs
Python 3.6 or newer. A sensor fits into a Raspberry Pi with 256 MB of memory.

## Windows

On Windows there is the sensor, without the server. It sends its events to a Maltrail server on another machine.

1. Install [Npcap](https://npcap.com), without which the sensor does not start, and
   [Python 3](https://www.python.org/downloads/), without which it gets no new trails.
2. Get a copy of Maltrail, with git or as a ZIP file from GitHub.
3. In that folder, open a terminal as administrator and run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File install.ps1
   ```

4. Set `LOG_SERVER` in `C:\Program Files\Maltrail\maltrail.conf` to the address of your server, for example
   `LOG_SERVER 192.0.2.10:8337`. If the server has a `LOG_SERVER_SECRET`, add a line with the same one. Restart Windows, or the scheduled task `Maltrail sensor`.

The sensor starts with Windows. Its log and trails are in `C:\ProgramData\Maltrail`. To upgrade, run
`install.ps1` of the new version. `install.ps1 -Uninstall` removes the program and leaves log, trails and your
`maltrail.conf` in `C:\ProgramData\Maltrail`.

## Removing it

```bash
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh -s -- --uninstall
```

Events, settings and trails stay. The installer prints where they are and how to delete them.
