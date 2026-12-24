# Packaging

The files that start Maltrail at boot. `install.sh` fills in the paths and installs the right ones.

| Folder | For |
| --- | --- |
| `systemd/` | Linux with systemd |
| `rc.d/` | FreeBSD |
| `launchd/` | macOS |

On Windows `install.ps1` makes a scheduled task that starts the sensor at boot. It is not a Windows service, because
the sensor is a console program and Windows would report such a service as not responding.

Files for other systems are welcome. Take the ones for systemd as the example. A good one starts both as the user
`maltrail`, gives the sensor `CAP_NET_RAW` and `CAP_NET_ADMIN` instead of root, runs `maltrail-sensor -T` first so that
a sensor that cannot work does not start, and restarts what has ended.
