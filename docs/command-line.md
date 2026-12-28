# The command line

`maltrail` does what the dashboard's Settings do. It uses the same file and the same checks, and it works when
the server does not. A running server and sensor take a change over by themselves within a few seconds.

On an installed machine run it with `sudo`. It then works as the `maltrail` user, so the files stay readable for the
service. Without `sudo` it handles your own settings in `~/.maltrail`, for a copy of Maltrail you start by hand.

## Looking and changing

```
maltrail settings                  every setting with its value
maltrail settings --changed        only what differs from the defaults
maltrail settings tls              only what has to do with TLS
maltrail get HTTP_PORT             one setting, what it does and its default
maltrail set HTTP_PORT 8339        change it
maltrail reset HTTP_PORT           back to the default
```

Some settings hold a list. Give one value for each line:

```
maltrail set IP_ALIASES 192.168.0.10:nas '[2001:db8::5]:printer'
```

This one names devices. An IPv6 address goes in brackets.

A wrong value is refused with the reason, and nothing is saved. Only the sensor knows whether an interface exists or a
capture filter works. `maltrail-sensor -T` checks these, and a running sensor keeps the old value until the new one works. [All settings](settings.md) has the full list.

## Users

```
maltrail setup                     prints the link for creating the first admin
maltrail users                     who may log in
maltrail user invite ana           prints a link where ana chooses a password
maltrail user invite bob --admin   the same for an admin
maltrail user add eve --networks 10.0.0.0/8     asks for the password here. Eve sees only that network
maltrail user password ana         sets a new password here
maltrail user reset ana            prints a link where ana chooses a new password
maltrail user role ana --admin     viewer or admin
maltrail user logout ana           ends every session of ana
maltrail user remove ana
```

Links work once. An invitation is good for 7 days, a new password for one. The last admin cannot be removed.

Without a terminal `add` and `password` read the password from standard input, so a script can set it:

```
echo "$PASSWORD" | maltrail user add admin --admin
```

To let everybody on the network look without a login, use `maltrail set USE_LOGIN false`. Changing settings still
needs an admin.

## Alerts

```
maltrail alerts                    the channels alerts are sent to
maltrail alert add slack           lists what a Slack channel needs
maltrail alert add slack url=https://hooks.slack.com/services/... severity=medium
maltrail alert test ID             sends a test and prints what the other side answered
maltrail alert change ID summary=08:00
maltrail alert remove ID
maltrail alert mute 10.0.0.5 evil.example       never again for these two. * stands for anything
```

[Alerts](alerts.md) explains every channel.

## Trails and lists

```
maltrail trails                    how old the trails are
maltrail trails update             updates them now
maltrail list                      your own lists: whitelist, ignore, trails
maltrail list whitelist add 10.0.0.0/8 good.example
maltrail list trails/apt load apt.txt           a list of your own trails, from a file
```

## Which devices contacted it

```
maltrail who evil.example          every device that asked for this name or one below it, first and last time
maltrail who 203.0.113.5           the same for an address. It also lists who was contacted from there
```

It reads all event logs and the sensor's memory of names and addresses, which also covers the time before something was
listed. The dashboard shows the same list when a threat is opened, and in Retro-hunt.

## A new version of Maltrail

```
maltrail update                    updates to the newest release and checks that everything runs again
maltrail update check              only looks
maltrail update auto on            does it by itself once a day, 'off' stops it
```

Settings, users, own trails and events stay. More in [Installation](installation.md#upgrading).

## The community

```bash
maltrail community                 is this server in it, and exactly what it sends
maltrail community on              join, 'off' leaves
maltrail report false evil.example "our printer asks for it"     reports a false alarm by hand
maltrail report look evil.example  asks us to have a look, also at what is on no list
maltrail report                    what was reported, and what came of it
```

[The Maltrail community](community.md) says what that is.

## The dashboard's address

```
maltrail set HTTP_PORT 8443
maltrail certificate               makes a certificate, or uses the one in a file you name
maltrail set USE_SSL true
maltrail confirm                   keeps an address that was changed in the browser
```

`maltrail locate Zagreb` marks your network on the attack map. Without a city it is found from your public IP
address, by asking RIPEstat.

A new address set in the browser goes back by itself when nobody confirms it. One set here stays.

## I locked myself out

You need to be on the machine Maltrail runs on. In Docker, put `docker exec -it maltrail-server` in front.

* **The password is gone:** `sudo maltrail user password ana` sets a new one.
* **No admin is left:** `sudo maltrail setup` prints a link for a new one.
* **The dashboard is at an address nobody reaches:** `sudo maltrail set HTTP_ADDRESS 0.0.0.0` and
  `sudo maltrail reset HTTP_PORT`. `maltrail url` prints where it is.
* **HTTPS does not work:** `sudo maltrail set USE_SSL false`.
* **You do not know what is wrong:** `sudo maltrail undo`, or `sudo maltrail reset --all`. Users stay.

## Something went wrong

```
maltrail undo                      the settings before the last change. Users stay as they are
maltrail history                   the last ten versions, and what was different in each
maltrail go-back 3                 version 3 of that list
maltrail reset --all               every setting as on a fresh installation. Users, events and trails stay
maltrail test                      is anything detected? Asks for a harmless name and waits for the event
maltrail doctor                    checks the server, the trails and the sensors, says what is wrong
maltrail url                       where the dashboard is
maltrail ping                      does it answer? The exit code says it too, for a health check
```

The server and the sensor try new settings before they use them. When something is wrong with them, for example a
port that is taken or a capture filter that does not compile, they go on with the old ones and write the reason to
`error.log` in the log folder.

## Moving a setup

```
maltrail backup setup.json         save everything
maltrail restore setup.json        load it, here or on another machine
maltrail import /etc/maltrail.conf take over the settings of an older version
```

A backup holds password fields and keys, so keep it private.

## Where things are

| File in `/var/lib/maltrail` | What it is |
| --- | --- |
| `settings.json` | the settings that differ from the defaults |
| `settings.history/` | earlier versions |
| `settings.log` | who changed what, and when |

`MALTRAIL_STATE_DIR` names another folder. An environment variable `MALTRAIL_<NAME>` decides a setting for good,
and then neither the dashboard nor this command can change it.
