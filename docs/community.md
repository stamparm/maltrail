# The Maltrail community

One network sees little. Many networks together see what is a false alarm and what is spreading. Your server can take part
in that. It is **off until an admin says yes**, and the dashboard asks once. Reporting [one threat by hand](#report-one-threat-by-hand) works without it.

```bash
maltrail community                 is this server in it, and exactly what it sends
sudo maltrail community on         join
sudo maltrail community off        leave
```

In the dashboard it is under *Settings*, *General*, *Community*.

## What you get

An opened threat says on how many other networks the same trail was hit in the last 30 days. A name that nobody else has
ever seen deserves a closer look than one that is seen everywhere. You see the number when at least three others
reported the trail. With one or two it only says that there are some.

**False alarms end sooner.** A trail that is hit on a large share of all networks is most likely one. We look at it, and when
it is wrong, every server that takes part knows within half an hour. It sends no more alerts about it, `/fail2ban` and
`/blacklist` leave it out, and an opened threat says that it is a known false alarm, and why. Nothing is hidden: the events stay
in the log and on the page (*denoise* sorts them out). Your own trails are never affected.

**You know when it is real.** When we looked at a trail and it is rightly on the list, an opened threat says *Checked by Maltrail*, and why.
If one of your own devices contacted it, look at that device first.

**You see what your reports did.** The Settings page and `maltrail community` say how many false alarms your reports helped to correct, and how
many new trails came from them.

**What we take off the list stops bothering you at once.** When a trail that was hit in the community is removed because it was wrong or too
old, your server knows that within about two hours. It does not wait for the next update of the trails. If many trails vanish at once, it
looks like a damaged list and nobody is told, so a mistake of ours does not silence real alerts.

**You see which hardware copes.** <https://community.sekuripy.hr/maltrail/> shows what Maltrail runs on everywhere, in percent, and
how much traffic each kind of machine handles without losing packets.

Everybody gets better trails too, with or without taking part, because the same trail is then fixed in the list. That reaches
every up-to-date Maltrail within a day.

## Report one threat by hand

You do not have to take part for this. Right-click a threat and choose *Report to Maltrail*, or use the link in an opened one.
Say that it is a false alarm, or ask us to have a look at it. A note helps, for example what the device is. When you mark a threat
as a false positive, the dashboard offers to report it.

The dialog shows exactly what is sent before you press the button: the trail, what Maltrail says about it, how often and on how many
devices it was seen, your note and the version. Your name and the addresses of your network are not in it.

A person looks at each report. Open the threat again later and it says what came of it. When the trail was wrong, it is corrected
for everybody.

Threats from your own lists cannot be reported, because only you can correct those. The command line does the same with
`maltrail report false evil.example "our printer asks for it"`. To turn it off for everybody who uses your dashboard:
`sudo maltrail set ENABLE_REPORTS false`.

## What is sent once a day

One report a day about the day before, usually a few kilobytes. For each trail of the public lists that was hit:

| Field | Meaning |
| --- | --- |
| `trail`, `type` | the entry of the public list and what kind it is |
| `list` | Maltrail's own list (`static`) or the name of the feed |
| `events`, `devices` | how many events, and on how many of your devices |
| `inbound` | did it come from outside |
| `connected` | was a connection made, `null` when that was not seen |
| `false_alarm` | did somebody mark the threat as a false positive in the dashboard |

**What is not on a list yet** goes with it as `finds`. This is how new malware is found: one network cannot tell, many that see
the same can.

| `how` | What it is |
| --- | --- |
| `name` | the whole name that was contacted, for example `mirror.example.cc` for the trail `.cc`. For a listed address, the name the connection was for |
| `server` | where an attack on you wanted to fetch its malware from, for example `5.6.7.8:43963`, and the address of the file |
| `tunnel` | the domain through which a device seems to smuggle data out with DNS. What was in front of it is not sent |
| `attack` | the outside address that tried to break in |
| `sinkhole` | names that lead to a sinkhole: researchers took them from a malware, so whatever asks for one is probably infected |
| `beacon`, `download`, `generated` | names and addresses outside that a device contacted at regular intervals, downloaded a program from, or whose name looks made by a machine |

Each has the number of events, devices and attackers, which listed malware the same device contacted (`beside`), and on how many
of these devices the sensor says that they look infected (`infected`).
Web addresses are cut at the `?`, because what follows can be private. For more anonymity turn this part off with
`sudo maltrail set ENABLE_COMMUNITY_FINDS false`. Then only trails of the public lists are sent.

It also says what your Maltrail runs on:

| Field | Meaning |
| --- | --- |
| `os`, `container` | for example `debian 13`, and whether it runs in a container |
| `machine`, `arch`, `cores`, `memory` | for example `Raspberry Pi 4`, `physical` or `virtual`, and its size |
| `sensors`, `remote_sensors` | how many report to this server, and how many of them from other machines |
| `devices` | how many of your devices each sensor saw in a day, for example `[42]`. Only the number |
| `packets`, `lost` | packets per second on average, and the percentage that was lost, both of the sensor on this machine |
| `alerts` | where alerts go, for example `email`. Never an address |
| `python` | the version of Python |

The version of Maltrail, the date and a random id go with it. The id only tells one network from another. When you leave, the server is told to delete everything you reported, and the id
is deleted too. Reports by hand go with it, unless another network in the same address range is a member.

## What is never sent

- trails of your own lists and of feeds you added yourself
- addresses of your network, names of devices, sensors and users
- times of day
- the rest of your traffic, so nobody learns what people visit

If your trails come from your own `UPDATE_SERVER` or `STATIC_TRAILS_URL`, only hits of the public feeds are reported.
Maltrail cannot know what else is on that list.

## What happens with it

The address a report comes from is not stored. Its country is, so that we see where Maltrail is used, and a keyed hash of its
address range, so that nobody can pose as many networks. Single reports are deleted after 90 days, then only totals stay. Reports by hand are deleted after 90 days too.
When a report has something in it that the server does not know yet, it is kept as it came, without the id, for up to 30 days.

Anybody can send anything to such a server, so it does not believe much:

- a network counts after it has reported on three different days, and all networks of one address range count as one
- trails that are not on Maltrail's list are dropped, and a network that sends many of them does not count until a person has looked at it
- a sender who plays games is ignored, and is not told so
- reports, new networks, new names and the size of the database all have a limit
- **no trail is ever added, removed or called a false alarm by reports alone**. A person looks at each

## Old and new versions

Most servers are not updated often, so both sides work with older and newer ones.

- **A report is never refused because it looks different.** The server takes every part it can read. A part that is missing or
  has a new form counts for as little as possible, and the rest of the report counts as always.
- **What the server cannot read is not lost.** The report is kept and the maintainers' page names what was not understood. After an
  update the server reads it again.
- **A server that is newer does not disturb an older Maltrail.** Its answers can say more or less than today. What is not understood
  is left out, and a report that arrived is not sent again.
- An updated server uses the database of the old one, and an older server still runs with it if you have to go back.

Whoever changes the format has a few things to keep. A report always has `id` (32 hexadecimal digits), `date` and gzip around it, and a report
by hand always has `trail`. A field keeps its name and meaning. Something new gets a new name next to the old one. The server
always answers a report with a JSON object, and `networks` stays a number in it, because 4.0-rc5 and rc6 need it. A format that cannot do this gets an address of
its own, `/v2/report`, and `/v1` stays. [The tests](../tests/test_community.py) change every part of a report and of each
answer in all these ways, more than a thousand of them, and hold a report of the versions out there.

## Your own community server

The code of both sides is open: [the client](../core/community.py) and [the server](../community/server.py). If you look after
many sites, you can run a server for them and enter it as `COMMUNITY_URL`:

```bash
docker build -t maltrail-community -f community/Dockerfile .
echo 'a long password' > password
docker run -d -p 8080:8080 -p 127.0.0.1:8081:8081 -v community:/data -v $PWD/password:/password:ro \
  -e COMMUNITY_PASSWORD_FILE=/password maltrail-community
```

Put a reverse proxy with HTTPS in front of port 8080, one that sets `X-Forwarded-For` itself
and takes in a whole request before it passes it on (nginx does, Traefik needs the `buffering` middleware). Port 8081 is the page for you: which trails
are probably false alarms, which are growing, why each is on the list, and which networks look odd. There you can call a trail a false alarm for all your sites. It asks for
the password (any user name), and without a password file it stays closed. The server needs internet access to fetch the list of
trails. `COMMUNITY_MAX_MB` limits the database, 2048 without it.
Reports by hand wait on that page too. With `COMMUNITY_NOTIFY_URL`, for example a topic of ntfy, it tells you when there are new ones.
