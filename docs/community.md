# The Maltrail community

One network sees little. Many networks together see what is a false alarm and what is spreading. Your server can take part
in that. It is **off until an admin says yes**, and the dashboard asks once.

```bash
maltrail community                 is this server in it, and exactly what it sends
sudo maltrail community on         join
sudo maltrail community off        leave
```

In the dashboard it is under *Settings*, *General*, *Community*.

## What you get

An opened threat says on how many other networks the same trail was hit in the last 30 days. A name that nobody else has
ever seen deserves a closer look than one that is seen everywhere. You see a number only when at least three others
reported the trail.

**False alarms end sooner.** A trail that is hit on a large share of all networks is most likely one. We look at it, and when
it is wrong, every server that takes part knows within half an hour. It sends no more alerts about it, `/fail2ban` and
`/blacklist` leave it out, and an opened threat says that it is a known false alarm, and why. Nothing is hidden: the events stay
in the log and on the page (*denoise* sorts them out). Your own trails are never affected.

**You see which hardware copes.** <https://community.sekuripy.hr/maltrail/> shows what Maltrail runs on everywhere, in percent, and
how much traffic each kind of machine handles without losing packets.

Everybody gets better trails too, with or without taking part, because the same trail is then fixed in the list.

## What is sent

One report a day about the day before, usually a few kilobytes. For each trail of the public lists that was hit:

| Field | Meaning |
| --- | --- |
| `trail`, `type` | the entry of the public list and what kind it is |
| `list` | Maltrail's own list (`static`) or the name of the feed |
| `events`, `devices` | how many events, and on how many of your devices |
| `inbound` | did it come from outside |
| `connected` | was a connection made, `null` when that was not seen |
| `false_alarm` | did somebody mark the threat as a false positive in the dashboard |

It also says what your Maltrail runs on:

| Field | Meaning |
| --- | --- |
| `os`, `container` | for example `debian 13`, and whether it runs in a container |
| `machine`, `arch`, `cores`, `memory` | for example `Raspberry Pi 4`, `physical` or `virtual`, and its size |
| `sensors`, `remote_sensors` | how many report to this server, and how many of them from other machines |
| `packets`, `lost` | packets per second on average, and the percentage that was lost, both of the sensor on this machine |
| `alerts` | where alerts go, for example `email`. Never an address |
| `python` | the version of Python |

The version of Maltrail, the date and a random id go with it. The id only tells one network from another. When you leave, the server is told to delete everything you reported, and the id
is deleted too.

## What is never sent

- trails of your own lists and of feeds you added yourself
- names and addresses found by heuristics, because they may be yours
- addresses of your network, names of devices, sensors and users
- times of day
- anything about traffic that did not match a public trail

If your trails come from your own `UPDATE_SERVER` or `STATIC_TRAILS_URL`, only hits of the public feeds are reported.
Maltrail cannot know what else is on that list.

## What happens with it

The address a report comes from is not stored. Its country is, so that we see where Maltrail is used, and a keyed hash of its
address range, so that nobody can pose as many networks. Single reports are deleted after 90 days, then only totals stay.

Anybody can send anything to such a server, so it does not believe much:

- a network counts after it has reported on three different days, and all networks of one address range count as one
- names that are not on Maltrail's list are dropped, and a network that sends many of them does not count until a person has looked at it
- a sender who plays games is ignored, and is not told so
- reports, new networks, new names and the size of the database all have a limit
- **no trail is ever added, removed or called a false alarm by reports alone**. A person looks at each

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
