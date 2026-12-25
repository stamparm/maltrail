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

Everybody gets better trails too, with or without taking part. A trail that is hit on a large share of all networks is most likely a
false alarm, and it can be fixed before the next person asks about it.

## What is sent

One report a day about the day before, usually a few kilobytes. For each trail of the public lists that was hit:

| Field | Meaning |
| --- | --- |
| `trail`, `type` | the entry of the public list and what kind it is |
| `events`, `devices` | how many events, and on how many of your devices |
| `inbound` | did it come from outside |
| `connected` | was a connection made, `null` when that was not seen |

The version of Maltrail, the date and a random id go with it. The id only tells one network from another. It is deleted when you leave.

## What is never sent

- trails of your own lists and of feeds you added yourself
- names and addresses found by heuristics, because they may be yours
- addresses of your network, names of devices, sensors and users
- times of day
- anything about traffic that did not match a public trail

If your trails come from your own `UPDATE_SERVER` or `STATIC_TRAILS_URL`, only hits of the public feeds are reported.
Maltrail cannot know what else is on that list.

## What happens with it

The address a report comes from is not stored. Single reports are deleted after 90 days, then only totals stay. The results improve
Maltrail and its free trails. No trail is ever added or removed by reports alone, a person looks at each.

The code of both sides is open: [the client](../core/community.py) and [the server](../community/server.py). You can run
a community server for your own sites and enter it as `COMMUNITY_URL`:

```bash
docker build -t maltrail-community community
docker run -d -p 8080:8080 -p 127.0.0.1:8081:8081 -v community:/data maltrail-community
```

Put a reverse proxy with HTTPS in front of port 8080. Port 8081 shows what the reports say about the trails and has no
login, so keep it private.
