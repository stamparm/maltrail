# The dashboard

**TL;DR:** Each row is a threat, which means one device and one trail, or one device and one malware. Click it to see
everything about it. Type in the search field to filter, press `h` to search all earlier days, and press `?` for all
keys.

Click the date for another day, for the last 7 or 30 days, or Shift+click a second day for any range.

New here? Leave **denoise** on and look at what is high and medium. A row that says `connected` comes first. When it
turns out to be harmless, mark it as a false positive and it is gone. On most networks only a few rows a day are left.

## Reading a threat

A device that asks for the same bad name a thousand times is one threat with a thousand events. Malware often tries one
name after another. Those are one threat too, with `+3` after the name, and the opened threat lists them. So is one
attacker who tries the same kind of attack on several addresses or sites of yours, and one exploit that ten or more
addresses send to the same server. The colour says how bad it is:

| Severity | What it means |
| --- | --- |
| high | a device contacted known malware or something on your own lists, or gave two different signs of an infection |
| medium | places that spread malware, exploit kits, a device that gave one strong sign of an infection |
| low | scanners and other known bad addresses knocking at yours, and suspicious behaviour that is on no list |

`potential malware infection` is the row to look at first. It means that one device of yours did two different things
that malware does, and the row says which:

| Sign | What it is |
| --- | --- |
| beacon | it calls the same address on a timer for hours, and no other device does |
| port on many hosts | it looks for other victims, as hacked cameras and routers do |
| attack | it sends exploits to servers on the internet |
| random names | it asks for many names that do not exist, as malware does that makes up the name of its server |
| tunnel | it hides data in DNS or ping |
| listed malware | it contacted something on the lists |

Each sign has a row of its own, too. Alone it is often an app, or somebody testing.

Most of what reaches a server on the internet is strangers trying doors. **denoise** is on from the start and hides
what nobody has to act on:

- somebody from outside who scanned you or tried an attack and got nothing (`HTTP 404`, a redirect, a refusal),
- a device that asked for its own public address (`ipinfo`), or for a name with an unusual ending such as `.xyz`,
- known false alarms of the community, and rows that only repeat another one,
- a detection test of an earlier day.

An attack your server answered with `HTTP 200` or with an error stays, and so does one whose answer the sensor did not
see, and every threat rated high. The line above the table says how many are hidden, and a click shows them. All of it
is in the log and in every search of Retro-hunt. Alerts and the daily summary leave out the same.

Open a threat to see:

- **what came of it**, when the sensor saw it: `connected`, `refused`, `no answer`, `NXDOMAIN`, or the answer of
  a web server such as `HTTP 404`. This says what was answered, not whether an attack worked.
  Without any of these the sensor did not see it. It often sees the DNS lookups of a Wi-Fi device but not its connections.
- **which devices** contacted the same name or address, with the first and the last time, also from before it was listed,
- its last 30 days, the events themselves, and other threats of the same device,
- who owns the address, and links for looking it up elsewhere.

You can set a status (new, investigating, resolved, false positive), write a note, add tags, or hide the threat. A false
positive leaves the list and the numbers. The line above the table brings it back, and so does the search `status:fp`. It is
still alerted on until an admin mutes that, which the dashboard offers when you mark it. These
belong to your account and are there in another browser too. Other users do not see them.

Is it wrong? *Report to Maltrail* in an opened threat, or with a right-click, tells us about a false alarm or asks us to have a look.
It shows exactly what is sent, and later says [what came of it](community.md#report-one-threat-by-hand).

Right-click a row for more. **Whitelist** in that menu hides something only in your own view. It is still logged and you
still get alerts. To stop reports for everybody see [Never report something](trails.md#never-report-something).

## Searching

Write words to find them anywhere. Words with a space between them must all match. These narrow it down:

| Example | Finds |
| --- | --- |
| `src:10.0.0.0/8` | devices of a network. `dst:` is the other side |
| `port:443`, `port:>1024`, `port:20-25` | ports |
| `type:dns` | how it was found: `dns`, `ip`, `iport`, `url`, `http`, `ua`, `cert`, `ja3`, `ja4` and others |
| `trail:*.ru` | trails, with `*` for anything |
| `info:tor`, `family:asyncrat` | the description, or the malware family |
| `sev:high`, `sev:high,medium` | severity. A comma means "or" |
| `outcome:connected`, `http:200` | what came of it |
| `dir:in`, `dir:out` | a question to a server, or an answer from one. It does not say which side is your network, `src:` and `dst:` do |
| `status:new`, `tag:mail`, `note:vpn` | what you have marked |
| `country:de`, `sensor:office`, `proto:udp`, `count:>=100` | country, sensor, protocol, number of events |
| `-type:ua` | leaves these out |
| `type:dns OR type:url`, `info:"command and control"` | either of two, and an exact phrase |

Every filter in use is shown above the table and can be removed there. Save a combination you need often under **views**.

## Retro-hunt

Press `h` and enter a name, an address or a network. Maltrail searches all days that are still on the disk, up to one
year, and everything the sensor remembers of names and addresses. So you can ask today whether anybody contacted
something you read about this morning. It also lists every device that did.

A search takes up to 10 seconds and starts with the newest day. If the logs are on a slow disk it may not get through
all days, and the result then says how many it has searched. Raise `HUNT_TIME_BUDGET` in that case.

A threat marked **retro** was found the other way round: the trail was added today, and the device had contacted it
before. This works for names and for whole addresses. The sensor does not remember ports and paths, so trails like
`1.2.3.4:4444` or `example.com/gate.php` are found from the day they are listed, not before. An address counts when a
device opened a TCP connection to it or got it as the answer for a name. Somebody who only scanned you does not count.

## Other views

- **live** adds events as they arrive and can alert you with a sound and a notification of the browser.
- **raw** shows the lines of the event log, with a search that works like `grep`. The key is the backquote.
- **The map** shows the countries of the other side. Set your location in Settings to see lines to your network.
- **Sensors** says which sensors report, their version, and how many of their events were lost on the way.
  **Test detection** is in this window.
- **export** saves what you see as CSV, as JSON, or as a list of indicators.

## Keys

| Key | What it does |
| --- | --- |
| `/` | go to the search field |
| `h` | Retro-hunt |
| `↑` `↓` `Enter` | select and open a threat |
| `←` `→` | previous or next page |
| `PgUp` `PgDn` | previous or next day |
| `` ` `` | raw view |
| `Esc` | close, or clear the search |
| `?` | all keys |

## Who sees what

An admin sees everything and changes settings. A viewer looks, and can be limited to certain networks. Then the events,
the map, the numbers and every search contain only those networks.

Your browser talks only to Maltrail. To show the owner of an address, the Maltrail server asks the public service
RIPEstat. `sudo maltrail set DISABLE_RIPE_LOOKUPS true` turns that off, and countries then come from a table that is
part of Maltrail. When you point at an address, the server also asks your DNS server for its name.
