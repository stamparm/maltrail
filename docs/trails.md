# Trails

**TL;DR:** A trail is one thing Maltrail looks for, such as a domain or an address. Maltrail downloads its trails every
day by itself. To add your own or to silence something, open Settings, or use `maltrail list`.

## Where they come from

| Source | What it is |
| --- | --- |
| Maltrail's own trails | over 3,000 reviewed files from [stamparm/trails](https://github.com/stamparm/trails), under [their own license](https://github.com/stamparm/trails/blob/main/LICENSE.md) |
| Feeds | 28 public lists of others, for example [IPnoise](https://ipnoise.sekuripy.hr/) with addresses that attacked its honeypots in the last 7 days |
| Your own | what you add, or a list that Maltrail downloads from you |

Your machine downloads each feed directly from its publisher. An address that only one or two feeds name may be a
mistake of theirs. `IP_MINIMUM_FEEDS` says how many have to agree. `DISABLED_FEEDS` names the
feeds that are not used, at first `turris`, `ciarmy`, `policeman` and `myip`. URLhaus needs a free key
(`ABUSE_CH_AUTH_KEY`).

The end of a line in the event log, and an opened threat, say where a trail comes from: `(static)` stands for Maltrail's
own trails, `(custom)` for yours, `(heuristic)` for behaviour that is on no list, and everything else is a feed.

## Your own trails

In the dashboard they are under Settings, Trails. In a terminal:

```bash
sudo maltrail list trails/phishing add bad.example 'evil.example/login.php'
sudo maltrail list trails/phishing load names.txt      # replaces the list with the lines of a file
sudo maltrail list trails/phishing                     # what is in it
```

They count after the next update, and `sudo maltrail trails update` does that now. Events show the name of the
list, here `phishing`. One line holds one trail, and what follows a `#` is a comment:

| A trail | Example |
| --- | --- |
| a domain, with everything below it | `bad.example` |
| a URL, without `http://` | `bad.example/login.php` |
| an address, one port of it, or a network | `198.51.100.7`, `198.51.100.7:4444`, `198.51.100.0/24` |
| a TLS client | `ja3:8527da8b8a640065e72ec6b6f99764f3`, `ja4:t13d1313h1_f57a46bbacb6_7f0f34a4126d` |
| a certificate, by its SHA-1 or SHA-256 | `cert:9d30e06354c3c7c4cc83fd3cab5801df8385a776` |

Instead of these lists you can keep a folder with `*.txt` files. Name it in `CUSTOM_TRAILS_DIR`. Only one of the two is
used. When you change a list in the dashboard or with `maltrail list`, Maltrail copies your folder once and then reads
only its own copy. Files with other endings and folders inside are not read, and `maltrail doctor` names them.

A list on a web server goes into `CUSTOM_TRAILS_URL`.

## Never report something

```bash
sudo maltrail list whitelist add good.example 10.0.0.0/8
```

A whitelisted name is never reported again, also when it is found on a new list tomorrow. To silence only one kind of
traffic, for example one scanner of your own, add an ignore rule instead: `source IP;source port;destination IP;destination port`,
with `*` for any.

```bash
sudo maltrail list ignore add '10.0.0.5;*;*;*'
```

If one of Maltrail's own trails is wrong, right-click the threat and choose *Report to Maltrail*, or open an
[issue](https://github.com/stamparm/trails/issues). Then it is corrected for everybody.

## Updates

New trails are downloaded every 12 hours (`UPDATE_PERIOD`). Maltrail's own list comes out up to four times a day, so what
is added or taken off reaches you within a day. `sudo maltrail trails` says how old they are and
`sudo maltrail trails update` gets new ones now. The sensor takes them over without a restart.

A download that is damaged or suddenly much smaller is refused, and the earlier trails stay in use. Without a network
Maltrail goes on with what it has.

**One machine downloads for all.** Turn on `USE_SERVER_UPDATE_TRAILS` on the server. On the sensors, set `UPDATE_SERVER`
to `http://192.0.2.10:8338/trails`, with the address of your server. Your own trails are left out there when the server
wants a login, so add them on each sensor.

**A fixed version.** Every published version of Maltrail's own trails stays available. To use one of them, for example
to try a new one on a single sensor first:

```bash
sudo maltrail set STATIC_TRAILS_URL https://github.com/stamparm/trails/releases/download/content-20261224-1226/trails.csv.gz
sudo maltrail reset STATIC_TRAILS_URL        # back to the newest
```

## Adding to Maltrail's trails

New trails go to [stamparm/trails](https://github.com/stamparm/trails), new feeds go to this repository. Both need a
source that others can check. See [Contributing](../.github/CONTRIBUTING.md).
