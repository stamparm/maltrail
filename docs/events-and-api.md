# Events and API

**TL;DR:** Events are lines of text in `/var/log/maltrail/<date>.log`. Read them there, let Maltrail send them to a SIEM,
or ask the server over HTTP.

## The event log

```text
"2026-08-07 09:14:22.117034" gw 10.13.13.2 57809 1.1.1.1 53 UDP DNS malware.bakewithdavid.com "asyncrat (malware)" (static)
```

The fields are separated by a space. One that contains a space is in quotes:

| Field | In the example | What it is |
| --- | --- | --- |
| time | `2026-08-07 09:14:22.117034` | local time of the sensor |
| sensor | `gw` | its name (`SENSOR_NAME`) |
| source, port | `10.13.13.2 57809` | who started it |
| destination, port | `1.1.1.1 53` | who was contacted |
| protocol | `UDP` | |
| type | `DNS` | what matched, see below |
| trail | `malware.bakewithdavid.com` | the indicator |
| info | `asyncrat (malware)` | what it is known for |
| reference | `(static)` | where the trail comes from. `(custom)` is yours, `(heuristic)` is behaviour, the rest are feeds |

The types:

| Type | What matched |
| --- | --- |
| `DNS` | a name somebody asked for |
| `IP`, `IPORT` | an address, or an address with its port |
| `URL`, `PATH` | a web address, or the part after the host |
| `HTTP`, `UA` | something else in a web request, or its User-Agent |
| `PORT` | many ports, as in a scan |
| `JA3`, `JA4` | the way a program starts TLS. It stays the same when malware moves to another server. Only for fingerprints in your own trails, the downloaded ones have none |
| `CERT` | the certificate of a server. It can be read only up to TLS 1.2 |

After the trail there can be what came of it, for example `evil.example (NXDOMAIN)` or `198.51.100.7 (connected)`. With
TLS it also has the name the client asked for: `198.51.100.7:443 (connected, asked for www.example.com)`. Many
equal events in a short time become one line that says how many there were.

`sudo maltrail set LOCAL_LOG_FORMAT json` writes one JSON object per line. The dashboard reads both.

## Sending events elsewhere

| Setting | What is sent |
| --- | --- |
| `SYSLOG_SERVER` | CEF over syslog (UDP). For [Wazuh](../integrations/wazuh/) there are ready rules |
| `LOGSTASH_SERVER` | JSON over UDP. For [Elasticsearch](../integrations/elastic/) there is a ready pipeline |
| `LOG_SERVER` | to another Maltrail server |

```bash
sudo maltrail set SYSLOG_SERVER 192.0.2.10:514
```

For messages to people see [Alerts](alerts.md).

## Is this name or address listed?

```bash
curl 'http://127.0.0.1:8338/check?q=www.sub.evil.example'
```

```json
{
  "query": "www.sub.evil.example",
  "found": true,
  "trail": "evil.example",
  "info": "asyncrat (malware)",
  "reference": "(static)",
  "confidence": 100
}
```

`q` is a domain, an address or a URL. A name below a listed one is found too, as here. This needs no login. Your own
trails are only told to those who may see them.

`confidence` goes from 0 to 100. One feed gives 40, each further feed that agrees adds 15, and Maltrail's own trails and
yours have 100. It is `null` when it is not known. Look twice at a 40 before you block it.

## Blocklists for a firewall

| Address | What it holds |
| --- | --- |
| `/fail2ban` | addresses that attacked you today, one per line |
| `/blacklist` | addresses of today's events that match your rules (`BLACKLIST`) |
| `/blacklist/ssh` | the same for a list of your own, here `BLACKLIST_SSH` |

They need no login, so a firewall can fetch them. Instead, only the addresses in `FAIL2BAN_ALLOWLIST` and
`BLACKLIST_ALLOWLIST` get an answer. All others get a 404. Set the rules under Settings, Integrations.

An address stays on the list until midnight. To take one off earlier, for example a computer you have cleaned, add it to
`cleared.txt` beside the logs. It comes back when it does something new:

```bash
echo 192.0.2.7 | sudo tee -a /var/log/maltrail/cleared.txt
```

Ready to use for [nftables, OPNsense, pfSense](../integrations/firewall/) and [fail2ban](../integrations/fail2ban/).

## All addresses

These answer the dashboard and scripts. Those marked with a login need the cookie of a session, unless everybody may
look without a login (`USE_LOGIN false`).

| Address | Login | What it answers |
| --- | --- | --- |
| `/ping` | no | `pong`, for a health check |
| `/check?q=` | no | is it listed, see above |
| `/trails` | no | all trails as CSV, for other sensors. Without a login your own are left out |
| `/fail2ban`, `/blacklist` | no | see above |
| `/events?date=2026-12-24` | yes | the events of a day, or of `2026-12-20_2026-12-24` |
| `/counts` | yes | the number of events for each day |
| `/hunt?q=` | yes | every day on which a name, address or network was seen, with examples |
| `/contacts?observable=` | yes | which devices contacted it, first and last time |
| `/geo?date=` | yes | events for each country |
| `/sensors` | yes | which sensors report, and how they are |

They exist for the dashboard, so apart from `/ping`, `/check`, `/trails`, `/fail2ban` and `/blacklist` they may change
with a new version. On the machine itself `sudo maltrail who NAME` is easier than `/contacts`.
