# Settings

Every setting there is. Change them in the dashboard or with `maltrail set NAME VALUE` (see [command line](command-line.md)).
In Docker, or wherever a setting should be fixed from outside, the environment variable `MALTRAIL_<NAME>` decides.

This page is written by `python3 core/options.py > docs/settings.md`, do not edit it.

## Server

| Setting | What it does | Default |
| --- | --- | --- |
| `HTTP_ADDRESS` | **Listen address.** Where the dashboard listens. 0.0.0.0 is every IPv4 address of this machine, 127.0.0.1 only the machine itself, :: is IPv6. | `0.0.0.0` |
| `HTTP_PORT` | **Port.** The dashboard's port. | `8338` |
| `USE_SSL` | **HTTPS.** Serve the dashboard over HTTPS. Needs a certificate. | `false` |
| `SSL_PEM` | **Certificate file.** A PEM file with the private key and the certificate. | none |
| `USE_LOGIN` | **Viewing needs a login.** Off means that everybody who can reach the dashboard sees it. Changing settings always needs an admin. | `true` |
| `SESSION_EXPIRATION_HOURS` | **Stay logged in.** How long a login lasts. Raise it at home, keep it short on a shared screen. | 24 hours |
| `ENABLE_MASK_CUSTOM` | **Hide own trail names from viewers.** Users who are not admins see '(custom)' without the name of the trail. | `true` |
| `IP_ALIASES` | **Names for addresses.** Shown next to an address in the dashboard. One per line, address:name. A range works too. | none |
| `HEADER_LOGO` | **Logo.** Text or HTML shown top left instead of the Maltrail logo. | the Maltrail logo |
| `HOME_LAT` | **Home latitude.** Where your network is, in degrees. The map then draws its lines from the sources to that point. | not shown |
| `HOME_LON` | **Home longitude.** See the latitude, both are needed. | not shown |
| `DISABLE_RIPE_LOOKUPS` | **No address lookups.** Do not ask RIPEstat for the country and network of an address. For a server that must not make outside requests. | false |
| `PROXY_ADDRESS` | **Proxy.** HTTP proxy for everything Maltrail downloads, e.g. http://192.168.5.101:8118. | none |
| `SHOW_DEBUG` | **Debug messages.** Print more detail to the console. | `false` |
| `DISABLE_CHECK_SUDO` | **Skip the privilege check.** Start without checking for the rights to capture, when they are given in a way the check cannot see. | false |

## Alerts

| Setting | What it does | Default |
| --- | --- | --- |
| `ALERT_CHANNELS` | **Channels.** Email, Slack, Teams, Telegram, Discord and webhooks. Set them up under Alerts, or with 'maltrail alert'. | none |
| `ALERT_THROTTLE` | **Repeat after.** How long the same threat stays quiet after an alert. 86400 is once a day, 0 sends every event. | `86400` seconds |
| `ALERT_MUTED` | **Never alert on.** One per line, source;trail, where * stands for anything. The dashboard still shows them. | nothing |
| `DASHBOARD_URL` | **Address for links.** How people reach this dashboard, e.g. https://maltrail.example.com. Alerts and invitations link to it. | made from the listen address |
| `ALERT_WEBHOOK_URL` | **Webhook address.** One webhook set by a single value, for a container's environment. A channel does the same and more. | off |
| `ALERT_SEVERITY` | **Webhook, from severity.** For ALERT_WEBHOOK_URL. 'high' is a host that contacted known malware. 'medium' adds exploit kits and C2 frameworks. 'low' adds scanners from outside, which never stop. One of: low, medium, high. | `high` |
| `ALERT_FORMAT` | **Webhook, message.** For ALERT_WEBHOOK_URL. The body that is sent, a Python format string. Fields: timestamp, sensor, severity, src_ip, src_port, dst_ip, dst_port, proto, type, trail, info, reference, threat and json, each written as %(name)s. | `maltrail get ALERT_FORMAT` |

## Trails

| Setting | What it does | Default |
| --- | --- | --- |
| `USE_FEED_UPDATES` | **Public feeds.** Add the public blocklists to the trails. | `true` |
| `DISABLED_FEEDS` | **Feeds turned off.** Names of feeds that are not used. | `turris, ciarmy, policeman, myip, alienvault` |
| `IP_MINIMUM_FEEDS` | **Feeds that must agree.** An address from the feeds is used when at least this many of them list it. Maltrail's own addresses are always used. | `3` feeds |
| `DISABLED_TRAILS_INFO_REGEX` | **Trails turned off.** Trails whose description matches this regular expression are not used, e.g. tor exit node. | none |
| `ABUSE_CH_AUTH_KEY` | **abuse.ch key.** Free key for the abuse.ch feeds (URLhaus), from https://auth.abuse.ch/. Without it those feeds are skipped. | none |
| `CUSTOM_TRAILS_DIR` | **Own trails, folder.** Folder with your own trails (*.txt). | none |
| `CUSTOM_TRAILS_URL` | **Own trails, address.** A list of your own trails to download with every update. | none |
| `USER_WHITELIST` | **Own whitelist, file.** File with addresses and domains that are never reported, one per line. | none |
| `UPDATE_PERIOD` | **Update every.** How often the trails are refreshed. | `86400` seconds |
| `USE_SERVER_UPDATE_TRAILS` | **Server updates the trails.** The server builds the trails itself, and sensors can take them from it. Not needed when a sensor runs on the same machine. | `false` |
| `UPDATE_SERVER` | **Take trails from a server.** Address of a Maltrail server that builds the trails, e.g. http://192.168.2.107:8338/trails. | none, build them here |
| `DISABLE_TRAIL_UPDATES` | **Never update the trails.** For machines where the trails file is delivered by something else. Nothing else will refresh it. | false |
| `STATIC_TRAILS_URL` | **Maltrail trails, address.** Where Maltrail's own trails are downloaded from. | `https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz` |
| `STATIC_TRAILS_PROVENANCE` | **Download the sources.** Show where a trail comes from. About 18 MB when the trails change. | true |
| `STATIC_TRAILS_DIR` | **Copy of the trails repository.** Only used to show where a trail comes from. | none |
| `TRAILS_FILE` | **Trails file.** Where the finished trails are kept. | trails.csv in the state folder |
| `TRAIL_RELOAD_MIN_RATIO` | **Smallest accepted update.** An update with fewer trails than this share of the current ones is refused, so half a download cannot replace a good set. 0 turns the check off. | 0.5 |
| `REPAIR_TRUNCATED_TRAILS` | **Repair cut patterns.** Use wildcard trails that arrived cut off instead of dropping them. | true |
| `TRAIL_STORE_CACHE` | **Keep a prepared copy.** Keeps the trails ready to load, so a start takes a fraction of the time. | true |
| `ALLOW_EMPTY_TRAILS` | **Run without trails.** Start even when there are no trails. Such a sensor detects almost nothing. | false |

## Detection

| Setting | What it does | Default |
| --- | --- | --- |
| `USE_HEURISTICS` | **Heuristics.** Report suspicious behaviour that is on no list: scans, tunnels, beaconing. | `true` |
| `DISABLED_HEURISTICS` | **Heuristics turned off.** Leave out the ones that are too noisy here. One of: port_scanning, udp_scanning, infection, web_scanning, dns_exhaustion, beaconing, dns_tunneling, icmp_tunneling, idn_homograph. | none |
| `SCAN_WINDOW` | **Scan memory.** How long probes from one source are counted together. Longer finds slower scans. | 30 seconds |
| `CHECK_HOST_DOMAINS` | **Check HTTP host names.** Compare the Host header of web requests with the trails. | `true` |
| `CHECK_TLS_SNI` | **Check TLS server names.** Compare the server name of TLS and QUIC connections with the trails. The only place a domain shows when DNS is encrypted. | true |
| `CHECK_TLS_FINGERPRINTS` | **Check TLS fingerprints.** Compare certificates and JA3/JA4 fingerprints with the trails. | true |
| `CHECK_MISSING_HOST` | **Requests without a host.** Report web requests that have no Host header. Can report harmless ones. | `false` |
| `USER_IGNORELIST` | **Ignore rules, file.** File with rules for events to leave out: src_ip;src_port;dst_ip;dst_port, one per line, * for any. | none |
| `IGNORE_EVENTS_REGEX` | **Ignore events matching.** Events whose log line matches this regular expression are left out. | none |

## Sensor

| Setting | What it does | Default |
| --- | --- | --- |
| `SENSOR_NAME` | **Sensor name.** Shown with every event. $HOSTNAME is the name of the machine. | `$HOSTNAME` |
| `MONITOR_INTERFACE` | **Network interface.** Where to listen, e.g. eth0. Several can be given with commas. 'any' is all of them, on Linux. | `any` |
| `LOG_SERVER` | **Send events to.** Address of the Maltrail server that collects the events, host:port. | kept on this machine |
| `LOG_SERVER_SECRET` | **Shared secret.** The same long random text on the server and every sensor. The server then refuses events that are not signed with it. | none, events are not signed |
| `LOG_SERVER_SKEW` | **Allowed clock difference.** Signed events with a time further off than this are refused. 0 accepts any time. | 900 seconds |
| `UDP_ADDRESS` | **Collect events on.** Address where this server receives events from other sensors, e.g. 0.0.0.0. | off |
| `UDP_PORT` | **Collect events on port.** The port for events from other sensors. Only used with an address to collect on. | 8337 |
| `HEARTBEAT_PERIOD` | **Sign of life every.** How often a sensor tells the server it is alive. 0 turns it off. | 300 seconds |
| `STATS_ADDRESS` | **Prometheus metrics.** Address for the sensor's metrics, e.g. 127.0.0.1:9114. | off |
| `METRICS_INTERVAL` | **Statistics line every.** How often the sensor prints how it is doing. | 3600 seconds |

## Packet capture

| Setting | What it does | Default |
| --- | --- | --- |
| `CAPTURE_FILTER` | **Capture filter.** What reaches the sensor, in tcpdump's language. The default passes what detections need and leaves bulk traffic out. | `maltrail get CAPTURE_FILTER` |
| `CAPTURE_WORKERS` | **Workers.** How many capture in parallel. One is enough for about 1.1 million packets per second, 'auto' is one per CPU core. | 1 |
| `CAPTURE_BUFFER_SIZE` | **Buffer per worker.** How much traffic can burst in before packets are lost, e.g. 128MB. | 10% of memory, 64MB to 256MB |
| `CAPTURE_SNAPLEN` | **Bytes per packet.** How much of each packet is read. | 2000 bytes |
| `CAPTURE_TIMEOUT` | **Batch wait.** How long packets are collected before they are handed over. | 100 ms |
| `CAPTURE_IMMEDIATE` | **No batches.** Hand over every packet at once. Faster to react, more CPU. | false |
| `CAPTURE_FANOUT_MODE` | **Split between workers.** How packets are divided when there is more than one worker. 'source' keeps a scanner on one worker. One of: source, hash, lb, cpu, rollover, random, qm. | source |
| `CAPTURE_FANOUT_DEFRAG` | **Join fragments.** The kernel puts fragmented packets together first. Without it such packets are not inspected. | true |
| `CAPTURE_FANOUT_GROUP` | **Fanout group.** A fixed number, for several sensors on one interface. | automatic |
| `OFFLINE_TIMESTAMPS` | **Time of replayed packets.** For recorded traffic: the time in the recording, or now. One of: pcap, wallclock. | pcap |

## Event log

| Setting | What it does | Default |
| --- | --- | --- |
| `LOG_DIR` | **Log folder.** Where events are written, one file per day. | `$SYSTEM_LOG_DIR/maltrail` |
| `LOCAL_LOG_FORMAT` | **Format.** 'json' suits a SIEM. The dashboard reads both, fail2ban and Wazuh expect text. One of: text, json. | text |
| `DISABLE_LOCAL_LOG_STORAGE` | **Keep nothing here.** Only for a sensor that sends its events to a server. | `false` |
| `USE_CONDENSED_STORAGE` | **Remember everything seen.** Keeps one line per domain and address ever seen. The novelty and retro-hunt views need it. | true |
| `EVENT_THROTTLE_MODE` | **Repeated events.** 'summarize' writes the first few and then one line with the count, 'off' writes every one. One of: summarize, legacy, off. | summarize |
| `EVENT_THROTTLE_WINDOW` | **Repeats counted for.** How long repeated events are counted together. | 60 seconds |
| `EVENT_THROTTLE_BURST` | **Repeats written in full.** How many are written before the counting starts. | 3 events |
| `EVENT_THROTTLE_MAX_KEYS` | **Repeats tracked at once.** How many different repeats are tracked. | 50000 |

## Forwarding

| Setting | What it does | Default |
| --- | --- | --- |
| `SYSLOG_SERVER` | **Syslog.** Send events and dashboard logins as CEF, host:port. Several can be given with commas. | off |
| `LOGSTASH_SERVER` | **JSON (Logstash).** Send events as JSON, host:port. Several can be given with commas. | off |
| `REMOTE_SEVERITY_REGEX` | **Severity rules.** Which events are high, medium and low in what is sent out, a regular expression with those three groups. | `maltrail get REMOTE_SEVERITY_REGEX` |

## Blocklists

| Setting | What it does | Default |
| --- | --- | --- |
| `FAIL2BAN_ALLOWLIST` | **Who may read /fail2ban.** Addresses and networks that may fetch the attackers' addresses. Empty means nobody. | `127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` |
| `FAIL2BAN_REGEX` | **What /fail2ban lists.** Sources of events matching this regular expression are listed. | `maltrail get FAIL2BAN_REGEX` |
| `BLACKLIST_ALLOWLIST` | **Who may read /blacklist.** Addresses and networks that may fetch the blocklists. | the same as /fail2ban |
| `BLACKLIST` | **What /blacklist lists.** One rule per line, e.g. src_ip !~ ^192\.168\. and dst_port ~ ^22$. More lists: BLACKLIST_NAME is served at /blacklist/name. | nothing |

## Limits

| Setting | What it does | Default |
| --- | --- | --- |
| `MAX_REQUEST_THREADS` | **Requests at once.** More than this get a 'busy' answer. Each takes about 1 MB of memory. | 100 |
| `MAX_LIVE_STREAMS` | **Live views at once.** How many dashboards can have Live turned on. | 30 |
| `MAX_CONNECTIONS_PER_IP` | **Requests per address.** How many one address may have open. An open dashboard takes about eight. | 32 |
| `HUNT_TIME_BUDGET` | **Retro-hunt time.** How long one search may take. Raise it when the logs are on a slow disk. | 10 seconds |
| `DOMAIN_CACHE_ENTRIES` | **Domains cached.** Per worker. Changes the speed, never a verdict. | 1000 |
| `PROCESS_COUNT` | **Old throttle size.** Only used by the 'legacy' way of handling repeated events. | the number of CPU cores |
