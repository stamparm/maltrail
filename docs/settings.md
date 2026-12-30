# Settings

Every setting there is. Change them in the dashboard or with `maltrail set NAME VALUE` (see [command line](command-line.md)).
In Docker, or wherever a setting should be fixed from outside, the environment variable `MALTRAIL_<NAME>` decides.

This page is written by `python3 core/options.py > docs/settings.md`, do not edit it.

## Dashboard

| Setting | What it does | Default |
| --- | --- | --- |
| `HTTP_ADDRESS` | **Listen address.** The IP address the dashboard answers on. 0.0.0.0 means every network interface, 127.0.0.1 means only this computer, :: means IPv6. Example: `192.168.1.10` | `0.0.0.0` |
| `HTTP_PORT` | **Port.** The TCP port of the dashboard. | `8338` |
| `USE_SSL` | **Use HTTPS.** Encrypts the connection to the dashboard with TLS. Needs a certificate. | `false` |
| `SSL_PEM` | **Certificate file.** A PEM file with the TLS certificate and its private key. Example: `/etc/ssl/private/maltrail.pem` | none |
| `USE_LOGIN` | **Require a login to view the dashboard.** When this is off, anyone who can open the dashboard sees all events. Changing settings always needs an admin login. | `true` |
| `SESSION_EXPIRATION_HOURS` | **Session timeout.** Users have to log in again after this time. | 24 hours |
| `TRUSTED_PROXIES` | **Reverse proxies.** Fill this in when the dashboard is behind a reverse proxy such as nginx, Caddy or Traefik. From these addresses Maltrail believes the X-Forwarded-For header, so that a visitor's own address counts for logins and for the lists of allowed addresses. The proxy has to set that header. Example: `127.0.0.1` | none |
| `ENABLE_MASK_CUSTOM` | **Hide custom trail names from viewers.** When one of your own trails matches, viewers see '(custom)' instead of its name. Admins always see the name. If no login is required, everyone sees it. | `true` |
| `IP_ALIASES` | **Device names.** Give IP addresses a name you recognize. The dashboard then shows the name next to the address. A range such as 192.168.1.0/28 or 192.168.1.10-192.168.1.20 gives every address in it the same name. Example: `192.168.1.20:Office printer` | none |
| `HEADER_LOGO` | **Your name and logo.** Shown in the top left corner of the dashboard instead of the Maltrail logo. On the command line: a name, the web address of an image, or both with a space between them. Example: `Example Corp` | the Maltrail logo |
| `HOME_LAT` | **Location, latitude.** Marks your network on the attack map and draws a line to it from each attacker. In decimal degrees, HOME_LON is needed too. Example: `51.5074` | not set |
| `HOME_LON` | **Location, longitude.** In decimal degrees, HOME_LAT is needed too. East is positive, west is negative. Example: `-0.1278` | not set |
| `DISABLE_RIPE_LOOKUPS` | **Do not look up IP addresses online.** Normally the dashboard asks the public service RIPEstat for the country and owner of an IP address. Turn this on if the server must not contact outside services. | false |
| `ENABLE_COMMUNITY` | **Take part in the Maltrail community.** Once a day, tells the community server which of Maltrail's public trails were hit on the day before, how often, on how many devices, and whether somebody marked it as a false positive. Also what is not on a list yet but looks bad: whole names like example.cc for the trail .cc, attackers and the servers of their malware. Also what Maltrail runs on: system, hardware, number of sensors, how many devices each of them sees, traffic and lost packets. In return the dashboard shows how many other networks saw the same, and you get no alerts about what turned out to be a false alarm. Your own trails, local addresses, names of devices or sensors and other traffic are never sent. 'maltrail community' prints exactly what is. | false |
| `ENABLE_COMMUNITY_FINDS` | **Send what is not on a list yet.** New malware is found when many networks see the same: whole names like example.cc for the trail .cc, servers that attackers fetch malware from, who attacks, and suspicious traffic to the outside. Turn this off for more anonymity: then only trails of the public lists are sent. | true |
| `ENABLE_REPORTS` | **Allow reports by hand.** Whoever sees a threat in the dashboard can tell the people behind Maltrail that it is a false alarm, or ask them to have a look. Nothing leaves before somebody presses the button, and it shows first what is sent: the trail, what Maltrail says about it, how often it was seen and a note. This works without taking part in the community. | true |
| `COMMUNITY_URL` | **Community server.** Where the daily report and the reports by hand go. Change it only if you run a community server of your own. | https://community.sekuripy.hr/maltrail |
| `CHECK_NEW_VERSION` | **Tell me about new versions.** Looks once a day whether there is a newer release of Maltrail, and says so in the dashboard to admins. It only asks GitHub which release is the newest and sends nothing about this server. | true |
| `PROXY_ADDRESS` | **HTTP proxy.** Used to download trails and send alerts when this server has no direct internet access. Email alerts do not use it. Example: `http://proxy.example.com:3128` | none |
| `SHOW_DEBUG` | **Debug messages.** Prints more detail to the console. Useful when you report a problem. | `false` |
| `DISABLE_CHECK_SUDO` | **Skip the permission check at startup.** Starts even if Maltrail cannot confirm that it may capture traffic. Use it when permission is given in a way the check does not recognize. | false |

## Alerts

| Setting | What it does | Default |
| --- | --- | --- |
| `ALERT_CHANNELS` | **Alert channels.** Where alerts are sent: email, Slack, Teams, Telegram, Discord or a webhook. Add them on the Alerts page or with 'maltrail alert'. | none |
| `ALERT_THROTTLE` | **Repeat the same alert after.** How long to wait before alerting again about the same threat. 0 sends an alert for every event. | `86400` seconds |
| `ALERT_MUTED` | **Muted alerts.** You get no alerts about these. The dashboard still shows them. Use * for any device or any trail. Example: `192.168.1.20;example.com` | none |
| `DASHBOARD_URL` | **Dashboard URL.** The address people type to open this dashboard. Links in alerts and invitations start with it. Example: `https://maltrail.example.com` | derived from the listen address |
| `ALERT_WEBHOOK_URL` | **Quick webhook: URL.** One webhook that can be set with a single environment variable, for containers. In other cases add a webhook on the Alerts page. Example: `https://example.com/hook` | not set |
| `ALERT_SEVERITY` | **Quick webhook: lowest severity.** Only for ALERT_WEBHOOK_URL. High means that a device contacted known malware. Medium adds exploit kits and command servers. Low adds scanners from the internet, which means many messages. Values: `low` (Low and higher), `medium` (Medium and higher), `high` (High only). | `high` |
| `ALERT_FORMAT` | **Quick webhook: message body.** Only for ALERT_WEBHOOK_URL. A Python format string. Available fields: timestamp, sensor, severity, src_ip, src_port, dst_ip, dst_port, proto, type, trail, info, reference, threat and json, each written as %(name)s. | `maltrail get ALERT_FORMAT` |

## Trails

| Setting | What it does | Default |
| --- | --- | --- |
| `USE_FEED_UPDATES` | **Use public threat feeds.** Adds the public blocklists to Maltrail's own trails. | `true` |
| `DISABLED_FEEDS` | **Disabled feeds.** Names of the public feeds that are not used. | `turris, ciarmy, policeman, myip` |
| `IP_MINIMUM_FEEDS` | **Feeds that must list an IP address.** An IP address from the public feeds is used only if at least this many of them list it. A higher number means fewer false alarms. Maltrail's own trails are always used. | `3` feeds |
| `DISABLED_TRAILS_INFO_REGEX` | **Skip trails by description.** Trails whose description matches this regular expression are not used. Example: `tor exit node\|crawler` | none |
| `ABUSE_CH_AUTH_KEY` | **abuse.ch Auth-Key.** Needed for the abuse.ch feeds, such as URLhaus. The key is free: https://auth.abuse.ch/. | none |
| `CUSTOM_TRAILS_DIR` | **Custom trails folder.** A folder with your own trails in *.txt files. Example: `/etc/maltrail/trails` | none |
| `CUSTOM_TRAILS_URL` | **Custom trails URL.** A list with your own trails that is downloaded at every update. Example: `https://example.com/trails.txt` | none |
| `USER_WHITELIST` | **Whitelist file.** A text file with IP addresses and domains that are never reported, one per line. Example: `/etc/maltrail/whitelist.txt` | none |
| `UPDATE_PERIOD` | **Update trails every.** How often new trails are downloaded. | `43200` seconds |
| `USE_SERVER_UPDATE_TRAILS` | **Provide trails to other sensors.** The server downloads the trails itself, so that sensors on other computers can get them from here. Not needed when a sensor runs on this computer. | `false` |
| `UPDATE_SERVER` | **Get trails from another Maltrail server.** The trails URL of that server. Leave it empty to download the trails directly. Example: `http://192.168.1.10:8338/trails` | not set |
| `DISABLE_TRAIL_UPDATES` | **Turn off trail updates.** The sensor never downloads trails. Use this only if something else delivers the trails file, for example a server on the same machine with USE_SERVER_UPDATE_TRAILS. | false |
| `STATIC_TRAILS_URL` | **Download address of Maltrail's trails.** Change it only if you host your own copy. | `https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz` |
| `STATIC_TRAILS_PROVENANCE` | **Show where trails come from.** Downloads the sources of Maltrail's trails, about 18 MB whenever they change. | true |
| `STATIC_TRAILS_DIR` | **Local copy of the trails repository.** A folder with a clone of the Maltrail trails repository. Used only to show where a trail comes from. Example: `/opt/trails` | none |
| `TRAILS_FILE` | **Trails file.** Where the finished list of trails is stored. Example: `/var/lib/maltrail/trails.csv` | trails.csv in the state folder |
| `TRAIL_RELOAD_MIN_RATIO` | **Smallest accepted update.** Protects against broken downloads. With 0.5, an update that has less than half as many trails as now is rejected. 0 turns this off. | 0.5 |
| `REPAIR_TRUNCATED_TRAILS` | **Repair incomplete wildcard trails.** Uses wildcard trails that arrived cut off instead of skipping them. | true |
| `TRAIL_STORE_CACHE` | **Cache trails for a faster start.** Keeps a prepared copy of the trails on disk. | true |
| `ALLOW_EMPTY_TRAILS` | **Start without trails.** Starts the sensor even if there are no trails yet. It detects almost nothing until there are. | false |

## Detection

| Setting | What it does | Default |
| --- | --- | --- |
| `USE_HEURISTICS` | **Detect suspicious behaviour.** Also reports activity that is on no list, such as port scans, tunnels and regular contact with an unknown server. | `true` |
| `DISABLED_HEURISTICS` | **Disabled behaviour checks.** Turn off the checks that cause too many false alarms in your network. Values: `port_scanning` (Port scans), `udp_scanning` (UDP scans), `infection` (Infected devices that scan others), `web_scanning` (Web scans), `dns_exhaustion` (DNS floods), `beaconing`, `dns_tunneling` (DNS tunnels), `icmp_tunneling` (ICMP tunnels), `idn_homograph` (Lookalike domains), `random_domains`, `infected_device` (Devices that look infected). | none |
| `SCAN_WINDOW` | **Time window for scan detection.** Connection attempts from one source are counted together during this time. A longer window finds slower scans. | 30 seconds |
| `CHECK_HOST_DOMAINS` | **Check domains in web requests.** Compares the Host header of unencrypted HTTP requests with the trails. | `true` |
| `CHECK_TLS_SNI` | **Check domains in encrypted connections.** Compares the server name in TLS and QUIC connections with the trails. When DNS is encrypted, this is the only place where a domain is visible. Connections with Encrypted Client Hello hide it here too. | true |
| `CHECK_TLS_FINGERPRINTS` | **Check TLS certificates and fingerprints.** Compares certificates with those of known malware, and JA3/JA4 with the fingerprints in your own trails. The trails that Maltrail downloads have no JA3/JA4. | true |
| `CHECK_MISSING_HOST` | **Report web requests without a Host header.** Some malware sends such requests, but so do some harmless programs. | `false` |
| `USER_IGNORELIST` | **Ignore rules file.** A text file with traffic that is not reported, one rule per line: source IP;source port;destination IP;destination port. Use * for any. Example: `/etc/maltrail/ignore.txt` | none |
| `IGNORE_EVENTS_REGEX` | **Ignore events by pattern.** Events whose log line matches this regular expression are not reported. Example: `long domain\|10\.0\.0\.5` | none |

## Sensor

| Setting | What it does | Default |
| --- | --- | --- |
| `SENSOR_NAME` | **Sensor name.** Shown with every event, so that you can tell sensors apart. $HOSTNAME stands for the name of the computer. Example: `office-sensor` | `$HOSTNAME` |
| `MONITOR_INTERFACE` | **Network interface.** The interface whose traffic is monitored. Separate several with commas. On Linux, 'any' means all of them. Example: `eth0` | `any` |
| `LOG_SERVER` | **Send events to another Maltrail server.** The address and port of that server. Leave it empty if this computer is the server. Example: `192.168.1.10:8337` | not set |
| `LOG_SERVER_SECRET` | **Shared secret.** Enter the same long random text on the server and on every sensor. The server then rejects events that are not signed with it. | not set |
| `LOG_SERVER_SKEW` | **Allowed clock difference.** Signed events are rejected if the clocks of the sensor and the server differ by more than this. 0 accepts any difference. | 900 seconds |
| `UDP_ADDRESS` | **Receive events from other sensors.** The IP address this server receives events on. Enter 0.0.0.0 to accept them on every network interface. Leave it empty if there are no other sensors. Example: `0.0.0.0` | not set |
| `UDP_PORT` | **Port for events from other sensors.** The UDP port. Used only if this server receives events from other sensors. | 8337 |
| `HEARTBEAT_PERIOD` | **Report sensor status every.** How often a sensor tells the server that it is running. 0 turns this off. | 300 seconds |
| `STATS_ADDRESS` | **Prometheus metrics.** The address and port where Prometheus can read the sensor's metrics. Leave it empty to turn them off. Example: `127.0.0.1:9114` | not set |
| `METRICS_INTERVAL` | **Print statistics every.** How often the sensor prints a line about its performance. 0 turns this off. | 3600 seconds |

## Packet capture

| Setting | What it does | Default |
| --- | --- | --- |
| `CAPTURE_FILTER` | **Capture filter.** Which packets are inspected, in tcpdump (BPF) syntax. The default keeps everything that detection needs and skips bulk traffic. | `maltrail get CAPTURE_FILTER` |
| `CAPTURE_WORKERS` | **Capture threads.** One is enough for most networks. Add more when the sensor reports dropped packets. Enter 'auto' for one per CPU core. Example: `auto` | 1 |
| `CAPTURE_BUFFER_SIZE` | **Capture buffer.** Memory per thread for short peaks in traffic. Raise it if the sensor reports dropped packets. Example: `128MB` | 10% of memory, 64MB to 256MB |
| `CAPTURE_SNAPLEN` | **Captured bytes per packet.** How much of each packet is read. | 2000 bytes |
| `CAPTURE_TIMEOUT` | **Capture delay.** How long packets are collected before they are processed together. | 100 ms |
| `CAPTURE_IMMEDIATE` | **Process packets without delay.** Reacts faster, but uses more CPU. | false |
| `CAPTURE_FANOUT_MODE` | **Divide traffic between threads by.** Used with more than one capture thread. By source address is best for detecting scans. Values: `source` (Source address (recommended)), `hash` (Connection), `lb` (Taking turns), `cpu` (CPU core), `rollover` (Filling one, then the next), `random` (Chance), `qm` (Network card queue). | source |
| `CAPTURE_FANOUT_DEFRAG` | **Reassemble fragmented packets.** Fragmented packets are not inspected when this is off. | true |
| `CAPTURE_FANOUT_GROUP` | **Fanout group number.** Set it only if several sensors monitor the same interface. | automatic |
| `OFFLINE_TIMESTAMPS` | **Time of events from a recording.** Which time events get when the sensor reads a pcap file. Values: `pcap` (Time in the recording), `wallclock` (Current time). | pcap |

## Event log

| Setting | What it does | Default |
| --- | --- | --- |
| `LOG_DIR` | **Log folder.** Where events are stored, one file per day. $SYSTEM_LOG_DIR stands for /var/log. Example: `/var/log/maltrail` | `$SYSTEM_LOG_DIR/maltrail` |
| `LOCAL_LOG_FORMAT` | **Log format.** The dashboard reads both. Choose text for fail2ban and Wazuh, or JSON for other log tools. Values: `text`, `json`. | text |
| `DISABLE_LOCAL_LOG_STORAGE` | **Do not store events on this computer.** Use it only on a sensor that sends its events to another Maltrail server. | `false` |
| `USE_CONDENSED_STORAGE` | **Remember every domain and address seen.** Needed to mark threats as novel and to search the past with retro-hunt. | true |
| `EVENT_THROTTLE_MODE` | **Repeated events.** Summarizing writes the first few events in full and then one line with the number of repeats. Values: `summarize` (Summarize (recommended)), `legacy`, `off` (Write every event). | summarize |
| `EVENT_THROTTLE_WINDOW` | **Summarize repeats within.** Repeated events during this time are written as one line. | 60 seconds |
| `EVENT_THROTTLE_BURST` | **Events written before summarizing.** How many repeated events are written in full first. | 3 events |
| `EVENT_THROTTLE_MAX_KEYS` | **Repeats tracked at the same time.** How many different events the sensor watches for repeats. More needs more memory. | 50000 |

## Log forwarding

| Setting | What it does | Default |
| --- | --- | --- |
| `SYSLOG_SERVER` | **Syslog server.** Sends every event and dashboard login in CEF format over UDP. Separate several servers with commas. Example: `siem.example.com:514` | not set |
| `LOGSTASH_SERVER` | **Logstash server.** Sends every event as JSON over UDP. Separate several servers with commas. Example: `logstash.example.com:5000` | not set |
| `REMOTE_SEVERITY_REGEX` | **Severity rules.** A regular expression with the groups 'high', 'medium' and 'low' that decides the severity of an event. | `maltrail get REMOTE_SEVERITY_REGEX` |

## Firewall blocklists

| Setting | What it does | Default |
| --- | --- | --- |
| `FAIL2BAN_ALLOWLIST` | **Who can read /fail2ban.** IP addresses and networks that can download this list. If it is empty, nobody can. Example: `127.0.0.1, 192.168.0.0/16` | `127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` |
| `FAIL2BAN_REGEX` | **Which events fill /fail2ban.** The source addresses of events that match this regular expression are on the list. | `maltrail get FAIL2BAN_REGEX` |
| `BLACKLIST_ALLOWLIST` | **Who can read /blacklist.** IP addresses and networks that can download these lists. Leave it empty to use the same as for /fail2ban. Example: `127.0.0.1, 192.168.0.0/16` | same as /fail2ban |
| `BLACKLIST` | **Which events fill /blacklist.** The source addresses of matching events are on the list. One rule per line, as FIELD ~ REGEX or FIELD !~ REGEX, joined with 'and'. The fields are src_ip, src_port, dst_ip, dst_port, protocol, type, trail and filter. More lists can be added under Integrations, or as BLACKLIST_NAME, which is served at /blacklist/name. Example: `src_ip !~ ^192\.168\. and dst_port ~ ^22$` | not set |

## Limits

| Setting | What it does | Default |
| --- | --- | --- |
| `MAX_REQUEST_THREADS` | **Requests handled at the same time.** Further requests are told that the server is busy. Each request needs about 1 MB of memory. | 100 |
| `MAX_LIVE_STREAMS` | **Dashboards in Live mode.** How many dashboards can update live at the same time. | 30 |
| `MAX_CONNECTIONS_PER_IP` | **Connections per IP address.** How many connections one IP address can have open. A dashboard needs about eight. | 32 |
| `HUNT_TIME_BUDGET` | **Retro-hunt time limit.** How long one search can take. Raise it if the logs are on a slow disk. | 10 seconds |
| `DOMAIN_CACHE_ENTRIES` | **Cached domains per thread.** Affects only the speed, not what is detected. | 1000 |
| `PROCESS_COUNT` | **Legacy throttle size.** Used only when repeated events are handled in the legacy way. | the number of CPU cores |
