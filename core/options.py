#!/usr/bin/env python3
# coding: utf-8
"""
Every setting Maltrail has, described once: the settings page, the command line, the documentation, the
checks before a save and the sensor's defaults all come from this table.

A value is kept as the text one would type (see core/store.py), so `default` is text too:
    default   what applies when nobody set the option. None = the option is simply absent
    unset     what that absence means, in words
    sensor    the sensor reads it (it restarts itself when such a value changes)
    live      the server takes it over as it runs, anything else restarts it

Stdlib only and import-free of the rest of core/, so that `maltrail` can repair an installation whose
settings no longer load.
"""

import hashlib
import os
import re

GROUPS = (
    ("server", "Server"),
    ("alerts", "Alerts"),
    ("trails", "Trails"),
    ("detection", "Detection"),
    ("sensor", "Sensor"),
    ("capture", "Packet capture"),
    ("events", "Event log"),
    ("forwarding", "Forwarding"),
    ("blocking", "Blocklists"),
    ("limits", "Limits"),
)

BOOL_PREFIXES = ("USE_", "SET_", "CHECK_", "ENABLE_", "SHOW_", "DISABLE_")

# Old names: still honoured when an imported configuration has them, offered to nobody.
DEPRECATED = {
    "CAPTURE_BUFFER": "CAPTURE_BUFFER_SIZE",
    "CAPTURE_FANOUT": "CAPTURE_WORKERS",
    "CHECK_TLS_CERTIFICATES": "CHECK_TLS_FINGERPRINTS",
    "DISABLE_CPU_AFFINITY": None,
    "USE_CAPTURE_AFFINITY": None,
    "USE_MULTIPROCESSING": "PROCESS_COUNT",
}

# Kept in the same file, shown nowhere. LISTS_REVISION changes when the own whitelist or ignore rules
# were edited, so that whoever read those files at its start reads them again.
INTERNAL = ("LISTS_REVISION",)

HEURISTICS = ("port_scanning", "udp_scanning", "infection", "web_scanning", "dns_exhaustion", "beaconing", "dns_tunneling", "icmp_tunneling", "idn_homograph")


class Option(object):
    def __init__(self, name, group, kind, label, help, default=None, unset="", low=None, high=None, choices=(), unit="", secret=False, sensor=False, live=False, advanced=False):
        self.name, self.group, self.kind, self.label, self.help = name, group, kind, label, help
        self.default, self.unset, self.low, self.high, self.choices = default, unset, low, high, choices
        self.unit, self.secret, self.sensor, self.live, self.advanced = unit, secret, sensor, live, advanced


_ = Option
OPTIONS = (
    _("HTTP_ADDRESS", "server", "address", "Listen address",
      "Where the dashboard listens. 0.0.0.0 is every IPv4 address of this machine, 127.0.0.1 only the machine itself, :: is IPv6.",
      default="0.0.0.0"),
    _("HTTP_PORT", "server", "int", "Port",
      "The dashboard's port.",
      default="8338", low=1, high=65535),
    _("USE_SSL", "server", "bool", "HTTPS",
      "Serve the dashboard over HTTPS. Needs a certificate.",
      default="false"),
    _("SSL_PEM", "server", "file", "Certificate file",
      "A PEM file with the private key and the certificate.",
      unset="none"),
    _("USE_LOGIN", "server", "bool", "Viewing needs a login",
      "Off means that everybody who can reach the dashboard sees it. Changing settings always needs an admin.",
      default="true", live=True),
    _("SESSION_EXPIRATION_HOURS", "server", "float", "Stay logged in",
      "How long a login lasts. Raise it at home, keep it short on a shared screen.",
      unset="24", low=0.001, unit="hours", live=True),
    _("ENABLE_MASK_CUSTOM", "server", "bool", "Hide own trail names from viewers",
      "Users who are not admins see '(custom)' without the name of the trail.",
      default="true", live=True),
    _("IP_ALIASES", "server", "lines", "Names for addresses",
      "Shown next to an address in the dashboard. One per line, address:name. A range works too.",
      unset="none", live=True),
    _("HEADER_LOGO", "server", "text", "Logo",
      "Text or HTML shown top left instead of the Maltrail logo.",
      unset="the Maltrail logo", live=True),
    _("HOME_LAT", "server", "float", "Home latitude",
      "Where your network is, in degrees. The map then draws its lines from the sources to that point.",
      unset="not shown", low=-90, high=90, live=True),
    _("HOME_LON", "server", "float", "Home longitude",
      "See the latitude, both are needed.",
      unset="not shown", low=-180, high=180, live=True),
    _("DISABLE_RIPE_LOOKUPS", "server", "bool", "No address lookups",
      "Do not ask RIPEstat for the country and network of an address. For a server that must not make outside requests.",
      unset="false", live=True),
    _("PROXY_ADDRESS", "server", "url", "Proxy",
      "HTTP proxy for everything Maltrail downloads, e.g. http://192.168.5.101:8118.",
      unset="none"),
    _("SHOW_DEBUG", "server", "bool", "Debug messages",
      "Print more detail to the console.",
      default="false", sensor=True, advanced=True),
    _("DISABLE_CHECK_SUDO", "server", "bool", "Skip the privilege check",
      "Start without checking for the rights to capture, when they are given in a way the check cannot see.",
      unset="false", sensor=True, advanced=True),
    _("ALERT_CHANNELS", "alerts", "lines", "Channels",
      "Email, Slack, Teams, Telegram, Discord and webhooks. Set them up under Alerts, or with 'maltrail alert'.",
      unset="none", secret=True, live=True),
    _("ALERT_THROTTLE", "alerts", "int", "Repeat after",
      "How long the same threat stays quiet after an alert. 86400 is once a day, 0 sends every event.",
      default="86400", low=0, unit="seconds", live=True),
    _("ALERT_MUTED", "alerts", "lines", "Never alert on",
      "One per line, source;trail, where * stands for anything. The dashboard still shows them.",
      unset="nothing", live=True),
    _("DASHBOARD_URL", "alerts", "url", "Address for links",
      "How people reach this dashboard, e.g. https://maltrail.example.com. Alerts and invitations link to it.",
      unset="made from the listen address", live=True),
    _("ALERT_WEBHOOK_URL", "alerts", "url", "Webhook address",
      "One webhook set by a single value, for a container's environment. A channel does the same and more.",
      unset="off", secret=True, live=True, advanced=True),
    _("ALERT_SEVERITY", "alerts", "choice", "Webhook, from severity",
      "For ALERT_WEBHOOK_URL. 'high' is a host that contacted known malware. 'medium' adds exploit kits and C2 frameworks. 'low' adds scanners from outside, which never stop.",
      default="high", choices=("low", "medium", "high"), live=True, advanced=True),
    _("ALERT_FORMAT", "alerts", "text", "Webhook, message",
      "For ALERT_WEBHOOK_URL. The body that is sent, a Python format string. Fields: timestamp, sensor, severity, src_ip, src_port, dst_ip, dst_port, proto, type, trail, info, reference, threat and json, each written as %(name)s.",
      default="{\"text\": \"%(severity)s: %(src_ip)s -> %(trail)s (%(info)s) [%(type)s] threat %(threat)s\"}", live=True, advanced=True),
    _("USE_FEED_UPDATES", "trails", "bool", "Public feeds",
      "Add the public blocklists to the trails.",
      default="true"),
    _("DISABLED_FEEDS", "trails", "list", "Feeds turned off",
      "Names of feeds that are not used.",
      default="turris, ciarmy, policeman, myip, alienvault"),
    _("IP_MINIMUM_FEEDS", "trails", "int", "Feeds that must agree",
      "An address from the feeds is used when at least this many of them list it. Maltrail's own addresses are always used.",
      default="3", low=1, unit="feeds"),
    _("DISABLED_TRAILS_INFO_REGEX", "trails", "regex", "Trails turned off",
      "Trails whose description matches this regular expression are not used, e.g. tor exit node.",
      unset="none"),
    _("ABUSE_CH_AUTH_KEY", "trails", "text", "abuse.ch key",
      "Free key for the abuse.ch feeds (URLhaus), from https://auth.abuse.ch/. Without it those feeds are skipped.",
      unset="none", secret=True),
    _("CUSTOM_TRAILS_DIR", "trails", "dir", "Own trails, folder",
      "Folder with your own trails (*.txt).",
      unset="none"),
    _("CUSTOM_TRAILS_URL", "trails", "url", "Own trails, address",
      "A list of your own trails to download with every update.",
      unset="none"),
    _("USER_WHITELIST", "trails", "file", "Own whitelist, file",
      "File with addresses and domains that are never reported, one per line.",
      unset="none", sensor=True),
    _("UPDATE_PERIOD", "trails", "int", "Update every",
      "How often the trails are refreshed.",
      default="86400", low=1, unit="seconds", sensor=True),
    _("USE_SERVER_UPDATE_TRAILS", "trails", "bool", "Server updates the trails",
      "The server builds the trails itself, and sensors can take them from it. Not needed when a sensor runs on the same machine.",
      default="false"),
    _("UPDATE_SERVER", "trails", "url", "Take trails from a server",
      "Address of a Maltrail server that builds the trails, e.g. http://192.168.2.107:8338/trails.",
      unset="none, build them here", sensor=True),
    _("DISABLE_TRAIL_UPDATES", "trails", "bool", "Never update the trails",
      "For machines where the trails file is delivered by something else. Nothing else will refresh it.",
      unset="false", sensor=True),
    _("STATIC_TRAILS_URL", "trails", "url", "Maltrail trails, address",
      "Where Maltrail's own trails are downloaded from.",
      default="https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz", advanced=True),
    _("STATIC_TRAILS_PROVENANCE", "trails", "bool", "Download the sources",
      "Show where a trail comes from. About 18 MB when the trails change.",
      unset="true", advanced=True),
    _("STATIC_TRAILS_DIR", "trails", "dir", "Copy of the trails repository",
      "Only used to show where a trail comes from.",
      unset="none", advanced=True),
    _("TRAILS_FILE", "trails", "path", "Trails file",
      "Where the finished trails are kept.",
      unset="trails.csv in the state folder", sensor=True, advanced=True),
    _("TRAIL_RELOAD_MIN_RATIO", "trails", "float", "Smallest accepted update",
      "An update with fewer trails than this share of the current ones is refused, so half a download cannot replace a good set. 0 turns the check off.",
      unset="0.5", low=0, high=1, sensor=True, advanced=True),
    _("REPAIR_TRUNCATED_TRAILS", "trails", "bool", "Repair cut patterns",
      "Use wildcard trails that arrived cut off instead of dropping them.",
      unset="true", sensor=True, advanced=True),
    _("TRAIL_STORE_CACHE", "trails", "bool", "Keep a prepared copy",
      "Keeps the trails ready to load, so a start takes a fraction of the time.",
      unset="true", sensor=True, advanced=True),
    _("ALLOW_EMPTY_TRAILS", "trails", "bool", "Run without trails",
      "Start even when there are no trails. Such a sensor detects almost nothing.",
      unset="false", sensor=True, advanced=True),
    _("USE_HEURISTICS", "detection", "bool", "Heuristics",
      "Report suspicious behaviour that is on no list: scans, tunnels, beaconing.",
      default="true", sensor=True),
    _("DISABLED_HEURISTICS", "detection", "list", "Heuristics turned off",
      "Leave out the ones that are too noisy here.",
      unset="none", choices=HEURISTICS, sensor=True),
    _("SCAN_WINDOW", "detection", "int", "Scan memory",
      "How long probes from one source are counted together. Longer finds slower scans.",
      unset="30", low=1, high=3600, unit="seconds", sensor=True),
    _("CHECK_HOST_DOMAINS", "detection", "bool", "Check HTTP host names",
      "Compare the Host header of web requests with the trails.",
      default="true", sensor=True),
    _("CHECK_TLS_SNI", "detection", "bool", "Check TLS server names",
      "Compare the server name of TLS and QUIC connections with the trails. The only place a domain shows when DNS is encrypted.",
      unset="true", sensor=True),
    _("CHECK_TLS_FINGERPRINTS", "detection", "bool", "Check TLS fingerprints",
      "Compare certificates and JA3/JA4 fingerprints with the trails.",
      unset="true", sensor=True),
    _("CHECK_MISSING_HOST", "detection", "bool", "Requests without a host",
      "Report web requests that have no Host header. Can report harmless ones.",
      default="false", sensor=True),
    _("USER_IGNORELIST", "detection", "file", "Ignore rules, file",
      "File with rules for events to leave out: src_ip;src_port;dst_ip;dst_port, one per line, * for any.",
      unset="none", sensor=True),
    _("IGNORE_EVENTS_REGEX", "detection", "regex", "Ignore events matching",
      "Events whose log line matches this regular expression are left out.",
      unset="none", sensor=True),
    _("SENSOR_NAME", "sensor", "text", "Sensor name",
      "Shown with every event. $HOSTNAME is the name of the machine.",
      default="$HOSTNAME", sensor=True),
    _("MONITOR_INTERFACE", "sensor", "text", "Network interface",
      "Where to listen, e.g. eth0. Several can be given with commas. 'any' is all of them, on Linux.",
      default="any", sensor=True),
    _("LOG_SERVER", "sensor", "hostport", "Send events to",
      "Address of the Maltrail server that collects the events, host:port.",
      unset="kept on this machine", sensor=True),
    _("LOG_SERVER_SECRET", "sensor", "text", "Shared secret",
      "The same long random text on the server and every sensor. The server then refuses events that are not signed with it.",
      unset="none, events are not signed", secret=True, sensor=True),
    _("LOG_SERVER_SKEW", "sensor", "int", "Allowed clock difference",
      "Signed events with a time further off than this are refused. 0 accepts any time.",
      unset="900", low=0, unit="seconds", advanced=True),
    _("UDP_ADDRESS", "sensor", "address", "Collect events on",
      "Address where this server receives events from other sensors, e.g. 0.0.0.0.",
      unset="off"),
    _("UDP_PORT", "sensor", "int", "Collect events on port",
      "The port for events from other sensors. Only used with an address to collect on.",
      unset="8337", low=1, high=65535),
    _("HEARTBEAT_PERIOD", "sensor", "int", "Sign of life every",
      "How often a sensor tells the server it is alive. 0 turns it off.",
      unset="300", low=0, unit="seconds", sensor=True),
    _("STATS_ADDRESS", "sensor", "hostport", "Prometheus metrics",
      "Address for the sensor's metrics, e.g. 127.0.0.1:9114.",
      unset="off", sensor=True),
    _("METRICS_INTERVAL", "sensor", "int", "Statistics line every",
      "How often the sensor prints how it is doing.",
      unset="3600", low=0, unit="seconds", sensor=True, advanced=True),
    _("CAPTURE_FILTER", "capture", "text", "Capture filter",
      "What reaches the sensor, in tcpdump's language. The default passes what detections need and leaves bulk traffic out.",
      default="(ip and tcp and (tcp[13] & 0x06 != 0 or tcp[13] & 0x3f == 0 or tcp[13] & 0x3f == 1 or tcp[13] & 0x3f == 0x29)) or (ip6 and ip6[6] == 6 and (ip6[53] & 0x06 != 0 or ip6[53] & 0x3f == 0 or ip6[53] & 0x3f == 1 or ip6[53] & 0x3f == 0x29)) or (ip6 and ip6[6] == 58 and ip6[40] == 128) or (udp and not ((ip and udp port 443 and udp[8] & 0xc0 == 0x40) or (ip6 and ip6[6] == 17 and udp port 443 and ip6[48] & 0xc0 == 0x40))) or icmp or (tcp and (port 53 or port 80 or port 1080 or port 3128 or port 8000 or port 8080 or port 8118)) or (ip and tcp and (tcp[tcpflags] & 0x3f == tcp-syn or tcp[((tcp[12]&0xf0)>>2):2] = 0x1603 or (dst port 443 and ip[2:2] < 1400 and ip[2:2] > ((ip[0]&0xf)<<2) + ((tcp[12]&0xf0)>>2) and tcp[((tcp[12]&0xf0)>>2):2] & 0xfcff != 0x1403) or tcp[((tcp[12]&0xf0)>>2):4] = 0x47455420 or tcp[((tcp[12]&0xf0)>>2):4] = 0x504f5354 or tcp[((tcp[12]&0xf0)>>2):4] = 0x48454144 or tcp[((tcp[12]&0xf0)>>2):4] = 0x50555420 or tcp[((tcp[12]&0xf0)>>2):4] = 0x44454c45 or tcp[((tcp[12]&0xf0)>>2):4] = 0x4f505449 or tcp[((tcp[12]&0xf0)>>2):4] = 0x50415443 or tcp[((tcp[12]&0xf0)>>2):4] = 0x434f4e4e)) or (ip6 and ip6[6] == 6 and (ip6[53] & 0x3f == 0x02 or ip6[40 + ((ip6[52]&0xf0)>>2):2] = 0x1603 or (dst port 443 and ip6[4:2] < 1360 and ip6[4:2] > ((ip6[52]&0xf0)>>2) and ip6[40 + ((ip6[52]&0xf0)>>2):2] & 0xfcff != 0x1403) or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x47455420 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x504f5354 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x48454144 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x50555420 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x44454c45 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x4f505449 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x50415443 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x434f4e4e)) or proto 4 or proto 41 or proto 47 or (ip6 and (ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 60)) or link[12:2] == 0x8100 or link[12:2] == 0x88a8 or link[12:2] == 0x9100 or link[12:2] == 0x8864 or link[14:2] == 0x8100 or link[14:2] == 0x88a8 or link[14:2] == 0x9100 or link[14:2] == 0x8864 or link[12:2] == 0x8847 or link[12:2] == 0x8848 or link[14:2] == 0x8847 or link[14:2] == 0x8848", sensor=True, advanced=True),
    _("CAPTURE_WORKERS", "capture", "text", "Workers",
      "How many capture in parallel. One is enough for about 1.1 million packets per second, 'auto' is one per CPU core.",
      unset="1", sensor=True),
    _("CAPTURE_BUFFER_SIZE", "capture", "size", "Buffer per worker",
      "How much traffic can burst in before packets are lost, e.g. 128MB.",
      unset="10% of memory, 64MB to 256MB", sensor=True),
    _("CAPTURE_SNAPLEN", "capture", "int", "Bytes per packet",
      "How much of each packet is read.",
      unset="2000", low=68, high=262144, unit="bytes", sensor=True, advanced=True),
    _("CAPTURE_TIMEOUT", "capture", "int", "Batch wait",
      "How long packets are collected before they are handed over.",
      unset="100", low=1, high=60000, unit="ms", sensor=True, advanced=True),
    _("CAPTURE_IMMEDIATE", "capture", "bool", "No batches",
      "Hand over every packet at once. Faster to react, more CPU.",
      unset="false", sensor=True, advanced=True),
    _("CAPTURE_FANOUT_MODE", "capture", "choice", "Split between workers",
      "How packets are divided when there is more than one worker. 'source' keeps a scanner on one worker.",
      unset="source", choices=("source", "hash", "lb", "cpu", "rollover", "random", "qm"), sensor=True, advanced=True),
    _("CAPTURE_FANOUT_DEFRAG", "capture", "bool", "Join fragments",
      "The kernel puts fragmented packets together first. Without it such packets are not inspected.",
      unset="true", sensor=True, advanced=True),
    _("CAPTURE_FANOUT_GROUP", "capture", "int", "Fanout group",
      "A fixed number, for several sensors on one interface.",
      unset="automatic", low=0, high=65535, sensor=True, advanced=True),
    _("OFFLINE_TIMESTAMPS", "capture", "choice", "Time of replayed packets",
      "For recorded traffic: the time in the recording, or now.",
      unset="pcap", choices=("pcap", "wallclock"), sensor=True, advanced=True),
    _("LOG_DIR", "events", "dir", "Log folder",
      "Where events are written, one file per day.",
      default="$SYSTEM_LOG_DIR/maltrail", sensor=True),
    _("LOCAL_LOG_FORMAT", "events", "choice", "Format",
      "'json' suits a SIEM. The dashboard reads both, fail2ban and Wazuh expect text.",
      unset="text", choices=("text", "json"), sensor=True),
    _("DISABLE_LOCAL_LOG_STORAGE", "events", "bool", "Keep nothing here",
      "Only for a sensor that sends its events to a server.",
      default="false", sensor=True),
    _("USE_CONDENSED_STORAGE", "events", "bool", "Remember everything seen",
      "Keeps one line per domain and address ever seen. The novelty and retro-hunt views need it.",
      unset="true", sensor=True),
    _("EVENT_THROTTLE_MODE", "events", "choice", "Repeated events",
      "'summarize' writes the first few and then one line with the count, 'off' writes every one.",
      unset="summarize", choices=("summarize", "legacy", "off"), sensor=True),
    _("EVENT_THROTTLE_WINDOW", "events", "int", "Repeats counted for",
      "How long repeated events are counted together.",
      unset="60", low=1, high=86400, unit="seconds", sensor=True, advanced=True),
    _("EVENT_THROTTLE_BURST", "events", "int", "Repeats written in full",
      "How many are written before the counting starts.",
      unset="3", low=1, high=1000000, unit="events", sensor=True, advanced=True),
    _("EVENT_THROTTLE_MAX_KEYS", "events", "int", "Repeats tracked at once",
      "How many different repeats are tracked.",
      unset="50000", low=1, high=10000000, sensor=True, advanced=True),
    _("SYSLOG_SERVER", "forwarding", "hostports", "Syslog",
      "Send events and dashboard logins as CEF, host:port. Several can be given with commas.",
      unset="off", sensor=True),
    _("LOGSTASH_SERVER", "forwarding", "hostports", "JSON (Logstash)",
      "Send events as JSON, host:port. Several can be given with commas.",
      unset="off", sensor=True),
    _("REMOTE_SEVERITY_REGEX", "forwarding", "regex", "Severity rules",
      "Which events are high, medium and low in what is sent out, a regular expression with those three groups.",
      default="(?P<high>(remote )?custom\\)|malwaredomainlist|malware(?! (distribution|site))|adversary|ransomware)|(?P<medium>potential malware site|malware distribution|c2 cert|iot-malware|potential infection)|(?P<low>mass scanner|reputation|attacker|spammer|compromised|crawler|scanning|\\(suspicious\\) \\(heuristic\\))", sensor=True, advanced=True),
    _("FAIL2BAN_ALLOWLIST", "blocking", "networks", "Who may read /fail2ban",
      "Addresses and networks that may fetch the attackers' addresses. Empty means nobody.",
      default="127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16", live=True),
    _("FAIL2BAN_REGEX", "blocking", "regex", "What /fail2ban lists",
      "Sources of events matching this regular expression are listed.",
      default="known attacker|bad reputation|potential[^\"]*(web scan|directory traversal|injection|remote code)|(?<![\\w./-])spammer(?![\\w./-])|mass scanner", live=True, advanced=True),
    _("BLACKLIST_ALLOWLIST", "blocking", "networks", "Who may read /blacklist",
      "Addresses and networks that may fetch the blocklists.",
      unset="the same as /fail2ban", live=True),
    _("BLACKLIST", "blocking", "lines", "What /blacklist lists",
      "One rule per line, e.g. src_ip !~ ^192\\.168\\. and dst_port ~ ^22$. More lists: BLACKLIST_NAME is served at /blacklist/name.",
      unset="nothing", live=True),
    _("MAX_REQUEST_THREADS", "limits", "int", "Requests at once",
      "More than this get a 'busy' answer. Each takes about 1 MB of memory.",
      unset="100", low=1, advanced=True),
    _("MAX_LIVE_STREAMS", "limits", "int", "Live views at once",
      "How many dashboards can have Live turned on.",
      unset="30", low=1, advanced=True),
    _("MAX_CONNECTIONS_PER_IP", "limits", "int", "Requests per address",
      "How many one address may have open. An open dashboard takes about eight.",
      unset="32", low=1, advanced=True),
    _("HUNT_TIME_BUDGET", "limits", "float", "Retro-hunt time",
      "How long one search may take. Raise it when the logs are on a slow disk.",
      unset="10", low=0.001, unit="seconds", live=True, advanced=True),
    _("DOMAIN_CACHE_ENTRIES", "limits", "int", "Domains cached",
      "Per worker. Changes the speed, never a verdict.",
      unset="1000", low=64, high=10000000, sensor=True, advanced=True),
    _("PROCESS_COUNT", "limits", "int", "Old throttle size",
      "Only used by the 'legacy' way of handling repeated events.",
      unset="the number of CPU cores", low=1, sensor=True, advanced=True),
)
del _

BY_NAME = dict((_option.name, _option) for _option in OPTIONS)

# What maltrail.conf shipped with in earlier releases, as sha256(value)[:16]. An imported file that still
# has one of these was never edited there, so it gets today's default: the capture filters up to 3.7 hid
# answers from the sensor, and nobody chose that.
FORMER_DEFAULTS = {
    "ALERT_FORMAT": ("4321e697d60a6c28", "51c39f59637c727c",),
    "ALERT_THROTTLE": ("983bd614bb5afece",),
    "CAPTURE_FILTER": ("670562c4ce6c0421", "9a0e58be5a219aa6", "a6d6a0e91e092fd4", "ab40e5ab6d7745ba", "c83f160cedce7016", "d5d394f686b407e2",),
    "CHECK_HOST_DOMAINS": ("fcbcf165908dd18a",),
    "FAIL2BAN_REGEX": ("f4d09b89d847879c", "f846c535280eee13",),
    "REMOTE_SEVERITY_REGEX": ("63cb578a1a8d8272", "65877d956185f247", "e505b748669b1924",),
    "STATIC_TRAILS_URL": ("53d8e6b143ff374b",),
}

# BLACKLIST_<NAME> is open-ended: each is served at /blacklist/<name>
NAMED_BLACKLIST = re.compile(r"\ABLACKLIST_[A-Z0-9_]+\Z")

# Of the sensor's options, those the server reads as well
SHARED = ("DISABLE_CHECK_SUDO", "DISABLE_LOCAL_LOG_STORAGE", "DISABLE_TRAIL_UPDATES", "IGNORE_EVENTS_REGEX", "LOCAL_LOG_FORMAT", "LOGSTASH_SERVER",
          "LOG_DIR", "LOG_SERVER", "LOG_SERVER_SECRET", "PROCESS_COUNT", "REMOTE_SEVERITY_REGEX", "SENSOR_NAME", "SHOW_DEBUG", "SYSLOG_SERVER",
          "TRAILS_FILE", "UPDATE_PERIOD", "UPDATE_SERVER", "USER_IGNORELIST", "USER_WHITELIST", "USE_CONDENSED_STORAGE", "TRAIL_RELOAD_MIN_RATIO")

# Nothing starts without these, so they cannot be emptied
REQUIRED = ("HTTP_PORT", "UPDATE_PERIOD", "MONITOR_INTERFACE", "LOG_DIR")

ARRAYS = ("USERS",) + tuple(_.name for _ in OPTIONS if _.kind == "lines")


def is_array(name):
    return name in ARRAYS or (NAMED_BLACKLIST.match(name) is not None and name != "BLACKLIST_ALLOWLIST")


def known(name):
    return name in BY_NAME or name in DEPRECATED or name in INTERNAL or name == "USERS" or is_array(name)


def get(name):
    """The description of an option, a named blacklist's included; None for one nobody offers."""

    if name not in BY_NAME and is_array(name) and name != "USERS":
        return Option(name, "blocking", "lines", "What /blacklist/%s lists" % name[len("BLACKLIST_"):].lower(), BY_NAME["BLACKLIST"].help, unset="nothing", live=True)
    return BY_NAME.get(name)


def needs(name):
    """What a change of this option means: "live", or which of "server" and "sensor" start over."""

    option = get(name)
    if name == "USERS" or (option and option.live):
        return ("live",)
    if option is None:
        return ("server", "sensor")
    return (("server",) if not option.sensor or name in SHARED else ()) + (("sensor",) if option.sensor else ())


def is_former_default(name, value):
    return name in FORMER_DEFAULTS and hashlib.sha256(value.encode("utf8")).hexdigest()[:16] in FORMER_DEFAULTS[name]


# the only $NAMEs that mean something in a setting, sensor/src/config.rs has the same
VARIABLES = ("HOSTNAME", "HOME")


def suggest(name, count=3):
    import difflib
    return difflib.get_close_matches(name.upper(), sorted(BY_NAME) + ["USERS"], count, 0.6)


def truth(text):
    """True or False for a switch's text, None for anything else."""

    return {"1": True, "true": True, "yes": True, "on": True, "0": False, "false": False, "no": False, "off": False}.get(text.strip().lower())


def clean(name, value):
    """
    The value as it is stored: text, or a list of lines for the options that hold several. Switches
    become 'true'/'false', because the readers of a switch know no other words.

    >>> clean("USE_SSL", "Yes"), clean("HTTP_PORT", " 8339 "), clean("USE_SSL", True), clean("HTTP_PORT", 8339)
    ('true', '8339', 'true', '8339')
    >>> clean("IP_ALIASES", ["10.0.0.1:nas", "", " 10.0.0.2:tv "])
    ['10.0.0.1:nas', '10.0.0.2:tv']
    """

    if is_array(name):
        lines = value if isinstance(value, (list, tuple)) else str(value).split("\n")
        return [str(_line).strip() for _line in lines if str(_line).strip()]
    if isinstance(value, bool):
        return "true" if value else "false"
    value = str(value).strip()
    option = BY_NAME.get(name)
    if (option and option.kind == "bool") or (option is None and name.startswith(BOOL_PREFIXES)):
        flag = truth(value)
        return value if flag is None else ("true" if flag else "false")
    return value


def _check_hostport(text):
    match = re.match(r"\A(\[[^\]\s]+\]|[^\s:\[\]]+):(\d{1,5})\Z", text)
    if not match or not 1 <= int(match.group(2)) <= 65535:
        return "'%s' is not host:port, e.g. 192.168.2.107:8337" % text


def _check_network(text):
    import ipaddress
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return "'%s' is not an address or a network, e.g. 192.168.0.0/16" % text


def _check_regex(name, text):
    try:
        if name == "DISABLED_TRAILS_INFO_REGEX" and re.search(text, ""):
            return "it matches every trail, so nothing would be detected"
        if name == "IGNORE_EVENTS_REGEX" and re.search(text, ""):
            return "it matches every event, so nothing would be reported"
    except re.error as ex:
        return "not a valid regular expression (%s)" % ex


_TRY = r"""
import re, sys
pattern = sys.stdin.buffer.read().decode("utf8")
line = '"2026-01-01 10:00:00.000000" sensor 10.0.0.5 4421 8.8.8.8 53 UDP DNS evil.example "malware (test)" (static)'
own = sorted(set(re.findall(r"[a-zA-Z0-9]", pattern)))[:12] + sorted(set(re.findall(r"[a-zA-Z0-9]{2,}", pattern)))[:12] + ["a", "0", " ", ".", "-", "/", "ab", "a ", "a.", "0."]
for text in [line, line * 20] + [_ * n + "!\n" for _ in own for n in (40, 2000)]:
    re.search(pattern, text, re.I)
"""


def too_slow(changes):
    """
    [(name, problem)] of regular expressions that can take for ever. Python cannot interrupt one, so a
    single line in the log would hang the server. Tried in a process that can be ended.
    ponytail: tries likely texts, no proof. A matcher without backtracking (RE2) would be one.

    >>> too_slow({"FAIL2BAN_REGEX": "attacker|reputation"}), [_[0] for _ in too_slow({"FAIL2BAN_REGEX": "(a+)+$"})]
    ([], ['FAIL2BAN_REGEX'])
    """

    import subprocess
    import sys
    retval = []
    for name, value in changes.items():
        option = get(name)
        if not value or not (name.startswith("BLACKLIST") or (option and option.kind == "regex")):
            continue
        patterns = [value] if not isinstance(value, list) else [match.group(1) for line in value for match in (re.match(r".*?~\s+(.+)", _) for _ in re.split(r"\s+and\s+", line)) if match]
        for pattern in patterns:
            process = subprocess.Popen([sys.executable, "-c", _TRY], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                process.communicate(pattern.encode("utf8"), timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                retval.append((name, "can take for ever on some texts: '%s'. A repetition inside of a repetition, as in (a+)+, usually does that" % pattern[:80]))
                break
    return retval


def _check_number(option, text):
    if not re.match(r"\A[0-9]+\Z" if option.kind == "int" else r"\A-?[0-9]+(\.[0-9]+)?\Z", text):
        return "expects a %snumber" % ("whole " if option.kind == "int" else "")
    if (option.low is not None and float(text) < option.low) or (option.high is not None and float(text) > option.high):
        return "expects a number from %s to %s" % (option.low, option.high) if option.high is not None and option.low is not None else "expects at least %s" % option.low


def _check_text(name, text):
    if name == "ALERT_FORMAT":
        if re.search(r"%\(\w+\)[^a-zA-Z%]*([0-9]{4}|\*)", text):
            return "asks for too many characters"
        fields = ("timestamp", "sensor", "severity", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference", "threat", "json")
        try:
            text % dict((_field, "") for _field in fields)
        except (KeyError, TypeError, ValueError) as ex:
            return "not a usable message (%s). A plain %% is written %%%%" % ex
    if name == "CAPTURE_WORKERS" and text.lower() != "auto" and not re.match(r"\A[1-9][0-9]{0,3}\Z", text):
        return "expects a number from 1 or 'auto'"


MAX_ALIASES = 65536                 # each is kept in memory and sent with the page


def _check_lines(name, lines):
    if name == "IP_ALIASES":
        from core.addr import expand_range
        total = 0
        for line in lines:
            total += len(expand_range(line.split(":")[0]) if re.search(r"[/-]", line.split(":")[0]) else (line,))
            if total > MAX_ALIASES:
                return "names more than %d addresses" % MAX_ALIASES
    for line in lines:
        if name == "IP_ALIASES" and not re.match(r"\A[^\s:].*:.*\S\Z", line):
            return "'%s' is not address:name" % line
        if name.startswith("BLACKLIST"):
            for condition in re.split(r"\s+and\s+", line):
                match = re.match(r"\A(src_ip|src_port|dst_ip|dst_port|protocol|type|trail|filter)\s+!?~\s+(.+)\Z", condition.strip())
                if not match:
                    return "'%s' is not <field> ~ <regex>" % condition
                problem = _check_regex(name, match.group(2))
                if problem:
                    return problem


def check(name, value):
    """
    What is wrong with a value, in words, or None. An empty one is always fine: it is the option absent.

    >>> check("HTTP_PORT", "8339"), check("HTTP_PORT", "99999"), check("USE_SSL", "maybe")
    (None, 'expects a number from 1 to 65535', "expects 'true' or 'false'")
    >>> check("DISABLED_TRAILS_INFO_REGEX", "a|")
    'it matches every trail, so nothing would be detected'
    """

    option = get(name)
    if name == "USERS" and value:
        wrong = [_entry for _entry in value if not re.match(r"\A[^\s:]+\s*:\s*(pbkdf2-sha256\$[^:]+|[0-9a-fA-F]{64})\s*:[^:]*:", _entry)]
        return "%d entry(s) are not name:password_field:uid:networks" % len(wrong) if wrong else None
    if option is None or not value:
        return None
    if option.kind == "lines":
        return _check_lines(name, value)
    if re.search(r"[\r\n\x00]", value):
        return "has to be one line"
    if option.kind == "bool":
        return None if truth(value) is not None else "expects 'true' or 'false'"
    if option.kind in ("int", "float"):
        return _check_number(option, value)
    if option.kind == "choice":
        return None if value.lower() in option.choices else "expects one of: %s" % ", ".join(option.choices)
    if option.kind == "list":
        wrong = [_item for _item in re.split(r"[,\s]+", value) if _item and option.choices and _item.lower() not in option.choices]
        return "unknown: %s. Known are: %s" % (", ".join(wrong), ", ".join(option.choices)) if wrong else None
    if option.kind == "regex":
        return _check_regex(name, value)
    if option.kind == "url":
        return None if re.match(r"\Ahttps?://[^\s/]+", value) else "expects an address that starts with http:// or https://"
    if option.kind in ("hostport", "hostports"):
        for item in ([value] if option.kind == "hostport" else [_item.strip() for _item in value.split(",") if _item.strip()]):
            problem = _check_hostport(item)
            if problem:
                return problem
        return None
    if option.kind == "networks":
        for item in re.split(r"[,\s]+", value):
            problem = _check_network(item) if item else None
            if problem:
                return problem
        return None
    if option.kind == "address":
        return _check_network(value.split("%")[0]) and "'%s' is not an address of this machine, e.g. 0.0.0.0" % value
    if option.kind == "size":
        return None if re.match(r"\A\d+\s*([kmg]b?|%)?\Z", value, re.I) else "expects a size, e.g. 128MB or 10%"
    if option.kind == "file":
        return None if "$" in value or os.path.isfile(os.path.expanduser(value)) else "there is no file '%s'" % value
    return _check_text(name, value)


def check_together(raw):
    """[(name, problem)] of values that are fine alone but not with each other. `raw`: every value in force."""

    problems = [(name, "cannot be empty") for name in REQUIRED if not raw.get(name)]
    if truth(raw.get("USE_SSL") or "") and not raw.get("SSL_PEM"):
        problems.append(("SSL_PEM", "is needed for HTTPS"))
    return problems


def markdown():
    """docs/settings.md"""

    lines = ["# Settings", "", "Every setting there is. Change them in the dashboard or with `maltrail set NAME VALUE` (see [command line](command-line.md)).",
             "In Docker, or wherever a setting should be fixed from outside, the environment variable `MALTRAIL_<NAME>` decides.", "",
             "This page is written by `python3 core/options.py > docs/settings.md`, do not edit it."]
    for group, title in GROUPS:
        lines += ["", "## %s" % title, "", "| Setting | What it does | Default |", "| --- | --- | --- |"]
        for option in OPTIONS:
            if option.group == group:
                default = "`%s`" % option.default if option.default is not None else option.unset
                if len(default) > 90:
                    default = "`maltrail get %s`" % option.name
                text = "**%s.** %s" % (option.label, option.help)
                if option.choices:
                    text += " One of: %s." % ", ".join(option.choices)
                lines.append("| `%s` | %s | %s%s |" % (option.name, text.replace("|", "\\|"), default.replace("|", "\\|"), " %s" % option.unit if option.unit else ""))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(markdown(), end="")
