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
    example   a value one could type, shown grey in the empty field
    words     the choices, in the same order, in words
    columns   each line has two parts, and the page shows a table with these headings

Stdlib only and import-free of the rest of core/, so that `maltrail` can repair an installation whose
settings no longer load.
"""

import hashlib
import os
import re

from html.parser import HTMLParser

GROUPS = (
    ("server", "Dashboard"),
    ("alerts", "Alerts"),
    ("trails", "Trails"),
    ("detection", "Detection"),
    ("sensor", "Sensor"),
    ("capture", "Packet capture"),
    ("events", "Event log"),
    ("forwarding", "Log forwarding"),
    ("blocking", "Firewall blocklists"),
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

HEURISTICS = ("port_scanning", "udp_scanning", "infection", "web_scanning", "dns_exhaustion", "beaconing", "dns_tunneling", "icmp_tunneling", "idn_homograph", "random_domains", "infected_device")


class Option(object):
    def __init__(self, name, group, kind, label, help, default=None, unset="", low=None, high=None, choices=(), unit="", secret=False, sensor=False, live=False, advanced=False, example="", words=(), columns=()):
        self.name, self.group, self.kind, self.label, self.help = name, group, kind, label, help
        self.default, self.unset, self.low, self.high, self.choices = default, unset, low, high, choices
        self.unit, self.secret, self.sensor, self.live, self.advanced = unit, secret, sensor, live, advanced
        self.example, self.words, self.columns = example, words, columns


_ = Option
OPTIONS = (
    _("HTTP_ADDRESS", "server", "address", "Listen address",
      "The IP address the dashboard answers on. 0.0.0.0 means every network interface, 127.0.0.1 means only this computer, :: means IPv6.",
      default="0.0.0.0", example="192.168.1.10"),
    _("HTTP_PORT", "server", "int", "Port",
      "The TCP port of the dashboard.",
      default="8338", low=1, high=65535),
    _("USE_SSL", "server", "bool", "Use HTTPS",
      "Encrypts the connection to the dashboard with TLS. Needs a certificate.",
      default="false"),
    _("SSL_PEM", "server", "file", "Certificate file",
      "A PEM file with the TLS certificate and its private key.",
      unset="none", example="/etc/ssl/private/maltrail.pem"),
    _("USE_LOGIN", "server", "bool", "Require a login to view the dashboard",
      "When this is off, anyone who can open the dashboard sees all events. Changing settings always needs an admin login.",
      default="true", live=True),
    _("SESSION_EXPIRATION_HOURS", "server", "float", "Session timeout",
      "Users have to log in again after this time.",
      unset="24", low=0.001, unit="hours", live=True),
    _("TRUSTED_PROXIES", "server", "networks", "Reverse proxies",
      "Fill this in when the dashboard is behind a reverse proxy such as nginx, Caddy or Traefik. From these addresses Maltrail believes the X-Forwarded-For header, so that a visitor's own address counts for logins and for the lists of allowed addresses. The proxy has to set that header.",
      unset="none", live=True, example="127.0.0.1"),
    _("ENABLE_MASK_CUSTOM", "server", "bool", "Hide custom trail names from viewers",
      "When one of your own trails matches, viewers see '(custom)' instead of its name. Admins always see the name. If no login is required, everyone sees it.",
      default="true", live=True),
    _("IP_ALIASES", "server", "lines", "Device names",
      "Give IP addresses a name you recognize. The dashboard then shows the name next to the address. A range such as 192.168.1.0/28 or 192.168.1.10-192.168.1.20 gives every address in it the same name.",
      unset="none", live=True, example="192.168.1.20:Office printer", columns=("IP address or range", "Name")),
    _("HEADER_LOGO", "server", "text", "Your name and logo",
      "Shown in the top left corner of the dashboard instead of the Maltrail logo. On the command line: a name, the web address of an image, or both with a space between them.",
      unset="the Maltrail logo", live=True, example="Example Corp"),
    _("HOME_LAT", "server", "float", "Location, latitude",
      "Marks your network on the attack map and draws a line to it from each attacker. In decimal degrees, HOME_LON is needed too.",
      unset="not set", low=-90, high=90, live=True, example="51.5074"),
    _("HOME_LON", "server", "float", "Location, longitude",
      "In decimal degrees, HOME_LAT is needed too. East is positive, west is negative.",
      unset="not set", low=-180, high=180, live=True, example="-0.1278"),
    _("DISABLE_RIPE_LOOKUPS", "server", "bool", "Do not look up IP addresses online",
      "Normally the dashboard asks the public service RIPEstat for the country and owner of an IP address. Turn this on if the server must not contact outside services.",
      unset="false", live=True),
    _("ENABLE_COMMUNITY", "server", "bool", "Take part in the Maltrail community",
      "Once a day, tells the community server which of Maltrail's public trails were hit on the day before, how often, on how many devices, and whether somebody marked it as a false positive. Also what is not on a list yet but looks bad: whole names like example.cc for the trail .cc, attackers and the servers of their malware. Also what Maltrail runs on: system, hardware, number of sensors, how many devices each of them sees, traffic and lost packets. In return the dashboard shows how many other networks saw the same, and you get no alerts about what turned out to be a false alarm. Your own trails, local addresses, names of devices or sensors and other traffic are never sent. 'maltrail community' prints exactly what is.",
      unset="false", live=True),
    _("ENABLE_COMMUNITY_FINDS", "server", "bool", "Send what is not on a list yet",
      "New malware is found when many networks see the same: whole names like example.cc for the trail .cc, servers that attackers fetch malware from, who attacks, and suspicious traffic to the outside. Turn this off for more anonymity: then only trails of the public lists are sent.",
      unset="true", live=True, advanced=True),
    _("ENABLE_REPORTS", "server", "bool", "Allow reports by hand",
      "Whoever sees a threat in the dashboard can tell the people behind Maltrail that it is a false alarm, or ask them to have a look. Nothing leaves before somebody presses the button, and it shows first what is sent: the trail, what Maltrail says about it, how often it was seen and a note. This works without taking part in the community.",
      unset="true", live=True, advanced=True),
    _("COMMUNITY_URL", "server", "url", "Community server",
      "Where the daily report and the reports by hand go. Change it only if you run a community server of your own.",
      unset="https://community.sekuripy.hr/maltrail", live=True, advanced=True),
    _("CHECK_NEW_VERSION", "server", "bool", "Tell me about new versions",
      "Looks once a day whether there is a newer release of Maltrail, and says so in the dashboard to admins. It only asks GitHub which release is the newest and sends nothing about this server.",
      unset="true", live=True),
    _("PROXY_ADDRESS", "server", "url", "HTTP proxy",
      "Used to download trails and send alerts when this server has no direct internet access. Email alerts do not use it.",
      unset="none", example="http://proxy.example.com:3128"),
    _("SHOW_DEBUG", "server", "bool", "Debug messages",
      "Prints more detail to the console. Useful when you report a problem.",
      default="false", sensor=True, advanced=True),
    _("DISABLE_CHECK_SUDO", "server", "bool", "Skip the permission check at startup",
      "Starts even if Maltrail cannot confirm that it may capture traffic. Use it when permission is given in a way the check does not recognize.",
      unset="false", sensor=True, advanced=True),
    _("ALERT_CHANNELS", "alerts", "lines", "Alert channels",
      "Where alerts are sent: email, Slack, Teams, Telegram, Discord or a webhook. Add them on the Alerts page or with 'maltrail alert'.",
      unset="none", secret=True, live=True),
    _("ALERT_THROTTLE", "alerts", "int", "Repeat the same alert after",
      "How long to wait before alerting again about the same threat. 0 sends an alert for every event.",
      default="86400", low=0, unit="seconds", live=True),
    _("ALERT_MUTED", "alerts", "lines", "Muted alerts",
      "You get no alerts about these. The dashboard still shows them. Use * for any device or any trail.",
      unset="none", live=True, example="192.168.1.20;example.com", columns=("Device (source IP)", "Trail")),
    _("DASHBOARD_URL", "alerts", "url", "Dashboard URL",
      "The address people type to open this dashboard. Links in alerts and invitations start with it.",
      unset="derived from the listen address", live=True, example="https://maltrail.example.com"),
    _("ALERT_WEBHOOK_URL", "alerts", "url", "Quick webhook: URL",
      "One webhook that can be set with a single environment variable, for containers. In other cases add a webhook on the Alerts page.",
      unset="not set", secret=True, live=True, advanced=True, example="https://example.com/hook"),
    _("ALERT_SEVERITY", "alerts", "choice", "Quick webhook: lowest severity",
      "Only for ALERT_WEBHOOK_URL. High means that a device contacted known malware. Medium adds exploit kits and command servers. Low adds scanners from the internet, which means many messages.",
      default="high", choices=("low", "medium", "high"), live=True, advanced=True, words=("Low and higher", "Medium and higher", "High only")),
    _("ALERT_FORMAT", "alerts", "text", "Quick webhook: message body",
      "Only for ALERT_WEBHOOK_URL. A Python format string. Available fields: timestamp, sensor, severity, src_ip, src_port, dst_ip, dst_port, proto, type, trail, info, reference, threat and json, each written as %(name)s.",
      default="{\"text\": \"%(severity)s: %(src_ip)s -> %(trail)s (%(info)s) [%(type)s] threat %(threat)s\"}", live=True, advanced=True),
    _("USE_FEED_UPDATES", "trails", "bool", "Use public threat feeds",
      "Adds the public blocklists to Maltrail's own trails.",
      default="true"),
    _("DISABLED_FEEDS", "trails", "list", "Disabled feeds",
      "Names of the public feeds that are not used.",
      default="turris, ciarmy, policeman, myip"),
    _("IP_MINIMUM_FEEDS", "trails", "int", "Feeds that must list an IP address",
      "An IP address from the public feeds is used only if at least this many of them list it. A higher number means fewer false alarms. Maltrail's own trails are always used.",
      default="3", low=1, unit="feeds"),
    _("DISABLED_TRAILS_INFO_REGEX", "trails", "regex", "Skip trails by description",
      "Trails whose description matches this regular expression are not used.",
      unset="none", example="tor exit node|crawler"),
    _("ABUSE_CH_AUTH_KEY", "trails", "text", "abuse.ch Auth-Key",
      "Needed for the abuse.ch feeds, such as URLhaus. The key is free: https://auth.abuse.ch/.",
      unset="none", secret=True),
    _("CUSTOM_TRAILS_DIR", "trails", "dir", "Custom trails folder",
      "A folder with your own trails in *.txt files.",
      unset="none", example="/etc/maltrail/trails"),
    _("CUSTOM_TRAILS_URL", "trails", "url", "Custom trails URL",
      "A list with your own trails that is downloaded at every update.",
      unset="none", example="https://example.com/trails.txt"),
    _("USER_WHITELIST", "trails", "file", "Whitelist file",
      "A text file with IP addresses and domains that are never reported, one per line.",
      unset="none", sensor=True, example="/etc/maltrail/whitelist.txt"),
    _("UPDATE_PERIOD", "trails", "int", "Update trails every",
      "How often new trails are downloaded.",
      default="43200", low=1, unit="seconds", sensor=True),
    _("USE_SERVER_UPDATE_TRAILS", "trails", "bool", "Provide trails to other sensors",
      "The server downloads the trails itself, so that sensors on other computers can get them from here. Not needed when a sensor runs on this computer.",
      default="false"),
    _("UPDATE_SERVER", "trails", "url", "Get trails from another Maltrail server",
      "The trails URL of that server. Leave it empty to download the trails directly.",
      unset="not set", sensor=True, example="http://192.168.1.10:8338/trails"),
    _("DISABLE_TRAIL_UPDATES", "trails", "bool", "Turn off trail updates",
      "The sensor never downloads trails. Use this only if something else delivers the trails file, for example a server on the same machine with USE_SERVER_UPDATE_TRAILS.",
      unset="false", sensor=True),
    _("STATIC_TRAILS_URL", "trails", "url", "Download address of Maltrail's trails",
      "Change it only if you host your own copy.",
      default="https://github.com/stamparm/trails/releases/latest/download/trails.csv.gz", advanced=True),
    _("STATIC_TRAILS_PROVENANCE", "trails", "bool", "Show where trails come from",
      "Downloads the sources of Maltrail's trails, about 18 MB whenever they change.",
      unset="true", advanced=True),
    _("STATIC_TRAILS_DIR", "trails", "dir", "Local copy of the trails repository",
      "A folder with a clone of the Maltrail trails repository. Used only to show where a trail comes from.",
      unset="none", advanced=True, example="/opt/trails"),
    _("TRAILS_FILE", "trails", "path", "Trails file",
      "Where the finished list of trails is stored.",
      unset="trails.csv in the state folder", sensor=True, advanced=True, example="/var/lib/maltrail/trails.csv"),
    _("TRAIL_RELOAD_MIN_RATIO", "trails", "float", "Smallest accepted update",
      "Protects against broken downloads. With 0.5, an update that has less than half as many trails as now is rejected. 0 turns this off.",
      unset="0.5", low=0, high=1, sensor=True, advanced=True),
    _("REPAIR_TRUNCATED_TRAILS", "trails", "bool", "Repair incomplete wildcard trails",
      "Uses wildcard trails that arrived cut off instead of skipping them.",
      unset="true", sensor=True, advanced=True),
    _("TRAIL_STORE_CACHE", "trails", "bool", "Cache trails for a faster start",
      "Keeps a prepared copy of the trails on disk.",
      unset="true", sensor=True, advanced=True),
    _("ALLOW_EMPTY_TRAILS", "trails", "bool", "Start without trails",
      "Starts the sensor even if there are no trails yet. It detects almost nothing until there are.",
      unset="false", sensor=True, advanced=True),
    _("USE_HEURISTICS", "detection", "bool", "Detect suspicious behaviour",
      "Also reports activity that is on no list, such as port scans, tunnels and regular contact with an unknown server.",
      default="true", sensor=True),
    _("DISABLED_HEURISTICS", "detection", "list", "Disabled behaviour checks",
      "Turn off the checks that cause too many false alarms in your network.",
      unset="none", choices=HEURISTICS, sensor=True, words=("Port scans", "UDP scans", "Infected devices that scan others", "Web scans", "DNS floods", "Beaconing", "DNS tunnels", "ICMP tunnels", "Lookalike domains", "Random domains", "Devices that look infected")),
    _("SCAN_WINDOW", "detection", "int", "Time window for scan detection",
      "Connection attempts from one source are counted together during this time. A longer window finds slower scans.",
      unset="30", low=1, high=3600, unit="seconds", sensor=True),
    _("CHECK_HOST_DOMAINS", "detection", "bool", "Check domains in web requests",
      "Compares the Host header of unencrypted HTTP requests with the trails.",
      default="true", sensor=True),
    _("CHECK_TLS_SNI", "detection", "bool", "Check domains in encrypted connections",
      "Compares the server name in TLS and QUIC connections with the trails. When DNS is encrypted, this is the only place where a domain is visible. Connections with Encrypted Client Hello hide it here too.",
      unset="true", sensor=True),
    _("CHECK_TLS_FINGERPRINTS", "detection", "bool", "Check TLS certificates and fingerprints",
      "Compares certificates with those of known malware, and JA3/JA4 with the fingerprints in your own trails. The trails that Maltrail downloads have no JA3/JA4.",
      unset="true", sensor=True),
    _("CHECK_MISSING_HOST", "detection", "bool", "Report web requests without a Host header",
      "Some malware sends such requests, but so do some harmless programs.",
      default="false", sensor=True),
    _("USER_IGNORELIST", "detection", "file", "Ignore rules file",
      "A text file with traffic that is not reported, one rule per line: source IP;source port;destination IP;destination port. Use * for any.",
      unset="none", sensor=True, example="/etc/maltrail/ignore.txt"),
    _("IGNORE_EVENTS_REGEX", "detection", "regex", "Ignore events by pattern",
      "Events whose log line matches this regular expression are not reported.",
      unset="none", sensor=True, example="long domain|10\\.0\\.0\\.5"),
    _("SENSOR_NAME", "sensor", "text", "Sensor name",
      "Shown with every event, so that you can tell sensors apart. $HOSTNAME stands for the name of the computer.",
      default="$HOSTNAME", sensor=True, example="office-sensor"),
    _("MONITOR_INTERFACE", "sensor", "text", "Network interface",
      "The interface whose traffic is monitored. Separate several with commas. On Linux, 'any' means all of them.",
      default="any", sensor=True, example="eth0"),
    _("LOG_SERVER", "sensor", "hostport", "Send events to another Maltrail server",
      "The address and port of that server. Leave it empty if this computer is the server.",
      unset="not set", sensor=True, example="192.168.1.10:8337"),
    _("LOG_SERVER_SECRET", "sensor", "text", "Shared secret",
      "Enter the same long random text on the server and on every sensor. The server then rejects events that are not signed with it.",
      unset="not set", secret=True, sensor=True),
    _("LOG_SERVER_SKEW", "sensor", "int", "Allowed clock difference",
      "Signed events are rejected if the clocks of the sensor and the server differ by more than this. 0 accepts any difference.",
      unset="900", low=0, unit="seconds", advanced=True),
    _("UDP_ADDRESS", "sensor", "address", "Receive events from other sensors",
      "The IP address this server receives events on. Enter 0.0.0.0 to accept them on every network interface. Leave it empty if there are no other sensors.",
      unset="not set", example="0.0.0.0"),
    _("UDP_PORT", "sensor", "int", "Port for events from other sensors",
      "The UDP port. Used only if this server receives events from other sensors.",
      unset="8337", low=1, high=65535),
    _("HEARTBEAT_PERIOD", "sensor", "int", "Report sensor status every",
      "How often a sensor tells the server that it is running. 0 turns this off.",
      unset="300", low=0, unit="seconds", sensor=True),
    _("STATS_ADDRESS", "sensor", "hostport", "Prometheus metrics",
      "The address and port where Prometheus can read the sensor's metrics. Leave it empty to turn them off.",
      unset="not set", sensor=True, example="127.0.0.1:9114"),
    _("METRICS_INTERVAL", "sensor", "int", "Print statistics every",
      "How often the sensor prints a line about its performance. 0 turns this off.",
      unset="3600", low=0, unit="seconds", sensor=True, advanced=True),
    _("CAPTURE_FILTER", "capture", "text", "Capture filter",
      "Which packets are inspected, in tcpdump (BPF) syntax. The default keeps everything that detection needs and skips bulk traffic.",
      default="(ip and tcp and (tcp[13] & 0x06 != 0 or tcp[13] & 0x3f == 0 or tcp[13] & 0x3f == 1 or tcp[13] & 0x3f == 0x29)) or (ip6 and ip6[6] == 6 and (ip6[53] & 0x06 != 0 or ip6[53] & 0x3f == 0 or ip6[53] & 0x3f == 1 or ip6[53] & 0x3f == 0x29)) or (ip6 and ip6[6] == 58 and ip6[40] == 128) or (udp and not ((ip and udp port 443 and udp[8] & 0xc0 == 0x40) or (ip6 and ip6[6] == 17 and udp port 443 and ip6[48] & 0xc0 == 0x40))) or icmp or (tcp and (port 53 or port 80 or port 1080 or port 3128 or port 8000 or port 8080 or port 8118)) or (ip and tcp and (tcp[tcpflags] & 0x3f == tcp-syn or ((dst port 443 or dst port 8443 or dst port 8888) and ip[2:2] > ((ip[0]&0xf)<<2) + ((tcp[12]&0xf0)>>2) and ip[2:2] < ((ip[0]&0xf)<<2) + ((tcp[12]&0xf0)>>2) + 6) or tcp[((tcp[12]&0xf0)>>2):2] = 0x1603 or ((dst port 443 or dst port 8443 or dst port 8888) and ip[2:2] < 1400 and ip[2:2] > ((ip[0]&0xf)<<2) + ((tcp[12]&0xf0)>>2) and tcp[((tcp[12]&0xf0)>>2):2] & 0xfcff != 0x1403) or tcp[((tcp[12]&0xf0)>>2):4] = 0x47455420 or tcp[((tcp[12]&0xf0)>>2):4] = 0x504f5354 or tcp[((tcp[12]&0xf0)>>2):4] = 0x48454144 or tcp[((tcp[12]&0xf0)>>2):4] = 0x50555420 or tcp[((tcp[12]&0xf0)>>2):4] = 0x44454c45 or tcp[((tcp[12]&0xf0)>>2):4] = 0x4f505449 or tcp[((tcp[12]&0xf0)>>2):4] = 0x50415443 or tcp[((tcp[12]&0xf0)>>2):4] = 0x434f4e4e or tcp[((tcp[12]&0xf0)>>2):4] = 0x50524f50 or tcp[((tcp[12]&0xf0)>>2):4] = 0x54524143 or tcp[((tcp[12]&0xf0)>>2):4] = 0x48545450)) or (ip6 and ip6[6] == 6 and (ip6[53] & 0x3f == 0x02 or ((dst port 443 or dst port 8443 or dst port 8888) and ip6[4:2] > ((ip6[52]&0xf0)>>2) and ip6[4:2] < ((ip6[52]&0xf0)>>2) + 6) or ip6[40 + ((ip6[52]&0xf0)>>2):2] = 0x1603 or ((dst port 443 or dst port 8443 or dst port 8888) and ip6[4:2] < 1360 and ip6[4:2] > ((ip6[52]&0xf0)>>2) and ip6[40 + ((ip6[52]&0xf0)>>2):2] & 0xfcff != 0x1403) or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x47455420 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x504f5354 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x48454144 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x50555420 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x44454c45 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x4f505449 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x50415443 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x434f4e4e or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x50524f50 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x54524143 or ip6[40 + ((ip6[52]&0xf0)>>2):4] = 0x48545450)) or proto 4 or proto 41 or proto 47 or (ip6 and (ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 51 or ip6[6] == 60)) or link[12:2] == 0x8100 or link[12:2] == 0x88a8 or link[12:2] == 0x9100 or link[12:2] == 0x8864 or link[14:2] == 0x8100 or link[14:2] == 0x88a8 or link[14:2] == 0x9100 or link[14:2] == 0x8864 or link[12:2] == 0x8847 or link[12:2] == 0x8848 or link[14:2] == 0x8847 or link[14:2] == 0x8848", sensor=True, advanced=True),
    _("CAPTURE_WORKERS", "capture", "text", "Capture threads",
      "One is enough for most networks. Add more when the sensor reports dropped packets. Enter 'auto' for one per CPU core.",
      unset="1", sensor=True, example="auto"),
    _("CAPTURE_BUFFER_SIZE", "capture", "size", "Capture buffer",
      "Memory per thread for short peaks in traffic. Raise it if the sensor reports dropped packets.",
      unset="10% of memory, 64MB to 256MB", sensor=True, example="128MB"),
    _("CAPTURE_SNAPLEN", "capture", "int", "Captured bytes per packet",
      "How much of each packet is read.",
      unset="2000", low=68, high=262144, unit="bytes", sensor=True, advanced=True),
    _("CAPTURE_TIMEOUT", "capture", "int", "Capture delay",
      "How long packets are collected before they are processed together.",
      unset="100", low=1, high=1000, unit="ms", sensor=True, advanced=True),
    _("CAPTURE_IMMEDIATE", "capture", "bool", "Process packets without delay",
      "Reacts faster, but uses more CPU.",
      unset="false", sensor=True, advanced=True),
    _("CAPTURE_FANOUT_MODE", "capture", "choice", "Divide traffic between threads by",
      "Used with more than one capture thread. By source address is best for detecting scans.",
      unset="source", choices=("source", "hash", "lb", "cpu", "rollover", "random", "qm"), sensor=True, advanced=True, words=("Source address (recommended)", "Connection", "Taking turns", "CPU core", "Filling one, then the next", "Chance", "Network card queue")),
    _("CAPTURE_FANOUT_DEFRAG", "capture", "bool", "Reassemble fragmented packets",
      "Fragmented packets are not inspected when this is off.",
      unset="true", sensor=True, advanced=True),
    _("CAPTURE_FANOUT_GROUP", "capture", "int", "Fanout group number",
      "Set it only if several sensors monitor the same interface.",
      unset="automatic", low=0, high=65535, sensor=True, advanced=True),
    _("OFFLINE_TIMESTAMPS", "capture", "choice", "Time of events from a recording",
      "Which time events get when the sensor reads a pcap file.",
      unset="pcap", choices=("pcap", "wallclock"), sensor=True, advanced=True, words=("Time in the recording", "Current time")),
    _("LOG_DIR", "events", "dir", "Log folder",
      "Where events are stored, one file per day. $SYSTEM_LOG_DIR stands for /var/log.",
      default="$SYSTEM_LOG_DIR/maltrail", sensor=True, example="/var/log/maltrail"),
    _("LOCAL_LOG_FORMAT", "events", "choice", "Log format",
      "The dashboard reads both. Choose text for fail2ban and Wazuh, or JSON for other log tools.",
      unset="text", choices=("text", "json"), sensor=True, words=("Text", "JSON")),
    _("DISABLE_LOCAL_LOG_STORAGE", "events", "bool", "Do not store events on this computer",
      "Use it only on a sensor that sends its events to another Maltrail server.",
      default="false", sensor=True),
    _("USE_CONDENSED_STORAGE", "events", "bool", "Remember every domain and address seen",
      "Needed to mark threats as novel and to search the past with retro-hunt.",
      unset="true", sensor=True),
    _("EVENT_THROTTLE_MODE", "events", "choice", "Repeated events",
      "Summarizing writes the first few events in full and then one line with the number of repeats.",
      unset="summarize", choices=("summarize", "legacy", "off"), sensor=True, words=("Summarize (recommended)", "Legacy", "Write every event")),
    _("EVENT_THROTTLE_WINDOW", "events", "int", "Summarize repeats within",
      "Repeated events during this time are written as one line.",
      unset="60", low=1, high=86400, unit="seconds", sensor=True, advanced=True),
    _("EVENT_THROTTLE_BURST", "events", "int", "Events written before summarizing",
      "How many repeated events are written in full first.",
      unset="3", low=1, high=1000000, unit="events", sensor=True, advanced=True),
    _("EVENT_THROTTLE_MAX_KEYS", "events", "int", "Repeats tracked at the same time",
      "How many different events the sensor watches for repeats. More needs more memory.",
      unset="50000", low=1, high=10000000, sensor=True, advanced=True),
    _("SYSLOG_SERVER", "forwarding", "hostports", "Syslog server",
      "Sends every event and dashboard login in CEF format over UDP. Separate several servers with commas.",
      unset="not set", sensor=True, example="siem.example.com:514"),
    _("LOGSTASH_SERVER", "forwarding", "hostports", "Logstash server",
      "Sends every event as JSON over UDP. Separate several servers with commas.",
      unset="not set", sensor=True, example="logstash.example.com:5000"),
    _("REMOTE_SEVERITY_REGEX", "forwarding", "regex", "Severity rules",
      "A regular expression with the groups 'high', 'medium' and 'low' that decides the severity of an event.",
      default="(?P<high>(remote )?custom\\)|malwaredomainlist|malware(?! (distribution|site))|adversary|ransomware)|(?P<medium>potential malware site|malware distribution|c2 cert|iot-malware|potential infection|potential dga)|(?P<low>mass scanner|reputation|attacker|spammer|compromised|crawler|scanning|^(ipinfo|domain) \\(suspicious\\)|detection test|\\(suspicious\\) \\(heuristic\\))", sensor=True, advanced=True),
    _("FAIL2BAN_ALLOWLIST", "blocking", "networks", "Who can read /fail2ban",
      "IP addresses and networks that can download this list. If it is empty, nobody can.",
      default="127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16", live=True, example="127.0.0.1, 192.168.0.0/16"),
    _("FAIL2BAN_REGEX", "blocking", "regex", "Which events fill /fail2ban",
      "The source addresses of events that match this regular expression are on the list.",
      default="known attacker|bad reputation|potential[^\"]*(web scan|directory traversal|injection|remote code)|(?<![\\w./-])spammer(?![\\w./-])|mass scanner", live=True, advanced=True),
    _("BLACKLIST_ALLOWLIST", "blocking", "networks", "Who can read /blacklist",
      "IP addresses and networks that can download these lists. Leave it empty to use the same as for /fail2ban.",
      unset="same as /fail2ban", live=True, example="127.0.0.1, 192.168.0.0/16"),
    _("BLACKLIST", "blocking", "lines", "Which events fill /blacklist",
      "The source addresses of matching events are on the list. One rule per line, as FIELD ~ REGEX or FIELD !~ REGEX, joined with 'and'. The fields are src_ip, src_port, dst_ip, dst_port, protocol, type, trail and filter. More lists can be added under Integrations, or as BLACKLIST_NAME, which is served at /blacklist/name.",
      unset="not set", live=True, example="src_ip !~ ^192\\.168\\. and dst_port ~ ^22$"),
    _("MAX_REQUEST_THREADS", "limits", "int", "Requests handled at the same time",
      "Further requests are told that the server is busy. Each request needs about 1 MB of memory.",
      unset="100", low=1, advanced=True),
    _("MAX_LIVE_STREAMS", "limits", "int", "Dashboards in Live mode",
      "How many dashboards can update live at the same time.",
      unset="30", low=1, advanced=True),
    _("MAX_CONNECTIONS_PER_IP", "limits", "int", "Connections per IP address",
      "How many connections one IP address can have open. A dashboard needs about eight.",
      unset="32", low=1, advanced=True),
    _("HUNT_TIME_BUDGET", "limits", "float", "Retro-hunt time limit",
      "How long one search can take. Raise it if the logs are on a slow disk.",
      unset="10", low=0.001, unit="seconds", live=True, advanced=True),
    _("DOMAIN_CACHE_ENTRIES", "limits", "int", "Cached domains per thread",
      "Affects only the speed, not what is detected.",
      unset="1000", low=64, high=10000000, sensor=True, advanced=True),
    _("PROCESS_COUNT", "limits", "int", "Legacy throttle size",
      "Used only when repeated events are handled in the legacy way.",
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
    "CAPTURE_FILTER": ("670562c4ce6c0421", "9a0e58be5a219aa6", "a6d6a0e91e092fd4", "ab40e5ab6d7745ba", "c83f160cedce7016", "d5d394f686b407e2", "f337a403be1bda16",),
    "CHECK_HOST_DOMAINS": ("fcbcf165908dd18a",),
    "DISABLED_FEEDS": ("f88ce5cefbb147de",),
    "FAIL2BAN_REGEX": ("f4d09b89d847879c", "f846c535280eee13",),
    "REMOTE_SEVERITY_REGEX": ("63cb578a1a8d8272", "65877d956185f247", "e505b748669b1924", "77c60159c5d4a9da", "b96bdd913b6f5a29", "93381099b3feb9a9",),
    "PROCESS_COUNT": ("6b86b273ff34fce1", "b17ef6d19c7a5b1e",),
    "STATIC_TRAILS_URL": ("53d8e6b143ff374b",),
    "UPDATE_PERIOD": ("b045dd9c18caa8be",),
}

# Came with 3.2, each with a default. A maltrail.conf without any of them is older and says nothing about them.
SINCE_3_2 = ("ALERT_FORMAT", "ALERT_SEVERITY", "ALERT_THROTTLE", "STATIC_TRAILS_URL")

# BLACKLIST_<NAME> is open-ended: each is served at /blacklist/<name>
NAMED_BLACKLIST = re.compile(r"\ABLACKLIST_[A-Z0-9_]+\Z")

# Of the sensor's options, those the server reads as well
SHARED = ("DISABLE_LOCAL_LOG_STORAGE", "DISABLE_TRAIL_UPDATES", "IGNORE_EVENTS_REGEX", "LOCAL_LOG_FORMAT", "LOGSTASH_SERVER",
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
        return Option(name, "blocking", "lines", "Which events fill /blacklist/%s" % name[len("BLACKLIST_"):].lower(), BY_NAME["BLACKLIST"].help, unset="not set", live=True, example=BY_NAME["BLACKLIST"].example)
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
        re.compile(text)        # both servers and sensors refuse to start with a bad one
        if name == "DISABLED_TRAILS_INFO_REGEX" and re.search(text, ""):
            return "matches every trail, so nothing would be detected"
        if name == "IGNORE_EVENTS_REGEX" and re.search(text, ""):
            return "matches every event, so nothing would be reported"
    except re.error as ex:
        return "is not a valid regular expression (%s)" % ex


_TRY = r"""
import re, sys
pattern = sys.stdin.buffer.read().decode("utf8")
line = '"2026-01-01 10:00:00.000000" sensor 10.0.0.5 4421 8.8.8.8 53 UDP DNS evil.example "malware (test)" (static)'
own = sorted(set(re.findall(r"[a-zA-Z0-9]", pattern)))[:12] + sorted(set(re.findall(r"[a-zA-Z0-9]{2,}", pattern)))[:12] + ["a", "0", " ", ".", "-", "/", "ab", "a ", "a.", "0."]
for text in [line, line * 20] + [(_ * n)[:2000] + "!\n" for _ in own for n in (40, 2000)]:      # a sensor sees 2000 bytes of a packet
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
                retval.append((name, "is a regular expression that can take forever to match: '%s'. The usual reason is a repetition inside another one, such as (a+)+" % pattern[:80]))
                break
    return retval


def _check_number(option, text):
    if not re.match(r"\A[0-9]+\Z" if option.kind == "int" else r"\A-?[0-9]+(\.[0-9]+)?\Z", text):
        return "must be a %snumber" % ("whole " if option.kind == "int" else "")
    if (option.low is not None and float(text) < option.low) or (option.high is not None and float(text) > option.high):
        return "must be a number from %s to %s" % (option.low, option.high) if option.high is not None and option.low is not None else "must be at least %s" % option.low


def _check_text(name, text):
    if name == "ALERT_FORMAT":
        if re.search(r"%\(\w+\)[^a-zA-Z%]*([0-9]{4}|\*)", text):
            return "uses a field width that is too large"
        fields = ("timestamp", "sensor", "severity", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference", "threat", "json")
        try:
            text % dict((_field, "") for _field in fields)
        except (KeyError, TypeError, ValueError) as ex:
            return "is not a valid format (%s). Write a percent sign as %%%%" % ex
    if name == "CAPTURE_WORKERS" and text.lower() != "auto" and not re.match(r"\A[1-9][0-9]{0,3}\Z", text):
        return "must be a number or 'auto'"


_IMAGE = re.compile(r"(?i)\A(?:(?:https?:)?//[^\s\"'<>\\]+|data:image/(?:png|jpeg|gif|webp|svg\+xml);base64,[a-z0-9+/=]+)\Z")
_LOCAL_IMAGE = re.compile(r"\A/?\w[\w.-]*(?:/\w[\w.-]*)*\Z")


class _OldLogo(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self)
        self.image, self.text, self.skip = "", "", None

    def handle_starttag(self, tag, attributes):
        source = (dict(attributes).get("src") or "").strip()
        if tag == "img" and not self.image and (_IMAGE.match(source) or _LOCAL_IMAGE.match(source)):
            self.image = source
        elif tag in ("script", "style"):
            self.skip = tag

    def handle_endtag(self, tag):
        if tag == self.skip:
            self.skip = None

    def handle_data(self, data):
        if not self.skip:
            self.text += data


def logo(value):
    """
    (address of an image or "", name) in a HEADER_LOGO. It was HTML up to 3.7, put into the page as it was: of an old
    one the first image and the text are taken, never a tag. Both are to be escaped by whoever shows them.
    """

    value = (value or "").strip()
    first, _, rest = value.partition(" ")
    if _IMAGE.match(first):
        return first, rest.strip()
    if re.search(r"<[a-zA-Z/!?]", value):
        parser = _OldLogo()
        parser.feed(value)
        parser.close()
        return parser.image, " ".join(parser.text.split())
    return "", value


def alias(line):
    """
    The address (or range) and the name of a line of IP_ALIASES. An IPv6 address is in brackets, as in a URL.

    >>> alias("10.0.0.1:nas"), alias("[2001:db8::5]:the nas: old"), alias("10.0.0.1")
    (('10.0.0.1', 'nas'), ('2001:db8::5', 'the nas: old'), ('10.0.0.1', ''))
    """

    match = re.match(r"\A\[([^\]]*)\]:?(.*)\Z", line, re.S)
    address, name = match.groups() if match else line.partition(":")[::2]
    return address.strip(), name.strip()


MAX_ALIASES = 65536                 # each is kept in memory and sent with the page


def _check_lines(name, lines):
    if name == "IP_ALIASES":
        from core.addr import expand_range
        total = 0
        for line in lines:
            address = alias(line)[0]
            total += len(expand_range(address) if re.search(r"[/-]", address) else (line,))
            if total > MAX_ALIASES:
                return "has more than %d addresses" % MAX_ALIASES
    for line in lines:
        if name == "IP_ALIASES" and not all(alias(line)):
            return "needs both an IP address and a name for '%s'" % line
        if name == "ALERT_MUTED" and not all(_.strip() for _ in line.partition(";")):
            return "needs both a device and a trail for '%s'" % line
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
    (None, 'must be a number from 1 to 65535', "must be 'true' or 'false'")
    >>> check("DISABLED_TRAILS_INFO_REGEX", "a|")
    'matches every trail, so nothing would be detected'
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
        return "must be a single line"
    if option.kind == "bool":
        return None if truth(value) is not None else "must be 'true' or 'false'"
    if option.kind in ("int", "float"):
        return _check_number(option, value)
    if option.kind == "choice":
        return None if value.lower() in option.choices else "must be one of: %s" % ", ".join(option.choices)
    if option.kind == "list":
        wrong = [_item for _item in re.split(r"[,\s]+", value) if _item and option.choices and _item.lower() not in option.choices]
        return "contains unknown names: %s. Possible names: %s" % (", ".join(wrong), ", ".join(option.choices)) if wrong else None
    if option.kind == "regex":
        return _check_regex(name, value)
    if option.kind == "url":
        return None if re.match(r"\Ahttps?://[^\s/]+", value) else "must start with http:// or https://"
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
        return ("/" in value or _check_network(value.split("%")[0])) and "'%s' is not a valid IP address. Use for example 0.0.0.0" % value
    if option.kind == "size":
        return None if re.match(r"\A\d+\s*([kmg]b?|%)?\Z", value, re.I) else "must be a size such as 128MB or 10%"
    if option.kind == "file":
        return None if "$" in value or os.path.isfile(os.path.expanduser(value)) else "there is no file '%s'" % value
    return _check_text(name, value)


def check_together(raw):
    """[(name, problem)] of values that are fine alone but not with each other. `raw`: every value in force."""

    problems = [(name, "cannot be empty") for name in REQUIRED if not raw.get(name)]
    if truth(raw.get("USE_SSL") or "") and not raw.get("SSL_PEM"):
        problems.append(("SSL_PEM", "is required for HTTPS"))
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
                    text += " Values: %s." % ", ".join("`%s` (%s)" % _ if _[0].replace("_", " ") != _[1].lower() else "`%s`" % _[0] for _ in zip(option.choices, option.words))
                if option.example:
                    text += " Example: `%s`" % option.example
                lines.append("| `%s` | %s | %s%s |" % (option.name, text.replace("|", "\\|").replace("<", "&lt;"), default.replace("|", "\\|"), " %s" % option.unit if option.unit else ""))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(markdown(), end="")
