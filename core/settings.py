#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import ipaddress
import os
import platform
import re
import socket
import stat
import struct
import subprocess
import sys
import time

from core.addr import addr_to_int
from core.addr import canonical_ip_trail
from core.compat import is_decimal
from core import options
from core import store
from core import users
from core.addr import expand_range
from core.addr import make_mask
from core.attribdict import AttribDict
from core.colorized import init_output
from core.trailsdict import TrailsDict
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
import urllib as _urllib

NAME = "Maltrail"
VERSION = "4.0"
HOMEPAGE = "https://maltrail.github.io"
PLATFORM = os.name
IS_WIN = PLATFORM == "nt"
IS_LINUX = "linux" in PLATFORM
IS_SENSOR = "sensor" in sys.argv[0]
USER_AGENT = "%s/%s (%s/py%s/%s)" % (NAME, VERSION, re.sub(r"\d$", "", sys.platform), sys.version.split(' ')[0], platform.machine().lower() or "x%d" % (struct.calcsize('P') * 8))
DATE_FORMAT = "%Y-%m-%d"
ROTATING_CHARS = ('\\', '|', '|', '/', '-')
TIMEOUT = 30
UNICODE_ENCODING = "utf8"
FRESH_IPCAT_DELTA_DAYS = 10
REFERENCE_DATA_DELAY = 300  # seconds from the server's start to its first refresh of citations, countries and DROP; longer than a test server lives, so a test run downloads nothing
USERS_DIR = os.path.join(os.path.expanduser("~"), ".%s" % NAME.lower())
DEFAULT_TRAILS_FILE = os.path.join(USERS_DIR, "trails.csv")
# Spamhaus DROP: netblocks that Spamhaus's investigators found are leased or stolen by spam and
# cyber-crime operations. Refreshed like ipcat and the geo tables rather than committed like
# worst_asns.txt, because Spamhaus republishes continuously - the list moved the day this landed.
# A bundled seed keeps an air-gapped or first-run install from having none at all.
FRESH_DROP_DELTA_DAYS = 3
DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"
DROP6_URL = "https://www.spamhaus.org/drop/drop_v6.json"
DROP_FILE = os.path.join(USERS_DIR, "drop.txt")
IPCAT_CSV_FILE = os.path.join(USERS_DIR, "ipcat.csv")
IPCAT_SQLITE_FILE = os.path.join(USERS_DIR, "ipcat.sqlite")
IPCAT_URL = "https://raw.githubusercontent.com/growlfm/ipcat/master/datacenters.csv"
CHECK_CONNECTION_URL = "https://www.github.com"
CHECK_CONNECTION_MAX_RETRIES = 3
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
HTTP_DEFAULT_PORT = 8338
HTTP_TIME_FORMAT = "%a, %d %b %Y %H:%M:%S GMT"  # Reference: http://stackoverflow.com/a/225106
CEF_FORMAT = "{syslog_time} {host} CEF:0|{device_vendor}|{device_product}|{device_version}|{signature_id}|{name}|{severity}|{extension}"
SESSION_COOKIE_NAME = "%s_sessid" % NAME.lower()
SESSION_COOKIE_FLAG_SAMESITE = True
SNAP_LEN = 2000
FALLBACK_PHYSMEM = 256 * 1024 * 1024  # assumed when the OS will not report total memory (sizing only)
BLOCK_LENGTH = 1 + 2 + 4 + 4 + 4 + SNAP_LEN  # primitive mutex + short for packet size + int for sec + int for usec + int for IP offset + max packet size
SHORT_SENSOR_SLEEP_TIME = 0.00001
REGULAR_SENSOR_SLEEP_TIME = 0.001
LOAD_TRAILS_RETRY_SLEEP_TIME = 60
UNAUTHORIZED_SLEEP_TIME = 5
NO_SUCH_NAME_PER_HOUR_THRESHOLD = 20
NO_BLOCK = -1
END_BLOCK = -2
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HTML_DIR = os.path.join(ROOT_DIR, "html")
PING_RESPONSE = "pong"
MAX_NOFILE = 65000
CAPTURE_TIMEOUT = 100  # ms
MAX_HELP_OPTION_LENGTH = 18
CONFIG_FILE = os.path.join(ROOT_DIR, "maltrail.conf")

# Attack-map geolocation: IPv4 -> ISO country, built from public-domain RIR delegation stats. A snapshot ships in
# data/ (first-run / air-gap seed); when online it's rebuilt into USERS_DIR on the update cycle (like ipcat). geo.py
# prefers the runtime copy and falls back to the bundled one. Country allocations drift slowly -> a long refresh cadence.
FRESH_GEO_DELTA_DAYS = 30
GEO_IP2CC_BUNDLED_FILE = os.path.join(ROOT_DIR, "data", "ip2cc.csv.gz")
GEO_IP2CC_FILE = os.path.join(USERS_DIR, "ip2cc.csv.gz")
GEO_IP2CC6_BUNDLED_FILE = os.path.join(ROOT_DIR, "data", "ip2cc6.csv.gz")
GEO_IP2CC6_FILE = os.path.join(USERS_DIR, "ip2cc6.csv.gz")
# Retro-hunt (/hunt): historical IOC sweep across daily logs. Hard bounds so a broad query can't self-DoS the server -
# scan is streamed + newest-first, stops at whichever limit hits first and reports truncated=true.
HUNT_MAX_DAYS = 365          # never scan more than this many (most-recent) daily logs
HUNT_TIME_BUDGET = 10.0      # seconds of wall-clock scanning before returning partial results (override per-deployment with HUNT_TIME_BUDGET in the config; slow storage may want more)
HUNT_MAX_SAMPLES = 200       # cap on returned sample matches, all rendered by the UI (a day the budget cut short is reported in "partial", NOT in "counts" - see _hunt)
CONTACTS_TIME_BUDGET = 2.0   # seconds of reading logs for the devices of one name, asked for on every threat opened
MAX_CONTACTS = 200           # devices listed for one name or address
HUNT_MIN_QUERY = 3           # reject shorter queries (a 1-2 char substring would match ~everything)

# Condensed observable store (LOG_DIR/meta.sqlite): one cumulative aggregate row per observable
# (domain/ip) with first_seen/last_seen/count -> novelty + retro-hunt of newly-known IOCs against
# pre-detection traffic, WITHOUT storing raw traffic. See core/meta.py. The master switch
# USE_CONDENSED_STORAGE is a maltrail.conf boolean (default on; a 2x10G operator can turn it off).
META_DB_FILENAME = "meta.sqlite"
CONDENSED_FLUSH_PERIOD = 300         # seconds between flushes into SQLite: each rewrites up to ~2x the file (scattered pages + journal), so 60 s was ~100 GB/day at 2M rows
CONDENSED_MAX_WINDOW_KEYS = 200000   # per-flush-window distinct-observable cap (RAM guard vs a DGA burst)
META_MAX_ROWS = 2000000              # smart score-prune triggers above this row budget (~64 MB at 32 B/row)

RIR_DELEGATED_URLS = (
    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
    "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-extended-latest",
    "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
)
SYSTEM_LOG_DIR = "/var/log" if not IS_WIN else "C:\\Windows\\Logs"
DEFAULT_EVENT_LOG_PERMISSIONS = stat.S_IREAD | stat.S_IWRITE | stat.S_IRGRP | stat.S_IROTH
DEFAULT_ERROR_LOG_PERMISSIONS = stat.S_IREAD | stat.S_IWRITE | stat.S_IRGRP | stat.S_IROTH
HOSTNAME = socket.gethostname()
PROXIES = {}
DISABLED_CONTENT_EXTENSIONS = (".py", ".pyc", ".md", ".txt", ".bak", ".conf", ".zip", "~")
CONTENT_EXTENSIONS_EXCLUSIONS = ("robots.txt",)
CONDENSE_ON_INFO_KEYWORDS = ("attacker", "reputation", "scanner", "user agent", "tor exit", "port scanning", "potential infection")
CONDENSED_EVENTS_FLUSH_PERIOD = 10
MAX_CONDENSED_EVENTS = 1000  # NOTE: per (src_ip, trail) cap so a flood of condensable events can't grow the buffer without bound between flushes
LOW_PRIORITY_INFO_KEYWORDS = ("reputation", "attacker", "spammer", "abuser", "malicious", "dnspod", "nicru", "crawler", "compromised", "bad history")
HIGH_PRIORITY_INFO_KEYWORDS = ("mass scanner", "ipinfo")
HIGH_PRIORITY_REFERENCES = ("(static)", "(custom)")
CONSONANTS = "bcdfghjklmnpqrstvwxyz"
BAD_TRAIL_PREFIXES = ("127.", "192.168.", "localhost")
LOCALHOST_IP = {4: "127.0.0.1", 6: "::1"}
POTENTIAL_INFECTION_PORTS = (135, 139, 445, 1433, 3389, 6379, 6892, 6893, 6901)
# The same, but only towards the internet: what a hacked camera, router or TV box looks for (Mirai and its copies)
SWEEP_PORTS = (22, 23, 81, 2323, 5555, 5900, 7547, 8080, 8443, 8728, 37215, 52869, 60001)
# Last labels that are NOT public namespace, so a query for one is local noise rather than a lookup.
# "dev" and "int" were removed: both are delegated, publicly-registrable TLDs. .dev has been on
# sale since March 2019 (Google Registry, whole TLD HSTS-preloaded), and the local-development
# convention it used to stand for moved to .test - which is RFC 6761 reserved and stays here. While
# "dev" was on this list every query for a .dev name was discarded BEFORE the trail lookup, so the
# 7,658 .dev trails in a current set could never match however exactly they were listed.
IGNORE_DNS_QUERY_SUFFIXES = set(("arpa", "local", "guest", "intranet", "corp", "home", "lan", "intra", "intran", "workgroup", "localdomain", "url", "alienvault", "example", "internal", "localnet", "test"))
VALID_DNS_NAME_REGEX = r"\A[a-zA-Z0-9._-]*\.[a-zA-Z0-9-]+\Z"  # Reference: http://stackoverflow.com/a/3523068 (underscore: legal in a queried name - SRV/_dmarc/DKIM - and used by dynamic-DNS hosts, 134 static trails were unreachable without it; still rejected in the last label, where no real TLD has one)
SUSPICIOUS_CONTENT_TYPES = ("application/vnd.ms-htmlhelp", "application/x-bsh", "application/x-chm", "application/x-ms-shortcut", "application/x-sh", "application/x-shellscript", "application/hta", "text/x-scriptlet", "text/x-sh", "text/x-shellscript", "application/x-ms-vsto")
SUSPICIOUS_DIRECT_DOWNLOAD_EXTENSIONS = set((".apk", ".bin", ".class", ".chm", ".dll", ".egg", ".exe", ".hta", ".hwp", ".lnk", ".msi", ".pif", ".ps1", ".pyz", ".scr", ".sct", ".vsto", ".wbk", ".xpi"))
WHITELIST_DIRECT_DOWNLOAD_KEYWORDS = ("cgi", "/scripts/", "/_vti_bin/", "/bin/", "/pub/softpaq/", "/bios/", "/pc-axis/")
SUSPICIOUS_HTTP_REQUEST_REGEXES = (
    ("potential sql injection", r"information_schema|sysdatabases|sysusers|floor\(rand\(|ORDER BY \d+|\bUNION\s+(ALL\s+)?SELECT\b|\b(UPDATEXML|EXTRACTVALUE)\(|\bCASE[^\w]+WHEN.*THEN\b|\bWAITFOR[^\w]+DELAY\b|\bCONVERT\(|VARCHAR\(|\bCOUNT\(\*\)|\b(pg_)?sleep\(|\bSELECT\b.*\bFROM\b.*\b(WHERE|GROUP|ORDER)\b|\bSELECT \w+ FROM \w+|\b(AND|OR|SELECT)\b.*/\*.*\*/|/\*.*\*/.*\b(AND|OR|SELECT)\b|\b(AND|OR)[^\w]+\d+['\") ]?[=><]['\"( ]?\d+|ODBC;DRIVER|\bINTO\s+(OUT|DUMP)FILE|\bDROP[^\w]+(TABLE|DATABASE)\b"),
    ("potential xml injection", r"/text\(\)='"),
    ("potential php injection", r"<\?php|php://input"),
    ("potential ldap injection", r"\(\|\(\w+=\*"),
    ("potential xss injection", r"<script.*?>|\balert\(|(alert|confirm|prompt)\((\d+|document\.|response\.write\(|[^\w]*XSS)|on(mouseover|error|focus|transitionend)=[^&;\n]+\("),
    ("potential xxe injection", r"\[<!ENTITY"),
    ("potential ssti injection", r"\${[^&]+\}|\$\{\{[^&]+\}\}"),
    ("potential data leakage", r"im[es]i=\d{15}|iccid=[a-zA-Z0-9]{18,22}|(mac([aA]ddress)?|sid)=([0-9a-f]{2}:){5}[0-9a-f]{2}|sim=\d{20}|([a-z0-9_.+-]+@[a-z0-9-.]+\.[a-z]+\b.{0,100}){4}|(telnum|telcompany)=[a-zA-Z0-9-]+"),
    ("config file access", r"\.ht(access|passwd)|\bwp-config\.php|/\.env\b|/\.git/(config|head|index)\b|\bweb\.config\b|/\.aws/(credentials|config)\b|/\.ssh/(id_\w+|authorized_keys)\b|/\.docker/config\.json"),
    ("potential remote code execution", r"\$_(REQUEST|GET|POST)\[|xp_cmdshell|shell_exec|exec_code|shell:::\{|oscmd\(|\bping(\.exe)? -[nc] \d+|timeout(\.exe)? /T|tftp -|wget[ +]http|curl[ +]-O|sh[ +]/tmp/|touch[ +]/tmp/|cmd\.exe|/bin/(ba)?sh\b|/sbin/launchd\b|2>&1|\b(cat|ls) /|chmod [0-7]{3,4}\b|chmod +x\b|base64 -d|nc -l -p \d+|>\s*/dev/null|-d (allow_url_include|safe_mode|auto_prepend_file)|ms-msdt:|mhtml:ftp:|jndi:(corba|dns|http|iiop|n(d|i)s|ldap[s]?|rmi):?|base64:JHtqbmRp|ipconfig|net (config|view)|nltest|netsh (firewall|wlan)|\$\{IFS\}|getRuntime\(\)\.exec\(|\.execSync\(|freemaker\.template\.utility\.Execute\(\)\.exec\(|\bpowershell(\.exe)?\s+[-/]|\biex\s*\(|\.downloadstring\(|/dev/(tcp|udp)/|\bbash\s+-i\b|_memberaccess|class\.module\.classloader|java\.lang\.(runtime|processbuilder)\b|\b(system|passthru|popen|proc_open)\(\s*['\"]|[;|`]\s*(id|whoami|uname\s+-a)(\s|;|\||`|$)|httpcontext\.current"),
    ("potential ssrf", r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200/latest"),
    ("potential directory traversal", r"(\.{2,}[/\\]+){3,}|/etc/(group|passwd|shadow|issue|hostname|hosts|sudoers)|[/\\](boot|system|win)\.ini|[/\\]system32\b|%SYSTEMROOT%|%2e%2e(%2f|%5c|/|\\)|\.\.%(2f|5c)|\.\.;/|/proc/self/(environ|cmdline|maps)\b"),
    ("potential web scan", r"(acunetix|injected_by)_wvs_|SomeCustomInjectedHeader|some_inexistent_file_with_long_name|testasp\.vulnweb\.com/t/fit\.txt|www\.acunetix\.tst|\.bxss\.me|thishouldnotexistandhopefullyitwillnot|OWASP%\d+ZAP|chr\(122\)\.chr\(97\)\.chr\(112\)|Vega-Inject|VEGA123|vega\.invalid|PUT-putfile|w00tw00t|muieblackcat"),
    ("potential dns changer", r"\b(dhcpPriDns|dhcpSecDns|staticPriDns|staticSecDns|staticThiDns|PriDnsv6|SecDnsv6|ThiDnsv6|staticPriDnsv6|staticSecDnsv6|staticThiDnsv6|dnsipv4|dns2ipv4|dnsipv6|dns2ipv6|pppoePriDns|pppoeSecDns|wan_dns1|wan_dns2|dnsPrimary|dnsSecondary|dnsDynamic|dnsRefresh|DNS_FST|DNS_SND|dhcpPriDns|dhcpSecDns|dnsserver|dnsserver1|dnsserver2|dns_server_ip_1|dns_server_ip_2|dns_server_ip_3|dns_server_ip_4|dns1|dns2|dns3|dns4|dns1_1|dns1_2|dns1_3|dns1_4|dns2_1|dns2_2|dns2_3|dns2_4|wan_dns_x|wan_dns1_x|wan_dns2_x|wan_dns3_x|wan_dns4_x|wan_dnsenable_x|dns_status|p_DNS|a_DNS|uiViewDns1Mark|uiViewDns2Mark|uiViewDNSRelay|is_router_as_dns|Enable_DNSFollowing|domainserverip|DSEN|DNSEN|dnsmode|dns%5Bserver1%5D|dns%5Bserver2%5D)=")
)
SUSPICIOUS_HTTP_PATH_REGEXES = (
    ("non-existent page", r"defaultwebpage\.cgi"),
    ("potential web scan", r"inexistent_file_name\.inexistent|test-for-some-inexistent-file|long_inexistent_path|some-inexistent-website\.acu")
)
SUSPICIOUS_HTTP_REQUEST_PRE_CONDITION = ("?", "..", ".ht", "=", " ", "'", "/.", "config", "/proc/", "%2e", "%2E")
SUSPICIOUS_DIRECT_IP_URL_REGEX = r"\A[\w./-]*/[\w.]*\b(aarch|amd64\b|arm(\b|v?\d)|arcle-(750d|hs38)|exploit|m68k?\b|m[i1]ps\w{0,4}\b|mpsl\w?\b|pcc|powerp{1,2}c|pp-?c|riscv\w{0,3}\b|root|s390\w?\b|x86|x32|x64|i\d{1,2}\b|i386|i486|i586|i686|sparc|sh\b|wtf|yarn|zte)\Z"
SUSPICIOUS_PROXY_PROBE_PRE_CONDITION = ("probe", "proxy", "echo", "check")
SUSPICIOUS_HTTP_REQUEST_FORCE_ENCODE_CHARS = dict((_, _urllib.parse.quote(_)) for _ in "( )\r\n")
SUSPICIOUS_UA_REGEX = ""
OBSOLETE_UA_REGEX = r"(?i)windows NT [3-5]\.\d+|windows (3\.\d+|95|98|xp)|MSIE [1-6]\.\d+|Navigator/|Safari/[1-4]|Opera/[1-3]|Firefox/1?[0-9]\.|Android [1-3]\.\d+|iPhone OS [1-4]_\d+|Mac OS X 10\.[0-4]\.|Chrome/[1-2]?\d\.|BlackBerry ?[0-7]"
GENERIC_SINKHOLE_REGEX = r"(?im)^(X-Sinkhole|Server): (malware-?)?sinkhole|\bSinkholed? by |^(X-Sinkholed?(-Domain)?|X-Zinkhole|X-Sinkhole):| a malware sinkhole|\bSinkhole( Project)?</title>|This is a sinkhole|bots party hard|computers connecting to this sinkhole| Sinkhole by |^Set-Cookie: snkz=|^Server: Apache [0-9.]+/SinkSoft|^Location:[^\n]+\.sinkdns\.org:80"
WORST_ASNS = {}
WORST_ASNS6 = []   # [(ipaddress.IPv6Network, name)]
# (start, end) integer intervals, sorted - bisect, not the first-octet bucket WORST_ASNS uses.
# DROP prefixes run from /12 to /24, so one bucket per leading octet would put a /12 in sixteen of
# them, and the v6 list has no leading octet to bucket on at all.
DROP_RANGES = []
DROP6_RANGES = []
BOGON_IPS = {"::1"}
BOGON_RANGES = {}
CDN_RANGES = {}
WHITELIST_HTTP_REQUEST_PATHS = ("fql", "yql", "../images/", "../themes/", "../design/", "../scripts/", "../assets/", "../core/", "../js/", "/gwx/")
WHITELIST_UA_REGEX = r"AntiVir\-NGUpd|TMSPS|AVGSETUP|SDDS|Sophos|Symantec|internal dummy connection|Microsoft\-CryptoAPI|virustotalcloud"

# --- DNS tunneling -------------------------------------------------------------------------
#
# Deliberately hard to trip. A tunnel and a reputation lookup are close to indistinguishable from
# query shape alone: both send high-entropy, never-repeated, long labels to one zone, in volume.
# `<sha256>.avqs.mcafee.com`, `<base32>.sophosxl.net` and every DNSBL query look exactly like
# somebody exfiltrating data, which is why an entropy-and-length detector on its own is a machine
# for generating tickets about the antivirus.
#
# So this fires only on the CONJUNCTION below, and never on a whitelisted zone. Missing a quiet
# tunnel is the intended trade: a heuristic an operator mutes in week one detects nothing at all.
DNS_TUNNELING_MIN_QUERIES = 150         # to ONE zone from ONE host inside the window
DNS_TUNNELING_MIN_DISTINCT_PCT = 95     # a tunnel never repeats a name; a DNSBL does
DNS_TUNNELING_MIN_LONG_PCT = 90         # nearly every query must be carrying a payload
DNS_TUNNELING_MIN_LABEL = 20            # shorter than this cannot carry useful bandwidth
DNS_TUNNELING_MIN_ENTROPY_X100 = 300    # bits/char x100: base32 ~500, hex ~400, English ~200
DNS_TUNNELING_MIN_BYTES = 6144          # total encoded bytes - a tunnel MOVES something
DNS_TUNNELING_MIN_SPAN = 120            # seconds between first and last query: a burst is not a session
DNS_TUNNELING_WINDOW = 900              # accumulation window

# Zones whose ORDINARY traffic is a long, high-entropy, never-repeated label per query: antivirus
# and URL-reputation services, DNS blocklists, CDNs and object stores. Their normal operation is
# shaped exactly like data exfiltration and exactly like a DGA.
#
# data/whitelist.txt covers most of these for the whole engine already. This list exists for the
# ones it does not, and so that a detector this specific carries its own reasons rather than
# depending on an unrelated file staying complete.
HASH_LABEL_SERVICE_ZONES = (
    "sophosxl.net", "sophos.com", "mcafee.com", "avqs.mcafee.com", "avts.mcafee.com",
    "kaspersky-labs.com", "kaspersky.com", "nod32.com", "eset.com", "trendmicro.com",
    "sophosupd.com", "avira-update.com", "avast.com", "avg.com", "bitdefender.net",
    "clamav.net", "virustotal.com", "opendns.com", "umbrella.com", "webroot.com",
    "spamhaus.org", "spamcop.net", "sorbs.net", "barracudacentral.org", "surbl.org",
    "uribl.com", "abuseat.org", "senderbase.org", "mailspike.net", "invaluement.com",
    "akamai.net", "akamaiedge.net", "cloudfront.net", "azureedge.net", "windows.net",
    "amazonaws.com", "a2z.com", "aws.dev", "max.com", "googleapis.com", "googleusercontent.com",
    "1e100.net", "cdn77.org", "fastly.net",
    "_domainkey", "_dmarc", "_spf", "acme-challenge",
)
LOCAL_SUBDOMAIN_LOOKUPS = ("wpad", "autodiscover", "_ldap._tcp")
SESSIONS = {}
NO_SUCH_NAME_COUNTERS = {}  # this won't be (expensive) shared in multiprocessing run (hence, the threshold will effectively be n-times higher)
SESSION_ID_LENGTH = 16
SESSION_EXPIRATION_HOURS = 24
IPPROTO_LUT = dict(((getattr(socket, _), _.replace("IPPROTO_", "")) for _ in dir(socket) if _.startswith("IPPROTO_")))
DEFLATE_COMPRESS_LEVEL = 9
PORT_SCANNING_THRESHOLD = 10
WEB_SCANNING_THRESHOLD = 10
INFECTION_SCANNING_THRESHOLD = 32
MAX_CACHE_ENTRIES = 1000
ALERT_POLL_PERIOD = 2                   # seconds between reads of the day's log by core/alert.py
ALERT_TIMEOUT = 10                      # seconds one webhook POST may take before it counts as failed
MAX_ALERT_QUEUE = 1000                  # alerts held while the webhook is failing; the oldest go first
ALERT_SEVERITY_ORDER = ("low", "medium", "high")
MAX_ALERT_THROTTLE_KEYS = 10000         # bound on the (day, threat) alert throttle table
SENSOR_STALE_AFTER = 900                # seconds without a heartbeat before a sensor counts as silent (two missed at the 300 s default); /sensors hands it to the dashboard
SENSOR_DROP_ALERT = 0.01                # alert when a sensor's capture drops more than this fraction of packets over SENSOR_DROP_WINDOW
SENSOR_DROP_WINDOW = 3600               # seconds the drop ratio is measured over (from heartbeat counters)
SENSOR_IDLE_AFTER = 1800                # seconds without a single packet before a running sensor counts as blind (unplugged mirror port, wrong interface)
SENSOR_UNWRITTEN_FOR = 3600             # how long events that a sensor could not save are shown and count as a problem
MIN_TRAILS = 100000                     # the static set alone has 2 million: with 'STATIC_TRAILS_URL' fewer than this are a damaged file
SENSOR_FORGET_AFTER = 7 * 86400         # a sensor silent this long is taken as retired: dropped from LOG_DIR/sensors.json, never alerted on
MMAP_ZFILL_CHUNK_LENGTH = 1024 * 1024
HOURLY_SECS = 1 * 60 * 60
DAILY_SECS = 24 * 60 * 60
DNS_EXHAUSTION_THRESHOLD = 1000
SUSPICIOUS_DOMAIN_CONSONANT_THRESHOLD = 9
SUSPICIOUS_DOMAIN_ENTROPY_THRESHOLD = 3.5
WHITELIST = set()
WHITELIST_RANGES = set()
WHITELIST6_RANGES = []
IGNORE_EVENTS = set()
STATIC_IPCAT_LOOKUPS = {"shadowserver.org": ("184.105.139.66-184.105.139.126", "184.105.247.194-184.105.247.254", "74.82.47.1-74.82.47.63", "216.218.206.66-216.218.206.126"), "labs.rapid7.com": ("71.6.216.32-71.6.216.63",), "shodan.io": ("66.240.192.138", "66.240.236.119", "71.6.135.131", "71.6.165.200", "71.6.167.142", "82.221.105.6", "82.221.105.7", "85.25.43.94", "85.25.103.50", "93.120.27.62", "104.131.0.69", "104.236.198.48", "162.159.244.38", "188.138.9.50", "198.20.69.74", "198.20.69.98", "198.20.70.114", "198.20.87.98", "198.20.99.130", "208.180.20.97", "209.126.110.38"), "eecs.umich.edu": ("141.212.121.0-141.212.121.255", "141.212.122.0-141.212.122.255"), "netsec.colostate.edu": ("129.82.138.12", "129.82.138.31", "129.82.138.32", "129.82.138.33", "129.82.138.34", "129.82.138.44"), "ant.isi.edu": ("128.9.168.98", "203.178.148.18", "203.178.148.19"), "eecs.berkeley.edu": ("169.229.3.89", "169.229.3.90", "169.229.3.91", "169.229.3.92", "169.229.3.93", "169.229.3.94"), "openresolverproject.org": ("204.42.253.2", "204.42.254.5"), "opensnmpproject.org": ("204.42.253.130",), "openntpproject.org": ("204.42.253.131",), "openssdpproject.org": ("204.42.253.132",), "projectblindferret.com": ("107.150.52.82-107.150.52.86",), "kudelskisecurity.com": ("185.35.62.0-185.35.62.255",), "riskiq.com": ("64.125.239.0-64.125.239.255",), "comsys.rwth-aachen.de": ("137.226.113.0-137.226.113.63",), "sba-research.org": ("98.189.26.18",)}

# Reference: https://gist.github.com/ryanwitt/588678
DLT_OFFSETS = {0: 4, 1: 14, 6: 22, 7: 6, 8: 16, 9: 4, 10: 21, 117: 48, 12 if sys.platform.find('openbsd') != -1 else 108: 4, 14 if sys.platform.find('openbsd') != -1 else 12: 0, 113: 16}

try:
    import multiprocessing
    CPU_CORES = multiprocessing.cpu_count()
except ImportError:
    CPU_CORES = 1

# Every option name the parsers accept - everything `core/`, `server.py` and the sensor read
# from maltrail.conf, plus the array sections.
# Anything else in the file is almost certainly a typo: a silently ignored
# 'USE_CONDESND_STORAGE' looks configured while disabling its feature entirely.
# Static trail lists that ship with the ENGINE rather than with the content repository. They are
# curated reference data - one commit each in eight months, the same shape as worst_asns.txt - but
# they are trails, not filters: they contribute 19,942 keys that fire. Anything that gates trail
# content has to walk them too, or the noisiest detection class in the product is the one class
# with no gate on it.
# mass_scanner_cidr.txt is deliberately NOT here. It is mass_scanner.txt rounded to networks -
# its own header says it exists so fewer blackhole routes are needed - and it is published for the
# firewall/redistribution consumers that fetch the raw file. Merged into trails.csv it did nothing:
# a trail is matched by exact string, so a "5.63.151.0/24" key is never what a packet's address
# renders as, and 1,093 entries sat in every deployment's trail set matching nothing. Expanding it
# instead would have added 1,316,104 addresses nobody observed scanning - 79x the 16,842 in
# mass_scanner.txt, which already carries the addresses that WERE observed.
LOCAL_STATIC_TRAIL_FILES = ("mass_scanner.txt", "detection_test.txt")

KNOWN_CONFIG_OPTIONS = frozenset(set(options.BY_NAME) | set(options.DEPRECATED) | set(options.INTERNAL) | {"USERS"})

config = AttribDict({"TRAILS_FILE": DEFAULT_TRAILS_FILE})
trails = TrailsDict()

def _get_total_physmem():
    retval = None

    try:
        if IS_WIN:
            output = subprocess.check_output(['wmic', 'computersystem', 'get', 'TotalPhysicalMemory'], universal_newlines=True)
            retval = int(output.strip().splitlines()[-1].strip())
        else:
            with open("/proc/meminfo") as f:
                retval = 1024 * int(re.search(r"(?i)MemTotal:\s+(\d+)\skB", f.read()).group(1))
    except Exception:
        pass

    if not retval:
        try:
            import psutil
            retval = psutil.virtual_memory().total
        except Exception:
            pass

    if not retval:
        try:
            with open("/var/run/dmesg.boot") as f:
                retval = int(re.search(r"real mem(ory)?\s*=\s*(\d+) ", f.read()).group(2))
        except Exception:
            pass

    if not retval:
        try:
            output = subprocess.check_output(['sysctl', '-n', 'hw.memsize'], universal_newlines=True, stderr=subprocess.PIPE)
            retval = int(output.strip())
        except Exception:
            pass

    if not retval:
        try:
            # Fallback to original sysctl regex method for other BSD systems
            output = subprocess.check_output("sysctl hw", shell=True, stderr=subprocess.STDOUT, universal_newlines=True)  # nosec B602
            retval = int(re.search(r"hw\.(physmem|memsize):\s*(\d+)", output).group(2))
        except Exception:
            pass

    if not retval:
        try:
            retval = 1024 * int(re.search(r"\s+(\d+) K total memory", subprocess.check_output("vmstat -s", shell=True, stderr=subprocess.STDOUT, universal_newlines=True)).group(1))  # nosec B602
        except Exception:
            pass

    if not retval:
        try:
            retval = int(re.search(r"Mem:\s+(\d+)", subprocess.check_output("free -b", shell=True, stderr=subprocess.STDOUT, universal_newlines=True)).group(1))  # nosec B602
        except Exception:
            pass

    if not retval:
        if IS_LINUX:
            try:
                retval = 1024 * int(re.search(r"KiB Mem:\s*\x1b[^\s]+\s*(\d+)", subprocess.check_output("top -n 1", shell=True, stderr=subprocess.STDOUT, universal_newlines=True)).group(1))  # nosec B602
            except Exception:
                pass

    return retval

def coerce_option(name, value, environment=False):
    """
    The value the code works with, from the text (or lines) an option is written as. $NAME is any variable
    only in a maltrail.conf, which root wrote (`environment`). In the settings, which a web admin changes,
    it could show the passwords that a container has in its environment.
    """

    if isinstance(value, list):
        if name != "IP_ALIASES":
            return list(value)
        retval = []
        for line in value:
            address, alias = options.alias(line)
            if any(_ in address for _ in ('/', '-')):
                addresses = expand_range(address)
                if len(retval) + len(addresses) > options.MAX_ALIASES:
                    print("[!] 'IP_ALIASES' names more than %d addresses, '%s' is left out" % (options.MAX_ALIASES, line))
                    continue
                retval.extend("%s:%s" % (addr, alias) for addr in addresses)
            else:
                retval.append(line)
        return retval

    if name.startswith(options.BOOL_PREFIXES):
        if value and value.lower() not in ("0", "1", "false", "true"):
            # NOTE: surface non-boolean switch values (e.g. 'USE_SSL yes') instead of silently treating them as
            # false - a silent USE_SSL=off is exactly the kind of misconfig that goes unnoticed
            print("[!] '%s' can be true or false and is '%s', so it counts as false" % (name, value))
        return value.lower() in ("1", "true")

    # a name, path, address or secret stays text: 'LOG_SERVER_SECRET 123456' as an int broke every signed
    # datagram, 'SSL_PEM 8' and 'TRAILS_FILE 8' raised out of here, 'SENSOR_NAME 01' became 1, and with
    # 'IGNORE_EVENTS_REGEX 4444' re.compile() raised for every event the server received
    if is_decimal(value) and not re.search(r"(_FILE|_PEM|_DIR|LIST|_URL|_NAME|_SECRET|_KEY|_ADDRESS|_SERVER|_INTERFACE|_FILTER|_FORMAT|_OUT|_REGEX|_LOGO|DISABLED_FEEDS)\Z", name):
        return int(value)

    for match in re.finditer(r"\$([A-Z0-9_]+)", value):
        if match.group(1) in globals():
            value = value.replace(match.group(0), str(globals()[match.group(1)]))
        else:
            known = environment or match.group(1) in options.VARIABLES
            value = value.replace(match.group(0), os.environ.get(match.group(1), match.group(0)) if known else match.group(0))
    if name in ("USER_WHITELIST", "USER_IGNORELIST", "SSL_PEM"):
        value = os.path.expanduser(value)
    if name.endswith("_DIR"):
        value = os.path.realpath(os.path.join(ROOT_DIR, os.path.expanduser(value)))

    return value

def use_proxy(address):
    if address:
        PROXIES.update({"http": address, "https": address})
        opener = _urllib.request.build_opener(_urllib.request.ProxyHandler(PROXIES))
        _urllib.request.install_opener(opener)


def read_config(config_file):
    global config

    # nothing changed yet, so there is no settings.json: that means the defaults
    if not os.path.isfile(config_file) and os.path.abspath(config_file) != store.settings_path():
        sys.exit("[!] missing configuration file '%s'" % config_file)
    else:
        print("[i] settings: '%s'" % config_file)

    config.clear()

    try:
        raw = store.read(config_file)
    except (IOError, OSError) as ex:
        # NOTE: the only I/O here is the file read above; surface it clearly instead of silently proceeding with a
        # half/empty config (which would otherwise fail later with a misleading "missing mandatory option")
        sys.exit("[!] cannot read the settings '%s' (%s)" % (config_file, ex))
    except ValueError as ex:
        sys.exit("[!] %s" % ex)

    for name, value in raw.items():
        config[name] = coerce_option(name, value, not store.is_settings(config_file))

    # Same rule as taking such a file over (store.from_conf): a maltrail.conf from before 3.2 says nothing
    # about these, and up to 3.1 the trails came with the program. Read directly with '-c' (OPNsense's plugin,
    # anything that generates its own file) it got no STATIC_TRAILS_URL and so ~5% of the trails.
    if not store.is_settings(config_file) and not any(_ in raw for _ in options.SINCE_3_2):
        for name in options.SINCE_3_2:
            if options.BY_NAME[name].default is not None:
                config[name] = coerce_option(name, options.BY_NAME[name].default)

    for option in ("MONITOR_INTERFACE", "LOG_DIR"):
        if option not in config:
            sys.exit("[!] '%s' has to be set and is missing in '%s'" % (option, config_file))

    # BLACKLIST and BLACKLIST_<NAME> are open-ended by design: each name is served at /blacklist/<name>
    for name in sorted(_ for _ in config.keys() if _ not in KNOWN_CONFIG_OPTIONS and not re.match(r"BLACKLIST(_|\Z)", _)):
        # A typo'd name parses fine, coerces fine and is then ignored - the feature it was meant
        # to configure just stays off while the file looks correct. Warn rather than exit: an
        # older config meeting a newer Maltrail (or the reverse) must keep working.
        print("[!] there is no setting '%s', so it is ignored ('%s'). Is it a typo? 'maltrail settings' lists all of them" % (name, config_file))

    for entry in (config.USERS or []):
        # maxsplit=3: the netfilter (4th field) may legitimately contain ':' (e.g. an IPv6 "::" = "all"); a plain
        # split(':') would count >4 parts for such a valid entry and abort startup (must match the login parser).
        if len(entry.split(':', 3)) != 4:
            sys.exit("[!] invalid USERS entry '%s'" % entry)
        # it gave an empty dashboard every day, without a word
        networks = entry.split(':', 3)[3].strip()
        problem = networks not in users.EVERYTHING and users.networks_problem(networks)
        if problem:
            print("[!] user '%s': %s. That part is ignored" % (entry.split(':')[0].strip(), problem))
        # The passlib form of years ago ('$pbkdf2-sha256$29000$...'), not core/password.py's, which
        # has no leading '$'.
        if entry.split(':', 3)[1].strip().startswith('$'):
            sys.exit("[!] invalid USERS entry '%s'\n[?] (hint: regenerate the password field with 'python3 server.py --hash-password')" % entry)

    if config.SSL_PEM:
        config.SSL_PEM = config.SSL_PEM.replace('/', os.sep)

    if config.USER_WHITELIST:
        if ',' in config.USER_WHITELIST:
            print("[x] 'USER_WHITELIST' is the name of a file with your whitelist, not the list itself")
        else:
            _say_unreadable("USER_WHITELIST")
            read_whitelist()

    if config.USER_IGNORELIST:
        _say_unreadable("USER_IGNORELIST")
        read_ignorelist()

    if config.PROCESS_COUNT and not is_decimal(config.PROCESS_COUNT):
        # truthy guard: absent/empty still means the CPU count
        sys.exit("[!] wrong value for 'PROCESS_COUNT' ('%s')" % config.PROCESS_COUNT)

    config.PROCESS_COUNT = int(config.PROCESS_COUNT or CPU_CORES)

    if config.REMOTE_SEVERITY_REGEX is None:    # a short maltrail.conf: every event was medium, so no alert at "high" ever went out
        config.REMOTE_SEVERITY_REGEX = options.BY_NAME["REMOTE_SEVERITY_REGEX"].default

    if config.USE_CONDENSED_STORAGE is None:   # default on (absent switch -> None -> would be falsy)
        config.USE_CONDENSED_STORAGE = True


    if config.USE_MULTIPROCESSING:
        print("[x] 'USE_MULTIPROCESSING' is not used any more, 'PROCESS_COUNT' took its place")

    if config.DISABLE_LOCAL_LOG_STORAGE and not any((config.LOG_SERVER, config.SYSLOG_SERVER)):
        print("[x] events are saved nowhere: 'DISABLE_LOCAL_LOG_STORAGE' is on, and neither 'LOG_SERVER' nor 'SYSLOG_SERVER' is set. They are only printed")

    if config.UDP_ADDRESS is not None and config.UDP_PORT is None:
        sys.exit("[!] 'UDP_ADDRESS' needs 'UDP_PORT' too")

    if config.UDP_ADDRESS is None and config.UDP_PORT is not None:
        sys.exit("[!] 'UDP_PORT' needs 'UDP_ADDRESS' too")

    if config.UDP_PORT is not None and not is_decimal(config.UDP_PORT):
        # validate like HTTP_PORT below; otherwise a non-numeric typo (e.g. 'UDP_PORT 514a') stays a str and later
        # crashes with a cryptic "'<=' not supported between 'str' and 'int'" at server.py's `config.UDP_PORT <= 1024`
        sys.exit("[!] wrong value for 'UDP_PORT' ('%s')" % config.UDP_PORT)

    if not is_decimal(config.HTTP_PORT or "") and not IS_SENSOR:
        sys.exit("[!] wrong value for 'HTTP_PORT' ('%s')" % ("" if config.HTTP_PORT is None else config.HTTP_PORT))

    if not is_decimal(config.UPDATE_PERIOD or ""):
        sys.exit("[!] 'UPDATE_PERIOD' has to be set and is missing in '%s'" % config_file if config.UPDATE_PERIOD is None else "[!] wrong value for 'UPDATE_PERIOD' ('%s')" % config.UPDATE_PERIOD)

    # Regexes used where a bad one cannot be reported per use: REMOTE_SEVERITY_REGEX raised re.error out of
    # severity_of() for every event, DISABLED_TRAILS_INFO_REGEX out of every trail update (the server's and the
    # sensor's - both run core/update.py), so trails silently stopped refreshing. (FAIL2BAN_REGEX and
    # IGNORE_EVENTS_REGEX report a bad pattern where they are used and carry on.)
    for _option in ("REMOTE_SEVERITY_REGEX", "DISABLED_TRAILS_INFO_REGEX"):
        if config.get(_option):
            try:
                re.compile(config.get(_option))
            except (TypeError, re.error):
                sys.exit("[!] wrong value for '%s' ('%s')" % (_option, config.get(_option)))
    # one that matches the empty string ('ransom|phish|', a stray '|') matches every info, so it disabled every
    # feed and deleted every trail, static and custom: an install that starts cleanly and detects nothing
    if config.get("DISABLED_TRAILS_INFO_REGEX") and re.search(config.get("DISABLED_TRAILS_INFO_REGEX"), ""):
        sys.exit("[!] wrong value for 'DISABLED_TRAILS_INFO_REGEX' ('%s'): it matches every trail" % config.get("DISABLED_TRAILS_INFO_REGEX"))

    # Numbers read where a bad one cannot be reported: each consumer quietly fell back ('ALERT_THROTTLE 1d'
    # turned throttling off, 'LOG_SERVER_SKEW -1' the clock check, 'SESSION_EXPIRATION_HOURS 8h' was 24) or
    # crashed later ('IP_MINIMUM_FEEDS 3a' failed every trail update). Unset or empty keeps the default.
    for _option, _type, _low, _high in (("HTTP_PORT", int, 1, 65535), ("UDP_PORT", int, 1, 65535), ("UPDATE_PERIOD", int, 1, None),
                                         ("IP_MINIMUM_FEEDS", int, 1, None), ("ALERT_THROTTLE", int, 0, None), ("LOG_SERVER_SKEW", int, 0, None),
                                         ("MAX_CONNECTIONS_PER_IP", int, 1, None), ("MAX_LIVE_STREAMS", int, 1, None), ("MAX_REQUEST_THREADS", int, 1, None),
                                         ("SESSION_EXPIRATION_HOURS", float, 0.001, None), ("HUNT_TIME_BUDGET", float, 0.001, None),
                                         ("TRAIL_RELOAD_MIN_RATIO", float, 0, 1), ("HOME_LAT", float, -90, 90), ("HOME_LON", float, -180, 180)):
        _value = config.get(_option)
        if _value is None or _value == "" or (_option == "HTTP_PORT" and IS_SENSOR):
            continue
        try:
            _number = _type(_value)
        except (TypeError, ValueError):
            _number = None
        if _number is None or _number != _number or _number < _low or (_high is not None and _number > _high):
            sys.exit("[!] wrong value for '%s' ('%s'): expects %s %s" % (_option, _value, "a whole number" if _type is int else "a number",
                     "from %s to %s" % (_low, _high) if _high is not None else "of at least %s" % _low))
    if config.ALERT_SEVERITY and str(config.ALERT_SEVERITY).strip().lower() not in ALERT_SEVERITY_ORDER:
        sys.exit("[!] wrong value for 'ALERT_SEVERITY' ('%s'): expects one of %s" % (config.ALERT_SEVERITY, ", ".join(ALERT_SEVERITY_ORDER)))

    if config.PROCESS_COUNT and IS_WIN:
        print("[i] Windows: 'PROCESS_COUNT' is always 1 here")
        config.PROCESS_COUNT = 1

    if config.CAPTURE_BUFFER:
        if is_decimal(config.CAPTURE_BUFFER or ""):
            config.CAPTURE_BUFFER = int(config.CAPTURE_BUFFER)
        elif re.search(r"\d+\s*[kKmMgG]B", config.CAPTURE_BUFFER):
            match = re.search(r"(\d+)\s*([kKmMgG])B", config.CAPTURE_BUFFER)
            config.CAPTURE_BUFFER = int(match.group(1)) * {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[match.group(2).upper()]
        elif re.search(r"\d+%", config.CAPTURE_BUFFER):
            # Asked three times, then assumed: a memory query that fails once must not stop the
            # shipped 'CAPTURE_BUFFER 10%' from starting (same policy as the Rust sensor).
            physmem = None
            for _ in range(3):
                physmem = _get_total_physmem()
                if physmem:
                    break
                time.sleep(0.05)
            if not physmem:
                physmem = FALLBACK_PHYSMEM
                print("[!] cannot tell how much memory this machine has, 'CAPTURE_BUFFER' is counted from %d MB" % (FALLBACK_PHYSMEM // (1024 * 1024)))
            config.CAPTURE_BUFFER = physmem * int(re.search(r"(\d+)%", config.CAPTURE_BUFFER).group(1)) // 100
        else:
            sys.exit("[!] wrong value for 'CAPTURE_BUFFER' ('%s')" % config.CAPTURE_BUFFER)

        config.CAPTURE_BUFFER = config.CAPTURE_BUFFER // BLOCK_LENGTH * BLOCK_LENGTH

    use_proxy(config.PROXY_ADDRESS)

    if not config.TRAILS_FILE:
        config.TRAILS_FILE = os.path.join(store.state_dir(), "trails.csv") if store.is_settings(config_file) else DEFAULT_TRAILS_FILE
    else:
        config.TRAILS_FILE = os.path.abspath(os.path.expanduser(config.TRAILS_FILE))

    config.SETTINGS_FILE = config_file      # core/webconfig.py: can the dashboard change them?

    if int(os.environ.get("MALTRAIL_DREI", 0)) > 0:
        config.SHOW_DEBUG = True

def _say_unreadable(name):
    """A list that is gone (a disk not mounted yet, a wrong name) is no reason not to detect. It ended every start."""

    if not (os.path.isfile(config[name]) and os.access(config[name], os.R_OK)):
        print("[!] '%s' cannot be read, going on without it ('%s')" % (config[name], name))

def _iter_file_lines(filepath):
    """
    Yields stripped, non-blank, non-comment lines from a file (a no-op if the file is missing).
    Factors out the open/strip/skip-blank-or-comment boilerplate shared by the data/*.txt loaders below.
    """

    if filepath and os.path.isfile(filepath) and os.access(filepath, os.R_OK):
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:    # Windows editors put a BOM before the first entry
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    yield line

def read_whitelist():
    WHITELIST.clear()
    WHITELIST_RANGES.clear()
    del WHITELIST6_RANGES[:]

    for _ in (os.path.abspath(os.path.join(ROOT_DIR, "data", "whitelist.txt")), config.USER_WHITELIST):
        for line in _iter_file_lines(_):
            # Trails and names are looked up in lower case and without a dot at either end: 'Example.COM',
            # '*.example.com', '.example.com' and 'example.com # ours' all mean example.com, and used to
            # mean nothing. sensor/src/whitelist.rs does the same.
            line = re.sub(r"\A\*?\.|\.+\Z", "", re.sub(r"\s*#.*", "", line)).lower()
            if not line:
                continue
            if re.search(r"\A\d+\.\d+\.\d+\.\d+/\d+\Z", line):
                try:
                    prefix, mask = line.split('/')
                    _mask = make_mask(int(mask))
                    # mask the prefix: check_whitelisted compares `ip & mask == prefix`, so a non-network-aligned
                    # CIDR (e.g. 10.0.5.0/16, as operators often write) would otherwise never match its own subnet
                    # -> whitelisted traffic still alerts (false positives)
                    WHITELIST_RANGES.add((addr_to_int(prefix) & _mask, _mask))
                except (IndexError, ValueError):
                    WHITELIST.add(line)
            elif re.search(r"\A[0-9a-f:.]*:[0-9a-f:.]*/\d+\Z", line):
                try:
                    network = ipaddress.IPv6Network(line, strict=False)
                    WHITELIST6_RANGES.append((int(network.network_address), int(network.broadcast_address)))
                except ValueError:
                    WHITELIST.add(line)
            else:
                # an IPv6 entry in the text trails and events carry, however it was written:
                # compared as text, '2001:db8:0:0:0:0:0:1' never whitelisted '2001:db8::1'
                WHITELIST.add(canonical_ip_trail(line))

# add rules to ignore event list from passed file
def add_ignorelist(filepath):
    if filepath and os.path.isfile(filepath) and os.access(filepath, os.R_OK):
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                line = re.sub(r"\s+|#.*", "", line)

                if not line:
                    continue
                elif line.count(';') == 3:
                    src_ip, src_port, dst_ip, dst_port = line.split(';')
                    IGNORE_EVENTS.add((src_ip, src_port, dst_ip, dst_port))

def read_ignorelist():
    IGNORE_EVENTS.clear()

    _ = os.path.abspath(os.path.join(ROOT_DIR, "data", "ignore_events.txt"))
    add_ignorelist(_)

    if config.USER_IGNORELIST and os.path.isfile(config.USER_IGNORELIST):
        add_ignorelist(config.USER_IGNORELIST)

def read_ua():
    global SUSPICIOUS_UA_REGEX

    SUSPICIOUS_UA_REGEX = ""
    items = []

    _ = os.path.abspath(os.path.join(ROOT_DIR, "data", "ua.txt"))
    for line in _iter_file_lines(_):
        if " (compatible" in line:
            line = re.escape(line)
        else:
            try:
                re.compile(line)
            except Exception:
                line = re.escape(line)

        items.append(line)

    if items:
        SUSPICIOUS_UA_REGEX = "(?i)%s" % '|'.join(items)

def read_worst_asn():
    _ = os.path.abspath(os.path.join(ROOT_DIR, "data", "worst_asns.txt"))
    for line in _iter_file_lines(_):
        if ':' in line.split(',')[0]:
            # IPv6 ranges used to be skipped silently by the IPv4 pattern below
            try:
                WORST_ASNS6.append((ipaddress.ip_network(line.split(',')[0], strict=False), line.split(',', 1)[1].strip()))
            except (IndexError, ValueError):
                pass
            continue
        match = re.search(r"([\d.]+)/(\d+),(.+)", line)
        if not match:
            continue
        key = line.split('.')[0]
        if key not in WORST_ASNS:
            WORST_ASNS[key] = []
        prefix, mask, name = match.groups()
        _mask = make_mask(int(mask))   # mask the prefix so a non-aligned CIDR still matches (check compares ip & mask == prefix; no-op for already-aligned entries)
        WORST_ASNS[key].append((addr_to_int(prefix) & _mask, _mask, name))

def read_drop():
    """Load the Spamhaus DROP netblocks, runtime copy first, bundled seed otherwise."""

    del DROP_RANGES[:]
    del DROP6_RANGES[:]

    # ROOT_DIR is defined below these constants, so the bundled path is built here rather than at
    # import time - read_worst_asn() does the same.
    bundled = os.path.abspath(os.path.join(ROOT_DIR, "data", "drop.txt"))
    path = DROP_FILE if os.path.isfile(DROP_FILE) else bundled
    for line in _iter_file_lines(path):
        line = line.split('#')[0].strip()
        if '/' not in line:
            continue
        prefix, _, width = line.partition('/')
        try:
            width = int(width)
        except ValueError:
            continue
        if ':' in prefix:
            try:
                start = int.from_bytes(socket.inet_pton(socket.AF_INET6, prefix), "big")
            except (socket.error, ValueError):
                continue
            if not 0 <= width <= 128:
                continue
            size = 1 << (128 - width)
            DROP6_RANGES.append((start & ~(size - 1), (start & ~(size - 1)) + size - 1))
        else:
            try:
                start = addr_to_int(prefix)
            except (IndexError, ValueError):
                continue
            if not 0 <= width <= 32:
                continue
            size = 1 << (32 - width)
            DROP_RANGES.append((start & ~(size - 1), (start & ~(size - 1)) + size - 1))

    DROP_RANGES.sort()
    DROP6_RANGES.sort()

def read_cdn_ranges():
    _ = os.path.abspath(os.path.join(ROOT_DIR, "data", "cdn_ranges.txt"))
    for line in _iter_file_lines(_):
        key = line.split('.')[0]
        if key not in CDN_RANGES:
            CDN_RANGES[key] = []
        prefix, mask = line.split('/')
        _mask = make_mask(int(mask))   # mask the prefix (see read_worst_asn)
        CDN_RANGES[key].append((addr_to_int(prefix) & _mask, _mask))

def read_bogon_ranges():
    _ = os.path.abspath(os.path.join(ROOT_DIR, "data", "bogon_ranges.txt"))
    for line in _iter_file_lines(_):
        key = line.split('.')[0]
        if key not in BOGON_RANGES:
            BOGON_RANGES[key] = []
        prefix, mask = line.split('/')
        _mask = make_mask(int(mask))   # mask the prefix (see read_worst_asn)
        BOGON_RANGES[key].append((addr_to_int(prefix) & _mask, _mask))

def check_deprecated():
    if "--no-updates" in sys.argv:
        print("[!] switch '--no-updates' was renamed to '--offline'")
        sys.argv = [(_ if _ != "--no-updates" else "--offline") for _ in sys.argv]

    if "-i" in sys.argv:
        print("[x] option '-i' was renamed to '-r'")
        sys.argv = [(_ if _ != "-i" else "-r") for _ in sys.argv]

if __name__ != "__main__":
    init_output()
    read_whitelist()
    read_ignorelist()
    read_ua()
    read_worst_asn()
    read_drop()
    read_cdn_ranges()
    read_bogon_ranges()
    check_deprecated()
