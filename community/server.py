#!/usr/bin/env python3
"""
The other end of core/community.py: takes the daily reports of the servers whose admins said yes, tells each
how many other networks saw the same trails, and hands out which trails are known false alarms.

    COMMUNITY_PASSWORD_FILE=FILE python3 community/server.py FOLDER

Port 8080 is for everybody. Port 8081 is the maintainers' page: what the reports say about the trails, one click
to call one a false alarm for everybody, one to ignore a sender. It asks for the password (any user name).

Anybody can send anything, so:
- a trail counts only when it is on Maltrail's published list, or names a public address or name of a feed. The
  latter are few per day, see MAX_UNLISTED
- a network counts after reports on TRUST_DAYS different days, and all networks of one address range count once
- a network that mostly sends names nobody has listed does not count until a person has looked at it
- nothing happens to a trail by reports alone. A person decides, on the page
- what somebody reports by hand (/v1/tell) is a question to that person and counts for nothing else
- every kind of growth has a limit, and the oldest days go first when the database reaches MAX_SIZE

What is kept: the report, under a hash of its random id, and a keyed hash of the sender's address range (/24, or
/48 with IPv6), which only tells whether two networks are in the same place. Of the address
itself only the country is stored.
"""

import array
import base64
import bisect
import calendar
import collections
import csv
import functools
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import sqlite3
import struct
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qsl

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[1:1] = [os.path.join(HERE, "..", "core")]          # in the image it is in the same folder

from provenance import Provenance  # noqa: E402

LIST_URL = "https://github.com/stamparm/trails/releases/latest/download/trails.csv"      # + .gz, .sha256
SOURCES_URL = "https://github.com/stamparm/trails/releases/latest/download/trails-provenance.bin"       # the file and the report each trail is from
SCANNERS_URL = "https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt"     # part of the list of every server, but not of that file

MAX_BODY = 512 * 1024
MAX_UNPACKED = 4 * 1024 * 1024     # what is sent today is far smaller: room for what later versions say
MAX_TRAILS = 5000
MAX_TRAIL = 512
MAX_FINDS = 800             # what is not on the list, in a report
MAX_NESTED = 40000          # objects and lists in a report. 5000 trails are 5000
MAX_CONNECTIONS = 64
MAX_WAIT = 30               # seconds for a whole report to arrive
MAX_AT_WORK = 4             # reports unpacked and read at the same time

MIN_OTHERS = 3              # of fewer it is only told that there are some: with a number, somebody could tell who
RETIRED = "no longer on Maltrail's list"        # as in core/community.py
TRUST_DAYS = 3
WINDOW = 30                 # days that count
ASK_AGAIN = 180             # days that 'keep' and 'harmless' hold. Names get new owners: opeton.site was a card skimmer, and a year later somebody else's
KEEP_LATER = 30             # days for what this server cannot read yet, see checked()
MAX_LATER = 64 * 1024 * 1024        # bytes of it, packed
KEEP = 90                   # days of single reports, then only the day's totals stay
REFRESH = 600               # seconds between two looks at everything

MAX_REPORTS = 60            # per place and hour
MAX_NEW = 20                # networks a place may bring per day
MAX_NEW_ALL = 3000          # and all places together
MAX_NETWORKS = 100000
MAX_ROWS = 3000000          # trails in the reports of a day. Newcomers may use half of it, so they cannot lock the others out
MAX_ROWS_PLACE = 50000      # of them from one place
MAX_ROWS_PLACE_NEWCOMER = 10000
MAX_UNLISTED = 50000        # names and addresses of feeds that are new to us, per day. Newcomers may use half of it
MAX_UNLISTED_PLACE = 2000
MAX_UNLISTED_PLACE_NEWCOMER = 300
MAX_SIZE = int(os.environ.get("COMMUNITY_MAX_MB") or 2048) * 1024 * 1024
NOTIFY_URL = os.environ.get("COMMUNITY_NOTIFY_URL")       # see notify()
MAX_FALSE_ALARMS = 500      # as many as core/community.py of 4.0-rc5 takes
MAX_CONFIRMED = 1000        # the latest: the whole answer has to stay below community.py:MAX_REPLY
CREDITED = ("false", "real", "add")
MAX_GONE = 10               # trails that may leave the list at once, or a tenth of those reported: more is a damaged list, not a correction
MAX_TOLD_PLACE = 30         # reported by hand, per day
MAX_TOLD = 3000             # and from all places together
MAX_NOTE = 500
MAX_LISTED = 100000         # rows of the page that can be paged to. Beyond that one has to search

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT UNIQUE, place BLOB, first TEXT, last TEXT, date TEXT, days INTEGER, version TEXT, trails INTEGER, unknown INTEGER, ignored INTEGER DEFAULT 0, note TEXT, setup TEXT, held INTEGER DEFAULT 0, country TEXT DEFAULT '', finds INTEGER DEFAULT 0, strange TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS trails (id INTEGER PRIMARY KEY AUTOINCREMENT, trail TEXT UNIQUE, type TEXT, list TEXT, first TEXT, gone TEXT);
CREATE TABLE IF NOT EXISTS hits (day TEXT, network INTEGER, trail INTEGER, events INTEGER, devices INTEGER, inbound INTEGER, connected INTEGER, marked INTEGER, PRIMARY KEY (day, network, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hits_trail ON hits (trail, day);
CREATE TABLE IF NOT EXISTS finds (day TEXT, network INTEGER, how TEXT, what TEXT, trail TEXT, info TEXT, events INTEGER, devices INTEGER, sources INTEGER, beside TEXT, infected INTEGER DEFAULT 0, PRIMARY KEY (day, network, how, what)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS found (%s);
CREATE INDEX IF NOT EXISTS found_trail ON found (trail, how, networks DESC, events DESC, what);
CREATE TABLE IF NOT EXISTS totals (day TEXT, trail INTEGER, networks INTEGER, events INTEGER, PRIMARY KEY (day, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS networks_place ON networks (place);
CREATE TABLE IF NOT EXISTS summary (%s);
CREATE TABLE IF NOT EXISTS seen (trail INTEGER PRIMARY KEY, %s);
CREATE TABLE IF NOT EXISTS threats (trails INTEGER, %s);
CREATE TABLE IF NOT EXISTS digest (network INTEGER PRIMARY KEY, day TEXT, least INTEGER, content TEXT);
CREATE TABLE IF NOT EXISTS decisions (trail TEXT PRIMARY KEY, kind TEXT, reason TEXT, at INTEGER, gone TEXT, networks INTEGER, was TEXT);
CREATE TABLE IF NOT EXISTS journal (at INTEGER, what TEXT);
CREATE TABLE IF NOT EXISTS credits (network INTEGER, trail TEXT, kind TEXT, PRIMARY KEY (network, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS credits_trail ON credits (trail);
CREATE INDEX IF NOT EXISTS finds_what ON finds (what);
CREATE TABLE IF NOT EXISTS tips (place BLOB, trail TEXT, at INTEGER, day TEXT, country TEXT DEFAULT '', kind TEXT, name TEXT, type TEXT, list TEXT, info TEXT, note TEXT, version TEXT, events INTEGER, devices INTEGER, PRIMARY KEY (place, trail));
CREATE TABLE IF NOT EXISTS later (day TEXT, network INTEGER, reader TEXT, report BLOB, PRIMARY KEY (day, network)) WITHOUT ROWID;
"""
SUMMARY = "trail INTEGER PRIMARY KEY, inside INTEGER, outside INTEGER, week INTEGER, before INTEGER, events INTEGER, devices INTEGER, connected INTEGER, marked INTEGER, sort INTEGER"
# What is not on the list, over all networks. worth: how much it deserves a look, see worth()
FOUND = "how TEXT, what TEXT, trail TEXT, info TEXT, networks INTEGER, days INTEGER, events INTEGER, devices INTEGER, sources INTEGER, beside TEXT, first TEXT, last TEXT, countries TEXT, hosts TEXT, infected INTEGER, worth INTEGER, known TEXT"
HOWS = {"server": r"[\w.-]+(:\d{1,5})?", "sinkhole": r"[\w.-]+", "name": r"[!-~]+", "beacon": r"[\w.-]+(:\d{1,5})?", "download": r"[\w.-]+(:\d{1,5})?", "generated": r"[\w.-]+", "tunnel": r"[\w.-]+", "attack": r"[0-9a-fA-F.:]+"}
# What was seen, also on networks that do not count yet: "summary" is for decisions, this is for looking. `asked` and
# `came` are the events of devices inside and of those from outside.
SEEN = "info TEXT, kind TEXT, networks INTEGER, inside INTEGER, outside INTEGER, asked INTEGER, came INTEGER, devices INTEGER, connected INTEGER, marked INTEGER, last TEXT, countries TEXT, hosts TEXT"
HOSTS = "substr(GROUP_CONCAT(DISTINCT n.id || ':' || substr(n.hash, 1, 10) || ':' || IFNULL(n.country, '')), 1, 900)"       # who, for a tooltip
SEEN_COUNTS = """COUNT(DISTINCT n.place), COUNT(DISTINCT CASE WHEN h.inbound = 0 THEN n.place END), COUNT(DISTINCT CASE WHEN h.inbound = 1 THEN n.place END), SUM(CASE WHEN h.inbound = 0 THEN h.events ELSE 0 END),
    SUM(CASE WHEN h.inbound = 1 THEN h.events ELSE 0 END), MAX(CASE WHEN h.inbound = 0 THEN h.devices ELSE 0 END), COUNT(DISTINCT CASE WHEN h.connected = 1 AND h.inbound = 0 THEN n.place END), COUNT(DISTINCT CASE WHEN h.marked = 1 THEN n.place END),
    MAX(h.day), ',' || IFNULL(GROUP_CONCAT(DISTINCT NULLIF(n.country, '')), '') || ',', %s FROM hits h JOIN networks n ON n.id = h.network""" % HOSTS
SEEN_WHERE = "n.ignored = 0 AND n.held <> 1 AND h.day >= ?"
NOT_IGNORED, IGNORED, IGNORED_PLACE = 0, 1, 2       # the last one: and whoever else comes from there
NOT_HELD, HELD, LOOKED_AT = 0, 1, 2                 # held: too much of it is not on the list, so it waits for a person
COUNTS = "ignored = 0 AND held <> %d AND days >= %d" % (HELD, TRUST_DAYS)
MANY_BESIDE = 5
MANY_DEVICES = 10           # so many at once in one network have an app or Windows in common, hardly the same malware
FALSE, GROWING, FEW, SUSPICIOUS = 1, 2, 3, 4        # what a trail that is hit from inside looks like, in the order of the page


# What a feed says about everything on it, where that is no malware. The published list has only our own trails.
FEEDS = dict.fromkeys(("abuseipdb.com", "binarydefense.com", "ip.blackhole.monster", "blocklist.de", "rulez.sk", "cinsscore.com", "dataplane.org", "dshield.org", "gpf-comics.com", "greensnow.co", "ipnoise.sekuripy.hr", "rutgers.edu", "turris.cz"), "known attacker")
FEEDS.update({"botscout.com": "spammer", "myip.ms": "crawler", "socks-proxy.net": "proxy (suspicious)", "sslproxies.org": "proxy (suspicious)", "torproject.org": "tor exit node (suspicious)", "openphish.com": "phishing"})


def meaning(why, source):
    """What a trail is called, and which kind of thing that is.

    >>> meaning(["vidar (malware)", "(static)"], "static"), meaning(["ipinfo (suspicious)", "(static)"], "static"), meaning(["mass scanner", "(static)"], "static")
    (('vidar (malware)', 'malware'), ('ipinfo (suspicious)', 'suspicious'), ('mass scanner', 'scanner'))
    >>> meaning(["bad script (malicious)", "(static)"], "static")
    ('bad script (malicious)', 'malicious')
    >>> meaning(None, "torproject.org"), meaning(None, "abuseipdb.com"), meaning(None, "viriback.com"), meaning(None, "static")
    (('tor exit node (suspicious)', 'tor'), ('known attacker', 'scanner'), ('on the list of viriback.com', 'malware'), ('no longer on our list', 'gone'))
    """

    info = why[0] if why else FEEDS.get(source) or ("on the list of %s" % source if source not in (None, "", "?", "static") else "")
    if not info:
        return "no longer on our list", "gone"
    if re.search(r"\btor (exit )?node", info):
        return info, "tor"
    if re.search(r"attacker|scanner|bad reputation|crawler|spammer", info):
        return info, "scanner"
    return info, "suspicious" if info.endswith("(suspicious)") else "malicious" if info.endswith("(malicious)") else "malware"


def looks(info, inside, marked, week, before, active, active_before, devices=1):
    """
    >>> looks("vidar (malware)", 30, 0, 30, 30, 50, 50), looks("vidar (malware)", 10, 2, 10, 10, 50, 50), looks("vidar (malware)", 12, 0, 12, 3, 50, 50)
    (1, 1, 2)
    >>> looks("vidar (malware)", 12, 0, 12, 3, 50, 10), looks("vidar (malware)", 1, 1, 1, 0, 1, 0), looks("ipinfo (suspicious)", 49, 0, 49, 49, 50, 50)
    (3, 3, 4)
    >>> looks("apt menupass (malware)", 1, 0, 1, 0, 5, 0, 51), looks("ipinfo (suspicious)", 1, 0, 1, 0, 5, 0, 181)
    (1, 4)
    """

    suspicious = info.endswith("(suspicious)")
    if marked >= 2 and marked * 10 >= inside or not suspicious and (inside >= 5 and inside * 2 >= active or inside and devices >= MANY_DEVICES):
        return FALSE
    if week - before >= 3 and week * active_before >= 2 * max(before, 1) * active:      # shares: the community grows too
        return GROWING
    return SUSPICIOUS if suspicious else FEW


class Refused(Exception):
    def __init__(self, status, text):
        Exception.__init__(self, text)
        self.status = status


def _day(back=0):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - back * 86400))


def _name(value):
    if not (isinstance(value, str) and 0 < len(value) <= MAX_TRAIL and value.isprintable()):
        raise ValueError
    value.encode("utf8")
    return value


def _number(value):
    """
    >>> _number(5), _number(5.0), _number("5")
    (5, 5, 5)
    """

    if isinstance(value, str) and re.match(r"\d{1,12}\Z", value, re.A) or isinstance(value, float) and 0 <= value <= 10 ** 12:
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10 ** 12:
        raise ValueError
    return value


def _flag(value):
    if value not in (0, 1):         # and so False and True
        raise ValueError
    return int(value)


def _text(form):
    def read(value):
        if not (isinstance(value, str) and re.match(form, value, re.A)):
            raise ValueError
        return value
    return read


_KIND, _LIST, _VERSION = _text(r"[\w/+-]{1,20}\Z"), _text(r"[\w.-]{1,40}\Z"), _text(r"[\w.+~-]{1,40}\Z")


def _several(value):
    if not isinstance(value, list):
        raise ValueError
    return value


def _info(value):
    if not isinstance(value, str):
        raise ValueError
    return re.sub(r"[^\w .,()+/-]", "", value)[:120]


class Reader(object):
    """Takes out of a report what is known here, and writes down what is not."""

    def __init__(self):
        self.strange = set()

    def note(self, *path):
        if len(self.strange) < 20:
            self.strange.add(".".join(re.sub(r"[^\w-]", "?", str(_), flags=re.A)[:30] for _ in path))

    def get(self, part, entry, name, how, default=None):
        value = entry.get(name)
        if value is None:           # not said
            return default
        try:
            return how(value)
        except (ValueError, TypeError):
            self.note(part, name)
            return default

    def rest(self, part, entry, known):
        for name in entry:
            if name not in known:
                self.note(part, name)

    def list(self, report, name, limit):
        value = report.get(name)
        if value is not None and not isinstance(value, list) or isinstance(value, list) and len(value) > limit:
            self.note(name)
        return value[:limit] if isinstance(value, list) else []


def place_of(address):
    """The /24 of an IPv4 address, the /48 of an IPv6 one: what one attacker has many addresses of."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "?"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ipaddress.ip_network("%s/%d" % (ip, 24 if ip.version == 4 else 48), strict=False))


class Countries(object):
    """Which country an address is registered in, from the tables Maltrail comes with (see core/geo.py). Nobody is asked."""

    def __init__(self):
        self.tables = {}
        for version, name in ((4, "ip2cc.csv.gz"), (6, "ip2cc6.csv.gz")):
            path = next((_ for _ in (os.path.join(HERE, name), os.path.join(HERE, "..", "data", name)) if os.path.isfile(_)), None)
            starts, names, at = array.array("Q"), [], 0         # of an IPv6 address the first half
            if path:
                with gzip.open(path, "rt", encoding="ascii") as f:
                    if not next(f).startswith("#hexdelta1"):
                        continue
                    for line in f:
                        step, _, name = line.strip().partition(",")
                        at += int(step, 16)
                        starts.append(at)
                        names.append(sys.intern(name))
            self.tables[version] = starts, names

    def of(self, address):
        """'HR', or '' for local addresses and whatever else is in no country"""

        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return ""
        ip = getattr(ip, "ipv4_mapped", None) or ip
        starts, names = self.tables.get(ip.version, ((), ()))
        at = bisect.bisect_right(starts, int(ip) >> (64 if ip.version == 6 else 0)) - 1
        return names[at] if at >= 0 and ip.is_global else ""


def checked(content, kept=False):
    """
    The report in the only form that is let in: (id, version, date, {trail: (type, list, events, devices, inbound, connected, marked)}, setup, finds, strange)

    Servers out there are of every version, and most are never updated. So /v1/report takes whatever was once sent to it, and
    what later versions will send, whatever that looks like. Fixed forever are only the id and the date. Of the rest everything
    that can be read is taken: what is missing or has a new form gets a value that claims nothing. What could not be read is
    `strange`. Such a report is kept as it came (see Store.take), the maintainers see it, and a server that knows more reads it
    again. `kept`: it is such a one, without its id and of any date.
    """

    try:
        report = json.loads(content.decode("utf8"))
        ident, date = report.get("id"), report["date"]
        if not kept and not (isinstance(ident, str) and re.match(r"[0-9a-f]{32}\Z", ident)):
            raise Refused(400, "the id is wrong")
        if not kept and date not in [_day(_) for _ in range(-1, 5)]:
            raise Refused(400, "only the last days are taken")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused(400, "this is not a report")
    reader, found, finds = Reader(), {}, {}
    reader.rest("report", report, ("id", "version", "date", "setup", "trails", "finds"))
    if not isinstance(report.get("trails"), list):
        reader.note("trails")
    for entry in reader.list(report, "trails", MAX_TRAILS):
        try:
            trail = _name(entry["trail"])
        except (ValueError, KeyError, TypeError):
            reader.note("trails", "trail")
            continue
        get = functools.partial(reader.get, "trails", entry)
        found[trail] = (get("type", _KIND, "?"), get("list", _LIST, "?"), get("events", _number, 1), get("devices", _number, 1), get("inbound", _flag), get("connected", _flag), get("false_alarm", _flag, 0))
        reader.rest("trails", entry, ("trail", "type", "list", "events", "devices", "inbound", "connected", "false_alarm"))
    for entry in reader.list(report, "finds", MAX_FINDS):
        try:
            how, what, trail = entry["how"], _name(entry["what"]), entry.get("trail") or ""
            form = HOWS[how]
        except (ValueError, KeyError, TypeError, AttributeError):
            reader.note("finds", "how", entry["how"]) if isinstance(entry, dict) and isinstance(entry.get("how"), str) and entry["how"] not in HOWS else reader.note("finds", "what")
            continue
        if not re.match(form + r"\Z", what, re.A) or not isinstance(trail, str) or how == "name" and not (trail and belongs(what, trail)):
            reader.note("finds", how)
            continue
        if how == "name" and trail not in found or not is_public(what.partition("/")[0].lower() if how == "name" else what):
            continue            # understood, and not wanted
        get = functools.partial(reader.get, "finds", entry)
        finds[how, what] = (trail, get("info", _info, ""), get("events", _number, 1), get("devices", _number, 0), get("sources", _number, 0),
                            [_ for _ in get("beside", _several, []) if isinstance(_, str) and _ in found][:3], get("infected", _number, 0))
        reader.rest("finds", entry, ("how", "what", "trail", "info", "events", "devices", "sources", "beside", "infected"))
    return ident, reader.get("report", report, "version", _VERSION, "?"), date, found, checked_setup(report.get("setup"), reader), finds if isinstance(report.get("finds"), list) else None, reader.strange


def told(content):
    """What somebody reports by hand, as (kind, trail, name, type, list, info, note, version, events, devices)

    As with checked(), later versions may say more, or in another way. Fixed forever is only the trail."""

    try:
        entry = json.loads(content.decode("utf8"))
        trail, get, reader = _name(entry["trail"]), entry.get, Reader()
        kind, name, note = get("kind"), get("name"), get("note")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused(400, "this is not understood")
    get = functools.partial(reader.get, "", entry)
    retval = (get("type", _KIND, "?"), get("list", _LIST, "") if entry.get("list") else "", get("info", _info, ""))
    events, devices, version = get("events", _number, 0), get("devices", _number, 0), get("version", _VERSION, "?")
    reader.rest("", entry, ("kind", "trail", "name", "type", "list", "info", "note", "version", "events", "devices"))
    if kind not in ("false", "look"):           # another wish: a person reads it, with whatever goes with it
        reader.note("", "kind", kind)
        kind = "look"
    note = "".join(_ if _.isprintable() else " " for _ in note).strip() if isinstance(note, str) else ""
    if reader.strange:
        note = "%s [not understood: %s]" % (note[:MAX_NOTE - 200], ", ".join(sorted(_.strip(".") for _ in reader.strange))[:150])
    return (kind, trail, name if name and belongs(name, trail) else "") + retval + (note[:MAX_NOTE].strip(), version, events, devices)


def belongs(name, trail):
    """
    >>> belongs("a.example/x.php", "/x.php?user="), belongs("a.example/y.php", "/x.php?user=")        # what follows a "?" is never sent
    (True, False)
    >>> belongs("mirror.example.cc", "cc"), belongs("evil.example/a?b=c", "evil.example/a"), belongs("pubsub.plex.tv", "1.2.3.4:443"), belongs("x.plex.tv", "evil.example"), belongs("a b.cc", "cc")
    (True, True, True, False, False)
    """

    if not (isinstance(name, str) and re.match(r"[!-~]{1,200}\Z", name)):
        return False
    try:
        return bool(ipaddress.ip_address(trail.rsplit(":", 1)[0] if trail.count(":") == 1 else trail) and re.match(r"([\w-]{1,63}\.)+[a-zA-Z][\w-]{1,62}\Z", name))
    except ValueError:
        return trail.partition("?")[0] in name


def is_public(what):
    """
    >>> is_public("5.6.7.8:43963"), is_public("net.evil.cc"), is_public("192.168.1.1"), is_public("nas.local"), is_public("x")
    (True, True, False, False, False)
    """

    host = what.rpartition(":")[0] if what.count(":") == 1 else what
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return bool(re.match(r"(?=.{4,200}\Z)([\w-]{1,63}\.)+[a-z][a-z0-9-]{1,62}\Z", host, re.A)) and not re.search(r"\.(local|lan|corp|home|internal|intranet|arpa)\Z", host)


def worth(how, networks, days, a_day, sources, beside, infected=0, dynamic=""):
    """How much something that is not on the list deserves a look. From 40 on it is shown first.

    >>> worth("server", 1, 1, 1, 3, 0) > worth("name", 2, 1, 5, 0, 0) >= 40 > worth("attack", 3, 2, 9, 0, 0) > worth("attack", 1, 9, 99, 0, 0)
    True
    >>> worth("name", 10, 3, 50, 0, 0) > worth("name", 2, 3, 50, 0, 0), worth("name", 1, 1, 3000, 0, 0) >= 40, worth("name", 1, 1, 5, 0, 0) < 40, worth("beacon", 1, 2, 3, 0, 1) >= 40
    (True, True, True, True)
    >>> worth("beacon", 1, 1, 1, 0, 0, 1) >= 40, worth("tunnel", 1, 1, 1, 0, 0) >= 40, worth("sinkhole", 1, 1, 1, 0, 0) >= 40
    (True, True, True)
    >>> [worth("name", 1, 1, a_day, 0, 0, 0, name) >= 40 for a_day, name in ((200, "cam.ddns.example"), (5, "a3kswcv0avjhs9jc.ddns.example"), (5, "cam.ddns.example"), (200, ""))]
    [True, True, False, False]
    """

    crowd = min(networks, 40)
    if how == "server":         # attackers told their victims to run what is there: no crowd needed to know what it is
        return 100 + crowd + min(sources, 20)
    if how == "sinkhole":       # researchers took it from a malware
        return 90 + crowd
    if how == "attack":         # one network may have a visitor with odd habits, several have an attacker
        return (20 if networks > 1 else 5) + min(crowd, 15)       # and nobody to ask: a bare address does not go on our list
    score = 10 + 5 * (how == "generated") + 30 * (how == "tunnel")
    if infected:                # on a device that looks infected, says the sensor there: this may be why
        score += 40
    if beside:                  # on a device that contacted known malware too
        score += 30
    if networks > 1:
        score += 28 + crowd
    label = dynamic.split(".")[0]
    if a_day >= (50 if dynamic else 500) or len(label) >= 10 and sum(_.isdigit() for _ in label) >= 3:         # nobody types that often, or that. Malware is at home on dynamic DNS
        score += 30
    return score


def plausible(trail, kind):
    """Could this be from a feed? Those hold public addresses, names and URLs."""

    host = re.split(r"[/:]", trail, 1)[0] if kind != "IP" else trail
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return kind != "IP" and bool(re.match(r"(?=.{4,253}\Z)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}\Z", host))


# What the survey may say. Everything else is "Other": the answers are strangers' words, and the page is public.
SYSTEMS = {"debian": "Debian", "raspbian": "Raspberry Pi OS", "ubuntu": "Ubuntu", "linuxmint": "Linux Mint", "kali": "Kali", "fedora": "Fedora", "rhel": "RHEL", "centos": "CentOS", "rocky": "Rocky", "almalinux": "AlmaLinux",
           "ol": "Oracle Linux", "amzn": "Amazon Linux", "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed", "sles": "SLES", "alpine": "Alpine", "arch": "Arch", "manjaro": "Manjaro",
           "gentoo": "Gentoo", "nixos": "NixOS", "void": "Void", "freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD", "darwin": "macOS", "windows": "Windows"}
ALERTS = ("email", "slack", "teams", "telegram", "discord", "webhook")
MIN_SURVEY = 5              # networks, before there are percentages at all


def checked_setup(setup, reader=None):
    """The setup of a report, as far as it is one."""

    reader = reader or Reader()
    if not isinstance(setup, dict):
        if setup is not None:
            reader.note("setup")
        return {}
    retval = {}
    for name, value in setup.items():
        if name in ("os", "arch", "python", "machine"):
            good = isinstance(value, str) and re.match(r"[\w .+-]{1,40}\Z", value, re.A)
        elif name in ("cores", "memory", "sensors", "remote_sensors", "packets"):
            good = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10 ** 9
        elif name == "lost":
            good = isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 100
        elif name == "devices":         # of each sensor
            good = isinstance(value, list) and 0 < len(value) <= 1000 and all(isinstance(_, int) and not isinstance(_, bool) and 0 < _ <= 10 ** 6 for _ in value)
        elif name == "container":
            good = isinstance(value, bool)
        elif name == "alerts" and isinstance(value, list):
            retval[name] = [_ for _ in ALERTS if _ in value]
            good = len(retval[name]) == len(value)
            value = retval[name]
        else:
            good = False
        if good:
            retval[name] = value
        elif value is not None and value != "":
            reader.note("setup", name)
    return retval


def _up_to(value, *steps):
    """
    >>> _up_to(1, 1, 5), _up_to(3, 1, 5), _up_to(9, 1, 5)
    ('1', '2 to 5', 'more than 5')
    """

    before = 0
    for step in steps:
        if value <= step:
            return str(step) if step - before == 1 else "%s to %s" % (format(before + 1, ","), format(step, ","))
        before = step
    return "more than %s" % format(before, ",")


def _system(setup):
    name, _, version = setup.get("os", "").partition(" ")
    if setup.get("container"):
        return "Container"
    version = re.match(r"\d{1,4}(\.\d{1,2})?(?![\w])", version)
    return "%s %s" % (SYSTEMS[name], version.group(0)) if name in SYSTEMS and version else SYSTEMS.get(name, "Other")


def _hardware(setup):
    machine, cores = setup.get("machine", ""), setup.get("cores")
    board = re.match(r"(Raspberry Pi( (Zero|Compute Module|W|2|\d|\d00)){1,3}|BeagleBone( Black| Green)?)(?!\w)", machine)
    if board:
        return board.group(0)
    if machine in ("physical", "virtual"):
        return "%s, %s cores" % ("Computer" if machine == "physical" else "Virtual machine", _up_to(cores or 1, 1, 2, 4, 8, 16, 32))
    return "Other"


def _said(setup):
    """What a search of the contributors looks in: the words that the page has for a setup, then what the server itself wrote.
    The system of a container is not shown, so it is not found either"""

    setup = json.loads(setup or "{}")
    return " | ".join([_hardware(setup), _system(setup)] + [value for name, value in setup.items() if name != "os" and isinstance(value, str)]) if setup else ""


SURVEY = (
    ("System", _system),
    ("Hardware", _hardware),
    ("Memory", lambda _: "%s GB" % _up_to(_["memory"], 1, 2, 4, 8, 16, 32, 64) if _.get("memory") else None),
    ("Processor", lambda _: {"x86_64": "x86-64", "amd64": "x86-64", "aarch64": "ARM, 64-bit", "arm64": "ARM, 64-bit", "armv7l": "ARM, 32-bit", "armv6l": "ARM, 32-bit"}.get(_.get("arch"), "Other")),
    ("Sensors", lambda _: _up_to(_["sensors"], 1, 2, 5, 10, 50) if _.get("sensors") else None),
    ("Where the sensors run", lambda _: None if not _.get("sensors") else "On the server" if not _.get("remote_sensors") else "Elsewhere" if _["remote_sensors"] == _["sensors"] else "On the server and elsewhere"),
    ("Devices", lambda _: _up_to(sum(_["devices"]), 5, 20, 100, 500, 2000, 10000) if _.get("devices") else None),
    ("Traffic", lambda _: None if _.get("packets") is None else "%s packets/s" % _up_to(_["packets"], 100, 1000, 10000, 100000)),
    ("Alerts go to", lambda _: [kind.capitalize() for kind in _.get("alerts", ())] or "Nowhere"),
    ("Python", lambda _: _["python"] if re.match(r"3\.\d{1,2}\Z", _.get("python", "")) else None),
)


def survey(setups):
    """[(question, [(answer, percent)])] and [(hardware, networks, packets per second, most with nearly none lost, percent that lose nearly none)]"""

    questions, groups = [], collections.defaultdict(list)
    for title, answer in SURVEY:
        given = [_ for _ in (answer(each) for each in setups) if _]
        count = collections.Counter(one for each in given for one in (each if isinstance(each, list) else [each]))
        rare = sum(number for name, number in count.items() if number < 2 or name == "Other")       # a single one is nobody's business
        rows = sorted(((name, number) for name, number in count.items() if number >= 2 and name != "Other"), key=lambda _: (-_[1], _[0]))
        rare += sum(number for _, number in rows[12:])
        questions.append((title, [(name, 100.0 * number / len(given)) for name, number in rows[:12] + ([("Other", rare)] if rare else [])]))
    for each in setups:
        if each.get("packets") is not None and each.get("lost") is not None:
            groups[_hardware(each)].append((each["packets"], each["lost"]))
    speed = []
    for name, found in groups.items():
        if len(found) >= 3:
            fine = [packets for packets, lost in found if lost < 0.1]
            speed.append((name, len(found), sorted(_[0] for _ in found)[len(found) // 2], max(fine) if fine else None, 100.0 * len(fine) / len(found)))
    return questions, sorted(speed, key=lambda _: (-_[1], _[0]))


class Published(object):
    """Maltrail's published trails, as sorted 8-byte hashes, and why each is there: about 13 bytes each."""

    def __init__(self, path):
        self.path, self.hashes, self.reasons, self.names, self.digest, self.at, self.sources = path, None, None, [], None, 0, None
        try:
            with open(path, "rb") as f:
                head = json.loads(f.readline().decode("utf8"))
                hashes, reasons = array.array("Q", f.read(8 * head["count"])), array.array("I", f.read())
            if head["count"] and len(hashes) == len(reasons) == head["count"]:
                self._take(hashes, reasons, head["names"], head["digest"])
                self.at = os.stat(path).st_mtime
        except (IOError, OSError, ValueError, KeyError, TypeError):     # also the form without reasons of 4.0-rc5
            pass
        try:
            self.sources = Provenance(path + ".sources")
        except (IOError, OSError, ValueError, struct.error):
            pass

    def _take(self, hashes, reasons, names, digest):
        self.hashes, self.reasons, self.names, self.digest = None, reasons, names, digest
        self.hashes = hashes

    def _save(self):
        with open(self.path + ".new", "wb") as f:
            f.write(json.dumps({"digest": self.digest, "count": len(self.hashes), "names": self.names}).encode("ascii") + b"\n" + self.hashes.tobytes() + self.reasons.tobytes())
        os.replace(self.path + ".new", self.path)

    @staticmethod
    def hash(trail):
        return int.from_bytes(hashlib.blake2b(trail.encode("utf8", "replace"), digest_size=8).digest(), "little")

    def _find(self, trail):
        hashes, value = self.hashes, self.hash(trail)
        at = bisect.bisect_left(hashes, value)
        return at if at < len(hashes) and hashes[at] == value else None

    def __contains__(self, trail):
        return self._find(trail) is not None

    def why(self, trail):
        """What the list says about it, such as ["vidar (malware)", "(static)"], or None"""

        at = None if self.hashes is None else self._find(trail)
        return None if at is None else self.names[self.reasons[at]]

    def source(self, trail):
        """{"file": "malware/vidar.txt", "report": "https://...", "names": "other names"}, as far as it is known"""

        sources, why = self.sources, self.why(trail)
        report, name = sources and why and sources.lookup(trail) or ("", "")
        return {"file": name, "report": report, "names": ", ".join((sources.aliases.get(why[0]) or [])[:8]) if sources and why else ""}

    def update_sources(self, url=SOURCES_URL):
        """The other file of the same release. Only the page needs it, so the reports do not wait for it."""

        with urllib.request.urlopen(url + ".sha256", timeout=60) as reply:  # nosec B310
            expected = reply.read(1000).decode("ascii", "replace").split()[0]
        new, seen, size = self.path + ".sources", hashlib.sha256(), 0
        try:
            with open(new + ".sha256") as f:
                if self.sources and f.read() == expected:
                    return False
        except (IOError, OSError):
            pass
        with urllib.request.urlopen(url + ".gz", timeout=60) as reply, open(new + ".new", "wb") as f:  # nosec B310
            unpacked = gzip.GzipFile(fileobj=reply)
            while True:
                chunk = unpacked.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > 200 * 1024 * 1024:
                    raise ValueError("'%s' is too large" % url)
                seen.update(chunk)
                f.write(chunk)
        if seen.hexdigest() != expected:
            raise ValueError("'%s' is damaged" % url)
        sources = Provenance(new + ".new")
        os.replace(new + ".new", new)
        with open(new + ".sha256", "w") as f:
            f.write(expected)
        self.sources = sources          # the old one goes when nobody reads it any more
        return True

    def load(self, lines, digest=""):
        names, both = {}, []
        for row in csv.reader(lines):
            if row:
                both.append(self.hash(row[0]) << 32 | names.setdefault(tuple((row[1:3] + ["", ""])[:2]), len(names)))
        both.sort()
        self._take(array.array("Q", (_ >> 32 for _ in both)), array.array("I", (_ & 0xffffffff for _ in both)), [list(_) for _ in names], digest)
        return len(both)

    def update(self, url=LIST_URL):
        """Fetch the list when there is another one. Returns True when there was."""

        def fetch(address, limit):
            with urllib.request.urlopen(address, timeout=60) as reply:  # nosec B310
                content = reply.read(limit + 1)
            if len(content) > limit:
                raise ValueError("'%s' is too large" % address)
            return content

        expected = fetch(url + ".sha256", 1000).decode("ascii", "replace").split()[0]
        scanners = fetch(SCANNERS_URL, 20 * 1024 * 1024)
        digest = hashlib.sha256(expected.encode("ascii") + scanners).hexdigest()
        if digest == self.digest:
            self.at = time.time()
            return False
        packed, seen, count = fetch(url + ".gz", 200 * 1024 * 1024), hashlib.sha256(), 0

        def lines():
            for line in gzip.GzipFile(fileobj=io.BytesIO(packed)):
                seen.update(line)
                yield line.decode("utf8", "replace")
            for line in scanners.decode("utf8", "replace").splitlines():
                line = line.split("#")[0].strip()
                if line:
                    yield line + ",mass scanner,(static)"

        other = Published(os.devnull)
        count = other.load(lines(), digest)
        if seen.hexdigest() != expected or count < 1000000:
            raise ValueError("the list from '%s' is damaged (%d trails)" % (url, count))
        self._take(other.hashes, other.reasons, other.names, digest)
        self._save()
        self.at = time.time()
        return True


with open(os.path.abspath(__file__), "rb") as _source:
    READER = hashlib.sha256(_source.read()).hexdigest()[:16]        # another one reads what is kept in "later" once more


# Nothing of a report or a request is ever pasted into SQL: what "nosec B608" marks is put together from constants,
# whole numbers, days and the names of the views and sortings in Store.
class Store(object):
    def __init__(self, folder):
        self.path = os.path.join(folder, "community.sqlite")
        self.lock = threading.RLock()       # one writer at a time, some 50 reports a second. Reading has connections of its own
        self.counting = threading.Lock()
        self.newer = set()                  # networks that sent something since their digest was begun
        self.asked = threading.Lock()       # somebody waits for a count already, see refresh_soon()
        self.db = self._connect()
        self._upgrade()
        self.published = Published(os.path.join(folder, "published.bin"))
        self.key = self._key(os.path.join(folder, "key"))
        self.countries = Countries()
        self.hour, self.counted = None, collections.Counter()
        self.trimmed = None
        self.ready = bool(self.db.execute("SELECT 1 FROM seen LIMIT 1").fetchone())     # counted, if only before the start
        self.false_alarms = (b"{}", '"none"')
        self._show()                        # .active, the places that count, and .front
        self.full = False
        with self.lock, self.db:
            if not self.db.execute("SELECT 1 FROM credits LIMIT 1").fetchone():        # what was decided before there were credits
                for trail, kind in self.db.execute("SELECT trail, kind FROM decisions").fetchall():
                    self._credit(trail, kind)
        self.compare()
        self._publish()

    def _upgrade(self):
        """A database of an earlier version gets the columns it lacks. Those of a later one are left alone, so going back works too."""

        now = sqlite3.connect(":memory:")
        now.executescript(SCHEMA % (FOUND, SUMMARY, SEEN, SEEN))
        for table in ("summary", "seen", "threats", "found", "digest"):     # what refresh() counted stays until it has counted again: that can take minutes
            present, wanted = [[_[1] for _ in db.execute("PRAGMA table_info(%s)" % table)] for db in (self.db, now)]
            if present != wanted:
                self.db.execute("DROP TABLE IF EXISTS %s" % table)
        self.db.executescript(SCHEMA % (FOUND, SUMMARY, SEEN, SEEN))
        with self.db:
            for table, in now.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite%'").fetchall():
                present = [_[1] for _ in self.db.execute("PRAGMA table_info(%s)" % table)]
                for _, name, kind, _, default, _ in now.execute("PRAGMA table_info(%s)" % table).fetchall():
                    if name not in present:
                        self.db.execute("ALTER TABLE %s ADD COLUMN %s %s%s" % (table, name, kind, "" if default is None else " DEFAULT %s" % default))
        now.close()

    def _connect(self):
        db = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA journal_size_limit=67108864")
        return db

    @staticmethod
    def _key(path):
        try:
            with open(path, "rb") as f:
                return f.read()
        except FileNotFoundError:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(os.urandom(32))
            return Store._key(path)

    def _count(self, key, limit, step=1, text="too many reports"):
        if self.counted[key] + step > limit:
            raise Refused(429, text)
        self.counted[key] += step

    def admit(self, address):
        """The sender's place, when it has not sent too much already. Asked before its report is even unpacked."""

        place = hmac.new(self.key, place_of(address).encode("ascii"), hashlib.sha256).digest()[:8]
        if not self.lock.acquire(timeout=5):
            raise Refused(503, "try again later")
        try:
            self._new_day(place)
        finally:
            self.lock.release()
        return place

    def _new_day(self, place):
        hour = int(time.time() // 3600)
        if self.hour is None or hour // 24 != self.hour // 24:
            self.counted = collections.Counter()
            day = _day()
            self.counted["rows"] = self.db.execute("SELECT COUNT(*) FROM hits WHERE day >= ?", (_day(1),)).fetchone()[0]        # also after a restart
            self.counted["unlisted"] = self.db.execute("SELECT COUNT(*) FROM trails WHERE first = ? AND list <> 'static'", (day,)).fetchone()[0]
            self.counted["new"] = self.db.execute("SELECT COUNT(*) FROM networks WHERE first = ?", (day,)).fetchone()[0]
        elif hour != self.hour:
            for key in [_ for _ in self.counted if _[0] == "reports"]:
                del self.counted[key]
        self.hour = hour
        if len(self.counted) > 200000:
            raise Refused(429, "too many reports")
        self._count(("reports", place), MAX_REPORTS)

    def take(self, place, content, address=""):
        """Of the address only the country is kept."""

        if self.published.hashes is None:
            raise Refused(503, "the list of trails is not here yet, try again later")
        ident, version, date, found, setup, finds, strange = checked(content)
        digest, today, listed = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32], _day(), self._listed(found)
        unknown = len(found) - len(listed)

        with self.lock, self.db:
            row = self.db.execute("SELECT id, days, last, ignored, held FROM networks WHERE hash = ?", (digest,)).fetchone()
            if row is None:
                if self.full or self.db.execute("SELECT COUNT(*) FROM networks").fetchone()[0] >= MAX_NETWORKS:
                    raise Refused(503, "no room for new networks at the moment")
                self._count(("new", place), MAX_NEW, text="too many new networks from this place")      # first, or one place uses up everybody's
                self._count("new", MAX_NEW_ALL)
                ignored = IGNORED_PLACE if self.db.execute("SELECT 1 FROM networks WHERE place = ? AND ignored = ?", (place, IGNORED_PLACE)).fetchone() else NOT_IGNORED
                network, days, last, held = self.db.execute("INSERT INTO networks (hash, first, days, ignored) VALUES (?, ?, 0, ?)", (digest, today, ignored)).lastrowid, 0, "", NOT_HELD
            else:
                network, days, last, ignored, held = row
            days += today > (last or "")        # the day it came, not the day it is about: those could all be sent at once
            if held == NOT_HELD and unknown > 20 and unknown * 5 > len(found):
                held = HELD         # until a person says otherwise: one good report does not help
            trusted = days >= TRUST_DAYS and not ignored and held != HELD
            self.db.execute("UPDATE networks SET place = ?, last = ?, date = MAX(IFNULL(date, ''), ?), days = ?, version = ?, trails = ?, unknown = ?, setup = ?, held = ?, finds = ?, strange = ?, country = IFNULL(NULLIF(?, ''), country) WHERE id = ?", (place, today, date, days, version, len(found), unknown, json.dumps(setup), held, finds is not None, ", ".join(sorted(strange)), self.countries.of(address), network))
            self.db.execute("UPDATE digest SET day = '' WHERE network = ?", (network,))
            self.newer.add(network)
            seen, few = {}, []
            if not ignored:         # it is not told that it is ignored
                # sent again: it replaces the first one, and only what it adds is counted
                more = len(listed) - self.db.execute("SELECT COUNT(*) FROM hits WHERE day = ? AND network = ?", (date, network)).fetchone()[0]
                self._count(("finds", place), 20 * MAX_FINDS, len(finds or ()), "too much of that from this place")
                self._count(("rows", place), MAX_ROWS_PLACE if trusted else MAX_ROWS_PLACE_NEWCOMER, more)
                self._count("rows", MAX_ROWS if trusted else MAX_ROWS // 2, more)
                self._write(date, network, place, trusted, found, listed, finds)
                self.db.execute("DELETE FROM later WHERE day = ? AND network = ?", (date, network))
                if strange:
                    self._keep(date, network, content)
            for trail in listed:
                row = self.db.execute("SELECT id FROM trails WHERE trail = ?", (trail,)).fetchone()
                if row is None:
                    continue
                counts = self.db.execute("SELECT MAX(inside, outside) FROM summary WHERE trail = ?", row).fetchone()
                others = counts[0] - bool(trusted) if counts else 0
                if others >= MIN_OTHERS:
                    seen[trail] = others
                elif others > 0:
                    few.append(trail)
            helped = dict.fromkeys(CREDITED, 0)
            helped.update(self.db.execute("SELECT kind, COUNT(*) FROM credits WHERE network = ? GROUP BY kind", (network,)).fetchall())
            return {"networks": max(self.active, 1), "seen": seen, "few": few, "helped": helped}

    def _listed(self, found):
        """{trail: list} for those that are on ours or can be on that of a feed"""

        retval = {}
        for trail, entry in found.items():
            known = trail in self.published
            if known or entry[1] != "static" and plausible(trail, entry[0]):
                retval[trail] = "static" if known else entry[1] or "?"
        return retval

    def _write(self, date, network, place, trusted, found, listed, finds):
        """What a network says about a day, instead of what it said before."""

        for table in ("hits", "finds"):
            self.db.execute("DELETE FROM %s WHERE day = ? AND network = ?" % table, (date, network))  # nosec B608
        self.db.executemany("INSERT INTO finds (day, network, how, what, trail, info, events, devices, sources, beside, infected) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [(date, network) + key + entry[:5] + (",".join(entry[5]), entry[6]) for key, entry in (finds or {}).items()])
        for trail, source in listed.items():
            kind, _, events, devices, inbound, connected, marked = found[trail]
            row = self.db.execute("SELECT id FROM trails WHERE trail = ?", (trail,)).fetchone()
            if row is None:
                if source != "static":
                    if self.counted["unlisted"] >= (MAX_UNLISTED if trusted else MAX_UNLISTED // 2) or self.counted[("unlisted", place)] >= (MAX_UNLISTED_PLACE if trusted else MAX_UNLISTED_PLACE_NEWCOMER):
                        continue
                    self.counted["unlisted"] += 1
                    self.counted[("unlisted", place)] += 1
                row = self.db.execute("INSERT INTO trails (trail, type, list, first) VALUES (?, ?, ?, ?)", (trail, kind, source, _day())).lastrowid,
            self.db.execute("INSERT INTO hits (day, network, trail, events, devices, inbound, connected, marked) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (date, network, row[0], events, devices, inbound, connected, marked))

    def _keep(self, date, network, content):
        """There is more in this report than this server can read. The id is not kept."""

        report = gzip.compress(json.dumps(dict(json.loads(content.decode("utf8")), id=None)).encode("utf8"))
        room = MAX_LATER - len(report) - self.db.execute("SELECT IFNULL(SUM(LENGTH(report)), 0) FROM later").fetchone()[0]
        # no room: those of newcomers go first, then the oldest
        for day, other, size in self.db.execute("SELECT l.day, l.network, LENGTH(l.report) FROM later l JOIN networks n ON n.id = l.network ORDER BY n.days >= ?, l.day", (TRUST_DAYS,)).fetchall() if room < 0 else ():
            self.db.execute("DELETE FROM later WHERE day = ? AND network = ?", (day, other))
            room += size
            if room >= 0:
                break
        self.db.execute("INSERT OR REPLACE INTO later (day, network, reader, report) VALUES (?, ?, ?, ?)", (date, network, READER, report))

    def read_again(self):
        """What an earlier version of this server could not read. Returns how many reports were understood better."""

        with self.lock:
            waiting = self.db.execute("SELECT day, network FROM later WHERE reader <> ? ORDER BY day", (READER,)).fetchall()
        for key in waiting:
            with self.lock, self.db:
                row = self.db.execute("SELECT l.report, n.place, n.days, n.ignored, n.held, n.date FROM later l JOIN networks n ON n.id = l.network WHERE l.day = ? AND l.network = ?", key).fetchone()
                if row is None:
                    continue
                try:
                    _, _, _, found, setup, finds, strange = checked(gzip.decompress(row[0]), kept=True)
                except (Refused, OSError, EOFError):
                    continue
                if not row[3]:
                    self._write(key[0], key[1], row[1], row[2] >= TRUST_DAYS and row[4] != HELD, found, self._listed(found), finds)
                if key[0] == row[5]:            # its latest one
                    self.db.execute("UPDATE networks SET setup = ?, finds = ?, strange = ? WHERE id = ?", (json.dumps(setup), finds is not None, ", ".join(sorted(strange)), key[1]))
                if strange:
                    self.db.execute("UPDATE later SET reader = ? WHERE day = ? AND network = ?", (READER,) + key)
                else:
                    self.db.execute("DELETE FROM later WHERE day = ? AND network = ?", key)
        return len(waiting)

    def tell(self, place, content, address=""):
        """Somebody says that a trail is wrong, or asks to have it looked at. The answer says what is known already."""

        if self.published.hashes is None:
            raise Refused(503, "the list of trails is not here yet, try again later")
        entry = told(content)
        kind, trail, _, form, source = entry[:5]
        if not (trail in self.published or source and plausible(trail, form) or not source and is_public(trail)) or kind == "false" and not source:
            raise Refused(400, "only what is on the public lists, or a public name or address")
        answer = self._answer(trail, source)
        with self.lock, self.db:
            if self.full:
                raise Refused(503, "no room at the moment")
            self._count(("tips", place), MAX_TOLD_PLACE, text="too many for today, thank you")
            self._count("tips", MAX_TOLD, text="too many for today, thank you")
            if not self.db.execute("SELECT 1 FROM networks WHERE place = ? AND ignored = ?", (place, IGNORED_PLACE)).fetchone():       # it is not told that it is ignored
                self.db.execute("DELETE FROM decisions WHERE trail = ? AND kind = 'skip'", (trail,))      # somebody cares
                self.db.execute("INSERT OR REPLACE INTO tips (place, trail, at, day, country, kind, name, type, list, info, note, version, events, devices) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (place, trail, int(time.time()), _day(), self.countries.of(address), kind) + entry[2:])
        return answer

    def told(self, _, content, address=""):
        """What came of it: {trail: answer} for those that were looked at"""

        try:
            asked = [(_["trail"], _.get("list")) for _ in json.loads(content.decode("utf8"))["trails"][:100] if isinstance(_, dict) and isinstance(_.get("trail"), str) and 0 < len(_["trail"]) <= MAX_TRAIL and _["trail"].isprintable()]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Refused(400, "this is not understood")
        answers = dict((trail, self._answer(trail, source)) for trail, source in asked)
        return {"answers": dict((trail, answer) for trail, answer in answers.items() if answer["answer"] != "open")}

    def _answer(self, trail, source):
        with self.lock:
            row = self.db.execute("SELECT kind, reason FROM decisions WHERE trail = ?", (trail,)).fetchone()
        if row and row[0]:
            return {"answer": row[0], "reason": row[1] or ""}
        return {"answer": "gone" if source == "static" and self.published.hashes is not None and trail not in self.published else "open", "reason": ""}

    def leave(self, _, content, address=""):
        """Forget a network and all it ever reported."""

        try:
            ident = json.loads(content.decode("utf8"))["id"]
            digest = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Refused(400, "the id is wrong")
        with self.lock, self.db:
            row = self.db.execute("SELECT id, ignored, place FROM networks WHERE hash = ?", (digest,)).fetchone()
            if row:
                self._forget(row[0])
                if not row[1]:      # who is ignored stays so
                    self.db.execute("DELETE FROM networks WHERE id = ?", row[:1])
                    if not self.db.execute("SELECT 1 FROM networks WHERE place = ?", row[2:]).fetchone():      # its reports by hand, unless they may be a neighbour's
                        self.db.execute("DELETE FROM tips WHERE place = ?", row[2:])
        return {}

    def _forget(self, network):
        with self.lock, self.db:
            self.db.execute("DELETE FROM credits WHERE network = ?", (network,))
        self._forget_all("SELECT %d" % network)

    def _forget_all(self, networks):
        # day by day, the way the table is sorted: a scan of all takes the better part of a minute
        for back in range(-2, KEEP + 3):
            with self.lock, self.db:
                for table in ("hits", "finds", "later"):
                    self.db.execute("DELETE FROM %s WHERE day = ? AND network IN (%s)" % (table, networks), (_day(back),))  # nosec B608

    # ---- from time to time ----

    def size(self):
        pages, free, page = [self.db.execute("PRAGMA %s" % _).fetchone()[0] for _ in ("page_count", "freelist_count", "page_size")]
        return (pages - free) * page

    def _used(self):
        with self.lock:
            return self.size() / float(MAX_SIZE)

    def _oldest(self):
        with self.lock:
            return self.db.execute("SELECT MIN(day) FROM hits").fetchone()[0]

    def trim(self):
        """Old days become totals. When there is no room the oldest go first, and nobody new is let in until there is."""

        oldest = _day(KEEP)
        if self._used() >= 0.9:     # what does not count goes before what does
            self._forget_all("SELECT id FROM networks WHERE NOT (%s)" % COUNTS)  # nosec B608
        while True:
            while True:
                day = self._oldest()
                if day is None or day >= oldest:
                    break
                with self.lock, self.db:
                    # +trail: sorting one day beats walking all days in the order of trails, which is what sqlite would do
                    self.db.execute("INSERT OR REPLACE INTO totals (day, trail, networks, events) SELECT day, trail, COUNT(*), SUM(events) FROM hits WHERE day = ? GROUP BY +trail", (day,))
                    self.db.execute("DELETE FROM hits WHERE day = ?", (day,))
                    self.db.execute("DELETE FROM finds WHERE day = ?", (day,))
                time.sleep(0.02)        # reports first
            if self._used() < 0.9:
                break
            with self.lock, self.db:
                deleted = self.db.execute("DELETE FROM totals WHERE day = (SELECT MIN(day) FROM totals)").rowcount
            if deleted:
                continue
            day = self._oldest()
            if day is None or day >= _day(1):
                break
            oldest = time.strftime("%Y-%m-%d", time.gmtime(calendar.timegm(time.strptime(day, "%Y-%m-%d")) + 86400))
        self.full = self._used() >= 0.9
        gone = "SELECT id FROM networks WHERE last < '%s' AND (ignored = 0 OR note IS NULL) OR last < '%s' AND days < %d AND ignored = 0" % (_day(KEEP), _day(14), TRUST_DAYS)  # nosec B608
        self._forget_all(gone)
        with self.lock, self.db:
            self.db.execute("DELETE FROM networks WHERE id IN (%s)" % gone)  # nosec B608
            self.db.execute("DELETE FROM credits WHERE network NOT IN (SELECT id FROM networks)")
            self.db.execute("DELETE FROM digest WHERE network NOT IN (SELECT id FROM networks)")
            self.db.execute("DELETE FROM trails WHERE NOT EXISTS (SELECT 1 FROM hits WHERE trail = trails.id) AND id NOT IN (SELECT trail FROM totals)")
            self.db.execute("DELETE FROM tips WHERE day < ?", (_day(KEEP),))
            self.db.execute("DELETE FROM later WHERE day < ?", (_day(KEEP_LATER),))
            self.db.execute("DELETE FROM journal WHERE rowid <= (SELECT MAX(rowid) FROM journal) - 1000")
            if self.published.hashes is not None:       # on the list now
                for trail, in self.db.execute("SELECT trail FROM decisions WHERE kind = 'add'").fetchall():
                    if trail in self.published or trail + "/" in self.published:
                        self.db.execute("DELETE FROM decisions WHERE trail = ?", (trail,))
            if self.published.hashes is not None:       # fixed in the list: the servers get the new list within days, then the word is not needed
                for trail, gone in self.db.execute("SELECT trail, gone FROM decisions WHERE kind = 'false'").fetchall():
                    source = self.db.execute("SELECT list FROM trails WHERE trail = ?", (trail,)).fetchone()
                    if trail in self.published or source and source[0] != "static":
                        self.db.execute("UPDATE decisions SET gone = NULL WHERE trail = ?", (trail,))
                    elif not gone:
                        self.db.execute("UPDATE decisions SET gone = ? WHERE trail = ?", (_day(), trail))
                    elif gone < _day(14):
                        self.db.execute("DELETE FROM decisions WHERE trail = ?", (trail,))
        self._publish()

    def refresh(self):
        """Count everything, with a connection of its own and piece by piece: reports are taken meanwhile."""

        with self.counting:         # one at a time: a click on the page asks for it too
            self._refresh()

    def refresh_soon(self):
        """After a click. With many networks a count takes minutes, and nobody waits for that in front of the page."""

        def count():
            with self.counting:
                self.asked.release()        # a click from here on is not in this count
                self._refresh()
        if self.asked.acquire(blocking=False):
            counter = threading.Thread(target=count, daemon=True)
            counter.start()
            counter.join(3)

    def _show(self):
        """How many take part, and with what. Quick, so it is there right after a start"""

        with self.lock:
            trusted, month = "FROM networks WHERE %s AND last >= ?" % COUNTS, (_day(WINDOW),)
            self.active = self.db.execute("SELECT COUNT(DISTINCT place) %s" % trusted, month).fetchone()[0]  # nosec B608
            # the latest network of each place: one place, one vote
            setups = [json.loads(_[1]) for _ in self.db.execute("SELECT MAX(last || printf('%%012d', id)), setup %s AND setup IS NOT NULL GROUP BY place" % trusted, month)]  # nosec B608
        self.front = front(self.active, len(self.published.hashes or ()), setups)

    def _refresh(self):
        db = self._connect()
        try:
            trusted = "SELECT id, place, first FROM networks WHERE %s AND last >= :month" % COUNTS  # nosec B608
            days = {"week": _day(7), "before": _day(14), "month": _day(WINDOW)}
            active = db.execute("SELECT COUNT(DISTINCT place) FROM (%s)" % trusted, {"month": days["month"]}).fetchone()[0]  # nosec B608
            active_before = db.execute("SELECT COUNT(DISTINCT place) FROM (%s) WHERE first < :week" % trusted, days).fetchone()[0]  # nosec B608
            rows = db.execute("""SELECT h.trail, (SELECT trail FROM trails WHERE id = h.trail), COUNT(DISTINCT CASE WHEN h.inbound = 0 THEN n.place END), COUNT(DISTINCT CASE WHEN h.inbound = 1 THEN n.place END),
                COUNT(DISTINCT CASE WHEN h.day >= :week THEN n.place END), COUNT(DISTINCT CASE WHEN h.day < :week AND h.day >= :before THEN n.place END), SUM(h.events), MAX(CASE WHEN h.inbound = 0 THEN h.devices ELSE 0 END),
                COUNT(DISTINCT CASE WHEN h.connected = 1 THEN n.place END), COUNT(DISTINCT CASE WHEN h.marked = 1 THEN n.place END)
                FROM hits h JOIN (%s) n ON n.id = h.network WHERE h.day >= :month GROUP BY h.trail""" % trusted, days)  # nosec B608
            with self.lock, self.db:
                self.db.execute("DROP TABLE IF EXISTS summary_next")
                self.db.execute("CREATE TABLE summary_next (%s)" % SUMMARY)
            while True:
                some = []
                for ident, trail, inside, outside, week, before, events, devices, connected, marked in rows.fetchmany(20000):
                    info = (self.published.why(trail or "") or [""])[0]
                    some.append((ident, inside, outside, week, before, events, devices, connected, marked, looks(info, inside, marked, week, before, active, active_before, devices)))
                if not some:
                    break
                with self.lock, self.db:
                    self.db.executemany("INSERT INTO summary_next VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", some)
            self._look(db)
        finally:
            db.close()
        with self.lock, self.db:
            self.db.execute("BEGIN")
            for table in ("summary", "seen", "threats", "found"):
                self.db.execute("DROP TABLE %s" % table)
                self.db.execute("ALTER TABLE %s_next RENAME TO %s" % (table, table))
            self.db.execute("CREATE INDEX found_trail ON found (trail, how, networks DESC, events DESC, what)")
            for trail, networks in self.db.execute("SELECT trail, networks FROM decisions WHERE kind = 'skip'").fetchall():
                if (self.db.execute(self.SPREAD, (trail, trail)).fetchone()[0] or 0) >= max(2 * networks, networks + 2):
                    self._decide(trail, None, "ignored on %d, seen on many more networks now" % networks, "")
            self._ask_again()
        self._show()
        self.ready = True
        self._publish()
        for ident, in self._read(lambda db: [tuple(_) for _ in db.execute("SELECT id FROM networks WHERE id NOT IN (SELECT network FROM digest WHERE day = ?)", (_day(),))]):
            with self.lock:
                self.newer.discard(ident)
            least, content = self._read(lambda db: self._digest(db, ident))
            with self.lock, self.db:
                self.db.execute("INSERT OR REPLACE INTO digest (network, day, least, content) VALUES (?, ?, ?, ?)", (ident, "" if ident in self.newer else _day(), least, json.dumps(content)))

    def _ask_again(self):
        """What was kept or called harmless long ago and is still contacted waits once more, with what was said about it. The rest stays decided"""

        old = self.db.execute("""SELECT trail, kind, at FROM decisions WHERE kind IN ('real', 'fine') AND at < ? AND (trail IN (SELECT t.trail FROM seen s JOIN trails t ON t.id = s.trail WHERE s.inside > 0)
                                 OR trail IN (SELECT what FROM found))""", (int(time.time()) - ASK_AGAIN * 86400,)).fetchall()
        for trail, kind, at in old:
            self.db.execute("UPDATE decisions SET kind = NULL, was = ? WHERE trail = ?", (kind, trail))
            self._note("%s: undecided again (it was %s on %s, and it is still contacted)" % (trail, {"real": "kept", "fine": "called harmless"}[kind], time.strftime("%Y-%m-%d", time.gmtime(at))))

    def _kind(self, trail, source, _, inside):
        info, kind = meaning(self.published.why(trail or ""), source)
        # a path that only strangers asked for: they look for what another gang left behind
        return info, "scanner" if kind in ("malware", "malicious") and not inside and (trail or "").startswith("/") else kind

    def _look(self, db):
        with self.lock, self.db:
            for table, first in (("seen", "trail INTEGER PRIMARY KEY"), ("threats", "trails INTEGER")):
                self.db.execute("DROP TABLE IF EXISTS %s_next" % table)
                self.db.execute("CREATE TABLE %s_next (%s, %s)" % (table, first, SEEN))
        rows = db.execute("SELECT h.trail, (SELECT trail FROM trails WHERE id = h.trail), (SELECT list FROM trails WHERE id = h.trail), %s WHERE %s GROUP BY h.trail" % (SEEN_COUNTS, SEEN_WHERE), (_day(WINDOW),))  # nosec B608
        while True:
            some = [(_[0],) + self._kind(*_[1:5]) + tuple(_[3:]) for _ in rows.fetchmany(20000)]
            if not some:
                break
            with self.lock, self.db:
                self.db.executemany("INSERT INTO seen_next VALUES (%s)" % ",".join("?" * 14), some)  # nosec B608
        threats = db.execute("SELECT COUNT(DISTINCT h.trail), s.info, s.kind, %s JOIN seen_next s ON s.trail = h.trail WHERE %s GROUP BY s.info, s.kind" % (SEEN_COUNTS, SEEN_WHERE), (_day(WINDOW),)).fetchall()  # nosec B608
        cleared = {_[0] for _ in db.execute("SELECT trail FROM decisions WHERE kind = 'false'")}       # false alarms, and what has left our list: being next to them says nothing
        if self.published.hashes is not None:       # without the list nobody knows what has left it
            cleared.update(_[0] for _ in db.execute("SELECT trail FROM trails WHERE list = 'static'") if _[0] not in self.published)
        # "long domain" was a rule of sensors before 3.6. It fired on every cloud
        # next to malware is a sign when little else is. A device where somebody browses all day has hundreds of names next to it
        near = collections.Counter(name for names, _ in db.execute("SELECT DISTINCT beside, what FROM finds WHERE beside <> '' AND day >= ?", (_day(WINDOW),)) for name in names.split(","))
        ignored = cleared.union(name for name, count in near.items() if count > MANY_BESIDE)
        rows = db.execute("SELECT f.how, f.what, MAX(f.trail), GROUP_CONCAT(DISTINCT f.info), COUNT(DISTINCT n.place), COUNT(DISTINCT f.day), SUM(f.events), MAX(f.devices), MAX(f.sources), GROUP_CONCAT(DISTINCT NULLIF(f.beside, '')), MIN(f.day), MAX(f.day), ',' || IFNULL(GROUP_CONCAT(DISTINCT NULLIF(n.country, '')), '') || ',', %s, MAX(f.infected) FROM finds f JOIN networks n ON n.id = f.network WHERE f.info NOT LIKE 'long domain%%' AND %s GROUP BY f.how, f.what" % (HOSTS, SEEN_WHERE.replace("h.", "f.")), (_day(WINDOW),))  # nosec B608
        with self.lock, self.db:
            self.db.execute("DROP TABLE IF EXISTS found_next")
            self.db.execute("CREATE TABLE found_next (%s)" % FOUND)
            self.db.executemany("INSERT INTO threats_next VALUES (%s)" % ",".join("?" * 14), threats)  # nosec B608
        while True:         # piece by piece: of a thousand networks these are millions, and all at once was more than the memory there is
            some = [self._find(cleared, ignored, *_) for _ in rows.fetchmany(20000)]
            if not some:
                break
            with self.lock, self.db:
                self.db.executemany("INSERT INTO found_next VALUES (%s)" % ",".join("?" * 17), some)  # nosec B608

    def _known(self, what):
        """What we call it already. Also when only its host or a domain above it is on the list, but not a broad one like .cc"""

        host = re.split(r"[:/]", what)[0]
        for name in [what, host, host + "/"] + [host.split(".", _)[_] for _ in range(1, host.count("."))]:
            why = self.published.why(name)
            if why and (name in (what, host, host + "/") or why[0] != "dynamic domain (suspicious)" and ("." in name or why[0] != "domain (suspicious)")):
                return why[0]
        return ""

    def _find(self, cleared, ignored, how, what, trail, info, networks, days, events, devices, sources, beside, *rest):
        beside = sorted(set((beside or "").split(",")) - {""} - ignored)[:5]
        infos = ", ".join(sorted(set(re.sub(r" \([^)]*\)", "", _).strip() for _ in (info or "").split(",")) - {""})[:3])
        return (how, what, trail, infos, networks, days, events, devices, sources, ",".join(beside)) + rest + (0 if trail in cleared else worth(how, networks, days, events / float(max(1, days * networks * max(1, devices))), sources, len(beside), rest[-1], what if "dynamic domain" in infos else ""), self._known(what) or next(filter(None, map(self._known, infos.split(", "))), "") if how == "server" else self._known(what))

    def compare(self):
        """Which of the trails that were hit has left the list since the last look? Members get no alerts about those, so
        many at once are held back ("-"): once half a list arrived, that would silence what is real."""

        if self.published.hashes is None:
            return
        with self.lock, self.db:
            rows = self.db.execute("SELECT id, trail, gone FROM trails WHERE list = 'static'").fetchall()
            left = [_[0] for _ in rows if not _[2] and _[1] not in self.published]
            many = len(left) > max(MAX_GONE, sum(not _[2] for _ in rows) // 10)
            if many:
                print("%d trails that were hit left the list at once. That looks like a damaged list, so nobody is told" % len(left), file=sys.stderr, flush=True)
                self._note("%d trails left the list at once, held back" % len(left))
            self.db.executemany("UPDATE trails SET gone = ? WHERE id = ?", [("-" if many else _day(), _) for _ in left])
            self.db.executemany("UPDATE trails SET gone = NULL WHERE id = ?", [(_[0],) for _ in rows if _[2] and _[1] in self.published])
        self._publish()

    def _publish(self):
        with self.lock:
            found = self.db.execute("SELECT trail, reason FROM decisions WHERE kind = 'false' ORDER BY trail").fetchall()
            if self.published.hashes is not None:       # what a person took off the list: members do not wait for their next update of the trails
                gone = [_[0] for _ in self.db.execute("SELECT trail FROM trails WHERE gone >= ? ORDER BY gone DESC, id DESC", (_day(WINDOW),)) if _[0] not in self.published]
                found = [(_, RETIRED) for _ in gone[:max(0, MAX_FALSE_ALARMS - len(found))]] + found        # a reason somebody wrote wins
            false = dict(found)
            confirmed = dict(_ for _ in self.db.execute("SELECT trail, reason FROM decisions WHERE kind = 'real' ORDER BY at DESC, trail LIMIT ?", (MAX_CONFIRMED,)) if _[0] not in false)
        content = json.dumps({"false_alarms": false, "confirmed": confirmed}, sort_keys=True).encode("ascii")
        self.false_alarms = (content, '"%s"' % hashlib.sha256(content).hexdigest()[:16])

    def networks(self):
        return self.active

    # ---- the maintainers' page ----

    # Malware that a device inside contacted, and whatever else spreads or looks like our mistake. Also from networks that do not
    # count yet: a wrong trail is wrong on the first day. Not a sinkhole: the address is right, and which name led there is a find.
    INSIDE = "d.kind IS NULL AND s.inside > 0 AND (s.kind IN ('malware', 'malicious') OR x.sort <= 2) AND s.info NOT LIKE 'sinkhole %'"
    # what devices inside contacted comes before what came from outside, malware before the rest
    FIRST = "CASE WHEN s.inside = 0 THEN 9 WHEN s.kind = 'malware' THEN 0 WHEN s.kind = 'malicious' THEN 1 WHEN s.kind = 'suspicious' THEN 2 ELSE 3 END"
    LOOKS = {"threats": FIRST + ", s.networks DESC, s.asked DESC, s.came DESC, s.info", "every": FIRST + ", s.networks DESC, s.asked DESC, s.came DESC, s.trail"}
    LOOKED = "s.info, s.kind AS what, s.networks, s.inside, s.outside, s.asked, s.came, s.devices, s.connected, s.marked, s.last, s.countries, s.hosts"
    LOOK_SORTS = {"threats": {"what": "s.info", "trails": "s.trails", "networks": "s.networks", "events": "s.asked + s.came", "last": "s.last"},
                  "every": {"trail": "t.trail", "what": "s.info", "networks": "s.networks", "events": "s.asked + s.came", "last": "s.last"}}
    FOUND = "found f LEFT JOIN decisions d ON d.trail = f.what"
    FINDS = {"fresh": "d.kind IS NULL AND f.known = '' AND f.worth >= 40", "maybe": "d.kind IS NULL AND f.known = '' AND f.worth < 40"}
    # what people reported by hand and nobody has answered. One line for each trail
    TOLD = ("(SELECT trail, MAX(name) AS name, MAX(type) AS type, MAX(list) AS list, MAX(info) AS info, COUNT(*) AS people, COUNT(*) AS networks, SUM(kind = 'false') AS wrong, SUM(events) AS events, MAX(devices) AS devices, GROUP_CONCAT(NULLIF(note, ''), char(10)) AS notes, MIN(at) AS at, "
            "',' || IFNULL(GROUP_CONCAT(DISTINCT NULLIF(country, '')), '') || ',' AS countries FROM tips GROUP BY trail) p LEFT JOIN decisions d ON d.trail = p.trail LEFT JOIN trails t ON t.trail = p.trail")
    TOLD_OPEN = "d.kind IS NULL AND NOT (p.list = 'static' AND reason(p.trail) = '')"
    FIND_SORTS = {"what": "f.what", "networks": "f.networks", "events": "f.events", "first": "f.first"}
    PAGE = 50

    def _read(self, function):
        db = sqlite3.connect("file:%s?mode=ro" % urllib.request.pathname2url(self.path), uri=True, timeout=10)
        db.row_factory = sqlite3.Row
        db.create_function("said", 1, functools.lru_cache(maxsize=10000)(_said))
        db.create_function("reason", 1, functools.lru_cache(maxsize=None)(lambda trail: (self.published.why(trail) or [""])[0]))       # each is asked twice, for the rows and for how many
        until = time.time() + 10
        db.set_progress_handler(lambda: time.time() > until, 100000)        # no question may keep the machine busy
        try:
            return function(db)
        finally:
            db.close()

    def _paged(self, db, what, source, where, order, arguments, page, size, key=None):
        """`key`: what tells the rows of a long table apart. Only that is sorted then, not the rows with all their texts"""

        total = db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM %s WHERE %s LIMIT %d)" % (source, where, MAX_LISTED + 1), arguments).fetchone()[0]  # nosec B608
        pages = (min(total, MAX_LISTED) + size - 1) // size
        page = max(0, min(page, pages - 1))         # the last one, for whoever asks for more
        if key:
            some = [_[0] for _ in db.execute("SELECT %s FROM %s WHERE %s ORDER BY %s LIMIT %d OFFSET %d" % (key, source, where, order, size, page * size), arguments)]  # nosec B608
            where, arguments, page_at = "%s IN (%s)" % (key, ",".join("?" * len(some))), some, 0
        else:
            page_at = page * size
        rows = db.execute("SELECT %s FROM %s WHERE %s ORDER BY %s LIMIT %d OFFSET %d" % (what, source, where, order, size, page_at), arguments).fetchall()  # nosec B608
        return {"rows": [dict(_) for _ in rows], "total": min(total, MAX_LISTED), "more": total > MAX_LISTED, "page": page, "pages": pages}

    # view: (which ones, in what order), all of them with a page, a search and a sorting of their own
    NETWORKS = {"networks": "1", "trusted": "n.ignored = 0 AND n.held <> 1 AND n.days >= %d" % TRUST_DAYS, "new": "n.ignored = 0 AND n.held <> 1 AND n.days < %d" % TRUST_DAYS, "held": "n.ignored = 0 AND n.held = 1", "ignored": "n.ignored > 0"}
    NETWORK_SORTS = {"first": "n.first", "last": "n.last", "days": "n.days", "trails": "n.trails", "unknown": "n.unknown", "name": "n.hash", "country": "n.country"}
    PARTS = {"sent": "1", "sent-inside": "x.inbound = 0", "sent-outside": "x.inbound = 1", "reporters": "1"}
    PART_SORTS = {"trail": "t.trail", "type": "t.type", "days": "x.days", "events": "x.events", "devices": "x.devices", "last": "x.last", "inside": "s.inside"}
    REPORTER_SORTS = {"name": "n.hash", "country": "n.country", "days": "x.days", "events": "x.events", "devices": "x.devices", "last": "x.last"}

    def _filter(self, wanted):
        """The WHERE for a view of LOOKS, and what goes into it"""

        where, arguments = ["1"], []
        if wanted.get("kind"):
            where.append("s.kind = ?")
            arguments.append(wanted["kind"])
        if wanted.get("from") in ("inside", "outside"):
            where.append("s.%s > 0" % wanted["from"])
        if wanted.get("cc"):
            where.append("s.countries LIKE ?")
            arguments.append("%%,%s,%%" % re.sub(r"[^A-Z]", "", wanted["cc"])[:2])
        if wanted.get("many"):
            where.append("s.networks > 1")
        if wanted.get("threat"):
            where.append("s.info = ?")
            arguments.append(wanted["threat"])
        return " AND ".join(where), arguments

    def _names(self, db, trail, network=None, limit=3):
        """What was really contacted where this trail is all the list says"""

        if network is None:
            found = db.execute("SELECT what AS name, networks, events AS asked, first, last, countries, hosts, beside, known FROM found WHERE how = 'name' AND trail = ? ORDER BY networks DESC, events DESC, what LIMIT ?", (trail, limit)).fetchall()
            return [dict(_) for _ in found]
        found = db.execute("SELECT what AS name, 1 AS networks, SUM(events) AS asked, MIN(day) AS first, MAX(day) AS last FROM finds WHERE day IN (%s) AND network = ? AND how = 'name' AND trail = ? GROUP BY what ORDER BY asked DESC, what LIMIT ?" % ",".join("'%s'" % _day(_) for _ in range(-1, WINDOW + 1)), (network, trail, limit)).fetchall()  # nosec B608
        return [dict(_, known=self._known(_["name"])) for _ in found]

    def _digest(self, db, ident):
        """What one network's reports come down to: what its devices contacted most, and how many came from outside. Reading
        them all takes up to a second, so refresh() does it after each report, and the page takes what is there."""

        days = ",".join("'%s'" % _day(_) for _ in range(-1, WINDOW + 1))
        found = db.execute("SELECT t.id, t.trail, t.type, t.list, SUM(h.events) AS asked, MAX(h.devices) AS devices, MAX(h.connected) AS connected FROM hits h JOIN trails t ON t.id = h.trail WHERE h.day IN (%s) AND h.network = ? AND h.inbound = 0 GROUP BY h.trail ORDER BY asked DESC" % days, (ident,)).fetchall()  # nosec B608
        most = [dict(_, info=meaning(self.published.why(_["trail"]), _["list"])[0], names=self._names(db, _["trail"], ident)) for _ in found[:3]]
        malware = [_["trail"] for _ in found[:2000] if meaning(self.published.why(_["trail"]), _["list"])[1] == "malware"]
        outside = db.execute("SELECT COUNT(DISTINCT trail) FROM hits WHERE day IN (%s) AND network = ? AND inbound = 1" % days, (ident,)).fetchone()[0]  # nosec B608
        return max([_["devices"] for _ in found] or [0]), {"most": most, "contacted": len(found), "asked": sum(_["asked"] for _ in found), "malware": malware[:200], "malwares": len(malware), "attackers": outside}

    def _sent(self, db, idents):
        """[what _digest() says, with today's decisions] for these networks. {} for one that nobody has counted yet: many new ones at once"""

        retval, until = [], time.time() + 1
        for ident in idents:
            row = db.execute("SELECT day, least, content FROM digest WHERE network = ?", (ident,)).fetchone()
            if row and (row[0] == _day() or time.time() > until):
                least, content = row[1], json.loads(row[2])
            elif time.time() > until:
                retval.append({})
                continue
            else:
                least, content = self._digest(db, ident)
            names = [_["trail"] for _ in content["most"]] + content["malware"]
            decided = dict(tuple(_) for _ in db.execute("SELECT trail, kind FROM decisions WHERE trail IN (%s)" % ",".join("?" * len(names)), names))  # nosec B608
            malware = [_ for _ in content["malware"] if decided.get(_) not in ("false", "skip")]
            retval.append(dict(content, least=least or None, most=[dict(_, decided=decided.get(_["trail"])) for _ in content["most"]], malware=malware[:3], malwares=content["malwares"] - len(content["malware"]) + len(malware)))
        return retval

    def findings(self):
        """The first page: what all the reports say, a few of each"""

        def function(db):
            one = lambda query, *arguments: db.execute(query, arguments).fetchone()[0]
            some = lambda where, order: [dict(_, names=self._names(db, _["trail"])) for _ in db.execute("SELECT t.id, t.trail, t.type, t.list, d.kind AS decided, s.* FROM seen s JOIN trails t ON t.id = s.trail LEFT JOIN decisions d ON d.trail = t.trail WHERE IFNULL(d.kind, '') <> 'skip' AND %s ORDER BY %s LIMIT 7" % (where, order)).fetchall()]  # nosec B608
            people = [self._describe(dict(_)) for _ in db.execute("SELECT id, substr(hash, 1, 10) AS name, first, last, days, version, country, setup, finds AS says_names FROM networks WHERE ignored = 0 AND held <> 1 AND last >= ? ORDER BY first DESC, id DESC LIMIT 6", (_day(WINDOW),)).fetchall()]
            return {"malware": some("s.kind IN ('malware', 'malicious') AND s.inside > 0 AND IFNULL(d.kind, '') <> 'false'", "s.inside DESC, s.connected DESC, s.asked DESC, t.trail"), "malwares": one("SELECT COUNT(*) FROM seen s JOIN trails t ON t.id = s.trail LEFT JOIN decisions d ON d.trail = t.trail WHERE s.kind IN ('malware', 'malicious') AND s.inside > 0 AND IFNULL(d.kind, '') NOT IN ('false', 'skip')"),
                    "loud": some("s.inside > 0 AND s.info NOT IN ('domain (suspicious)', 'dynamic domain (suspicious)')", "s.asked DESC, t.trail"), "contacted": one("SELECT COUNT(*) FROM seen WHERE inside > 0"), "asked": one("SELECT IFNULL(SUM(asked), 0) FROM seen"),
                    "attackers": some("s.outside > 0", "s.outside DESC, s.came DESC, t.trail"), "came": one("SELECT COUNT(*) FROM seen WHERE outside > 0"), "shared": one("SELECT COUNT(*) FROM seen WHERE outside > 1"),
                    "new": [dict(_) for _ in db.execute("SELECT f.* FROM %s WHERE %s ORDER BY f.worth DESC, f.networks DESC, f.events DESC, f.what LIMIT 12" % (self.FOUND, self.FINDS["fresh"])).fetchall()],  # nosec B608
                    "people": [dict(one, **sent) for one, sent in zip(people, self._sent(db, [_["id"] for _ in people]))]}
        return self._read(function)

    def rows(self, view, search="", sort="", page=0, size=PAGE, ident=0, countries="", wanted=None):
        """`countries`: codes that the search stands for as well. The browser knows what they are called. `wanted`: the filters of the views in LOOKS."""

        size = int(size)
        if size not in (25, 50, 100):
            raise Refused(400, "25, 50 or 100")
        page = max(0, min(int(page), MAX_LISTED // size - 1))
        like = "%" + re.sub(r"([%_\\])", r"\\\1", search[:200].lower()) + "%"
        found = lambda *columns: "(%s)" % " OR ".join(_ if _ is within else "? <> ''" if not search else "%s LIKE ? ESCAPE '\\'" % _ for _ in columns)
        within = "n.country IN (%s)" % ",".join("'%s'" % _ for _ in re.findall(r"\b[A-Z]{2}\b", countries[:1000]))
        named = ("t.trail", "reason(t.trail)") if search else ("t.trail",)      # asking for the reason of every trail takes a while
        neighbours = "(SELECT COUNT(*) FROM networks x WHERE x.place = n.place) AS neighbours"

        def sorted_by(columns, otherwise):
            column = columns.get(sort.lstrip("-"))
            return "%s %s, %s" % (column, "DESC" if sort[:1] == "-" else "ASC", otherwise) if column else otherwise

        kinds = {}

        def function(db):
            if view in self.LOOKS:
                where, arguments = self._filter(dict(wanted or {}, kind=""))
                columns = ("s.info",) if view == "threats" else ("t.trail", "s.info")
                kinds.update(db.execute("SELECT s.kind, COUNT(*) FROM seen s JOIN trails t ON t.id = s.trail WHERE %s AND %s GROUP BY s.kind" % (where, found(*columns)), arguments + [like] * len(columns)).fetchall())  # nosec B608
                where, arguments = self._filter(wanted or {})
                if view == "threats":
                    return self._paged(db, "s.*", "threats s", "%s AND %s" % (where, found("s.info")), sorted_by(self.LOOK_SORTS[view], self.LOOKS[view]), arguments + [like], page, size)
                return self._paged(db, "t.id, t.trail, t.type, t.list, t.first, d.kind AS decided, d.reason, x.trail IS NOT NULL AS trusted, " + self.LOOKED,
                                   "seen s JOIN trails t ON t.id = s.trail LEFT JOIN summary x ON x.trail = s.trail LEFT JOIN decisions d ON d.trail = t.trail", "%s AND %s" % (where, found("t.trail", "s.info")), sorted_by(self.LOOK_SORTS[view], self.LOOKS[view]), arguments + [like] * 2, page, size, "s.trail")
            if view in self.FINDS:
                return self._paged(db, "f.*, d.kind, d.was, d.reason, d.at", self.FOUND, "%s AND %s" % (self.FINDS[view], found("f.what", "f.info", "f.beside", "f.trail")), sorted_by(self.FIND_SORTS, "f.worth DESC, f.networks DESC, f.events DESC, f.what"), (like,) * 4, page, size, "f.rowid")
            if view == "told":
                return self._paged(db, "p.*, d.kind, t.id", self.TOLD, "%s AND %s" % (self.TOLD_OPEN, found("p.trail", "p.info", "p.notes", "p.name")), sorted_by({"what": "p.trail", "networks": "p.people", "at": "p.at"}, "p.people DESC, p.at, p.trail"), (like,) * 4, page, size)
            if view in self.NETWORKS:
                return self._paged(db, "n.id, substr(n.hash, 1, 10) AS name, n.first, n.last, n.days, n.version, n.trails, n.unknown, n.ignored, n.held, n.note, n.setup, n.country, n.finds AS says_names, %s" % neighbours, "networks n", "%s AND %s" % (self.NETWORKS[view], found("n.hash", "said(n.setup)", "IFNULL(n.note, '')", within)),
                                   sorted_by(self.NETWORK_SORTS, "n.ignored > 0, n.held = 1, n.first DESC, n.id DESC"), (like,) * 3, page, size)
            if view in ("false", "real", "add", "fine", "skip"):
                return self._paged(db, "d.trail, d.kind, d.reason, d.at, d.gone, s.inside, t.list, t.type, t.id", "decisions d LEFT JOIN trails t ON t.trail = d.trail LEFT JOIN summary s ON s.trail = t.id", "d.kind = '%s' AND %s" % (view, found("d.trail", "d.reason")),  # nosec B608
                                   sorted_by({"trail": "d.trail", "at": "d.at", "reason": "d.reason"}, "d.at DESC, d.trail"), (like,) * 2, page, size)
            if view == "journal":
                return self._paged(db, "at, what", "journal", found("what"), "rowid DESC", (like,), page, size)
            if view == "reporters":
                source = "(SELECT network, COUNT(*) AS days, MAX(day) AS last, SUM(events) AS events, MAX(devices) AS devices, MAX(connected) AS connected, MAX(marked) AS marked, MIN(inbound) AS inbound FROM hits WHERE trail = %d AND day >= '%s' GROUP BY network) x JOIN networks n ON n.id = x.network" % (int(ident), _day(WINDOW))  # nosec B608
                return self._paged(db, "n.id, substr(n.hash, 1, 10) AS name, n.days AS reports, n.ignored, n.held, n.setup, n.country, n.version, n.finds AS says_names, %s, x.*" % neighbours, source, found("n.hash", "said(n.setup)", within), sorted_by(self.REPORTER_SORTS, "%s DESC, x.events DESC, n.id" % COUNTS.replace("days", "n.days")), (like,) * 2, page, size)
            if view in self.PARTS:
                days = ",".join("'%s'" % _day(_) for _ in range(-1, WINDOW + 1))        # each day by itself, the way the table is sorted
                source = "(SELECT trail, COUNT(*) AS days, MAX(day) AS last, SUM(events) AS events, MAX(devices) AS devices, MAX(connected) AS connected, MAX(marked) AS marked, MIN(inbound) AS inbound FROM hits WHERE day IN (%s) AND network = %d GROUP BY trail) x JOIN trails t ON t.id = x.trail LEFT JOIN summary s ON s.trail = t.id LEFT JOIN decisions d ON d.trail = t.trail" % (days, int(ident))  # nosec B608
                return self._paged(db, "t.id, t.trail, t.type, t.list, x.days, x.last, x.events, x.devices, x.connected, x.marked, x.inbound, s.inside, d.kind, d.reason", source, "%s AND %s" % (self.PARTS[view], found(*named)), sorted_by(self.PART_SORTS, "x.inbound, x.events DESC, t.trail"), (like,) * len(named), page, size)
            if view != "inside":
                raise KeyError(view)
            return self._paged(db, "t.id, t.trail, t.type, t.list, d.kind, d.was, d.reason, d.at, x.trail IS NOT NULL AS trusted, x.sort, x.week, x.before, " + self.LOOKED, "seen s JOIN trails t ON t.id = s.trail LEFT JOIN summary x ON x.trail = s.trail LEFT JOIN decisions d ON d.trail = t.trail", "%s AND %s" % (self.INSIDE, found("t.trail", "s.info")),
                               sorted_by(self.LOOK_SORTS["every"], "IFNULL(x.sort, 3), s.inside DESC, s.devices DESC, s.asked DESC, t.trail"), (like,) * 2, page, size, "s.trail")

        retval = self._read(function)
        if view in self.NETWORKS or view == "reporters":
            for row, sent in zip(retval["rows"], self._read(lambda db: self._sent(db, [_["id"] for _ in retval["rows"]]))):
                row.update(sent if view in self.NETWORKS else {"least": sent.get("least")})
        if view in ("every", "inside") or view in self.PARTS:
            name = self._read(lambda db: (db.execute("SELECT trail FROM trails WHERE id = ?", (int(ident),)).fetchone() or ("",))[0]) if view == "reporters" else ""
            of = lambda _: (name, _["id"]) if view == "reporters" else (_["trail"], int(ident) if view in self.PARTS else None)
            for row, some in zip(retval["rows"], self._read(lambda db: [self._names(db, *of(_)) for _ in retval["rows"]])):
                row["names"] = some
        for row in retval["rows"]:
            if view == "inside":
                row["source"] = self.published.source(row["trail"])
            if "setup" in row:
                self._describe(row)
            elif "list" in row:
                row["why"] = self.published.why(row["trail"])
        return dict(retval, active=self.active, size=size, kinds=kinds)

    def sparks(self, idents):
        """{id: networks on each of the last 31 days}, without those that are left out. For the small charts, asked for after the table is there."""

        idents = [int(_) for _ in idents.split(",")][:100]
        at = dict((_day(back), WINDOW - back) for back in range(WINDOW + 1))

        def function(db):
            retval = {}
            for ident in idents:
                retval[ident] = [0] * (WINDOW + 1)
                for day, count in db.execute("SELECT day, COUNT(*) FROM hits WHERE trail = ? AND day >= ? AND network NOT IN (SELECT id FROM networks WHERE ignored > 0 OR held = 1) GROUP BY day", (ident, _day(WINDOW))):
                    if day in at:
                        retval[ident][at[day]] = count
            return retval
        return self._read(function)

    @staticmethod
    def _describe(row):
        setup = json.loads(row.pop("setup") or "{}")
        row.update(system=_system(setup) if setup else "", hardware=_hardware(setup) if setup else "", sensors=setup.get("sensors"), packets=setup.get("packets"), lost=setup.get("lost"), sizes=setup.get("devices"))
        return row

    def _contributors(self, db):
        """Everybody who reported lately, whether it counts already or not, without the suspicious and the ignored"""

        countries, hardware, systems, sensors, packets, count = collections.Counter(), collections.Counter(), collections.Counter(), 0, 0, 0
        # the most of its devices that contacted one trail in a day: that many it has at least, for versions that do not count them
        least, devices, exact = dict(tuple(_) for _ in db.execute("SELECT network, least FROM digest")), 0, True
        for ident, country, setup in db.execute("SELECT id, country, setup FROM networks WHERE ignored = 0 AND held <> 1 AND last >= ?", (_day(WINDOW),)):
            setup, count = json.loads(setup or "{}"), count + 1
            countries[country or ""] += 1
            hardware[setup and _hardware(setup) or ""] += 1
            systems[setup and _system(setup) or ""] += 1
            sensors += setup.get("sensors") or 0
            packets += setup.get("packets") or 0
            said = sum(setup.get("devices") or ())
            devices, exact = devices + max(said, least.get(ident) or 0), exact and said > 0
        return {"count": count, "sensors": sensors, "devices": devices, "exact": exact, "packets": packets, "countries": countries.most_common(), "hardware": hardware.most_common(12), "systems": systems.most_common(12)}

    def overview(self):
        def function(db):
            one = lambda query, *arguments: db.execute(query, arguments).fetchone()[0]
            return {"active": self.active, "ready": self.ready, "networks": one("SELECT COUNT(*) FROM networks WHERE last >= ?", _day(WINDOW)), "waiting": one("SELECT COUNT(*) FROM networks WHERE days < ? AND ignored = 0 AND held <> 1", TRUST_DAYS), "oldest": one("SELECT MAX(days) FROM networks WHERE ignored = 0 AND held <> 1"),
                    "held": one("SELECT COUNT(*) FROM networks WHERE ignored = 0 AND held = 1"),
                    "ignored": one("SELECT COUNT(*) FROM networks WHERE ignored > 0"), "today": one("SELECT COUNT(*) FROM networks WHERE last = ? AND ignored = 0 AND held <> 1", _day()), "trails": one("SELECT COUNT(*) FROM seen"), "threats": one("SELECT COUNT(*) FROM threats"),
                    "kinds": dict(db.execute("SELECT kind, COUNT(*) FROM seen GROUP BY kind").fetchall()),
                    "told": one("SELECT COUNT(*) FROM %s WHERE %s" % (self.TOLD, self.TOLD_OPEN)), "held_back": one("SELECT COUNT(*) FROM trails WHERE gone = '-'"),  # nosec B608
                    "strange": [tuple(_) for _ in db.execute("SELECT strange, COUNT(*), MAX(version) FROM networks WHERE strange <> '' AND ignored = 0 AND last >= ? GROUP BY strange ORDER BY 2 DESC LIMIT 5", (_day(WINDOW),))],
                    "inside": one("SELECT COUNT(*) FROM seen s JOIN trails t ON t.id = s.trail LEFT JOIN summary x ON x.trail = s.trail LEFT JOIN decisions d ON d.trail = t.trail WHERE %s" % self.INSIDE),  # nosec B608
                    "reported": one("SELECT COUNT(*) FROM trails"), "contributors": self._contributors(db),
                    "joined": [tuple(_) for _ in db.execute("SELECT MAX(first, ?), COUNT(*) FROM networks WHERE ignored = 0 AND held <> 1 GROUP BY 1 ORDER BY 1", (_day(WINDOW),))],
                    "false": one("SELECT COUNT(*) FROM decisions WHERE kind = 'false'"), "real": one("SELECT COUNT(*) FROM decisions WHERE kind = 'real'"), "add": one("SELECT COUNT(*) FROM decisions WHERE kind = 'add'"), "skip": one("SELECT COUNT(*) FROM decisions WHERE kind = 'skip'"), "fine": one("SELECT COUNT(*) FROM decisions WHERE kind = 'fine'"), "new": one("SELECT COUNT(*) FROM %s WHERE %s" % (self.FOUND, self.FINDS["fresh"]))}  # nosec B608
        with self.lock:
            size = self.size()
        return dict(self._read(function), size=size, room=MAX_SIZE, full=self.full, published=len(self.published.hashes or ()), published_at=self.published.at, trust_days=TRUST_DAYS)

    def trail(self, ident):
        def function(db):
            row = db.execute("SELECT * FROM trails WHERE id = ?", (int(ident),)).fetchone()
            if row is None:
                raise Refused(404, "there is no such trail")
            days = db.execute("""SELECT h.day, COUNT(DISTINCT CASE WHEN %s THEN n.place END) AS networks, COUNT(DISTINCT CASE WHEN n.ignored = 0 AND NOT (%s) THEN n.place END) AS waiting,
                                 SUM(CASE WHEN n.ignored = 0 AND n.held <> 1 THEN h.events ELSE 0 END) AS events
                                 FROM hits h JOIN networks n ON n.id = h.network WHERE h.trail = ? AND h.day >= ? GROUP BY h.day ORDER BY h.day""" % (COUNTS, COUNTS), (row["id"], _day(WINDOW))).fetchall()  # nosec B608
            summary = db.execute("SELECT * FROM summary WHERE trail = ?", (row["id"],)).fetchone()
            seen = db.execute("SELECT * FROM seen WHERE trail = ?", (row["id"],)).fetchone()
            decision = db.execute("SELECT kind, reason FROM decisions WHERE trail = ?", (row["trail"],)).fetchone()
            return dict(row, days=[dict(_) for _ in days], summary=summary and dict(summary), seen=seen and dict(seen), names=self._names(db, row["trail"], None, 100), active=self.active, listed=self.published.hashes is not None and row["trail"] in self.published, why=self.published.why(row["trail"]), source=self.published.source(row["trail"]),
                        kind=decision and decision["kind"], reason=decision and decision["reason"])
        return self._read(function)

    def network(self, ident):
        """Who is it, and what has it sent?"""

        def function(db):
            row = db.execute("SELECT id, substr(hash, 1, 10) AS name, first, last, days, version, trails, unknown, ignored, held, note, setup, country, finds AS says_names, strange, (SELECT COUNT(*) FROM networks x WHERE x.place = n.place) AS neighbours FROM networks n WHERE id = ?", (int(ident),)).fetchone()
            if row is None:
                raise Refused(404, "there is no such network")
            days = [_day(_) for _ in range(-1, WINDOW + 1)]         # each day by itself, the way the table is sorted
            sent = db.execute("SELECT day, COUNT(*) AS trails, SUM(inbound = 0) AS inside, SUM(events) AS events FROM hits WHERE day IN (%s) AND network = ? GROUP BY day ORDER BY day" % ",".join("?" * len(days)), days + [row["id"]]).fetchall()  # nosec B608
            return dict(self._describe(dict(row)), sent=[dict(_) for _ in sent], **self._sent(db, [row["id"]])[0])
        return self._read(function)

    def _note(self, text, by=""):
        self.db.execute("INSERT INTO journal (at, what) VALUES (?, ?)", (int(time.time()), text + (", by %s" % by if by else "")))

    def decide(self, trails, kind, reason="", by=""):
        """'false': no longer alerted on anywhere. 'real': looked at, it stays. 'skip': nobody can tell, and it comes back when
        many more networks see it. 'real' and 'fine' hold for ASK_AGAIN days. None: undecided again."""

        trails = trails if isinstance(trails, list) else [trails]
        if not (0 < len(trails) <= 100 and all(isinstance(_, str) and 0 < len(_) <= MAX_TRAIL and _.isprintable() for _ in trails) and kind in ("false", "real", "add", "fine", "skip", None) and isinstance(reason, str) and len(reason) <= 200 and (not reason or reason.isprintable())):
            raise Refused(400, "this is not understood")
        if kind == "false" and not reason.strip():
            raise Refused(400, "say why, the members see it")
        with self.lock, self.db:
            present = {_[0] for _ in self.db.execute("SELECT trail FROM decisions WHERE kind = 'false'")}
            if kind == "false" and len(present.union(trails)) > MAX_FALSE_ALARMS:
                raise Refused(409, "there are %d false alarms already. Fix those in the list of trails first" % MAX_FALSE_ALARMS)
            for trail in trails:
                self._decide(trail, kind, reason, by)
        self._publish()
        return {}

    SPREAD = "SELECT MAX(networks) FROM (SELECT networks FROM found WHERE what = ? UNION ALL SELECT networks FROM seen WHERE trail = (SELECT id FROM trails WHERE trail = ?))"

    def _decide(self, trail, kind, reason, by):
        if kind:
            before = self.db.execute("SELECT was, reason FROM decisions WHERE trail = ? AND kind IS NULL", (trail,)).fetchone()
            if before and before[0] == kind and not reason.strip():      # the same again: what was said about it still holds
                reason = before[1] or ""
            self.db.execute("INSERT OR REPLACE INTO decisions (trail, kind, reason, at, networks) VALUES (?, ?, ?, ?, IFNULL((%s), 0))" % self.SPREAD, (trail, kind, reason.strip(), int(time.time()), trail, trail))  # nosec B608
        else:
            self.db.execute("DELETE FROM decisions WHERE trail = ?", (trail,))
        self._credit(trail, kind)
        self._note("%s: %s%s" % (trail, {"false": "false alarm", "real": "stays on the list", "add": "belongs on the list", "fine": "looked at, harmless", "skip": "ignored", None: "undecided again"}[kind], " (%s)" % reason.strip() if reason.strip() else ""), by)

    def _credit(self, trail, kind):
        """Whose reports led to it. It outlives the decision, which goes once the list is corrected"""

        if kind not in CREDITED:
            self.db.execute("DELETE FROM credits WHERE trail = ?", (trail,))
            return
        self.db.execute("UPDATE credits SET kind = ? WHERE trail = ?", (kind, trail))
        self.db.execute("INSERT OR IGNORE INTO credits (network, trail, kind) SELECT network, ?, ? FROM (SELECT network FROM hits WHERE trail = (SELECT id FROM trails WHERE trail = ?) UNION SELECT network FROM finds WHERE what = ?)", (trail, kind, trail, trail))

    def ignore(self, ident, ignored, note="", place=False, by="", hold=False):
        """Its reports no longer count, or do again. Nothing is deleted, so a wrong click costs an honest network nothing."""

        if not (isinstance(ident, int) and isinstance(ignored, bool) and isinstance(place, bool) and isinstance(hold, bool) and isinstance(note, str) and len(note) <= 200):
            raise Refused(400, "this is not understood")
        with self.lock, self.db:
            row = self.db.execute("SELECT hash, place, ignored FROM networks WHERE id = ?", (ident,)).fetchone()
            if row is None:
                raise Refused(404, "there is no such network")
            place = place or not ignored and row[2] == IGNORED_PLACE
            # all of the place, but who was ignored alone stays that way: taking the place back leaves what was before
            for one, in self.db.execute("SELECT id FROM networks WHERE place = ? AND ignored = ?", (row[1], NOT_IGNORED if ignored else IGNORED_PLACE)).fetchall() + ([(ident,)] if ignored else []) if place else [(ident,)]:
                self.db.execute("UPDATE networks SET ignored = ?, note = ?, held = CASE WHEN ? THEN ? ELSE held END WHERE id = ?", ((IGNORED_PLACE if place else IGNORED) if ignored else NOT_IGNORED, note.strip(), not ignored and not row[2], HELD if hold else LOOKED_AT, one))
            self._note("network %s%s: %s%s" % (row[0][:10], " and its whole place" if place else "", "ignored" if ignored else "no longer ignored" if row[2] else "no longer trusted" if hold else "looked at, it is trusted", " (%s)" % note.strip() if note.strip() else ""), by)
        self.refresh_soon()
        return {}


def asset(name):
    """A file of the pages: next to this one in the container, or in html/images of Maltrail."""

    path = os.path.join(HERE, name)
    with open(path if os.path.exists(path) else os.path.join(HERE, "..", "html", "images", name), "rb") as f:
        return f.read()


LOGO = "data:image/png;base64," + base64.b64encode(asset("mlogo.png")).decode()      # in the page: the public side serves no files
STYLE = "body{font:16px/1.6 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#1d2733;background:#fff}h1{font-size:26px;display:flex;align-items:center;gap:12px}h1 img{width:52px}h2{font-size:19px;margin-top:34px}a{color:#0b72c4}h3{font-size:15px;margin:0 0 8px}.q{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:26px 34px;margin-top:22px}.a{display:grid;grid-template-columns:1fr auto;font-size:14px;margin-bottom:7px}.a i{grid-column:1/3;height:5px;border-radius:3px;background:#8883;overflow:hidden}.a u{display:block;height:100%;background:#0b72c4}.a b{font-weight:500}.wide{overflow-x:auto}table{border-collapse:collapse;font-size:14px;width:100%}td,th{text-align:right;padding:6px 10px;border-bottom:1px solid #8883}td:first-child,th:first-child{text-align:left;padding-left:0}code{background:#8882;padding:1px 5px;border-radius:4px}@media(prefers-color-scheme:dark){body{background:#10161f;color:#d6dee8}a{color:#5db4ff}.a u{background:#38bdf8}}"

FRONT = """<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>The Maltrail community</title><link rel=icon href='%s'><style>%s</style>
<h1><img src='%s' alt=''>The Maltrail community</h1>
<p><a href="https://github.com/stamparm/maltrail">Maltrail</a> finds malicious traffic in your network. Servers whose admins said yes report here once a day which of Maltrail's public trails were hit.</p>
%s
<h2>What for</h2>
<ul><li>A trail that is hit on a large share of all networks is most likely a false alarm. Once we have looked at it, nobody who takes part is alerted on it any more, and it is fixed in the list for everybody.</li>
<li>What many networks see, and nobody has listed yet, is how new malware is found.</li>
<li>One that shows up on more networks every day is something that spreads.</li>
<li>Everybody who takes part sees in the dashboard how many other networks saw the same threat.</li></ul>
<h2>What is in a report</h2>
<p>For each trail of the public lists that was hit on the day before: how many events, on how many devices, from outside or from inside, whether a connection was made, and whether somebody marked it as a false positive. Also what Maltrail runs on: system, hardware, number of sensors, how many devices each sees, traffic, lost packets and where alerts go. And what is not on a list yet but looks bad: the whole names under suspicious domains like .cc, who attacks, where attackers fetch malware from, suspicious traffic to the outside, and whether the device behind it looks infected. The version of Maltrail and a random id that tells one network from another go with it.</p>
<p>Never in it: your own trails, local addresses, names of devices, sensors or users, and times of day.</p>
<p>The address a report comes from is not stored. Its country is, and a keyed hash of its range, so that nobody can pose as many networks. Single reports are deleted after %d days, then only totals stay. Who leaves is deleted at once.</p>
<h2>Join or leave</h2>
<p>In the dashboard under Settings, or with <code>sudo maltrail community on</code> and <code>off</code>. <code>maltrail community</code> prints the whole report. The code of both sides is open: <a href="https://github.com/stamparm/maltrail/blob/master/core/community.py">client</a>, <a href="https://github.com/stamparm/maltrail/tree/master/community">server</a>.</p></html>"""


def front(active, published, setups):
    """The page for everybody. All text in it is from here, see SURVEY."""

    questions, speed = survey(setups) if len(setups) >= MIN_SURVEY else ([], [])
    text = "<h2>What Maltrail runs on</h2>"
    if not questions:
        text += "<p>The survey starts when %d networks have reported for %d days. %s</p>" % (MIN_SURVEY, TRUST_DAYS, "So far %d %s." % (active, "has" if active == 1 else "have") if active else "Yours can be one of the first.")
    else:
        text += "<p>%s networks, the last 30 days. One place, one vote.</p>" % format(len(setups), ",")
        if speed:
            text += "<div class=wide><table><tr><th>Hardware<th>Networks<th>Packets/s, typical<th>Most with less than 0.1%% lost<th>Lose less than 0.1%%</tr>%s</table></div>" % "".join(
                "<tr><td>%s<td>%s<td>%s<td>%s<td>%d%%</tr>" % (name, format(count, ","), format(typical, ","), "-" if most is None else format(most, ","), round(fine)) for name, count, typical, most, fine in speed)
        text += "<div class=q>%s</div>" % "".join("<section><h3>%s</h3>%s</section>" % (title, "".join(
            "<div class=a><span>%s</span><b>%s%%</b><i><u style='width:%.1f%%'></u></i></div>" % (name, format(percent, ".1f"), percent) for name, percent in answers)) for title, answers in questions if answers)
    return (FRONT % (LOGO, STYLE, LOGO, text, KEEP)).encode("utf8")

_at_work = threading.BoundedSemaphore(MAX_AT_WORK)


def unpack(content):
    try:
        content = gzip.GzipFile(fileobj=io.BytesIO(content)).read(MAX_UNPACKED + 1)
    except Exception:
        raise Refused(400, "this is not gzip")
    if len(content) > MAX_UNPACKED:
        raise Refused(413, "the report is too large")
    if content.count(b"[") + content.count(b"{") > MAX_NESTED:      # each takes many times its size in memory
        raise Refused(400, "this is not a report")
    return content


class Handler(BaseHTTPRequestHandler):
    timeout = 15
    store = None
    server_version, sys_version = "maltrail-community", ""
    POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

    def log_message(self, *_):      # who sent something is not written down
        pass

    def answer(self, status, content, kind="application/json", **headers):
        if not isinstance(content, bytes):
            content = (json.dumps(content) if kind == "application/json" else content).encode("utf8")
        self.send_response(status)
        headers = dict({"Content-Type": kind + "; charset=utf-8", "Content-Length": str(len(content)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "no-referrer", "Content-Security-Policy": self.POLICY}, **dict((_.replace("_", "-"), value) for _, value in headers.items()))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def body(self, limit):
        size = self.headers.get("Content-Length") or ""
        if not re.match(r"\d{1,9}\Z", size, re.A):
            raise Refused(411, "the length is missing")
        if int(size) > limit:
            # read some of it first: who is still sending when the connection closes never sees the answer
            left, until = min(int(size), 4 * 1024 * 1024), time.time() + MAX_WAIT
            while left > 0 and time.time() < until:
                chunk = self.rfile.read1(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
            raise Refused(413, "the report is too large")
        content, until = b"", time.time() + MAX_WAIT
        while len(content) < int(size):
            chunk = self.rfile.read1(int(size) - len(content))
            if not chunk or time.time() > until:        # a byte now and then would hold the connection forever
                raise Refused(408, "the report did not arrive")
            content += chunk
        return content

    def safely(self, function):
        try:
            function()
        except Refused as ex:
            self.close_connection = True
            self.answer(ex.status, {"error": "%s" % ex})
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as ex:
            self.close_connection = True
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
            self.answer(503, {"error": "try again later"})


class Public(Handler):
    def do_GET(self):
        def function():
            if self.path == "/":
                self.answer(200, self.store.front, "text/html")
            elif self.path == "/v1/status":
                self.answer(200, {"networks": self.store.networks()})
            elif self.path == "/v1/false-alarms":
                content, tag = self.store.false_alarms
                if self.headers.get("If-None-Match") == tag:
                    self.answer(304, b"", ETag=tag)
                else:
                    self.answer(200, content, ETag=tag)
            else:
                raise Refused(404, "there is nothing here")
        self.safely(function)

    do_HEAD = do_GET

    def do_POST(self):
        def function():
            action = {"/v1/report": self.store.take, "/v1/leave": self.store.leave, "/v1/tell": self.store.tell, "/v1/told": self.store.told}.get(self.path)
            content = self.body(MAX_BODY)
            if action is None:
                raise Refused(404, "there is nothing here")
            # the last one is the proxy's own word, the others are the sender's
            address = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
            place = self.store.admit(address)
            if not _at_work.acquire(timeout=5):
                raise Refused(503, "try again later")
            try:
                retval = action(place, unpack(content), address)
            finally:
                _at_work.release()
            self.answer(200, retval)
        self.safely(function)


class Review(Handler):
    POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    FILES = {"/": ("review.html", "text/html"), "/review.js": ("review.js", "text/javascript"), "/review.css": ("review.css", "text/css"), "/mlogo.png": ("mlogo.png", "image/png")}
    password, user = None, ""
    wrong = collections.deque(maxlen=20)

    def enter(self):
        if not self.password:
            raise Refused(403, "no password is set, see COMMUNITY_PASSWORD_FILE")
        kind, _, given = (self.headers.get("Authorization") or "").partition(" ")
        try:
            user, given = base64.b64decode(given).split(b":", 1) if kind.lower() == "basic" else (b"", None)
            self.user = re.sub(r"[^\w. -]", "", user.decode("utf8", "replace"))[:30]      # whatever they call themselves, for the journal
        except (ValueError, IndexError):
            given = b""
        if given is not None and len(self.wrong) == 20 and time.time() - self.wrong[0] < 60:
            raise Refused(429, "too many wrong passwords, wait a minute")
        if given is None or not hmac.compare_digest(given, self.password):
            if given is not None:
                self.wrong.append(time.time())
            self.close_connection = True
            self.answer(401, "the password, please", "text/plain", WWW_Authenticate='Basic realm="Maltrail community"')
            return False
        return True

    def do_GET(self):
        def function():
            if not self.enter():
                return
            path, _, query = self.path.partition("?")
            query = dict(parse_qsl(query))
            if path in self.FILES:
                name, kind = self.FILES[path]
                return self.answer(200, asset(name), kind)
            try:
                if path == "/api/overview":
                    return self.answer(200, self.store.overview())
                if path == "/api/rows":
                    return self.answer(200, self.store.rows(query.get("view", "inside"), query.get("q", ""), query.get("sort", ""), query.get("page", "0"), query.get("size", Store.PAGE), query.get("id", "0"), query.get("countries", ""), query))
                if path == "/api/findings":
                    return self.answer(200, self.store.findings())
                if path == "/api/sparks":
                    return self.answer(200, self.store.sparks(query.get("ids", "")))
                if path in ("/api/trail", "/api/network"):
                    return self.answer(200, (self.store.trail if path == "/api/trail" else self.store.network)(query.get("id", "")))
            except (ValueError, KeyError):
                raise Refused(400, "this is not understood")
            raise Refused(404, "there is nothing here")
        self.safely(function)

    def do_POST(self):
        def function():
            content = self.body(100 * (MAX_TRAIL + 4) + 1024)        # a whole page of long names at once
            if not self.enter():
                return
            # a page elsewhere cannot send this type without asking first, and it is not answered then
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json" or self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
                raise Refused(403, "this did not come from the page")
            try:
                content = json.loads(content.decode("utf8"))
                if self.path == "/api/decide":
                    return self.answer(200, self.store.decide(content["trail"], content["kind"], content.get("reason", ""), self.user))
                if self.path == "/api/ignore":
                    return self.answer(200, self.store.ignore(content["network"], content["ignored"], content.get("note", ""), content.get("place", False), self.user, content.get("hold", False)))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                raise Refused(400, "this is not understood")
            raise Refused(404, "there is nothing here")
        self.safely(function)


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *arguments):
        HTTPServer.__init__(self, *arguments)
        self.places = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, address):
        if not self.places.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            ThreadingMixIn.process_request(self, request, address)
        except Exception:
            self.places.release()
            raise

    def process_request_thread(self, request, address):
        try:
            ThreadingMixIn.process_request_thread(self, request, address)
        finally:
            self.places.release()

    def handle_error(self, request, address):
        print("%s: %s" % sys.exc_info()[:2], file=sys.stderr, flush=True)


def notify(store, last=None, url=NOTIFY_URL):
    """Somebody waits for an answer: tells it (ntfy, or whatever takes a text), without a name. At most once an hour, and
    not again for the same ones. `last`: (when, how many)"""

    count = store.overview()["told"]
    if not url or last and (count <= last[1] or time.time() - last[0] < 3600):
        return last and (last[0], min(last[1], count))
    if count:
        text = "%d %s by hand %s for an answer" % (count, "report" if count == 1 else "reports", "waits" if count == 1 else "wait")
        with urllib.request.urlopen(urllib.request.Request(url, text.encode("ascii"), {"Title": "Maltrail community"}), timeout=10):  # nosec B310
            pass
    return time.time(), count


def keep(store):
    """Counts, cleans up and looks for a new list of trails, forever."""

    listed = trimmed = 0
    told = None
    again = False
    while True:
        started = time.time()
        try:
            store.refresh()
            with store.lock:
                size = store.size()
            if started - trimmed > 3600 or size >= MAX_SIZE * 0.9:
                trimmed = started
                store.trim()
        except Exception as ex:
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
        try:
            if started - listed > 3000:         # 65 bytes when it is still the same
                listed = started
                if store.published.update():
                    store.compare()
                    print("published trails: %d" % len(store.published.hashes), flush=True)
                store.published.update_sources()
        except Exception as ex:
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
        try:
            if not again and store.published.hashes is not None:
                again = True
                print("read again, from earlier versions: %d" % store.read_again(), flush=True)
        except Exception as ex:
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
        try:
            told = notify(store, told)
        except Exception as ex:
            print("no notification: %s" % ex, file=sys.stderr, flush=True)
        time.sleep(max(REFRESH, 10 * (time.time() - started)))


def serve(folder, public=("0.0.0.0", 8080), review=("0.0.0.0", 8081), password=None):
    store = Store(folder)
    servers = [Server(address, type(kind.__name__, (kind,), dict({"store": store}, **({"password": password} if kind is Review else {})))) for address, kind in ((public, Public), (review, Review))]
    for server in servers:
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    return store, servers


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: server.py FOLDER")
    secret = None
    if os.environ.get("COMMUNITY_PASSWORD_FILE"):
        with open(os.environ["COMMUNITY_PASSWORD_FILE"], "rb") as handle:
            secret = handle.read().strip()
    keeper, _ = serve(sys.argv[1], password=secret)
    print("listening on 8080 (reports) and 8081 (the maintainers' page%s)" % ("" if secret else ", closed: no password is set"), flush=True)
    keep(keeper)
