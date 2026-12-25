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
- nothing happens to a trail by reports alone. A person decides, on the page
- every kind of growth has a limit, and the oldest days go first when the database reaches MAX_SIZE

What is kept: the report, under a hash of its random id, and a keyed hash of the sender's address range (/24, or
/48 with IPv6), which only tells whether two networks are in the same place. The address itself is never stored.
"""

import array
import base64
import bisect
import calendar
import collections
import csv
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qsl

HERE = os.path.dirname(os.path.abspath(__file__))
LIST_URL = "https://github.com/stamparm/trails/releases/latest/download/trails.csv"      # + .gz, .sha256
SCANNERS_URL = "https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt"     # part of the list of every server, but not of that file

MAX_BODY = 256 * 1024
MAX_UNPACKED = 2 * 1024 * 1024
MAX_TRAILS = 5000
MAX_TRAIL = 512
MAX_CONNECTIONS = 64
MAX_WAIT = 30               # seconds for a whole report to arrive
MAX_AT_WORK = 4             # reports unpacked and read at the same time

MIN_OTHERS = 3              # fewer are not told: with one or two, somebody could tell who
TRUST_DAYS = 3
WINDOW = 30                 # days that count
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
MAX_FALSE_ALARMS = 500      # core/community.py takes no longer list

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT UNIQUE, place BLOB, first TEXT, last TEXT, date TEXT, days INTEGER, version TEXT, trails INTEGER, unknown INTEGER, ignored INTEGER DEFAULT 0, note TEXT, setup TEXT);
CREATE TABLE IF NOT EXISTS trails (id INTEGER PRIMARY KEY AUTOINCREMENT, trail TEXT UNIQUE, type TEXT, list TEXT, first TEXT);
CREATE TABLE IF NOT EXISTS hits (day TEXT, network INTEGER, trail INTEGER, events INTEGER, devices INTEGER, inbound INTEGER, connected INTEGER, marked INTEGER, PRIMARY KEY (day, network, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hits_trail ON hits (trail, day);
CREATE TABLE IF NOT EXISTS totals (day TEXT, trail INTEGER, networks INTEGER, events INTEGER, PRIMARY KEY (day, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS networks_place ON networks (place);
CREATE TABLE IF NOT EXISTS summary (%s);
CREATE TABLE IF NOT EXISTS decisions (trail TEXT PRIMARY KEY, kind TEXT, reason TEXT, at INTEGER, gone TEXT);
CREATE TABLE IF NOT EXISTS journal (at INTEGER, what TEXT);
"""
SUMMARY = "trail INTEGER PRIMARY KEY, inside INTEGER, outside INTEGER, week INTEGER, before INTEGER, events INTEGER, devices INTEGER, connected INTEGER, marked INTEGER"
NOT_IGNORED, IGNORED, IGNORED_PLACE = 0, 1, 2       # the last one: and whoever else comes from there


class Refused(Exception):
    def __init__(self, status, text):
        Exception.__init__(self, text)
        self.status = status


def _day(back=0):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - back * 86400))


def _number(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10 ** 12:
        raise Refused(400, "a number is wrong")
    return value


def _flag(value, *others):
    if not (value is True or value is False or value in others and value is None):
        raise Refused(400, "a trail is wrong")
    return None if value is None else int(value)


def place_of(address):
    """The /24 of an IPv4 address, the /48 of an IPv6 one: what one attacker has many addresses of."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "?"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ipaddress.ip_network("%s/%d" % (ip, 24 if ip.version == 4 else 48), strict=False))


def checked(content):
    """The report in the only form that is let in: (id, version, date, {trail: (type, list, events, devices, inbound, connected, marked)}, setup)"""

    try:
        report = json.loads(content.decode("utf8"))
        ident, date, version, trails = report["id"], report["date"], report["version"], report["trails"]
        if not (isinstance(ident, str) and re.match(r"[0-9a-f]{32}\Z", ident) and isinstance(version, str) and re.match(r"[\w.-]{1,20}\Z", version, re.A)):
            raise Refused(400, "the id or the version is wrong")
        if not (date in [_day(_) for _ in range(-1, 5)]):
            raise Refused(400, "only the last days are taken")
        if not isinstance(trails, list) or len(trails) > MAX_TRAILS:
            raise Refused(400, "too many trails")
        found = {}
        for entry in trails:
            trail, kind, source = entry["trail"], entry["type"], entry.get("list", "")
            if not (isinstance(trail, str) and 0 < len(trail) <= MAX_TRAIL and trail.isprintable() and isinstance(kind, str) and re.match(r"[A-Z]{1,10}\Z", kind)
                    and isinstance(source, str) and re.match(r"[a-z0-9.-]{0,40}\Z", source)):
                raise Refused(400, "a trail is wrong")
            trail.encode("utf8")
            found[trail] = (kind, source, _number(entry["events"]), _number(entry["devices"]), _flag(entry["inbound"]), _flag(entry["connected"], None), _flag(entry.get("false_alarm", False)))
        return ident, version, date, found, checked_setup(report.get("setup"))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused(400, "this is not a report")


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


def checked_setup(setup):
    """The setup of a report, as far as it is one."""

    if not isinstance(setup, dict):
        return {}
    retval = {}
    for name, value in setup.items():
        if name in ("os", "arch", "python", "machine"):
            good = isinstance(value, str) and re.match(r"[\w .+-]{1,40}\Z", value, re.A)
        elif name in ("cores", "memory", "sensors", "remote_sensors", "packets"):
            good = isinstance(value, int) and 0 <= value <= 10 ** 9
        elif name == "lost":
            good = isinstance(value, (int, float)) and 0 <= value <= 100
        elif name == "container":
            good = isinstance(value, bool)
        else:
            good = name == "alerts" and isinstance(value, list) and all(_ in ALERTS for _ in value) and len(value) <= len(ALERTS)
        if good:
            retval[name] = value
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


SURVEY = (
    ("System", _system),
    ("Hardware", _hardware),
    ("Memory", lambda _: "%s GB" % _up_to(_["memory"], 1, 2, 4, 8, 16, 32, 64) if _.get("memory") else None),
    ("Processor", lambda _: {"x86_64": "x86-64", "amd64": "x86-64", "aarch64": "ARM, 64-bit", "arm64": "ARM, 64-bit", "armv7l": "ARM, 32-bit", "armv6l": "ARM, 32-bit"}.get(_.get("arch"), "Other")),
    ("Sensors", lambda _: _up_to(_["sensors"], 1, 2, 5, 10, 50) if _.get("sensors") else None),
    ("Where the sensors run", lambda _: None if not _.get("sensors") else "On the server" if not _.get("remote_sensors") else "Elsewhere" if _["remote_sensors"] == _["sensors"] else "On the server and elsewhere"),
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
    """Maltrail's published trails, as sorted 8-byte hashes: 1.9 million in 15 MB."""

    def __init__(self, path):
        self.path, self.hashes, self.digest, self.at = path, None, None, 0
        try:
            with open(path, "rb") as f:
                digest, content = f.readline().decode("ascii").strip(), f.read()
            if len(content) % 8 == 0 and content:
                self._take(array.array("Q", content), digest)
                self.at = os.stat(path).st_mtime
        except (IOError, OSError, ValueError):
            pass

    def _take(self, hashes, digest):
        self.hashes, self.digest = hashes, digest

    @staticmethod
    def hash(trail):
        return int.from_bytes(hashlib.blake2b(trail.encode("utf8", "replace"), digest_size=8).digest(), "little")

    def __contains__(self, trail):
        hashes, value = self.hashes, self.hash(trail)
        at = bisect.bisect_left(hashes, value)
        return at < len(hashes) and hashes[at] == value

    def load(self, lines, digest=""):
        hashes = array.array("Q", sorted(array.array("Q", (self.hash(row[0]) for row in csv.reader(lines) if row))))
        self._take(hashes, digest)
        return len(hashes)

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
                    yield line

        other = Published(os.devnull)
        count = other.load(lines(), digest)
        if seen.hexdigest() != expected or count < 1000000:
            raise ValueError("the list from '%s' is damaged (%d trails)" % (url, count))
        with open(self.path + ".new", "wb") as f:
            f.write(digest.encode("ascii") + b"\n" + other.hashes.tobytes())
        os.replace(self.path + ".new", self.path)
        self._take(other.hashes, digest)
        self.at = time.time()
        return True


# Nothing of a report or a request is ever pasted into SQL: what "nosec B608" marks is put together from constants,
# whole numbers, days and the names in Store.VIEWS and Store.SORTS.
class Store(object):
    def __init__(self, folder):
        self.path = os.path.join(folder, "community.sqlite")
        self.lock = threading.RLock()       # one writer at a time, some 50 reports a second. Reading has connections of its own
        self.db = self._connect()
        self.db.executescript(SCHEMA % SUMMARY)
        self.published = Published(os.path.join(folder, "published.bin"))
        self.key = self._key(os.path.join(folder, "key"))
        self.hour, self.counted = None, collections.Counter()
        self.trimmed = None
        self.active = 0                     # places that count, see refresh()
        self.false_alarms = (b"{}", '"none"')
        self.front = front(0, 0, [])
        self.full = False
        self._publish()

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

    def take(self, place, content):
        if self.published.hashes is None:
            raise Refused(503, "the list of trails is not here yet, try again later")
        ident, version, date, found, setup = checked(content)
        digest, today = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32], _day()
        listed = {}
        for trail, entry in found.items():
            known = trail in self.published
            if known or entry[1] != "static" and plausible(trail, entry[0]):
                listed[trail] = "static" if known else entry[1] or "?"
        unknown = len(found) - len(listed)

        with self.lock, self.db:
            row = self.db.execute("SELECT id, days, last, ignored FROM networks WHERE hash = ?", (digest,)).fetchone()
            if row is None:
                if self.full or self.db.execute("SELECT COUNT(*) FROM networks").fetchone()[0] >= MAX_NETWORKS:
                    raise Refused(503, "no room for new networks at the moment")
                self._count(("new", place), MAX_NEW, text="too many new networks from this place")      # first, or one place uses up everybody's
                self._count("new", MAX_NEW_ALL)
                ignored = IGNORED_PLACE if self.db.execute("SELECT 1 FROM networks WHERE place = ? AND ignored = ?", (place, IGNORED_PLACE)).fetchone() else NOT_IGNORED
                network, days, last = self.db.execute("INSERT INTO networks (hash, first, days, ignored) VALUES (?, ?, 0, ?)", (digest, today, ignored)).lastrowid, 0, ""
            else:
                network, days, last, ignored = row
            days += today > (last or "")        # the day it came, not the day it is about: those could all be sent at once
            trusted = days >= TRUST_DAYS and not ignored
            self.db.execute("UPDATE networks SET place = ?, last = ?, date = MAX(IFNULL(date, ''), ?), days = ?, version = ?, trails = ?, unknown = ?, setup = ? WHERE id = ?", (place, today, date, days, version, len(found), unknown, json.dumps(setup), network))
            seen = {}
            if not ignored:         # it is not told that it is ignored
                # sent again: it replaces the first one, and only what it adds is counted
                more = len(listed) - self.db.execute("DELETE FROM hits WHERE day = ? AND network = ?", (date, network)).rowcount
                self._count(("rows", place), MAX_ROWS_PLACE if trusted else MAX_ROWS_PLACE_NEWCOMER, more)
                self._count("rows", MAX_ROWS if trusted else MAX_ROWS // 2, more)
            for trail, source in listed.items():
                kind, _, events, devices, inbound, connected, marked = found[trail]
                row = self.db.execute("SELECT id FROM trails WHERE trail = ?", (trail,)).fetchone()
                if row is None and not ignored:
                    if source != "static":
                        if self.counted["unlisted"] >= (MAX_UNLISTED if trusted else MAX_UNLISTED // 2) or self.counted[("unlisted", place)] >= (MAX_UNLISTED_PLACE if trusted else MAX_UNLISTED_PLACE_NEWCOMER):
                            continue
                        self.counted["unlisted"] += 1
                        self.counted[("unlisted", place)] += 1
                    row = self.db.execute("INSERT INTO trails (trail, type, list, first) VALUES (?, ?, ?, ?)", (trail, kind, source, today)).lastrowid,
                if row is None:
                    continue
                if not ignored:
                    self.db.execute("INSERT INTO hits VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (date, network, row[0], events, devices, inbound, connected, marked))
                counts = self.db.execute("SELECT MAX(inside, outside) FROM summary WHERE trail = ?", row).fetchone()
                others = counts[0] - bool(trusted) if counts else 0
                if others >= MIN_OTHERS:
                    seen[trail] = others
            return {"networks": max(self.active, 1), "seen": seen}

    def leave(self, _, content):
        """Forget a network and all it ever reported."""

        try:
            ident = json.loads(content.decode("utf8"))["id"]
            digest = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Refused(400, "the id is wrong")
        with self.lock, self.db:
            row = self.db.execute("SELECT id, ignored FROM networks WHERE hash = ?", (digest,)).fetchone()
            if row:
                self._forget(row[0])
                if not row[1]:      # who is ignored stays so
                    self.db.execute("DELETE FROM networks WHERE id = ?", row[:1])
        return {}

    def _forget(self, network):
        self._forget_all("SELECT %d" % network)

    def _forget_all(self, networks):
        # day by day, the way the table is sorted: a scan of all takes the better part of a minute
        for back in range(-2, KEEP + 3):
            with self.lock, self.db:
                self.db.execute("DELETE FROM hits WHERE day = ? AND network IN (%s)" % networks, (_day(back),))  # nosec B608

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
            self._forget_all("SELECT id FROM networks WHERE days < %d" % TRUST_DAYS)  # nosec B608
        while True:
            while True:
                day = self._oldest()
                if day is None or day >= oldest:
                    break
                with self.lock, self.db:
                    # +trail: sorting one day beats walking all days in the order of trails, which is what sqlite would do
                    self.db.execute("INSERT OR REPLACE INTO totals SELECT day, trail, COUNT(*), SUM(events) FROM hits WHERE day = ? GROUP BY +trail", (day,))
                    self.db.execute("DELETE FROM hits WHERE day = ?", (day,))
                time.sleep(0.02)        # reports first
            if self._used() < 0.9:
                break
            with self.lock, self.db:
                self.db.execute("DELETE FROM totals WHERE day <= (SELECT MIN(day) FROM totals)")
            day = self._oldest()
            if day is None or day >= _day(1):
                break
            oldest = time.strftime("%Y-%m-%d", time.gmtime(calendar.timegm(time.strptime(day, "%Y-%m-%d")) + 86400))
        self.full = self._used() >= 0.9
        gone = "SELECT id FROM networks WHERE last < '%s' AND (ignored = 0 OR note IS NULL) OR last < '%s' AND days < %d AND ignored = 0" % (_day(KEEP), _day(14), TRUST_DAYS)  # nosec B608
        self._forget_all(gone)
        with self.lock, self.db:
            self.db.execute("DELETE FROM networks WHERE id IN (%s)" % gone)  # nosec B608
            self.db.execute("DELETE FROM trails WHERE NOT EXISTS (SELECT 1 FROM hits WHERE trail = trails.id) AND id NOT IN (SELECT trail FROM totals)")
            self.db.execute("DELETE FROM journal WHERE rowid <= (SELECT MAX(rowid) FROM journal) - 1000")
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

        db = self._connect()
        try:
            trusted = "SELECT id, place FROM networks WHERE ignored = 0 AND days >= %d AND last >= :month" % TRUST_DAYS  # nosec B608
            days = {"week": _day(7), "before": _day(14), "month": _day(WINDOW)}
            active = db.execute("SELECT COUNT(DISTINCT place) FROM (%s)" % trusted, {"month": days["month"]}).fetchone()[0]  # nosec B608
            # the latest network of each place: one place, one vote
            setups = [json.loads(_[1]) for _ in db.execute("SELECT MAX(last || printf('%%012d', id)), setup FROM networks WHERE id IN (SELECT id FROM (%s)) AND setup IS NOT NULL GROUP BY place" % trusted, {"month": days["month"]})]  # nosec B608
            rows = db.execute("""SELECT h.trail, COUNT(DISTINCT CASE WHEN h.inbound = 0 THEN n.place END), COUNT(DISTINCT CASE WHEN h.inbound = 1 THEN n.place END),
                COUNT(DISTINCT CASE WHEN h.day >= :week THEN n.place END), COUNT(DISTINCT CASE WHEN h.day < :week AND h.day >= :before THEN n.place END), SUM(h.events), MAX(h.devices),
                COUNT(DISTINCT CASE WHEN h.connected = 1 THEN n.place END), COUNT(DISTINCT CASE WHEN h.marked = 1 THEN n.place END)
                FROM hits h JOIN (%s) n ON n.id = h.network WHERE h.day >= :month GROUP BY h.trail""" % trusted, days)  # nosec B608
            with self.lock, self.db:
                self.db.execute("DROP TABLE IF EXISTS summary_next")
                self.db.execute("CREATE TABLE summary_next (%s)" % SUMMARY)
            while True:
                some = rows.fetchmany(20000)
                if not some:
                    break
                with self.lock, self.db:
                    self.db.executemany("INSERT INTO summary_next VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", some)
        finally:
            db.close()
        with self.lock, self.db:
            self.db.execute("BEGIN")
            self.db.execute("DROP TABLE summary")
            self.db.execute("ALTER TABLE summary_next RENAME TO summary")
        self.active = active
        self.front = front(active, len(self.published.hashes or ()), setups)
        self._publish()

    def _publish(self):
        with self.lock:
            found = self.db.execute("SELECT trail, reason FROM decisions WHERE kind = 'false' ORDER BY trail").fetchall()
        content = json.dumps({"false_alarms": dict(found)}).encode("ascii")
        self.false_alarms = (content, '"%s"' % hashlib.sha256(content).hexdigest()[:16])

    def networks(self):
        return self.active

    # ---- the maintainers' page ----

    VIEWS = {
        "look": ("d.kind IS NULL AND s.inside > 0", "s.marked DESC, s.inside DESC, s.events DESC"),
        "spreading": ("s.inside > 0 AND s.week > s.before AND IFNULL(d.kind, '') <> 'false'", "s.week - s.before DESC, s.week DESC"),
        "attackers": ("s.outside > 0", "s.outside DESC, s.events DESC"),
        "all": ("1", "MAX(s.inside, s.outside) DESC, s.events DESC"),
        "newcomers": ("s.trail IS NULL", "t.id DESC"),
    }
    SORTS = {"trail": "t.trail", "inside": "s.inside", "outside": "s.outside", "week": "s.week", "before": "s.before", "events": "s.events", "devices": "s.devices", "connected": "s.connected", "marked": "s.marked", "list": "t.list", "type": "t.type"}
    PAGE = 50

    def _read(self, function):
        db = sqlite3.connect("file:%s?mode=ro" % urllib.request.pathname2url(self.path), uri=True, timeout=10)
        db.row_factory = sqlite3.Row
        until = time.time() + 10
        db.set_progress_handler(lambda: time.time() > until, 100000)        # no question may keep the machine busy
        try:
            return function(db)
        finally:
            db.close()

    def _paged(self, db, select, where, order, arguments, page):
        rows = db.execute("SELECT %s WHERE %s ORDER BY %s LIMIT %d OFFSET %d" % (select, where, order, self.PAGE, page * self.PAGE), arguments).fetchall()
        total = db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM %s WHERE %s LIMIT 10001)" % (select.rsplit(" FROM ", 1)[1], where), arguments).fetchone()[0]  # nosec B608
        return {"rows": [dict(_) for _ in rows], "total": min(total, 10000), "more": total > 10000, "page": page, "pages": min((total + self.PAGE - 1) // self.PAGE, 10000 // self.PAGE)}

    def rows(self, view, search="", sort="", page=0):
        page = max(0, min(int(page), 10000 // self.PAGE - 1))
        like = "%" + re.sub(r"([%_\\])", r"\\\1", search[:200].lower()) + "%"
        down = sort[:1] == "-"

        def function(db):
            if view == "networks":
                order = {"first": "n.first", "last": "n.last", "days": "n.days", "trails": "n.trails", "unknown": "n.unknown"}.get(sort.lstrip("-"))
                return self._paged(db, "n.id, substr(n.hash, 1, 10) AS name, n.first, n.last, n.days, n.version, n.trails, n.unknown, n.ignored, n.note, n.setup, (SELECT COUNT(*) FROM networks x WHERE x.place = n.place) AS neighbours FROM networks n",
                                   "n.hash LIKE ? ESCAPE '\\'", ("%s %s, " % (order, "DESC" if down else "ASC") if order else "") + "n.ignored DESC, n.unknown * 1.0 / MAX(n.trails, 1) DESC, n.last DESC, n.id", (like,), page)
            if view == "false":
                return self._paged(db, "d.trail, d.reason, d.at, d.gone, s.inside, t.list, t.type, t.id FROM decisions d LEFT JOIN trails t ON t.trail = d.trail LEFT JOIN summary s ON s.trail = t.id", "d.kind = 'false' AND d.trail LIKE ? ESCAPE '\\'", "d.at DESC", (like,), page)
            if view == "journal":
                return self._paged(db, "at, what FROM journal", "what LIKE ? ESCAPE '\\'", "rowid DESC", (like,), page)
            where, order = self.VIEWS[view]
            if sort.lstrip("-") in self.SORTS:
                order = "%s %s, " % (self.SORTS[sort.lstrip("-")], "DESC" if down else "ASC") + order
            return self._paged(db, "t.id, t.trail, t.type, t.list, t.first, d.kind, d.reason, s.* FROM %s LEFT JOIN decisions d ON d.trail = t.trail" % ("trails t LEFT JOIN summary s ON s.trail = t.id" if view == "newcomers" else "summary s JOIN trails t ON t.id = s.trail"),
                               "%s AND t.trail LIKE ? ESCAPE '\\'" % where, order, (like,), page)

        retval = self._read(function)
        for row in retval["rows"]:
            row.pop("place", None)
            if view == "networks":
                setup = json.loads(row.pop("setup") or "{}")
                row.update(system=_system(setup) if setup else "", hardware=_hardware(setup) if setup else "", sensors=setup.get("sensors"), packets=setup.get("packets"), lost=setup.get("lost"))
        return dict(retval, active=self.active)

    def overview(self):
        def function(db):
            one = lambda query, *arguments: db.execute(query, arguments).fetchone()[0]
            return {"active": self.active, "networks": one("SELECT COUNT(*) FROM networks WHERE last >= ?", _day(WINDOW)), "waiting": one("SELECT COUNT(*) FROM networks WHERE days < ? AND ignored = 0", TRUST_DAYS),
                    "ignored": one("SELECT COUNT(*) FROM networks WHERE ignored > 0"), "today": one("SELECT COUNT(*) FROM networks WHERE last = ?", _day()), "trails": one("SELECT COUNT(*) FROM summary"),
                    "look": one("SELECT COUNT(*) FROM (SELECT 1 FROM summary s JOIN trails t ON t.id = s.trail LEFT JOIN decisions d ON d.trail = t.trail WHERE d.kind IS NULL AND s.inside > 0 LIMIT 10001)"),
                    "false": one("SELECT COUNT(*) FROM decisions WHERE kind = 'false'")}
        with self.lock:
            size = self.size()
        return dict(self._read(function), size=size, room=MAX_SIZE, full=self.full, published=len(self.published.hashes or ()), published_at=self.published.at, trust_days=TRUST_DAYS)

    def trail(self, ident):
        def function(db):
            row = db.execute("SELECT * FROM trails WHERE id = ?", (int(ident),)).fetchone()
            if row is None:
                raise Refused(404, "there is no such trail")
            days = db.execute("SELECT day, COUNT(*) AS networks, SUM(events) AS events FROM hits WHERE trail = ? AND day >= ? GROUP BY day ORDER BY day", (row["id"], _day(WINDOW))).fetchall()
            networks = db.execute("""SELECT n.id, substr(n.hash, 1, 10) AS name, n.days, n.ignored, MAX(h.day) AS last, SUM(h.events) AS events, MAX(h.devices) AS devices, MAX(h.connected) AS connected, MAX(h.marked) AS marked
                                     FROM hits h JOIN networks n ON n.id = h.network WHERE h.trail = ? AND h.day >= ? GROUP BY n.id ORDER BY events DESC LIMIT 50""", (row["id"], _day(WINDOW))).fetchall()
            return dict(row, days=[dict(_) for _ in days], networks=[dict(_) for _ in networks], listed=self.published.hashes is not None and row["trail"] in self.published)
        return self._read(function)

    def _note(self, text):
        self.db.execute("INSERT INTO journal VALUES (?, ?)", (int(time.time()), text))

    def decide(self, trail, kind, reason=""):
        """'false': no longer alerted on anywhere. 'real': looked at, it stays. None: undecided again."""

        if not (isinstance(trail, str) and 0 < len(trail) <= MAX_TRAIL and trail.isprintable() and kind in ("false", "real", None) and isinstance(reason, str) and len(reason) <= 200 and (not reason or reason.isprintable())):
            raise Refused(400, "this is not understood")
        with self.lock, self.db:
            if kind == "false" and self.db.execute("SELECT COUNT(*) FROM decisions WHERE kind = 'false' AND trail <> ?", (trail,)).fetchone()[0] >= MAX_FALSE_ALARMS:
                raise Refused(409, "there are %d false alarms already. Fix those in the list of trails first" % MAX_FALSE_ALARMS)
            if kind:
                self.db.execute("INSERT OR REPLACE INTO decisions VALUES (?, ?, ?, ?, NULL)", (trail, kind, reason.strip(), int(time.time())))
            else:
                self.db.execute("DELETE FROM decisions WHERE trail = ?", (trail,))
            self._note("%s: %s%s" % (trail, {"false": "false alarm", "real": "looked at, it stays", None: "undecided again"}[kind], " (%s)" % reason.strip() if reason.strip() else ""))
        self._publish()
        return {}

    def ignore(self, ident, ignored, note="", place=False):
        if not (isinstance(ident, int) and isinstance(ignored, bool) and isinstance(place, bool) and isinstance(note, str) and len(note) <= 200):
            raise Refused(400, "this is not understood")
        with self.lock, self.db:
            row = self.db.execute("SELECT hash, place, ignored FROM networks WHERE id = ?", (ident,)).fetchone()
            if row is None:
                raise Refused(404, "there is no such network")
            place = place or row[2] == IGNORED_PLACE
            for one, in self.db.execute("SELECT id FROM networks WHERE place = ?", row[1:2]).fetchall() if place else [(ident,)]:
                # who is taken back earns trust anew
                self.db.execute("UPDATE networks SET ignored = ?, note = ?, days = CASE WHEN ? THEN days ELSE 0 END WHERE id = ?", ((IGNORED_PLACE if place else IGNORED) if ignored else NOT_IGNORED, note.strip(), ignored, one))
                if ignored:
                    self._forget(one)
            self._note("network %s%s: %s%s" % (row[0][:10], " and its whole place" if place else "", "ignored" if ignored else "taken back", " (%s)" % note.strip() if note.strip() else ""))
        self.refresh()
        return {}


STYLE = "body{font:16px/1.6 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#1d2733;background:#fff}h1{font-size:26px}h2{font-size:19px;margin-top:34px}a{color:#0b72c4}h3{font-size:15px;margin:0 0 8px}.q{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:26px 34px;margin-top:22px}.a{display:grid;grid-template-columns:1fr auto;font-size:14px;margin-bottom:7px}.a i{grid-column:1/3;height:5px;border-radius:3px;background:#8883;overflow:hidden}.a u{display:block;height:100%;background:#0b72c4}.a b{font-weight:500}.wide{overflow-x:auto}table{border-collapse:collapse;font-size:14px;width:100%}td,th{text-align:right;padding:6px 10px;border-bottom:1px solid #8883}td:first-child,th:first-child{text-align:left;padding-left:0}code{background:#8882;padding:1px 5px;border-radius:4px}@media(prefers-color-scheme:dark){body{background:#10161f;color:#d6dee8}a{color:#5db4ff}.a u{background:#38bdf8}}"

FRONT = """<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>The Maltrail community</title><style>%s</style>
<h1>The Maltrail community</h1>
<p><a href="https://github.com/stamparm/maltrail">Maltrail</a> finds malicious traffic in your network. Servers whose admins said yes report here once a day which of Maltrail's public trails were hit.</p>
%s
<h2>What for</h2>
<ul><li>A trail that is hit on a large share of all networks is most likely a false alarm. Once we have looked at it, nobody who takes part is alerted on it any more, and it is fixed in the list for everybody.</li>
<li>One that shows up on more networks every day is something that spreads.</li>
<li>Everybody who takes part sees in the dashboard how many other networks saw the same threat.</li></ul>
<h2>What is in a report</h2>
<p>For each trail of the public lists that was hit on the day before: how many events, on how many devices, from outside or from inside, whether a connection was made, and whether somebody marked it as a false positive. Also what Maltrail runs on: system, hardware, number of sensors, traffic, lost packets and where alerts go. The version of Maltrail and a random id that tells one network from another go with it.</p>
<p>Never in it: your own trails, local addresses, names of devices, sensors or users, times of day, and any other traffic.</p>
<p>The address a report comes from is not stored. A keyed hash of its range is, so that nobody can pose as many networks. Single reports are deleted after %d days, then only totals stay. Who leaves is deleted at once.</p>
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
    return (FRONT % (STYLE, text, KEEP)).encode("utf8")

_at_work = threading.BoundedSemaphore(MAX_AT_WORK)


def unpack(content):
    try:
        content = gzip.GzipFile(fileobj=io.BytesIO(content)).read(MAX_UNPACKED + 1)
    except Exception:
        raise Refused(400, "this is not gzip")
    if len(content) > MAX_UNPACKED:
        raise Refused(413, "the report is too large")
    if content.count(b"[") + content.count(b"{") > 2 * MAX_TRAILS:      # nested, 2 MB of them become 100 MB in memory
        raise Refused(400, "this is not a report")
    return content


class Handler(BaseHTTPRequestHandler):
    timeout = 15
    store = None
    server_version, sys_version = "maltrail-community", ""
    POLICY = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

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
            action = {"/v1/report": self.store.take, "/v1/leave": self.store.leave}.get(self.path)
            content = self.body(MAX_BODY)
            if action is None:
                raise Refused(404, "there is nothing here")
            # the last one is the proxy's own word, the others are the sender's
            address = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
            place = self.store.admit(address)
            if not _at_work.acquire(timeout=5):
                raise Refused(503, "try again later")
            try:
                retval = action(place, unpack(content))
            finally:
                _at_work.release()
            self.answer(200, retval)
        self.safely(function)


class Review(Handler):
    POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    FILES = {"/": ("review.html", "text/html"), "/review.js": ("review.js", "text/javascript"), "/review.css": ("review.css", "text/css")}
    password = None
    wrong = collections.deque(maxlen=20)

    def enter(self):
        if not self.password:
            raise Refused(403, "no password is set, see COMMUNITY_PASSWORD_FILE")
        kind, _, given = (self.headers.get("Authorization") or "").partition(" ")
        try:
            given = base64.b64decode(given).split(b":", 1)[1] if kind.lower() == "basic" else None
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
                with open(os.path.join(HERE, name), "rb") as f:
                    return self.answer(200, f.read(), kind)
            try:
                if path == "/api/overview":
                    return self.answer(200, self.store.overview())
                if path == "/api/rows":
                    return self.answer(200, self.store.rows(query.get("view", "look"), query.get("q", ""), query.get("sort", ""), query.get("page", "0")))
                if path == "/api/trail":
                    return self.answer(200, self.store.trail(query.get("id", "")))
            except (ValueError, KeyError):
                raise Refused(400, "this is not understood")
            raise Refused(404, "there is nothing here")
        self.safely(function)

    def do_POST(self):
        def function():
            content = self.body(10000)
            if not self.enter():
                return
            # a page elsewhere cannot send this type without asking first, and it is not answered then
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json" or self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
                raise Refused(403, "this did not come from the page")
            try:
                content = json.loads(content.decode("utf8"))
                if self.path == "/api/decide":
                    return self.answer(200, self.store.decide(content["trail"], content["kind"], content.get("reason", "")))
                if self.path == "/api/ignore":
                    return self.answer(200, self.store.ignore(content["network"], content["ignored"], content.get("note", ""), content.get("place", False)))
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


def keep(store):
    """Counts, cleans up and looks for a new list of trails, forever."""

    listed = trimmed = 0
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
            if started - listed > 6 * 3600:
                listed = started
                if store.published.update():
                    print("published trails: %d" % len(store.published.hashes), flush=True)
        except Exception as ex:
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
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
