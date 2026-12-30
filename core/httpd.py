#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import base64
import binascii
import calendar
import collections
import contextlib
import csv
import datetime
import functools
import glob
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import mmap
import mimetypes
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback

from html import escape

from core import logfmt
from core.addr import addr_in
from core.addr import addr_to_int
from core.addr import canonical_ip_trail
from core.addr import int_to_addr
from core.addr import make_mask
from core.addr import resolve_address
from core.attribdict import AttribDict
from core import alert as _alert
from core import community
from core import log as _log
from core import options
from core import detection
from core import password
from core import release as _release
from core import store
from core import users
from core import verdict
from core import webconfig
from core.common import get_regex
from core.common import port_holder
from core.common import ipcat_lookup
from core.common import spamhaus_drop
from core.common import worst_asns
from core.common import bogon_ip
from core.common import cdn_ip
from core.common import is_local
from core.common import ripe_lookup
from core.compat import is_decimal
from core.compat import xrange
from core.enums import HTTP_HEADER
from core.geo import ip_to_country
from core.geo import event_country
from core import meta
from core import triage
from core.settings import config
from core.settings import CONTENT_EXTENSIONS_EXCLUSIONS
from core.settings import DATE_FORMAT
from core.settings import DISABLED_CONTENT_EXTENSIONS
from core.settings import HTML_DIR
from core.settings import ROOT_DIR
from core.settings import CONTACTS_TIME_BUDGET
from core.settings import HUNT_MAX_DAYS
from core.settings import HUNT_TIME_BUDGET
from core.settings import HUNT_MAX_SAMPLES
from core.settings import HUNT_MIN_QUERY
from core.settings import MAX_CONTACTS
from core.settings import HTTP_TIME_FORMAT
from core.settings import IS_WIN
from core.settings import MAX_NOFILE
from core.settings import NAME
from core.settings import PING_RESPONSE
from core.settings import SENSOR_STALE_AFTER
from core.settings import SESSION_COOKIE_NAME
from core.settings import SESSION_COOKIE_FLAG_SAMESITE
from core.settings import SESSION_EXPIRATION_HOURS
from core.settings import SESSION_ID_LENGTH
from core.settings import SESSIONS
from core.settings import UNAUTHORIZED_SLEEP_TIME
from core.settings import CEF_FORMAT
from core.settings import HOSTNAME
from core.settings import UNICODE_ENCODING
from core.settings import VERSION
import http.server as _BaseHTTPServer
import http.client as _http_client
import socketserver as _socketserver
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
import urllib as _urllib

try:
    # Reference: https://bugs.python.org/issue7980
    # Reference: http://code-trick.com/python-bug-attribute-error-_strptime/
    import _strptime
except ImportError:
    pass

try:
    import resource
    resource.setrlimit(resource.RLIMIT_NOFILE, (MAX_NOFILE, MAX_NOFILE))
except Exception:
    pass

_fail2ban_cache = None
_fail2ban_key = None
@functools.lru_cache(4096)
def _trail_row(path, stamp, key):
    """(info, reference) of a trail in trails.csv, or None. A look through all of its 2 million lines is 20 ms, so it
    needs no index, and a file of its own for this was one that nobody wrote any more."""

    key = key.encode(UNICODE_ENCODING)
    if not stamp[1] or b"\n" in key:
        return None
    with open(path, "rb") as f:
        with contextlib.closing(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)) as m:
            field = (b'"%s"' % key.replace(b'"', b'""') if b'"' in key or b"," in key else key) + b","
            start = 0 if m[:len(field)] == field else m.find(b"\n" + field) + 1
            if not start and m[:len(field)] != field:
                return None
            end = m.find(b"\n", start)
            row = next(csv.reader([m[start:end if end >= 0 else len(m)].decode(UNICODE_ENCODING, "replace")]))
            return tuple(row[1:3]) if len(row) >= 3 else None


def trail_lookup(key):
    """What the trails say about exactly this one. OSError when there are none."""

    stamp = os.stat(config.TRAILS_FILE)
    return _trail_row(config.TRAILS_FILE, (stamp.st_mtime, stamp.st_size), key)


# Trail-confidence sidecar (trails.confidence, written by update_trails()), read the same way the
# trail store is: memory-mapped and binary-searched in place, so enriching /check costs no heap
# even with ~2M scored trails. Absence is normal (UPDATE_SERVER downloads carry no provenance)
# and reported as None - "no opinion" - never an error.
_confidence_mmap = None
_confidence_stamp = None
_confidence_lock = threading.Lock()

def _confidence_lookup(key, path=None):
    """Confidence score (int) for one trail key from the sorted TSV sidecar, or None."""

    global _confidence_mmap, _confidence_stamp

    path = path or ("%s.confidence" % config.TRAILS_FILE)
    try:
        stat = os.stat(path)
        stamp = (stat.st_mtime, stat.st_size)
    except OSError:
        return None

    if not key or len(key) > 256:
        return None

    with _confidence_lock:
        try:
            if _confidence_mmap is None or _confidence_stamp != stamp:
                f = open(path, "rb")
                try:
                    if _confidence_mmap is not None:
                        _confidence_mmap.close()
                    _confidence_mmap = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                    _confidence_stamp = stamp
                finally:
                    f.close()

            data = _confidence_mmap
            # Binary search over newline-aligned record boundaries; records are "key<TAB>score\n",
            # sorted by key because write_confidence_file() sorts them.
            lo, hi = 0, data.size()
            while lo < hi:
                mid = (lo + hi) // 2
                start = data.rfind(b"\n", 0, mid) + 1
                end = data.find(b"\n", mid)
                if end == -1:
                    end = data.size()
                sep = data.find(b"\t", start, end)
                line_key = data[start:sep if sep != -1 else end]
                if line_key == key.encode("utf8", "replace"):
                    value = data[sep + 1:end] if sep != -1 else b""
                    try:
                        return int(value)
                    except ValueError:
                        return None
                if line_key < key.encode("utf8", "replace"):
                    lo = end + 1
                else:
                    hi = start
        except Exception:
            if config.SHOW_DEBUG:
                traceback.print_exc()
            return None
    return None


_blacklist_cache = None
_blacklist_key = None
_version_cache = None
_seen_cache = {}  # per past-day log: (filepath, scope_key, mask_custom) -> (mtime, size, frozenset of seen_key()s)
_seen_bodies = {}  # (scope_key, mask_custom) -> (date, the logs' (path, mtime, size), the JSON answer): a repeat is free
_seen_lock = threading.Lock()  # one build at a time: three concurrent cold builds were 3x the CPU for one answer
_SEEN_LOOKBACK_DAYS = 30
_SEEN_PATH_LIST = re.compile(r"\A/\S*(?:, /\S*){2,}\Z")
_SEEN_MORE = re.compile(r" \(\+\d+ more\)\Z")


def seen_key(trail, info):
    """What makes two threats 'the same' for the dashboard's 'novel' toggle: html/js/engine.js
    normTrail(trail) + infoKey(info), ported. tests/test_frontend.py holds the two to the same
    answers."""

    if _SEEN_PATH_LIST.match(trail):
        trail = "*"
    else:
        trail = re.sub(r"\\([\\()])", lambda _: _.group(0) if _.group(1) == "\\" else "", trail)
        end = trail.rfind(")") + 1      # see core/verdict.py
        trail = (re.sub(r"\([^)]+\)", "", trail[:end]) + trail[end:]).strip(" ").strip(".")
    return trail + "\x01" + _SEEN_MORE.sub("", info)

def _seen_answer(until, scope_key, mask, within=None):
    """(keys, the same as JSON): every seen_key() logged on the _SEEN_LOOKBACK_DAYS days before `until`."""

    until = until.replace(hour=0, minute=0, second=0, microsecond=0)
    since = until - datetime.timedelta(days=_SEEN_LOOKBACK_DAYS)
    logs = []
    for filepath in sorted(glob.glob(os.path.join(config.LOG_DIR, "*.log"))):
        filename = os.path.basename(filepath)
        if not re.search(r"\A\d{4}-\d{2}-\d{2}\.log\Z", filename):
            continue
        try:
            current = datetime.datetime.strptime(filename[:-4], DATE_FORMAT)
        except ValueError:
            continue
        if not since <= current < until:
            continue
        try:
            logs.append((filepath, os.path.getmtime(filepath), os.path.getsize(filepath)))
        except OSError:
            continue

    with _seen_lock:
        body = _seen_bodies.get((scope_key, mask))
        if body and body[0] == until and body[1] == logs:
            return body[2]
        seen = set()
        for filepath, mtime, size in logs:
            cache_key = (filepath, scope_key, mask)
            cached = _seen_cache.get(cache_key)
            if not (cached and cached[0] == mtime and cached[1] == size):
                keys = set()
                try:
                    with open(filepath, "rb") as f_log:
                        for raw in f_log:
                            values = logfmt.fields(raw)
                            if not values:
                                continue
                            if within and not within(raw):
                                continue
                            keys.add(seen_key(values[8], "-" if mask and values[10].strip('"') in ("(custom)", "(remote custom)") else values[9]))
                except (OSError, IOError):
                    seen.update(keys)
                    continue    # a partial read answers this request, but is not cached as the whole day
                cached = (mtime, size, frozenset(keys))
                _seen_cache[cache_key] = cached
            seen.update(cached[2])

        # Days nobody's window holds any more go: the cache only ever grew, a copy per scope per day.
        # Kept: this request's days, and the default window's (today's 'novel').
        keep = set(_[0] for _ in logs)
        oldest = (datetime.datetime.now() - datetime.timedelta(days=_SEEN_LOOKBACK_DAYS + 1)).strftime(DATE_FORMAT)
        for key in list(_seen_cache):
            if key[0] not in keep and os.path.basename(key[0])[:-4] < oldest:
                del _seen_cache[key]

        answer = (seen, json.dumps(list(seen)))
        _seen_bodies[(scope_key, mask)] = (until, logs, answer)
        return answer


def seen_before(date):
    """The keys for core/alert.py, which sees everything: the same as for an admin's 'novel'."""

    return _seen_answer(datetime.datetime.strptime(date, DATE_FORMAT), None, False)[0]


_counts_cache = {}  # NOTE: per daily-log event count keyed by filepath -> (mtime, size, count); past-day logs are immutable so they're read once, not on every poll
_geo_cache = {}  # NOTE: per daily-log country aggregation keyed by filepath -> running {mtime,size,offset,counts,mapped,unmapped}; grows INCREMENTALLY (only new bytes are scanned) so a live/growing current-day log stays cheap
_geo_lock = threading.Lock()  # NOTE: the incremental read-modify-write must be serialized (concurrent /geo for the same day would otherwise double-count)
MAX_REQUEST_THREADS = 100       # concurrent request handlers; excess connections get 503 without a thread
MAX_LIVE_STREAMS = 30           # of those, how many may be held open by /live at once
MAX_CONNECTIONS_PER_IP = 32     # of those, how many one client address may hold (a dashboard uses ~8)
HEADER_TIMEOUT = 10             # seconds a connection gets to send its request line and headers
TAIL_DEFAULT = 1000             # /tail: lines returned when the client names no count
TAIL_MAX = 2000                 # /tail: the most it will return (the console keeps no more than this)
TAIL_MAX_QUERY = 256            # /tail: characters of grep query looked at
TAIL_MAX_WORDS = 8              # /tail: words of it

PTR_CACHE_TTL = 6 * 3600         # /ptr: seconds a resolved name is reused
PTR_CACHE_MISS_TTL = 3600        # /ptr: ...and an address with no PTR record
PTR_CACHE_MAX = 4096             # /ptr: addresses remembered, oldest dropped first
_PTR_CACHE = collections.OrderedDict()   # address -> (expires, names)
_PTR_LOCK = threading.Lock()


def _ptr_names(address, resolve=socket.gethostbyaddr):
    """Reverse DNS names of an (already validated) address, cached. The dashboard asks on hover, so
    the same address comes up again and again - and every real lookup is a query to the DNS of
    whoever owns the address, which for an attacker's address is the attacker."""
    now = time.time()
    with _PTR_LOCK:
        hit = _PTR_CACHE.get(address)
    if hit and hit[0] > now:
        return hit[1]
    try:
        name, aliases, _ = resolve(address)
        names = [name] + [_ for _ in aliases if _ != name]
    except (socket.error, UnicodeError):
        names = []
    with _PTR_LOCK:
        _PTR_CACHE.pop(address, None)
        _PTR_CACHE[address] = (now + (PTR_CACHE_TTL if names else PTR_CACHE_MISS_TTL), names)
        while len(_PTR_CACHE) > PTR_CACHE_MAX:
            _PTR_CACHE.popitem(last=False)
    return names


_HUNT_IP_QUERY_REGEX = re.compile(r"\A(\d+\.\d+\.\d+\.\d+)(?:/(\d{1,2}))?\Z")
_HUNT_LINE_IP_REGEX = re.compile(r"\b(\d+\.\d+\.\d+\.\d+)\b")

# Scope enforcement needs a STRICTER notion of "an address appears here" than `\b` gives.
#
# An address in an event line is a whole field, a comma-list element, or the host part of an
# IPORT trail - never one label inside a longer dotted name. `\b` does not express that: a '.' is
# a word boundary, so `\b(\d+\.\d+\.\d+\.\d+)\b` finds 10.0.0.5 inside the DOMAIN
# 10.0.0.5.evil.com. An analyst scoped to 10.0.0.0/8 was therefore shown events whose src AND dst
# were both outside their networks, because an attacker-chosen domain name happened to contain an
# address in their scope. check_whitelisted() documents fixing this exact shape on the whitelist
# side ("10.0.0.1.evil.com" range-matched as 10.0.0.1); this is the same bug in the scope path.
#
# NOT applied to _HUNT_LINE_IP_REGEX above: a retro-hunt is a search an analyst typed, where
# matching a domain that embeds the queried address is useful and a miss is the worse failure.
_SCOPE_ADDR_LEFT = r"(?<![\w.])"
_SCOPE_ADDR_RIGHT = r"(?![\w.])"
_SCOPE_LINE_IP_REGEX = re.compile(_SCOPE_ADDR_LEFT + r"(\d+\.\d+\.\d+\.\d+)" + _SCOPE_ADDR_RIGHT)


_NON_ASCII = re.compile(rb"[\x80-\xff]")


def _unbracket(text):
    """The line as what it names: the sensor brackets the part of a trail that varies, "(api).ipify.org".

    >>> _unbracket("DNS (api).ipify.org") == "DNS api.ipify.org"
    True
    """

    return text.replace("(", "").replace(")", "")


def _hunt_needle(query):
    """The text every line that can match `query` holds, wherever the sensor put its brackets.

    They open and close at a dot, a slash or a space ("(encode).su", "evil.com(/.env)"), so the longest
    piece between those stays whole. Searching for "encode.su" itself found none of the lines logging it:
    146 of the 147 names one network's logs had in brackets. Inside a word only a user agent is ever
    bracketed ("r00ts3c(-owned-you)"), and that part is not a hunt.

    >>> _hunt_needle("api.ipify.org") == "ipify" and _hunt_needle("evil-c2.com/a") == "evil-c2"
    True
    """

    return max(re.split(r"[^\w-]+", _unbracket(query)), key=len)


def _hunt_sample(line):
    """A log line for display: a long one loses its middle, as the end says what it was and how it was answered.

    >>> _hunt_sample(" short ") == "short"
    True
    >>> _ = _hunt_sample("a" * 900 + ' (HTTP 404)"'); len(_) == 500 and _.endswith('(HTTP 404)"')
    True
    """

    line = line.strip()
    return line if len(line) <= 500 else line[:300] + "..." + line[-197:]


def _hunt_candidates(f, needle):
    """The raw lines of `f` that can contain `needle` once lower-cased, in file order."""

    # user agents always: there the sensor's brackets fall inside a word, "r00ts3c(-owned-you)"
    return _candidates(f, [needle.encode(UNICODE_ENCODING), b" ua ", b'"ua"'], fold=True)


def _scope_needles(addresses, netmasks):
    """Byte strings one of which every line inside the scope must contain, or None.

    An address appears in a line as its dotted text, and an address inside a network shares the
    network's whole leading octets - so a line without any of these cannot be in scope, which is
    the same asymmetry _hunt_ip_query relies on: the needles only ever skip a NO, and every yes is
    still decided by _line_in_scope. None when some network fixes no whole octet (/0 to /7): then
    nothing can be skipped, and the caller reads every line as before.

    >>> sorted(_scope_needles({"10.0.0.5"}, [(addr_to_int("10.0.0.0") & make_mask(22), make_mask(22))]))
    [b'10.0.', b'10.0.0.5']
    >>> _scope_needles(set(), [(0, make_mask(6))]) is None
    True
    """

    needles = [_.encode(UNICODE_ENCODING) for _ in addresses]
    for network, mask in netmasks:
        fixed = bin(mask & 0xFFFFFFFF).count("1") // 8
        if not fixed:
            return None
        needles.append(('.'.join(int_to_addr(network).split('.')[:fixed]) + ('.' if fixed < 4 else "")).encode(UNICODE_ENCODING))
    return needles or None


def _candidates(f, needles, fold=False):
    """The raw lines of `f` that contain one of `needles` (ASCII-lower-cased first when `fold`), in file order.

    A NECESSARY condition, never a sufficient one - every candidate still goes through the same
    scope filter and matcher as before. A line qualifies when its bytes, ASCII-lower-cased, contain
    the needle, or when it holds any non-ASCII byte at all: str.lower() folds more than ASCII (the
    Kelvin sign becomes 'k'), so such a line is left for the exact test to decide. Scanned a
    megabyte at a time with bytes.find, which is what lets a day of non-matching lines cost a
    fraction of parsing each one. This replaced the per-day SQLite sidecar index, which cost ~10 s
    and twice the log's size per day to build and was slower to search than this.

    Several needles - a restricted session's addresses and network prefixes - cost one find()
    each per megabyte, which is what makes a scoped read of a day the analyst's share of it
    rather than the whole of it.
    """

    ascii_needles = [raw for raw in needles if all(b < 0x80 for b in bytearray(raw))]
    pending = b""
    sieve = True    # a scope that covers most of a day (a /16 of an estate) gains nothing from the sieve: measured +0.5 s per 1M lines
    while True:
        buf = f.read(1024 * 1024)
        if not buf and not pending:
            return
        chunk = pending + buf
        if buf:
            cut = chunk.rfind(b"\n")
            if cut < 0:
                pending = chunk
                continue
            chunk, pending = chunk[:cut + 1], chunk[cut + 1:]
        else:
            pending = b""       # the last line, without a newline
        if not sieve:
            for line in chunk.splitlines(True):
                yield line
            continue
        starts = set()
        hay = chunk.lower() if fold else chunk
        for ascii_needle in ascii_needles:
            at = hay.find(ascii_needle)
            while at >= 0:
                starts.add(chunk.rfind(b"\n", 0, at) + 1)
                at = hay.find(ascii_needle, at + 1)
        if fold:
            for match in _NON_ASCII.finditer(chunk):
                starts.add(chunk.rfind(b"\n", 0, match.start()) + 1)
        for start in sorted(starts):
            end = chunk.find(b"\n", start)
            yield chunk[start:] if end < 0 else chunk[start:end + 1]
        if not fold and len(starts) * 2 > chunk.count(b"\n"):
            sieve = False


class _Contacts(object):
    """The local side of every event about one name (or a name below it) or address: {host: [first, last, came to it]}.

    >>> found = _Contacts("evil.com")
    >>> found.line('"2026-12-21 09:00:00.000000" s 10.0.0.5 4421 8.8.8.8 53 UDP DNS (cdn).evil.com "x (malware)" (static)')
    >>> found.line('"2026-12-21 09:00:00.000000" s 10.0.0.6 4421 8.8.8.8 53 UDP DNS notevil.com "x (malware)" (static)')
    >>> found.line('"2026-12-21 09:00:00.000000" s 10.0.0.7 - - - - DNS evil.com "x (malware) (retro, seen since 2026-12-19)" (static)')
    >>> [(_["host"], time.strftime("%d %H", time.localtime(_["first"]))) for _ in found.sorted()]
    [('10.0.0.7', '19 00'), ('10.0.0.5', '21 09')]
    """

    def __init__(self, observable):
        self.observable, self.address = observable, ":" in observable or bool(re.match(r"\A[\d.]+\Z", observable))
        self.needle = canonical_ip_trail(observable) if self.address else _hunt_needle(observable)      # as the log spells it
        self.hosts, self._alike = {}, {}

    def note(self, host, first, last, inbound=False):
        if not host or host in ("-", self.observable) or not self.address and ':' not in host and verdict.outside(host):     # a device's IPv6 address is a public one
            return
        known = self.hosts.setdefault(host, [None, None, inbound])
        known[0] = min(_ for _ in (known[0], first) if _) if known[0] or first else None
        known[1] = max(known[1] or 0, last or 0) or None
        known[2] = known[2] and inbound

    def line(self, line):
        # A busy one is the same line 300,000 times but for its time and source port: one of them is parsed.
        fields = line.split(" ", 9)
        if len(fields) < 10 or line[:1] != '"' or fields[2][:1] == '"' or "(retro," in fields[9]:
            return self._read(line)
        when, key = line[1:20], (fields[3], fields[5], fields[9])
        known = self._alike.get(key)
        if known:
            known[0], known[1] = min(known[0], when), max(known[1], when)
            return
        self._alike[key] = [when, when, line]
        if len(self._alike) > 20000:
            self._settle()

    def _settle(self):
        alike, self._alike = self._alike, {}
        for first, last, line in alike.values():
            self._read(line, first, last)

    def _read(self, line, first=None, last=None):
        event = _alert.parse_event_line(line)
        if event is None:
            return
        sources, targets = ([meta.normalize(_) or _ for _ in event[side].split(",")] for side in ("src_ip", "dst_ip"))
        name = verdict.full_name(event["trail"]).split("/")[0]
        if self.address:
            inbound = self.observable in sources
            hosts = targets if inbound else sources if self.observable in targets or meta.normalize(name) == self.observable else ()
        else:
            name = name.split(":")[0]
            inbound, hosts = False, sources if name == self.observable or name.endswith("." + self.observable) else ()
        if hosts:
            # a retro event has the time of the trail update, the contact was before
            retro = re.search(r"\(retro, seen since (\d{4}-\d\d-\d\d)( \d\d:\d\d:\d\d)?", event["info"])
            first = _local_seconds(retro.group(1) + (retro.group(2) or " 00:00:00") if retro else first) or event["timestamp"]
            last = first if retro else _local_seconds(last) or event["timestamp"]
            for host in hosts:
                self.note(host, first, last, inbound)

    def sorted(self):
        self._settle()
        rows = [{"host": host, "first": first, "last": last, "inbound": inbound} for host, (first, last, inbound) in self.hosts.items()]
        return sorted(rows, key=lambda _: (_["first"] is None, _["first"] or _["last"] or 0, _["host"]))


def devices(observable, lines_of, memory=True, budget=CONTACTS_TIME_BUDGET):
    """Everybody who had to do with `observable`, for the dashboard and for `maltrail who`. `lines_of` turns the raw
    lines of a log into the ones that may be seen, as text."""

    found = _Contacts(observable)
    memory = memory and meta.available()
    if memory:
        try:
            for host, (first, last) in meta.contacts(observable).items():
                found.note(host, first, last)
        except meta.Busy:
            memory = False

    truncated, deadline = False, time.time() + budget
    paths = [_ for _ in glob.glob(os.path.join(config.LOG_DIR, "*.log")) if re.search(r"\A\d{4}-\d{2}-\d{2}\.log\Z", os.path.basename(_))]
    for path in sorted(paths, reverse=True)[:HUNT_MAX_DAYS]:
        if time.time() > deadline:
            truncated = True
            break
        if not _readable(path):
            continue
        with open(path, "rb") as f:
            for count, line in enumerate(lines_of(_hunt_candidates(f, found.needle))):
                if not count & 0xFF and time.time() > deadline:
                    truncated = True
                    break
                found.line(line)

    hosts = found.sorted()
    return {"observable": observable, "hosts": hosts[:MAX_CONTACTS], "total": len(hosts), "truncated": truncated, "memory": memory}


def _local_seconds(text):
    try:
        return int(time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S")))
    except (TypeError, ValueError, OverflowError):
        return None


def _hunt_ip_query(query):
    """(prefix, mask, needle) for an IP/CIDR retro-hunt query, or (None, None, None) if it is not one.

    `needle` is a NEGATIVE PREFILTER, and the reason /hunt's IP path is no longer its slowest. Matching an
    address needs an integer compare, so the loop ran `_HUNT_LINE_IP_REGEX` plus an addr_to_int() per address
    on EVERY line - which made an IP query 9x slower than a substring query over the same log (6.0s vs 0.65s
    on a 100 MB day). But any line holding an address inside the queried network must literally contain the
    dotted text of that network's whole octets, so a plain substring test can skip a line that CANNOT match.
    It never skips one that can: that asymmetry is the same one the sensor's trail-store NegativeFilter
    relies on, and it is why the prefilter is allowed to sit in front of the exact test rather than replace
    it. Below /8 nothing is fixed and there is no prefilter (None), which is honest rather than fast.

    >>> _hunt_ip_query("10.0.0.5")[2]
    '10.0.0.5'
    >>> _hunt_ip_query("203.0.113.77/24")[2]
    '203.0.113.'
    >>> _hunt_ip_query("172.16.99.1/12")[2]
    '172.'
    >>> _hunt_ip_query("61.0.0.0/6")[2] is None
    True
    >>> _hunt_ip_query("evil.example")
    (None, None, None)
    """

    match = _HUNT_IP_QUERY_REGEX.match(query)
    if not match:
        return (None, None, None)

    try:
        bits = int(match.group(2)) if match.group(2) else 32
        mask = make_mask(bits)
        prefix = addr_to_int(match.group(1)) & mask
    except Exception:
        return (None, None, None)

    needle = None
    fixed = bits // 8
    if fixed:
        needle = '.'.join(int_to_addr(prefix).split('.')[:fixed]) + ('.' if fixed < 4 else "")

    return (prefix, mask, needle)


def _hunt_line_has_ip(line, prefix, mask, needle):
    """Does this log line carry an IPv4 address inside the queried network?

    The prefilter only ever short-circuits a NO. Every yes still comes from the exact integer compare, so a
    partial-octet coincidence is rejected as it always was:

    >>> prefix, mask, needle = _hunt_ip_query("10.0.0.5")
    >>> _hunt_line_has_ip("... 10.0.0.55 4444 ...", prefix, mask, needle)
    False
    >>> _hunt_line_has_ip("... 10.0.0.5 4444 ...", prefix, mask, needle)
    True
    """

    if needle is not None and needle not in line:
        return False

    for match in _HUNT_LINE_IP_REGEX.finditer(line):
        try:
            if addr_to_int(match.group(1)) & mask == prefix:
                return True
        except Exception:
            pass

    return False


def _limit(value, default):
    """Coerce a configured concurrency limit, falling back to `default`.

    Both defaults suit one operator on one dashboard. A large console wants more streams, and a
    small appliance wants fewer threads than 100 x 1 MB of stack; neither should have to patch
    the source. Anything unparsable or <= 0 falls back to the compiled-in default rather than
    disabling the limit, because "0" here would mean "refuse every request".

    Takes the value, not the option name: tests/test_options.py finds configuration reads by
    scanning for the literal attribute access, so a lookup through a variable would be invisible
    to it and the option could drift out of maltrail.conf unnoticed.
    """

    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default
_live_streams = [0]
_live_streams_lock = threading.Lock()

def _opt_index(value):
    """A non-negative decimal integer from `value`, or None if it is not one.

    `str.isdigit()` is NOT a safe guard for `int()`: it is true for 128 characters that `int()`
    refuses, among them the latin-1 superscripts U+00B2/B3/B9, which are single bytes and so
    survive the latin-1 decoding that http.server applies to header values. `Last-Event-ID: \xb2`
    therefore passed the guard and raised ValueError inside the handler.
    """

    if value is None:
        return None
    text = value if isinstance(value, str) else "%s" % value
    if not is_decimal(text):
        return None
    return int(text)


def _line_start(path, pos):
    """The offset where the line containing `pos` begins (pos itself on a line boundary, or when
    the line is longer than the window looked at)."""
    if pos <= 0:
        return 0
    lo = max(0, pos - 65536)
    try:
        with open(path, "rb") as f:
            f.seek(lo)
            tail = f.read(pos - lo)
    except (IOError, OSError):
        return pos
    if tail.endswith(b"\n"):
        return pos
    nl = tail.rfind(b"\n")
    return lo + nl + 1 if nl >= 0 else pos

def _live_slot():
    """Claim one of the /live budget, or return False.

    A /live stream is held open for as long as the tab is, so it occupies a request thread
    indefinitely - and the thread cap counts it like any other handler. Without a separate,
    smaller budget the streams simply eat the pool: 120 open dashboards saturated all 100 slots
    and every ordinary request got a 503. That is a cheaper denial of service than the one the
    cap was added to prevent, and it needs nothing but a browser.

    Capping streams below the thread cap keeps at least MAX_REQUEST_THREADS - MAX_LIVE_STREAMS
    handlers available for ordinary traffic. A refused stream is answered 204, which the frontend
    already treats as "no SSE here" and falls back to Range polling (see openSSE in main.js), so
    the dashboard stays live either way - just at poll latency.
    """

    with _live_streams_lock:
        if _live_streams[0] >= _limit(getattr(config, "MAX_LIVE_STREAMS", None), MAX_LIVE_STREAMS):
            return False
        _live_streams[0] += 1
        return True

def _live_release():
    with _live_streams_lock:
        _live_streams[0] = max(0, _live_streams[0] - 1)

LOGIN_FAILURE_THRESHOLD = 5     # consecutive failures from one IP before its attempts are refused unevaluated
_login_failures = {}            # client IP -> [{user name: consecutive failures}, epoch the window expires]
_login_failures_lock = threading.Lock()
MAX_LOGIN_FAILURE_ENTRIES = 4096

# Nonces this server handed out with a login's parameters. The old protocol let the CLIENT pick
# the nonce and only remembered spent ones in memory, so a login captured off the wire could be
# replayed once the server had restarted. A proof is now only accepted against a nonce issued
# here, unused, and less than NONCE_TTL old.
NONCE_TTL = 300
MAX_ISSUED_NONCES = 10000
_issued_nonces = {}
_issued_nonces_lock = threading.Lock()

def _issue_nonce():
    nonce = binascii.hexlify(os.urandom(16)).decode()
    now = time.time()
    with _issued_nonces_lock:
        if len(_issued_nonces) >= MAX_ISSUED_NONCES:
            for _ in [_ for _, expiry in _issued_nonces.items() if expiry < now]:
                del _issued_nonces[_]
            while len(_issued_nonces) >= MAX_ISSUED_NONCES:     # still full: the oldest go first
                del _issued_nonces[next(iter(_issued_nonces))]
        _issued_nonces[nonce] = now + NONCE_TTL
    return nonce

def _redeem_nonce(nonce):
    with _issued_nonces_lock:
        expiry = _issued_nonces.pop(nonce or "", None)
    return expiry is not None and expiry >= time.time()


def _is_loopback(address):
    """Is `address` (a client's, as accept() reported it) this machine itself?"""

    import ipaddress
    try:
        ip = ipaddress.ip_address(("%s" % address).split('%')[0])
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return ip.is_loopback or bool(mapped and mapped.is_loopback)


def _login_refused(ip):
    """Has `ip` failed enough times in a row, recently enough, to have its attempts refused?

    Replaces an unconditional `time.sleep(UNAUTHORIZED_SLEEP_TIME)` on the failure path. That
    sleep delayed the RESPONSE without delaying the ATTEMPT: 200 concurrent requests were all
    evaluated, each parking a request thread for five seconds. Measured on the stock
    configuration, 200 concurrent failed logins took the server from 1 thread to 172 and 600
    took it to 316, unauthenticated and from one host. Capping threads alone does not fix it -
    100 handlers each sleeping five seconds saturates the cap just as well, and then legitimate
    users get the 503s.

    A THRESHOLD, not a blanket cooldown. Refusing on the first failure would have been strictly
    worse than the sleep it replaced: the reporting interface is routinely reached through one
    NAT address, so one fat-fingered password would lock out everyone behind it, and an attacker
    could hold an office out of its own console by failing a login every five seconds. Five
    consecutive failures is well clear of ordinary mistyping and still bounds a brute-force run
    to five guesses per window, against the unbounded concurrent evaluation it replaces.

    A successful login forgets the failures at that user, so somebody who mistypes twice and then
    succeeds carries nothing forward.
    """

    now = time.time()
    with _login_failures_lock:
        if len(_login_failures) >= MAX_LOGIN_FAILURE_ENTRIES:   # bounded: the key is attacker-chosen
            for key in [_ for _, entry in _login_failures.items() if entry[1] <= now]:
                del _login_failures[key]
            if len(_login_failures) >= MAX_LOGIN_FAILURE_ENTRIES:
                return True     # saturated -> refuse rather than grow; fail closed
        entry = _login_failures.get(ip)
        if entry is None:
            return False
        if now >= entry[1]:     # window elapsed -> the streak is over
            del _login_failures[ip]
            return False
        return sum(entry[0].values()) >= LOGIN_FAILURE_THRESHOLD

def _login_failed(ip, name=""):
    """Count one failure of `ip` at `name` and (re)start its window."""

    now = time.time()
    with _login_failures_lock:
        entry = _login_failures.get(ip)
        counts = entry[0] if entry is not None and now < entry[1] else {}
        counts[name] = counts.get(name, 0) + 1
        _login_failures[ip] = [counts, now + UNAUTHORIZED_SLEEP_TIME]

def _login_succeeded(ip, name):
    """
    Forget the failures at this user: the credentials were right, so it was not an attack. Those at others
    stay, else whoever has any login could use it between guesses at somebody else's password for ever.
    """

    with _login_failures_lock:
        if ip in _login_failures:
            _login_failures[ip][0].pop(name, None)

# the reference column of a trails-file row from the own lists, and from CUSTOM_TRAILS_URL
CUSTOM_TRAIL_MARKERS = (b",(custom)", b",(remote custom)")
_public_trails_cache = None  # the trails file with every custom row removed, for the last _public_trails_key
_public_trails_key = None    # (mtime, size) of the trails file the cached copy was derived from
_reference_cache = {}  # trail -> (reference, source_relpath): on-demand static-trails scan result; bounded
_REFERENCE_CACHE_MAX = 8192
_REFERENCE_TIME_BUDGET = 2.0
def _static_trails_dir():
    """A checkout of the static-trails content repository, or None.

    Static content lives in its own repository now and reaches a deployment as one assembled file,
    so this is no longer a directory that simply exists. Operators who want per-cluster provenance
    in the trail drawer point STATIC_TRAILS_DIR at a clone. Evaluated per call rather than at
    import: the config is not loaded yet when this module is imported.
    """

    if config.STATIC_TRAILS_DIR:
        path = os.path.abspath(os.path.join(ROOT_DIR, os.path.expanduser(config.STATIC_TRAILS_DIR)))
        return path if os.path.isdir(path) else None

    legacy = os.path.join(ROOT_DIR, "trails", "static")   # a pre-split checkout still works
    return legacy if os.path.isdir(legacy) else None

def _public_trails(content, key):
    """`content` with every trails-file row that came from trails/custom removed.

    Row-wise on bytes rather than through csv: the file is millions of rows and this runs on a
    polled endpoint. The reference column is written unquoted by update_trails() (csv.writer with
    QUOTE_MINIMAL, and "(custom)" contains no delimiter or quote), so a custom row is exactly one
    that ends with one of CUSTOM_TRAIL_MARKERS - and the caller already checked that at least one exists before
    paying for the split.

    Cached on `key`, the (mtime, size) of the very handle `content` was read from - NOT a fresh
    stat() here. update_trails() swaps the file atomically underneath a reader, so stat-ing again
    could pair the OLD bytes with the NEW file's key and pin a stale trail set in the cache until
    the update after next.
    """

    global _public_trails_cache
    global _public_trails_key

    if key is not None and _public_trails_key == key and _public_trails_cache is not None:
        return _public_trails_cache

    # splitlines(True) keeps each row's terminator, so the rows that survive are byte-identical to
    # the ones the sensor would have parsed from the file itself.
    retval = b"".join(line for line in content.splitlines(True) if not line.rstrip(b"\r\n").endswith(CUSTOM_TRAIL_MARKERS))

    if key is not None:
        _public_trails_cache = retval
        _public_trails_key = key

    return retval

def _trails_etag(stat, reveal_custom):
    """Strong validator for what GET /trails would return right now, or None.

    `stat` comes from the OPEN handle the bytes are read from, never a fresh stat(): update_trails()
    replaces the file atomically underneath a reader, so stat-ing again could pair the OLD bytes
    with the NEW file's validator and tell the next poll it is current when it is not.

    Entitlement is part of the tag because it is part of the REPRESENTATION. A masked caller is
    served the file with every "(custom)" row stripped, so one file on disk is two different
    responses. Leave it out and a tag issued to a masked caller validates against the full set -
    a 304 telling that caller its stripped copy is up to date, which is the same masking hole
    this endpoint already exists to close, arriving by a different door.
    """

    if stat is None:
        return None

    return '"%d-%d-%s"' % (stat.st_mtime_ns, stat.st_size, "full" if reveal_custom else "public")

_trails_gz = (None, None)     # (etag, gzip bytes) of the last /trails representation sent compressed
_trails_custom = (None, False)      # ((mtime, size), are there own trails in it)
_trails_lock = threading.Lock()     # one request at a time makes the copy that all of them send
_gzip_cache = {}              # (path, mtime_ns, size) -> gzip bytes, for static files served verbatim
_gzip_lock = threading.Lock()

_provenance_handle = None     # an opened core.provenance.Provenance, or False when unavailable
_provenance_key = None        # (mtime, size) of the sidecar it was opened from
_provenance_lock = threading.Lock()


def _provenance_open():
    """The opened provenance sidecar, or None.

    Separate from the lookup so a caller can tell "this trail has no citation" from "provenance is
    not installed here" - very different things to show an analyst asking why something fired.

    Reopened when the file changes, because update_trails() replaces it whenever the content does,
    and an mmap of the old inode would keep answering from a trail set nobody runs any more.
    """

    global _provenance_handle, _provenance_key

    path = "%s.provenance" % config.TRAILS_FILE
    try:
        stat = os.stat(path)
        key = (stat.st_mtime, stat.st_size)
    except OSError:
        return None

    with _provenance_lock:
        if _provenance_key != key:
            if _provenance_handle:
                _provenance_handle.close()
            _provenance_handle, _provenance_key = False, key
            _reference_cache.clear()    # answers of the previous sidecar, "not there" included
            try:
                from core import provenance

                _provenance_handle = provenance.Provenance(path)
            except Exception:
                # A truncated or foreign file must not take the endpoint down; the scan below and
                # the "no provenance" message are both better answers than a 500.
                if config.SHOW_DEBUG:
                    traceback.print_exc()
        return _provenance_handle or None


def _provenance_lookup(handle, trail):
    """(reference, source) for `trail`, or None when the sidecar does not carry it."""

    try:
        return handle.lookup(trail)
    except Exception:
        if config.SHOW_DEBUG:
            traceback.print_exc()
        return None


def _lookup_trail_reference(trail):
    """On demand, find which static-trails pile a trail sits in and return that pile's '# Reference:' header
    (the real source citation, e.g. an abuse.ch URL) plus the file. No index / no stored bytes: the static
    trail files ship with the code, so they're scanned only when an analyst actually asks - result cached.
    The reference is per-PILE (a '# Reference:' line then its trails), so we locate the trail's line and take
    the nearest preceding header. Bounded by a time budget so a miss can't stall the request."""
    handle = _provenance_open()     # first: a replaced sidecar empties the cache
    cached = _reference_cache.get(trail)
    if cached is not None:
        return cached

    # The sidecar first: an exact answer from a binary search, against a scan of thousands of files
    # bounded by a time budget. It is also the only one that works at all now that static content
    # is a separate repository - a deployment has the aggregate, not the tree it was built from.
    if handle is not None:
        found = _provenance_lookup(handle, trail) or ("", "")
        if len(_reference_cache) < _REFERENCE_CACHE_MAX:
            _reference_cache[trail] = found
        return found

    result = ("", "")
    try:
        # the event/stored trail is a NORMALISED form of the file line (the loader strips the scheme and a leading
        # dot, and adds/trims a trailing slash), so match the core tolerantly: optional http(s):// prefix, optional
        # leading dot, optional trailing slash - still anchored at a line boundary so it's not a loose substring.
        core = trail.rstrip("/")
        core_b = core if isinstance(core, bytes) else core.encode("latin-1", "replace")
        needle = re.compile(b"(?m)^(?:https?://)?\\.?" + re.escape(core_b) + b"(?:[/\\s#]|$)")
        deadline = time.time() + _REFERENCE_TIME_BUDGET
        found = False
        static_dir = _static_trails_dir()
        if static_dir is None:
            # No sidecar and no checkout, so there is nothing to cite. Name what restores it rather
            # than returning a blank citation, which reads as "this trail has no source".
            return ("", "(no provenance sidecar yet: the server downloads it unless 'STATIC_TRAILS_PROVENANCE false', or point 'STATIC_TRAILS_DIR' at a trails checkout)")
        for root, _dirs, files in os.walk(static_dir):   # os.walk: py2/py3-safe (glob recursive is py3-only)
            if found or time.time() > deadline:
                break
            for name in files:
                if not (name.endswith(".txt") or name.endswith(".csv")):
                    continue
                try:
                    with open(os.path.join(root, name), "rb") as f:
                        data = f.read()
                except (OSError, IOError):
                    continue
                m = needle.search(data)
                if m:
                    ref = ""
                    rp = data.rfind(b"\n# Reference:", 0, m.start())   # nearest pile header above the match
                    if rp >= 0:
                        end = data.find(b"\n", rp + 1)
                        parts = data[rp + 1:end if end >= 0 else len(data)].split(b":", 1)
                        if len(parts) == 2:
                            ref = parts[1].strip().decode("latin-1", "replace")
                    result = (ref, os.path.relpath(os.path.join(root, name), ROOT_DIR).replace(os.sep, "/"))
                    found = True
                    break
    except Exception:
        if config.SHOW_DEBUG:
            traceback.print_exc()
    if len(_reference_cache) < _REFERENCE_CACHE_MAX:
        _reference_cache[trail] = result
    return result
_statics_cache = None  # NOTE: (5-min-bucket, latest-static-trail-date); avoids re-globbing the static malware dir on every page render
MAX_COUNTRY_IPS = 20000
MAX_POST_SIZE_ANYONE = 64 * 1024     # without a session, or at an address that takes no big ones
MAX_POST_SIZE = 10 * 1024 * 1024  # NOTE: cap request body (real Maltrail POSTs are tiny); rejects absurd Content-Length up-front to bound memory
TLS_HANDSHAKE_TIMEOUT = 10  # NOTE: a client gets this long to complete the TLS handshake, in its own handler thread
REQUEST_TIMEOUT = 60  # NOTE: per-socket-operation timeout; frees worker threads stuck on stalled/slowloris connections (active, progressing clients are unaffected)

SESSIONS_NAME = "sessions.json"      # only between the two halves of a restart in place
_big_body_lock = threading.Lock()     # one at a time: 32 of 10 MB of %41 took 7.4 GB while they were decoded
_sessions_lock = threading.Lock()  # NOTE: SESSIONS is mutated from worker threads (ThreadingMixIn)
_sessions_reaped = [0]             # last-reap timestamp (list holder to avoid a global statement)
SESSION_REAP_PERIOD = 60

def _drop_session(session_id):
    """
    Removes a session and closes the event-log handle it pinned. Returns the dropped session, or None.

    THE ONLY WAY a session should leave SESSIONS. There are three moments it can: the reaper below, an expired
    cookie arriving on a request, and an explicit logout - and until this existed only the reaper closed the
    handle. /events hands a session an open file, or an io.BufferedReader over _ConcatenatedFiles for a multi-day
    range, which is several open files. So every logout leaked one descriptor per day in the range the analyst had
    been paging through, and a long-lived server with analysts logging in and out ran towards "too many open
    files". That exact failure was already fixed once INSIDE /events (a fresh start=0 replacing a held handle);
    this is the other half of it.

    The close happens outside the lock: it is I/O, and nothing else may look up the session once it is popped.
    """

    with _sessions_lock:
        session = SESSIONS.pop(session_id, None)

    if session is not None:
        handle = getattr(session, "range_handle", None)
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass

    return session


def _netfilters(netfilter):
    """What a user may see, from the last field of the USERS entry. None is everything."""

    if netfilter in users.EVERYTHING:
        return None

    addresses = set()
    netmasks = set()

    # A CIDR of /16 or narrower used to be EXPANDED here into every address in it and
    # compiled into one regex of up to 65,536 alternatives, which every scoped read then
    # ran over every line: a /16 analyst's /counts over a month was 7 s of re.search
    # (3M calls) against 0.2 s for an admin. A CIDR is kept as a CIDR - _line_in_scope
    # tests it with one masked integer compare, and _scope_needles can skip the lines
    # that cannot hold it - and a single address as an address. Only a dashed range,
    # which is neither, still goes through the regex.
    for item in set(re.split(r"[;,]", netfilter)):
        item = item.strip()
        if '/' in item:
            # only accept a well-formed IPv4 CIDR (dotted-quad prefix + mask 0..32). Otherwise skip it:
            # a mask > 32 made make_mask() do `1 << (32-bits)` -> ValueError (negative shift), and an
            # IPv6/garbage prefix made addr_to_int() raise -> both crashed the login request uncaught.
            # (Skipping also keeps such junk out of `netmasks`, where _filter_events would re-crash on it.)
            try:
                netmasks.add(str(ipaddress.IPv4Network(item, strict=False)))        # 10.0.0.0/255.0.0.0 is one too
            except ValueError:
                pass
        elif '-' in item:
            # require exactly two IPv4 endpoints + a bounded span (mirrors the /16 cap on the CIDR
            # branch above); a malformed (multi-dash / non-IP) or oversized range is skipped, never
            # crashed on the tuple-unpack nor expanded into a multi-million-address set (OOM/hang)
            _ = [x.strip() for x in item.split('-')]
            if len(_) == 2 and all(re.match(r"\A\d+\.\d+\.\d+\.\d+\Z", x) for x in _):
                lower, upper = addr_to_int(_[0]), addr_to_int(_[1])
                if 0 <= upper - lower <= 65536:
                    # as the CIDRs it is made of: half the time of the regex it used to be
                    netmasks.update(str(net) for net in ipaddress.summarize_address_range(ipaddress.ip_address(int_to_addr(lower)), ipaddress.ip_address(int_to_addr(upper))))
        elif re.match(r"\A\d+\.\d+\.\d+\.\d+\Z", item):
            netmasks.add(item)      # an exact address, as _build_netfilters reads it
        elif re.search(r"\d+\.\d+\.\d+\.\d+", item):
            addresses.add(item)

    netfilters = netmasks
    if addresses:
        netfilters.add(get_regex(addresses))
    return netfilters


def _masks_custom(uid):
    return bool(config.ENABLE_MASK_CUSTOM and uid is not None and uid >= 1000)


def _new_session(user, client_ip, expiration, session_id=None):
    """The only insert into SESSIONS, removals go through _drop_session. Returns the id."""

    session_id = session_id or os.urandom(SESSION_ID_LENGTH).hex()
    session = AttribDict({"username": user.name, "uid": user.uid, "netfilters": _netfilters(user.networks), "mask_custom": _masks_custom(user.uid),
                          "expiration": expiration, "client_ip": client_ip, "started": time.time(), "users": (user,)})
    with _sessions_lock:
        SESSIONS[session_id] = session
    return session_id


def _session_seconds():
    # A home setup reasonably wants a longer session than a SOC console (#106)
    try:
        hours = float(config.SESSION_EXPIRATION_HOURS)
    except (TypeError, ValueError):
        hours = SESSION_EXPIRATION_HOURS
    return 3600 * min(hours if hours > 0 else SESSION_EXPIRATION_HOURS, 24 * 3650)      # a cookie has to have a date


def _still_valid(session):
    """A changed password or role, a removed user, a shorter timeout or 'log out' ends a session at its next request."""

    return session.started + _session_seconds() > time.time() and any(_ in session.users for _ in users.everyone(config.USERS)) and session.started > users.ended(session.username)


def _is_proxy(ip):
    """Is `ip` one of TRUSTED_PROXIES?"""

    try:
        address = ipaddress.ip_address(ip[7:] if ip.lower().startswith("::ffff:") else ip)
        return any(address in ipaddress.ip_network(_, strict=False) for _ in re.split(r"[,;\s]+", ",".join(config.TRUSTED_PROXIES) if isinstance(config.TRUSTED_PROXIES, (list, tuple)) else config.TRUSTED_PROXIES or "") if _)
    except ValueError:
        return False


def open_viewing():
    """Is the dashboard shown without a login? A maltrail.conf without USE_LOGIN means what it always did."""

    return not config.USERS if config.USE_LOGIN is None else not config.USE_LOGIN


def keep_sessions():
    """Called just before the server starts over in place, so that nobody has to log in again."""

    with _sessions_lock:
        kept = [(key, _.users[-1], _.client_ip, _.expiration, _.started) for key, _ in SESSIONS.items()]
    store.write_private(os.path.join(store.state_dir(), SESSIONS_NAME), json.dumps(kept).encode("utf8"))


def take_back_sessions():
    path = os.path.join(store.state_dir(), SESSIONS_NAME)
    try:
        with open(path, "rb") as f:
            kept = json.loads(f.read().decode("utf8"))
        os.unlink(path)
        for key, user, client_ip, expiration, started in kept:
            if expiration > time.time() and time.time() - started >= 0:
                SESSIONS[_new_session(users.User(*user), client_ip, expiration, key)].started = started
    except (IOError, OSError, ValueError, TypeError):
        pass


def _reap_sessions():
    """
    Drops expired sessions (and closes any file handle they pinned). Time-gated so it sweeps at most once a minute
    regardless of request rate. Without this, sessions that are created and never revisited live forever - a slow
    memory leak that also leaks a file descriptor per session that opened an event-log range handle.
    """

    now = time.time()
    if now - _sessions_reaped[0] < SESSION_REAP_PERIOD:
        return
    _sessions_reaped[0] = now

    # Collected under the lock, dropped outside it: _drop_session takes the same lock, and closing a handle is
    # I/O that has no business running with every other request's session lookup blocked behind it.
    with _sessions_lock:
        expired = [_ for _, session in list(SESSIONS.items()) if session is not None and session.expiration <= now]

    for _ in expired:
        _drop_session(_)


class _ConcatenatedFiles(io.RawIOBase):
    """
    Read-only seekable view over the concatenation of several files.

    Used to serve multi-day event logs without loading them (potentially many GBs) into memory at once. A
    file whose last line was cut short gets the newline it lacks, or that line swallows the next day's first.
    Wrap in io.BufferedReader for efficient read()/readline()/iteration.
    """

    def __init__(self, paths):
        io.RawIOBase.__init__(self)
        self._paths = list(paths)
        self._sizes, self._cut = [os.path.getsize(_) for _ in self._paths], set()
        for index, path in enumerate(self._paths[:-1]):
            if self._sizes[index]:
                with open(path, "rb") as f:
                    f.seek(self._sizes[index] - 1)
                    if f.read(1) != b"\n":
                        self._cut.add(index)
                        self._sizes[index] += 1
        self._total = sum(self._sizes)
        self._pos = 0
        self._index = -1
        self._handle = None

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos += offset
        elif whence == io.SEEK_END:
            self._pos = self._total + offset
        return self._pos

    def tell(self):
        return self._pos

    def readinto(self, b):
        if self._pos >= self._total:
            return 0

        pos, index = self._pos, 0
        while index < len(self._sizes) and pos >= self._sizes[index]:
            pos -= self._sizes[index]
            index += 1

        if index >= len(self._paths):
            return 0

        if index != self._index:
            if self._handle is not None:
                self._handle.close()
            self._handle = open(self._paths[index], "rb")
            self._index = index

        self._handle.seek(pos)
        if index in self._cut and pos + len(b) >= self._sizes[index]:
            chunk = self._handle.read(self._sizes[index] - 1 - pos) + b"\n"
        else:
            chunk = self._handle.read(min(len(b), self._sizes[index] - pos))
        b[:len(chunk)] = chunk
        self._pos += len(chunk)
        return len(chunk)

    def close(self):
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        io.RawIOBase.close(self)


COUNTS_PROBE_SIZE = 32 * 1024  # bytes read per sampling point when estimating a large log's event count
COUNTS_PROBES = 8              # number of evenly-spaced sampling points

def estimate_event_count(filepath, size):
    """
    Approximate the number of events (= lines) in a daily log WITHOUT reading it whole - a busy day's log can be
    100s of MB. Small logs are counted exactly. Large logs are sampled at COUNTS_PROBES points spread evenly across
    the file; the file size is divided by the mean line length derived from the samples.

    Event-line length is not uniform (trail/info/reference field widths vary, and the log's composition drifts over
    the day), so the previous head-only sample was biased - and that bias got multiplied by ~(size / sample). Spacing
    the probes evenly by BYTE offset makes sampled_lines/sampled_bytes an unbiased estimator of the whole file's
    lines-per-byte regardless of that drift; more probes just lower the variance. Reads stay O(1) - at most
    COUNTS_PROBES * COUNTS_PROBE_SIZE regardless of file size. Rounded to the nearest 100 so repeated polls of a
    growing current-day log don't jitter.
    """

    if size <= COUNTS_PROBES * COUNTS_PROBE_SIZE:
        with open(filepath, "rb") as f:
            return f.read().count(b'\n')

    sampled_bytes, sampled_lines = 0, 0
    step = (size - COUNTS_PROBE_SIZE) / float(COUNTS_PROBES - 1)  # first probe at 0, last ending at EOF
    with open(filepath, "rb") as f:
        for i in range(COUNTS_PROBES):
            f.seek(int(i * step))
            chunk = f.read(COUNTS_PROBE_SIZE)
            sampled_bytes += len(chunk)
            sampled_lines += chunk.count(b'\n')

    mean_line = 1.0 * sampled_bytes / max(1, sampled_lines)  # max(1,..) guards the degenerate no-newline case
    return int(round(size / mean_line / 100.0) * 100)

# The most days a single request may aggregate. Issue #4 asks for more than one day, not for an
# unbounded sweep: without a cap, `?date=1970-01-01_2038-01-19` is a request to stat 25,000 files
# and the endpoint becomes a cheap way to occupy a worker.
MAX_RANGE_DAYS = 92

ENDPOINTS = ("login", "logout", "whoami", "check_ip", "check", "trails", "ping", "blacklist", "fail2ban", "events", "live", "tail", "counts", "seen", "geo", "hunt", "meta", "contacts", "test", "triage", "reference", "aliases", "names", "false_alarms", "report", "countries", "ripe", "ptr", "sensors", "config")


def _readable(path):
    """Can this day's log be read? One that cannot must cost its own day, not the answer about all of them."""

    if os.path.isfile(path) and os.access(path, os.R_OK):
        return True
    _log.log_error("'%s' cannot be read, its day is missing from the dashboard" % path, single=True)
    return False


_tz_cache = [None, ""]


def _tz_changes(day):
    """'epoch:minutes east of UTC' for the last two years: the offset then, and each change of the clock since."""

    if _tz_cache[0] != day:
        offset = lambda at: (calendar.timegm(time.localtime(at)) - at) // 60
        at, changes = (day - 740) * 86400, []
        while at <= (day + 1) * 86400:
            if not changes or changes[-1][1] != offset(at):
                if changes:
                    at = next(_ for _ in range(at - 86400 + 900, at + 1, 900) if offset(_) == offset(at))
                changes.append((at, offset(at)))
                at -= at % 86400
            at += 86400
        _tz_cache[:] = [day, ",".join("%d:%d" % _ for _ in changes)]
    return _tz_cache[1]


def _selected_days(value):
    """The day(s) a `date` parameter selects: ["YYYY-MM-DD", ...], oldest first.

    Accepts one day or the `START_END` range `/events` has always understood, so every endpoint
    that reads a day's log agrees on what was asked for. An unparseable value selects nothing,
    which renders as an empty day rather than as today's data under yesterday's heading.
    """

    value = (value or "").strip()
    single = re.match(r"^(\d{4}-\d{2}-\d{2})$", value)
    if single:
        try:    # the shape is not the same as a real date: "2026-13-99" matches and is neither
            datetime.datetime.strptime(single.group(1), "%Y-%m-%d")
        except ValueError:
            return []
        return [single.group(1)]

    pair = re.match(r"^(\d{4}-\d{2}-\d{2})_(\d{4}-\d{2}-\d{2})$", value)
    if not pair:
        return []

    try:
        start = datetime.datetime.strptime(pair.group(1), "%Y-%m-%d").date()
        end = datetime.datetime.strptime(pair.group(2), "%Y-%m-%d").date()
    except ValueError:
        return []
    if end < start:
        start, end = end, start
    span = (end - start).days + 1
    if span > MAX_RANGE_DAYS:
        start = end - datetime.timedelta(days=MAX_RANGE_DAYS - 1)   # keep the most recent window
        span = MAX_RANGE_DAYS
    return [(start + datetime.timedelta(days=_)).strftime("%Y-%m-%d") for _ in xrange(span)]

def _geo_home():
    """Optional HOME_LAT/HOME_LON from config as {"lat","lon"} for the attack map's arcs, or None (air-gap can't auto-locate)."""

    try:
        lat, lon = config.get("HOME_LAT"), config.get("HOME_LON")
        if lat not in (None, "") and lon not in (None, ""):
            return {"lat": float(lat), "lon": float(lon)}
    except Exception:
        pass
    return None

_cleared_cache = (None, {})

def _cleared_sources():
    """IPs an operator has marked as remediated, and the moment they were marked.

    `LOG_DIR/cleared.txt`, one entry per line:

        10.13.13.37                       # cleared as of this file's last modification
        10.13.13.99 2026-08-11 09:30:00   # cleared as of an explicit moment

    Both /blacklist and /fail2ban are derived from the CURRENT DAY's events, so a host that was
    flagged once stays on the list until midnight. Until now the only way off it was
    USER_WHITELIST, which is permanent - it also suppresses every FUTURE detection for that host,
    which is the opposite of what someone who has just cleaned a machine wants (issue #19053).

    Clearing is time-bounded instead: events BEFORE the mark are ignored, and any event after it
    puts the host straight back on the list. Remediate, clear, and the host is still watched.

    Cached on the file's (mtime, size), so an edit takes effect on the next request.
    """
    global _cleared_cache

    path = os.path.join(config.LOG_DIR, "cleared.txt")
    try:
        stat = os.stat(path)
        stamp = (stat.st_mtime, stat.st_size)
    except OSError:
        _cleared_cache = (None, {})
        return {}

    if _cleared_cache[0] == stamp:
        return _cleared_cache[1]

    retval = {}
    try:
        with open(path) as f:
            for line in f:
                line = re.sub(r"\s*#.*", "", line).strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                ip = parts[0]
                when = stat.st_mtime
                if len(parts) > 1:
                    try:
                        when = time.mktime(time.strptime(parts[1].strip()[:19], "%Y-%m-%d %H:%M:%S"))
                    except ValueError:
                        pass                 # unparseable stamp -> fall back to the file's mtime
                retval[ip] = when
    except (OSError, IOError):
        return {}

    _cleared_cache = (stamp, retval)
    return retval


_sources_cache = {}
_sources_lock = threading.Lock()


def _event_stamp(fields):
    """An event's local time as 'YYYY-MM-DD HH:MM:SS' - sortable as a string - or None."""

    stamp = ("%s" % fields[0]).strip()
    if re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", stamp):
        return stamp[:19]
    if is_decimal(stamp):   # a JSON line from LOGSTASH_SERVER carries the epoch instead
        try:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(stamp)))
        except (ValueError, OverflowError):
            pass
    return None


def _matching_sources(cache_key, path, match, needles=None):
    """{source IP: time of its latest matching event} for one day's log, reading only new bytes.

    /fail2ban and /blacklist used to rescan the whole of today's log whenever their 8-second cache
    expired: 7.3 s of CPU per 65 MB day, so a puller every ~10 s kept most of a core busy (and took
    the interpreter from everything else in the process). This keeps a byte offset per log, like
    /geo, so a request reads what was appended since the last one. `match(raw)` returns the line's
    fields when it counts and None otherwise (so it can reject a line before paying to parse it),
    and `cache_key` must cover everything it depends on. `needles` (see _scope_needles) are
    strings one of which every matching line must contain; a line holding none is skipped
    without being decoded or parsed.

    Read as bytes and decoded as UTF-8 explicitly: opened in text mode with no encoding, the file
    was decoded with the LOCALE's codec, and under a C/POSIX locale - the usual one for a systemd
    unit or a container without LANG - one non-ASCII byte raised UnicodeDecodeError, and fail2ban
    received nothing to ban, every time.
    """

    with _sources_lock:
        try:
            stat = os.stat(path)
        except OSError:
            return {}
        state = _sources_cache.get(cache_key)
        if not state or state["path"] != path or state["inode"] != stat.st_ino or stat.st_size < state["offset"]:
            state = {"path": path, "inode": stat.st_ino, "offset": 0, "sources": {}}
            # One live entry per key: yesterday's state is useless once the day's log changes.
            _sources_cache[cache_key] = state
        if stat.st_size > state["offset"]:
            sources = state["sources"]
            with open(path, "rb") as f:
                f.seek(state["offset"])
                pending = b""
                while True:
                    buf = f.read(1024 * 1024)
                    if not buf:
                        break
                    pending += buf
                    nl = pending.rfind(b"\n")
                    if nl < 0:
                        continue
                    chunk, pending = pending[:nl + 1], pending[nl + 1:]     # complete lines only
                    state["offset"] += len(chunk)
                    if needles:
                        starts = set()
                        for needle in needles:
                            at = chunk.find(needle)
                            while at >= 0:
                                starts.add(chunk.rfind(b"\n", 0, at) + 1)
                                at = chunk.find(needle, at + 1)
                        lines = [chunk[start:chunk.find(b"\n", start)].decode(UNICODE_ENCODING, "replace") for start in sorted(starts)]
                    else:
                        lines = chunk.decode(UNICODE_ENCODING, "replace").split("\n")
                    for line in lines:
                        if not line:
                            continue
                        fields = match(line)
                        if fields is None:
                            continue
                        stamp = _event_stamp(fields) or ""
                        if stamp >= sources.get(fields[2], ""):
                            sources[fields[2]] = stamp
        return dict(state["sources"])


def _ban_target(src):
    """The address a firewall should block for an event's source field, or None.

    Behind a CDN the TCP peer is the CDN's edge, which every visitor shares: /fail2ban published
    three Cloudflare edges on one live box, and banning one bans the site's own visitors. The
    sensor appends the client a forwarded-for header names ('edge,client'); the header is believed
    only from a CDN edge, because anyone else can write one.
    """

    peer, _, forwarded = src.partition(",")
    target = forwarded.strip() if cdn_ip(peer) else peer
    # an address or nothing: sensors before the IPv6 fix logged a v6 client cut short as "2", and a
    # forged event can say 0.0.0.0/0
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, target)
            return target
        except (socket.error, ValueError):
            pass
    return None


# What an outside party does to us. Anything else FAIL2BAN_REGEX selects is the operator's own rule (an
# infected host of ours to cut off, say) and is published with whatever source it has.
_INBOUND_INFO_REGEX = re.compile(r"known attacker|bad reputation|spammer|mass scanner|potential.*(web scan|directory traversal|injection|remote code)", re.I)


def _is_attacker(fields):
    """Is the event's source the outside party, rather than our own host at the other end?

    A host of ours that answers a listed scanner is the source of an 'IP' event whose trail is the
    destination, and /fail2ban published it: on 26 of 53 days of one home network's logs, with this 2.

    >>> _is_attacker(["t", "box", "192.168.0.240", "13081", "198.51.100.7", "4000", "UDP", "IP", "198.51.100.7", "mass scanner", "x"])
    False
    >>> _is_attacker(["t", "box", "198.51.100.7", "4000", "192.168.0.240", "13081", "UDP", "IP", "198.51.100.7", "mass scanner", "x"])
    True
    >>> _is_attacker(["t", "box", "192.168.0.240", "4000", "198.51.100.7", "80", "TCP", "URL", "a/../b", "potential directory traversal (suspicious)", "x"])
    False
    >>> _is_attacker(["t", "box", "192.168.0.240", "4000", "198.51.100.7", "80", "TCP", "IP", "198.51.100.7", "emotet (malware)", "x"])
    True
    """

    src, dst, kind, trail, info = fields[2].split(','), fields[4], fields[7], fields[8], fields[9]
    if not _INBOUND_INFO_REGEX.search(info):
        return True
    if kind == "IP" and trail not in src:
        return False
    return not is_local(src[0]) or all(is_local(_) for _ in dst.split(','))


def _only_named_so(pattern, fields):
    """Is it only the trail that reads like an attack? The outside party chooses names: a web page that made a
    visitor look up 'potentialinjectionqx.com' had the DNS server's address on /fail2ban.

    >>> regex = re.compile(options.get("FAIL2BAN_REGEX").default, re.I)
    >>> _only_named_so(regex, ["t", "box", "8.8.8.8", "53", "10.0.0.5", "4000", "UDP", "DNS", "potentialinjectionqx.com", "no such domain (suspicious)", "x"])
    True
    >>> _only_named_so(regex, ["t", "box", "203.0.113.5", "53", "10.0.0.5", "80", "TCP", "URL", "a.example/?q=potential injection", "potential sql injection (suspicious)", "x"])
    False
    >>> _only_named_so(re.compile("evil.example"), ["t", "box", "10.0.0.5", "53", "8.8.8.8", "53", "UDP", "DNS", "evil.example", "malware", "x"])
    False
    """

    return _INBOUND_INFO_REGEX.search(fields[8]) is not None and pattern.search('"'.join(fields[:8] + fields[9:])) is None


def _not_cleared(sources, cleared):
    """The sources of `_matching_sources()`, as the addresses to block (`_ban_target`), with a matching
    event no older than their clear mark."""

    targets = {}
    for src, stamp in sources.items():
        ip = _ban_target(src)
        if ip and stamp >= targets.get(ip, ""):
            targets[ip] = stamp
    retval = []
    for ip, stamp in targets.items():
        when = cleared.get(ip)
        if when is not None:
            try:
                if time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S")) <= when:
                    continue
            except ValueError:
                pass
        retval.append(ip)
    return retval


def _event_precedes_clear(line, ip, cleared):
    """Should this event line be ignored because `ip` was cleared after it happened?

    The timestamp is only parsed for an IP that is actually in the cleared map, which is empty on
    virtually every deployment - so this costs nothing on the common path.

    >>> _event_precedes_clear('"2026-08-11 09:00:00.0" s 10.0.0.5 1 2.2.2.2 2 TCP IP x y z', "10.0.0.5", {})
    False
    """

    when = cleared.get(ip)
    if when is None:
        return False

    match = re.match(r'\A"([^"]{19})', line)
    if match:
        stamp = match.group(1)
    else:
        # A JSON line (LOCAL_LOG_FORMAT json) does not open with the quoted timestamp, so the
        # regex above matched nothing and this returned "not cleared" for every event - which
        # made cleared.txt silently do nothing on a JSON log, and left a host the operator had
        # dealt with still being published to /fail2ban and /blacklist.
        fields = logfmt.fields(line)
        if not fields:
            return False
        stamp = ("%s" % fields[0]).strip()

    try:
        return time.mktime(time.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S")) <= when
    except ValueError:
        pass

    # A JSON line written by LOGSTASH_SERVER carries no "time"; logfmt.fields() falls back to the
    # epoch "timestamp" for it, which is not a date string.
    if is_decimal(stamp):
        try:
            return float(stamp) <= when
        except ValueError:
            return False
    return False


def _sanitize_auth_field(value):
    """Make a client-supplied value safe to put in a log line.

    The username on a failed login is whatever the attacker POSTed. Written verbatim into a
    syslog record it is a log-injection vector: an embedded newline lets them append a line of
    their choosing - including a convincing "Accepted password for admin from ..." - to the very
    audit trail meant to catch them. Control characters are replaced rather than dropped so the
    attempt is still visible, and the length is bounded so one request cannot flood the log.

    >>> _sanitize_auth_field("admin" + chr(10) + "Accepted password for root")
    'admin?Accepted password for root'
    >>> _sanitize_auth_field(None)
    '-'
    >>> _sanitize_auth_field("")
    '-'
    >>> len(_sanitize_auth_field("A" * 500))
    64
    """

    if not value:
        return '-'
    value = "".join(c if ' ' <= c < '\x7f' else '?' for c in str(value))
    return value[:64] or '-'


def _endpoint_fields(line):
    """The source and destination tokens of a text event line, in that order - the fast path
    _line_in_scope tries before scanning the whole line. An inbound scan is in an analyst's
    scope by its DESTINATION, which a source-only fast path missed, so every such line (most of
    a busy day) paid for the regex scan. Raw tokens: the caller checks its memo before paying
    to validate one, and a token that is not a plain address (a list, IPv6) is left to the scan.

    >>> _endpoint_fields('"t" box 10.0.0.5 4421 8.8.8.8 53 UDP DNS a "m" (static)')
    ['10.0.0.5', '8.8.8.8']
    >>> _endpoint_fields('{"src_ip": "10.0.0.5"}')
    []

    Nor of a JSON line that has a quote and a space in its trail: whoever sent that request chose what follows.

    >>> _endpoint_fields('{"src_ip": "8.8.8.8", "trail": "x\\\\" a 10.0.0.5 b c"}')
    []
    """

    end = line.find('" ')
    if end < 0 or logfmt.is_json_line(line):
        return []
    parts = line[end + 2:].split(' ', 4)
    return [parts[index] for index in (1, 3) if index < len(parts)]


def _plain_ipv4(candidate):
    """
    >>> _plain_ipv4("10.0.0.5"), _plain_ipv4("203.0.113.9,10.0.0.8"), _plain_ipv4("2001:db8::1"), _plain_ipv4("1.2.3.999")
    (True, False, False, False)
    """

    if candidate.count('.') != 3:
        return False
    for octet in candidate.split('.'):
        if not octet.isdigit() or int(octet) > 255:
            return False
    return True


class _Incoming(socket.SocketIO):
    """A connection's bytes, all of them until `deadline`. A timeout per read started again with every byte."""

    deadline = None

    def readinto(self, target):
        if self.deadline is not None:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("timed out")
            self._sock.settimeout(left)
        return socket.SocketIO.readinto(self, target)


def start_httpd(address=None, port=None, join=False, pem=None):
    """
    Starts HTTP server
    """

    # Thread stacks are RESERVED address space, and glibc's default is 8 MB - so a cap of
    # MAX_REQUEST_THREADS handlers quietly authorises ~800 MB of it. Bounding the thread count
    # without bounding the per-thread reservation leaves the dimension that containers and
    # `ulimit -v` actually enforce unbounded; the suite's own 1.2 GB cap caught this.
    # An HTTP handler here parses a request, reads a file and writes a response - it does not
    # recurse - so 1 MB is ample and brings the same 100 threads under ~100 MB.
    try:
        threading.stack_size(1024 * 1024)
    except (ValueError, RuntimeError):
        pass    # platform refused the size; the default is merely wasteful, not wrong

    class ThreadingServer(_socketserver.ThreadingMixIn, _BaseHTTPServer.HTTPServer):
        daemon_threads = True  # long-lived SSE (/live) streams must not block server shutdown

        # ThreadingMixIn spawns one thread per connection with no ceiling, so concurrency was
        # whatever a client chose to open. A bounded pool turns "the server falls over" into
        # "some requests get 503", which is a service decision rather than an outage. The
        # rejection is written from the ACCEPT thread: refusing a connection must not itself
        # cost the thread the cap exists to protect.
        _active = 0
        _active_lock = threading.Lock()
        _per_ip = {}        # client address -> its share of _active

        # socketserver's default is 5. Chromium opens six connections for one page load and the
        # dashboard fires seven requests, so two analysts refreshing together already overflowed
        # it; the kernel then dropped the SYN and the browser retried after 1 s (then 2 s).
        # Measured: 16 simultaneous requests -> the slowest waited 1.03 s, 32 -> 2.04 s, for
        # ~1 ms of server work each.
        request_queue_size = 128

        def process_request(self, request, client_address):
            # The thread cap alone was a lockout: 150 sockets that connect and send nothing hold
            # 100 handlers for HEADER_TIMEOUT, so every real request got 503 - before any login,
            # and renewable for as long as the sender cares to. One address now gets a bounded
            # share of the handlers, so exhausting them takes many addresses, and an idle
            # connection is dropped after HEADER_TIMEOUT rather than REQUEST_TIMEOUT (see
            # ReqHandler.handle).
            ip = client_address[0] if client_address else ""
            with ThreadingServer._active_lock:
                mine = ThreadingServer._per_ip.get(ip, 0)
                if ThreadingServer._active >= _limit(getattr(config, "MAX_REQUEST_THREADS", None), MAX_REQUEST_THREADS) \
                        or mine >= _limit(getattr(config, "MAX_CONNECTIONS_PER_IP", None), MAX_CONNECTIONS_PER_IP) and not _is_proxy(ip):
                    over = True
                else:
                    ThreadingServer._active += 1
                    ThreadingServer._per_ip[ip] = mine + 1
                    over = False

            if over:
                try:
                    if config.USE_SSL:      # the answer would need a handshake first, on the thread that accepts
                        raise OSError
                    request.settimeout(1)
                    request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                                    b"Retry-After: 1\r\nContent-Length: 0\r\n\r\n")
                except Exception:
                    pass
                self.shutdown_request(request)
                return

            try:
                _socketserver.ThreadingMixIn.process_request(self, request, client_address)
            except Exception:
                # the handler thread never started, so nothing will decrement for us
                ThreadingServer._release(ip)
                raise

        @staticmethod
        def _release(ip):
            with ThreadingServer._active_lock:
                ThreadingServer._active -= 1
                left = ThreadingServer._per_ip.get(ip, 1) - 1
                if left > 0:
                    ThreadingServer._per_ip[ip] = left
                else:
                    ThreadingServer._per_ip.pop(ip, None)

        def process_request_thread(self, request, client_address):
            try:
                _socketserver.ThreadingMixIn.process_request_thread(self, request, client_address)
            finally:
                ThreadingServer._release(client_address[0] if client_address else "")

        def server_bind(self):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # HTTPServer.server_bind() asks DNS for this machine's full name, which nothing here uses. Where DNS
            # does not answer, and on macOS, the server started 20 seconds late.
            _socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

        def finish_request(self, *args, **kwargs):
            try:
                _BaseHTTPServer.HTTPServer.finish_request(self, *args, **kwargs)
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

    class SSLThreadingServer(ThreadingServer):
        def __init__(self, server_address, pem, HandlerClass):
            import ssl

            ThreadingServer.__init__(self, server_address, ReqHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem, pem)
            # do_handshake_on_connect=False: the handshake used to run inside accept(), on the one
            # thread that accepts every connection, with no timeout - so a single client that
            # connected and sent nothing locked every other HTTPS user out, before any login, for
            # as long as it stayed. It runs in the handler's own thread now (finish_request).
            self.socket = ctx.wrap_socket(socket.socket(self.address_family, self.socket_type), server_side=True, do_handshake_on_connect=False)
            self.server_bind()
            self.server_activate()

        def finish_request(self, request, client_address):
            try:
                request.settimeout(TLS_HANDSHAKE_TIMEOUT)
                request.do_handshake()
            except Exception:
                return      # process_request_thread() still shuts the socket and frees the slot
            ThreadingServer.finish_request(self, request, client_address)

    class ReqHandler(_BaseHTTPServer.BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT  # NOTE: StreamRequestHandler applies this as a socket timeout -> stalled connections drop instead of pinning a thread forever

        def setup(self):
            _BaseHTTPServer.BaseHTTPRequestHandler.setup(self)
            self.rfile.close()
            self.incoming = _Incoming(self.connection, "rb")
            self.connection._io_refs += 1       # as socket.makefile() does, its close() takes it back
            self.rfile = io.BufferedReader(self.incoming)

        def handle(self):
            # The request line and headers get HEADER_TIMEOUT in all; the handlers restore REQUEST_TIMEOUT
            # once a request has actually arrived (a POST body or a slow /events download may
            # legitimately take longer). An honest client sends its headers in one packet.
            self.incoming.deadline = time.monotonic() + HEADER_TIMEOUT
            _BaseHTTPServer.BaseHTTPRequestHandler.handle(self)

        def _arrived(self):
            """The request's head is here: who sent it, and time for the rest."""

            self.incoming.deadline = None
            self.connection.settimeout(REQUEST_TIMEOUT)
            self.encrypted = config.USE_SSL
            if _is_proxy(self.client_address[0]):
                self.encrypted = self.encrypted or (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"
                for ip in reversed([_.strip() for _ in ",".join(self.headers.get_all("X-Forwarded-For") or []).split(",")]):
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        break
                    self.client_address = (ip,) + tuple(self.client_address[1:])
                    if not _is_proxy(ip):
                        break

        def do_GET(self):
            self._arrived()
            path, query = self.path.split('?', 1) if '?' in self.path else (self.path, "")
            params = {}
            content = None
            skip = False
            gzip_key = None

            params.update(getattr(self, "form", {}))

            if query:
                params.update(_urllib.parse.parse_qs(query))

            if "x" in params:       # engine.js:quiet
                try:
                    hidden = params["x"][-1]
                    params.update(_urllib.parse.parse_qs(base64.urlsafe_b64decode((hidden + "=" * (-len(hidden) % 4)).encode("ascii")).decode(UNICODE_ENCODING)))
                except ValueError:
                    pass

            for key in params:
                if params[key]:
                    params[key] = params[key][-1]

            if path == '/' and store.is_settings(config.SETTINGS_FILE or "") and not open_viewing() and not webconfig.has_admin():
                # nobody can log in yet. The part after '#' (the one-time code) stays with the browser
                self.send_response(_http_client.FOUND)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.LOCATION, "/settings")
                self.end_headers()
                return

            if path == '/':
                path = "index.html"

            path = path.strip('/')
            extension = os.path.splitext(path)[-1].lower()

            splitpath = path.split('/', 1)
            # dispatch ONLY to the designated URL endpoints. The old `hasattr(self, "_<seg>")` also matched internal /
            # display helpers (_version, _logo, _assetver, _tzoffset, _tzchanges, _statics, _format, _build_netfilters, _filter_events)
            # whose signature is NOT (self, params), so e.g. "GET /version" -> self._version(params) -> uncaught TypeError
            # (request crash) reachable by any client. Endpoints are an explicit allowlist, not "any _-prefixed method".
            if splitpath[0] in ENDPOINTS:
                if len(splitpath) > 1:
                    params["subpath"] = splitpath[1]
                content = getattr(self, "_%s" % splitpath[0])(params)

            else:
                path = path.replace('/', os.path.sep)
                path = os.path.abspath(os.path.join(HTML_DIR, path)).strip()

                if not os.path.isfile(path) and os.path.isfile("%s.html" % path):
                    path, extension = "%s.html" % path, ".html"     # not kept for an hour, an upgrade would show the old page

                if ".." not in os.path.relpath(path, HTML_DIR) and os.path.isfile(path) and (extension not in DISABLED_CONTENT_EXTENSIONS or os.path.split(path)[-1] in CONTENT_EXTENSIONS_EXCLUSIONS):
                    _st = os.stat(path)
                    mtime = time.gmtime(_st.st_mtime)
                    if_modified_since = self.headers.get(HTTP_HEADER.IF_MODIFIED_SINCE)

                    if if_modified_since and extension not in (".htm", ".html"):
                        try:
                            if_modified_since = [_ for _ in if_modified_since.split(';') if _.upper().endswith("GMT")][0]
                            not_modified = time.mktime(mtime) <= time.mktime(time.strptime(if_modified_since, HTTP_TIME_FORMAT))
                        except (IndexError, ValueError, OverflowError):
                            not_modified = False   # malformed/non-standard If-Modified-Since (client-controlled header) -> serve full content instead of crashing the whole request with an uncaught IndexError/ValueError
                        if not_modified:
                            self.send_response(_http_client.NOT_MODIFIED)
                            self.send_header(HTTP_HEADER.CONNECTION, "close")
                            skip = True

                    if not skip:
                        if not content:
                            with open(path, "rb") as f:
                                content = f.read()
                            # Served verbatim, so its compressed form depends on nothing but the
                            # file: cacheable. A substituted page (index.html's tokens) is not.
                            if extension not in (".htm", ".html"):
                                gzip_key = (path, _st.st_mtime_ns, _st.st_size)
                        last_modified = time.strftime(HTTP_TIME_FORMAT, mtime)
                        self.send_response(_http_client.OK)
                        self.send_header(HTTP_HEADER.CONNECTION, "close")
                        self.send_header(HTTP_HEADER.CONTENT_TYPE, mimetypes.guess_type(path)[0] or "application/octet-stream")
                        self.send_header(HTTP_HEADER.LAST_MODIFIED, last_modified)

                        # For CSP policy directives see: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/
                        # script-src is 'self' and must stay that way. It carried
                        # https://stat.ripe.net for as long as the frontend fetched RIPEstat with a
                        # JSONP <script> per IP; that lookup is now proxied through /ripe, so no
                        # third-party origin is allowed to execute code in the page that renders the
                        # operator's alerts. Widening this again to reach some API is the wrong trade
                        # every time - proxy the API instead, like /ripe does.
                        self.send_header(HTTP_HEADER.CONTENT_SECURITY_POLICY, "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src * blob: data:; script-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; block-all-mixed-content;")

                        if os.path.basename(path) == "index.html":
                            # demo.js exists for the public static demo, and main.js turns DEMO on
                            # from its mere presence (`typeof window.getDemoCSV === "function"`).
                            # So if this strip ever misses, a real operator is served FABRICATED
                            # events and nothing says so - the dashboard looks entirely normal.
                            #
                            # The old pattern required the exact shipped spelling: double quotes,
                            # one space, no attributes. `src='js/demo.js'` or a space before the
                            # `>` slipped straight through. Match the tag however it is written,
                            # then CHECK, and drop the whole line if anything survived - failing
                            # closed here costs a static demo page, failing open costs trust in
                            # every number on the screen.
                            content = re.sub(br'\s*<script\b[^>]*\bsrc\s*=\s*["\']?[^"\'>]*\bdemo\.js[^>]*>\s*</script\s*>',
                                             b'', content, flags=re.I)
                            if b"demo.js" in content:
                                content = b"\n".join(_ for _ in content.split(b"\n") if b"demo.js" not in _)

                        if extension not in (".htm", ".html"):
                            self.send_header(HTTP_HEADER.EXPIRES, "Sun, 17-Jan-2038 19:14:07 GMT")        # Reference: http://blog.httpwatch.com/2007/12/10/two-simple-rules-for-http-caching/
                            self.send_header(HTTP_HEADER.CACHE_CONTROL, "max-age=3600, must-revalidate")  # Reference: http://stackoverflow.com/a/5084555
                        else:
                            self.send_header(HTTP_HEADER.CACHE_CONTROL, "no-cache")

                else:
                    self.send_response(_http_client.NOT_FOUND)
                    self.send_header(HTTP_HEADER.CONNECTION, "close")
                    # HTML-escape the reflected request path: unescaped it allowed (a) reflected HTML injection and
                    # (b) a "<!name!>" path to survive into the token-substitution loop below and invoke an internal
                    # self._<name>() handler -> e.g. "/<!login!>" calls _login() with no args -> uncaught TypeError
                    _safe_path = self.path.split('?')[0].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                    content = '<!DOCTYPE html><html lang="en"><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL %s was not found on this server.</p></body></html>' % _safe_path

            if content is not None:
                if isinstance(content, str):
                    content = content.encode(UNICODE_ENCODING)

                for match in re.finditer(b"<\\!(\\w+)\\!>", content) if splitpath[0] not in ENDPOINTS else ():     # an event may hold one
                    name = match.group(1).decode(UNICODE_ENCODING)
                    # only substitute the known no-arg DISPLAY tokens. Without this allowlist the loop would
                    # getattr(self, "_<name>") for ANY token, so a "<!login!>"/"<!events!>"-style token reaching
                    # `content` (a reflected path, an injected IP_ALIASES value, ...) would invoke a request handler
                    # that needs `params` -> uncaught TypeError. Tokens are a fixed template vocabulary, not a method dispatch.
                    if name.lower() not in ("version", "logo", "assetver", "tzoffset", "tzchanges", "statics", "severity"):
                        continue
                    _ = getattr(self, "_%s" % name.lower(), None)
                    if _:
                        content = self._format(content, **{name: _()})

                if "gzip" in self.headers.get(HTTP_HEADER.ACCEPT_ENCODING, ""):
                    self.send_header(HTTP_HEADER.CONTENT_ENCODING, "gzip")
                    # Every static file was compressed at level 9 on every request - 12 ms for
                    # main.js, five assets per page load, for bytes that change once per
                    # release. Compressed once per (path, mtime, size) now. Dynamic responses
                    # are compressed per request at level 6: the same size as 9 at 60% of the
                    # CPU (87 KB either way for main.js, 6.9 ms against 11.7 ms).
                    with _gzip_lock:
                        cached = _gzip_cache.get(gzip_key) if gzip_key else None
                    if cached is None:
                        cached = gzip.compress(content, 9 if gzip_key else 6)
                        if gzip_key:
                            with _gzip_lock:
                                if len(_gzip_cache) >= 64:      # html/ holds a dozen files; this is a leak guard, not a budget
                                    _gzip_cache.clear()
                                _gzip_cache[gzip_key] = cached
                    content = cached

                self.send_header(HTTP_HEADER.CONTENT_LENGTH, str(len(content)))

            self.end_headers()

            try:
                if content and self.command != "HEAD":
                    self.wfile.write(content)

                self.wfile.flush()
            except Exception:
                pass

        def do_HEAD(self):
            """What uptime monitors and load balancers ask. Pages and /ping only, data has no head to look at."""

            if self.path.split("?")[0].strip("/").split("/")[0] in set(ENDPOINTS) - set(("ping",)):
                self.send_response(_http_client.METHOD_NOT_ALLOWED)
                self.send_header("Allow", "GET")
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.end_headers()
                return
            self.do_GET()

        def do_POST(self):
            self._arrived()
            try:
                length = int(self.headers.get(HTTP_HEADER.CONTENT_LENGTH) or 0)
            except (TypeError, ValueError):
                length = 0
            endpoint = self.path.split("?")[0].strip("/").split("/")[0]
            known = endpoint in ("config", "triage", "countries", "meta") and self.get_session() is not None
            if known and endpoint == "config" and not webconfig.is_admin(self.get_session()):
                known = False       # only an admin sends files there
            if length > (MAX_POST_SIZE if known else MAX_POST_SIZE_ANYONE):     # before buffering them
                self.send_response(_http_client.REQUEST_ENTITY_TOO_LARGE)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.end_headers()
                return
            if not known:
                self.incoming.deadline = time.monotonic() + HEADER_TIMEOUT
            data = self.rfile.read(length).decode(UNICODE_ENCODING, "replace") if length > 0 else ""   # tolerate invalid UTF-8 in a (pre-auth, client-controlled) POST body instead of raising an uncaught UnicodeDecodeError out of do_POST; matches the defensive decoding used elsewhere
            self.raw_data = data if endpoint == "config" else ""
            self.form = {}
            if endpoint != "config":      # JSON there, not a form
                with _big_body_lock if length > MAX_POST_SIZE_ANYONE else threading.Lock():
                    form, data = _urllib.parse.unquote_plus(data), None
                    if form.count("&") > 1000:     # 10 MB of 'a=1&' were 300 MB and 1.5 s
                        form = None
                    else:
                        self.form, form = _urllib.parse.parse_qs(form), ""
                if form is None:
                    self.send_error(_http_client.BAD_REQUEST)
                    return
            self.do_GET()

        def get_session(self):
            retval = None
            cookie = self.headers.get(HTTP_HEADER.COOKIE)

            _reap_sessions()

            if cookie:
                match = re.search(r"%s\s*=\s*([^;]+)" % SESSION_COOKIE_NAME, cookie)
                if match:
                    session = match.group(1)
                    _ = SESSIONS.get(session)  # fetch once: a concurrent reap/delete must not turn check-then-fetch into a KeyError
                    if _ is not None:
                        if _.client_ip != self.client_address[0]:
                            pass
                        elif _.expiration > time.time() and _still_valid(_):
                            retval = _
                            retval.mask_custom = _masks_custom(_.uid)       # the setting can change meanwhile
                        else:
                            _drop_session(session)

            if retval is None and open_viewing():
                retval = AttribDict({"username": "?"})

            return retval

        def delete_session(self):
            cookie = self.headers.get(HTTP_HEADER.COOKIE)

            if cookie:
                match = re.search(r"%s\s*=\s*([^;]+)" % SESSION_COOKIE_NAME, cookie)   # stop at ';' like get_session; the old greedy "(.+)" swallowed trailing cookies ("sessid=abc; theme=dark") -> wrong id -> logout never invalidated the server-side session
                if match:
                    session = match.group(1)
                    _drop_session(session)

        def version_string(self):
            return "%s/%s" % (NAME, self._version())

        def end_headers(self):
            if not hasattr(self, "_headers_ended"):
                _BaseHTTPServer.BaseHTTPRequestHandler.end_headers(self)
                self._headers_ended = True

        def log_message(self, format, *args):
            return

        def finish(self):
            try:
                _BaseHTTPServer.BaseHTTPRequestHandler.finish(self)
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

        def _version(self):
            global _version_cache

            if _version_cache is None:
                version = VERSION

                try:
                    with open(os.path.join(os.path.dirname(__file__), "settings.py"), 'r') as f:
                        for line in f:
                            match = re.search(r'VERSION = "([^"]*)', line)
                            if match:
                                version = match.group(1)
                                break
                except Exception:
                    pass

                _version_cache = version

            return _version_cache

        def _statics(self):
            global _statics_cache
            key = int(time.time()) // 300  # NOTE: static trails change ~daily (on update); a 5-min TTL avoids globbing+stat-ing hundreds of files on every page render
            if _statics_cache is not None and _statics_cache[0] == key:
                return _statics_cache[1]

            # The freshness date shown in the UI. It used to be the newest mtime under
            # trails/static/malware/, which after the split is a directory that no longer exists -
            # and `if not files: return ""` would have made the date quietly disappear from every
            # page. The aggregate the deployment actually runs on is the honest source now.
            static_dir = _static_trails_dir()
            stamp = None
            if static_dir is not None:
                files = glob.glob(os.path.join(static_dir, "malware", "*.txt"))
                if files:
                    stamp = os.path.getmtime(max(files, key=os.path.getmtime))
            if stamp is None:
                for candidate in ("%s.static" % config.TRAILS_FILE, config.TRAILS_FILE):
                    try:
                        stamp = os.path.getmtime(candidate)
                        break
                    except OSError:
                        continue
            if stamp is None:
                return ""
            content = "/%s" % datetime.datetime.fromtimestamp(stamp).strftime(DATE_FORMAT)
            _statics_cache = (key, content)
            return content

        def _logo(self):
            # empty by default: main.js boot() injects the glyph + inline wordmark into an empty .brandlogo,
            # so the wordmark's path data lives in one place (and follows the theme via currentColor)
            # never HTML from the setting: a page of the dashboard is not a place for somebody else's tags
            image, name = options.logo(config.HEADER_LOGO)
            return ("<img class=\"own\" src=\"%s\" alt=\"\">" % escape(image) if image else "") + escape(name)

        def _assetver(self):
            # cache-busting token = newest mtime of the cacheable assets, so updated JS/CSS land immediately
            # (index.html is served no-cache, so a changed token forces the browser to refetch the new files)
            try:
                latest = 0
                for rel in ("js/main.js", "js/auth.js", "js/community.js", "js/settings.js", "css/settings.css", "js/engine.js", "js/worker.js", "js/console.js", "css/main.css"):
                    p = os.path.join(HTML_DIR, rel)
                    if os.path.isfile(p):
                        latest = max(latest, int(os.path.getmtime(p)))
                return str(latest or int(time.time()))
            except Exception:
                return self._version()

        def _severity(self):
            """REMOTE_SEVERITY_REGEX, for the dashboard to rank with.

            Severity is a policy, not a fact: it depends on this regex, which an operator tunes.
            Keeping a second copy of that policy in main.js is what let the two drift twice - the
            dashboard called "long domain (suspicious)" LOW while alerting called it MEDIUM. The
            page gets the regex itself, so there is one definition and the dashboard cannot
            disagree with the alert that fired.

            HTML-escaped because it lands in an attribute value. The shipped regex has no quote in
            it, but a tuned one may, and an unescaped quote would end the attribute and mangle the
            page. The frontend translates the Python named-group syntax; see main.js:severityOf.
            """

            value = config.REMOTE_SEVERITY_REGEX or ""
            return (value.replace("&", "&amp;").replace("<", "&lt;")
                         .replace(">", "&gt;").replace('"', "&quot;"))

        def _tzoffset(self):
            # minutes EAST of UTC for the server's local time. Maltrail writes log timestamps in sensor-local time,
            # so the frontend uses this to render correct "x ago" / spans regardless of the viewer's timezone.
            try:
                if time.daylight and time.localtime().tm_isdst > 0:
                    offset_seconds = -time.altzone
                else:
                    offset_seconds = -time.timezone
                return str(offset_seconds // 60)
            except Exception:
                return "0"

        def _tzchanges(self):
            return _tz_changes(int(time.time()) // 86400)

        def _format(self, content, **params):
            if content:
                for key, value in params.items():
                    content = content.replace(b"<!%s!>" % key.encode(UNICODE_ENCODING), value.encode(UNICODE_ENCODING))

            return content

        def _start_session(self, user):
            """Log `user` in: the value for the Set-Cookie header."""

            expiration = time.time() + _session_seconds()
            cookie = "%s=%s; expires=%s; path=/; HttpOnly" % (SESSION_COOKIE_NAME, _new_session(user, self.client_address[0], expiration), time.strftime(HTTP_TIME_FORMAT, time.gmtime(expiration)))
            if self.encrypted:
                cookie += "; Secure"
            if SESSION_COOKIE_FLAG_SAMESITE:
                cookie += "; SameSite=strict"
            return cookie

        def _login(self, params):
            valid = False
            stored_hash = None

            if params.get("subpath") == "params":
                # Step one of a login: the salt and iteration count to derive the proof with (see
                # core/password.py). Asked before the threshold check on purpose - it costs nothing
                # and proves nothing, and a refused IP gets its 401 on the attempt itself.
                username = params.get("username") or ""
                field = None
                for user in users.everyone(config.USERS):
                    if user.name == username:
                        field = user.field
                        break
                self.send_response(_http_client.OK)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
                result = password.parameters(field, username)
                result["nonce"] = _issue_nonce()
                return json.dumps(result)

            # Threshold check BEFORE any credential work: see _login_refused. A hammering IP gets
            # the same 401 it would have got anyway, immediately, and its guess is not evaluated.
            if _login_refused(self.client_address[0]):
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                self.__log_auth(False, params.get("username"))
                return "Login failed"

            if params.get("username") and (params.get("hash") or params.get("proof")) and params.get("nonce"):
                if len(params["nonce"]) <= 64 and len(params["username"]) <= 256:
                    for user in users.everyone(config.USERS):
                        username, stored_hash = user.name, user.field
                        if username == params.get("username"):
                            # The proof, for an entry in either form (an old sha256 one is turned
                            # into the new scheme by password._resolve). This is what the browser sends.
                            if params.get("proof"):
                                if _redeem_nonce(params.get("nonce")) and password.verify(stored_hash, username, params.get("nonce"), params.get("proof")):
                                    valid = True
                                    break
                                continue
                            # The old digest, still accepted from scripts - but only for an entry in
                            # the old form: for a new one it would let the stored value log in, which
                            # is the whole thing the new form exists to stop. The same issued-nonce
                            # rule as the proof: checked before the digest, so a wrong guess spends it.
                            if password.parse(stored_hash) or not params.get("hash") or not _redeem_nonce(params.get("nonce")):
                                continue
                            try:
                                # compare_digest, not ==: Python's string comparison returns on the first
                                # differing byte, so the time it takes leaks how much of the expected
                                # digest a guess got right. Single-use nonces make that hard to exploit
                                # here - each attempt is against a different digest, so an attacker cannot
                                # measure the same secret twice - but that is a property of the protocol
                                # around this line, not of the line, and a refactor could remove it without
                                # anyone noticing. Constant time costs nothing.
                                expected = hashlib.sha256((stored_hash.strip() + params.get("nonce")).encode(UNICODE_ENCODING)).hexdigest()
                                if hmac.compare_digest(str(params.get("hash")), expected):
                                    valid = True
                                    break
                            except Exception:
                                if config.SHOW_DEBUG:
                                    traceback.print_exc()

            if valid and password.is_published(stored_hash) and not _is_loopback(self.client_address[0]):
                # The password maltrail.conf ships with is public. It is still accepted from this
                # machine (first run, an SSH tunnel), but not over the network, where the shipped
                # HTTP_ADDRESS 0.0.0.0 used to make every fresh install open to anyone who had read
                # the README.
                self.send_response(_http_client.FORBIDDEN)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                self.__log_auth(False, params.get("username"))
                return ("The default password is accepted only from the server itself. Set your own with "
                        "'maltrail user password NAME' (or in USERS, when it runs with a maltrail.conf).")

            if valid:
                _login_succeeded(self.client_address[0], user.name)
                self.send_response(_http_client.OK)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.SET_COOKIE, self._start_session(user))
            else:
                _login_failed(self.client_address[0], (params.get("username") or "")[:256])
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")

            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
            content = "Login %s" % ("success" if valid else "failed")

            self.__log_auth(valid, params.get("username"))

            return content

        def __log_auth(self, valid, username):
            """Record a login attempt locally and, if configured, at a remote collector.

            Brute force against the reporting interface is the one attack on Maltrail that
            Maltrail could not see. Locally this was already written in sshd's shape
            ("Accepted/Failed password for <user> from <ip> port <port>"), which journald and
            rsyslog pick up and fail2ban can parse; it is now also forwarded to SYSLOG_SERVER
            and LOGSTASH_SERVER so a SIEM sees it without shell access to the box (issue #19080).

            The local write no longer forks. It used to run `logger` through
            subprocess.check_output on EVERY attempt and wait for it - one process spawn per
            login, on the exact code path an attacker hammers. The stdlib syslog module writes
            to the same auth facility through a socket with no child process at all.
            """
            username = _sanitize_auth_field(username)
            ip, port = self.client_address[0], self.client_address[1]
            outcome = "Accepted" if valid else "Failed"
            message = "%s password for %s from %s port %s" % (outcome, username, ip, port)

            if not IS_WIN:
                try:
                    import syslog
                    syslog.openlog("%s[%d]" % (NAME.lower(), os.getpid()), 0, syslog.LOG_AUTH)
                    syslog.syslog(syslog.LOG_INFO, message)
                except Exception:
                    if config.SHOW_DEBUG:
                        traceback.print_exc()

            try:
                if getattr(config, "SYSLOG_SERVER", None):
                    extension = "src=%s spt=%s duser=%s outcome=%s" % (ip, port, _log._cef_escape(username, True), outcome.lower())
                    payload = CEF_FORMAT.format(
                        syslog_time=time.strftime("%b %d %H:%M:%S", time.localtime()), host=HOSTNAME,
                        device_vendor=NAME, device_product="server", device_version=VERSION,
                        signature_id="auth", name=_log._cef_escape("login %s" % ("success" if valid else "failure")),
                        severity=1 if valid else 2, extension=extension).encode(UNICODE_ENCODING)
                    for endpoint in _log._endpoints(config.SYSLOG_SERVER):
                        _log._send_datagram(endpoint, payload)

                if getattr(config, "LOGSTASH_SERVER", None):
                    payload = json.dumps({"timestamp": int(time.time()), "sensor": HOSTNAME, "type": "auth",
                                          "outcome": "success" if valid else "failure", "username": username,
                                          "src_ip": ip, "src_port": port}).encode(UNICODE_ENCODING)
                    for endpoint in _log._endpoints(config.LOGSTASH_SERVER):
                        _log._send_datagram(endpoint, payload)
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

        def _logout(self, params):
            self.delete_session()
            self.send_response(_http_client.FOUND)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.LOCATION, "/")

        def _foreign(self):
            """Without a login there is no cookie that another web site cannot send. An older browser sends only Origin."""

            site, origin = self.headers.get("Sec-Fetch-Site"), self.headers.get("Origin")
            if site is not None:
                return site not in ("same-origin", "none")
            # With a login the cookie is SameSite=strict. A proxy that does not pass Host on had every mark refused.
            return open_viewing() and origin and origin.split("//")[-1] != self.headers.get("Host")

        def _test(self, params):
            """"Test detection" (core/detection.py): a POST starts one, both answer how it goes."""

            session = self.get_session()
            allowed = session is not None and getattr(session, "netfilters", None) is None and not self._foreign()
            self.send_response(_http_client.UNAUTHORIZED if session is None else _http_client.OK if allowed else _http_client.FORBIDDEN)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            if not allowed:
                return None
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
            if self.command == "POST":
                detection.start()
            return json.dumps(detection.state())

        def _triage(self, params):
            # The account's dashboard state (core/triage.py): POST delta=<json> applies changes,
            # every call answers the merged whole. {"available": false} -> the client keeps it local.
            session = self.get_session()

            if session is None or self._foreign():
                self.send_response(_http_client.UNAUTHORIZED if session is None else _http_client.FORBIDDEN)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            refused = {}
            # without a login everybody shares one state, and an admin who logs in there still sees it
            account = "?" if open_viewing() else session.username or ""
            state = triage.sync(account, triage.parse(params.get("delta")), refused)
            return json.dumps({"available": state is not None, "account": account, "state": state or {}, "refused": refused})

        def _config(self, params):
            """Everything of the Settings page. Who may do what is decided in core/webconfig.py, in one place."""

            session = self.get_session()
            ip = self.client_address[0]
            request = webconfig.Request(
                action=params.get("subpath") or "", method=self.command, session=session if session and session.users else None,
                body=getattr(self, "raw_data", ""), content_type=self.headers.get(HTTP_HEADER.CONTENT_TYPE) or "", site=self.headers.get("Sec-Fetch-Site"),
                ip=ip, refused=lambda: _login_refused(ip), failed=lambda: _login_failed(ip),
                proof=lambda user, nonce, proof: _redeem_nonce(nonce) and password.verify(user.field, user.name, nonce, proof))
            status, answer, login = webconfig.answer(request)
            self.send_response(status)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
            self.send_header(HTTP_HEADER.CACHE_CONTROL, "no-store")
            if login:
                self.send_header(HTTP_HEADER.SET_COOKIE, self._start_session(login))
            return json.dumps(answer).replace("<!", "<\\u0021")     # not a template, see the token loop in do_GET

        def _whoami(self, params):
            session = self.get_session()
            username = "?" if open_viewing() else session.username if session else ""

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

            return username

        def _check_ip(self, params):
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

            try:
                result_worst = worst_asns(params.get("address"))
                if result_worst:
                    result_ipcat = result_worst
                else:
                    _ = (ipcat_lookup(params.get("address")) or "").lower().split(' ')
                    result_ipcat = _[1] if _[0] == 'the' else _[0]
                # Spamhaus DROP is a SECOND, independent opinion, so it is its own field rather
                # than folded into worst_asns: an address can be in a bad ASN, in a DROP netblock,
                # or both, and the dashboard shows a badge per verdict (#19598).
                result_drop = spamhaus_drop(params.get("address"))
                payload = json.dumps({"ipcat": result_ipcat, "worst_asns": str(result_worst is not None).lower(), "drop": str(result_drop).lower(), "country": ip_to_country(params.get("address")) or ""})  # country from the local RIR table (works air-gapped)
                return payload
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

        def _ripe(self, params):
            # RIPEstat enrichment (country flag, ASN tooltip), proxied server-side.
            #
            # The frontend used to do this itself with a <script> per IP against stat.ripe.net,
            # because RIPEstat answers JSONP and `connect-src 'self'` rules out fetch(). The cost
            # was `script-src 'self' https://stat.ripe.net` in the shipped CSP - a third party
            # allowed to execute code in the page that shows the operator's alerts, in exchange for
            # a flag and a tooltip. Proxying here buys `script-src 'self'` back, and one cache for
            # all analysts instead of one per browser profile.
            #
            # The IP is validated here, not in core.common: `ripe_lookup()` interpolates it into a
            # fixed RIPEstat URL, so this method is where an SSRF would be introduced. Only a
            # syntactically valid address is passed on, and only public ones are worth asking about.
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            address = (params.get("address") or "").strip()
            kind = (params.get("kind") or "geo").strip()

            valid = kind in ("geo", "asn") and bool(address) and len(address) <= 45 and (
                re.match(r"\A\d{1,3}(\.\d{1,3}){3}\Z", address) and addr_to_int(address) is not None
                or re.match(r"\A[0-9A-Fa-f:]{2,45}\Z", address) and address.count(':') >= 2
            )

            # is_local()/bogon_ip() only know IPv4, and RIPEstat has nothing to say about an address
            # that is not globally routed anyway: loopback, link-local (fe80::/10), unique-local
            # (fc00::/7) and multicast (ff00::/8).
            if valid and ':' in address and re.match(r"\A(::1?\Z|fe[89ab]|f[cd]|ff)", address, re.I):
                valid = False

            if not valid or is_local(address) or bogon_ip(address):
                self.send_response(_http_client.BAD_REQUEST)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            payload = ripe_lookup(kind, address)

            # 204, not an empty 200: "RIPEstat could not be reached / is disabled" is exactly what
            # the frontend's air-gap circuit breaker needs to see, and it must not be cached as an
            # answer. The server already remembers the failure for RIPE_LOOKUP_MISS_TTL.
            if payload is None:
                self.send_response(_http_client.NO_CONTENT)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
            self.send_header(HTTP_HEADER.CACHE_CONTROL, "private, max-age=86400")

            return json.dumps(payload)

        def _ptr(self, params):
            # Reverse DNS for one address: the right-click dialog (#19613) and the IP tooltip. The
            # PTR record is whatever the address's owner chose to publish, so it is a hint for a
            # human, never something to whitelist on. Goes through the server's own resolver, so a
            # LAN address gets its internal name. Cached (_ptr_names).
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            address = (params.get("address") or "").strip()
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            try:
                socket.inet_pton(family, address)
            except (socket.error, ValueError):
                self.send_response(_http_client.BAD_REQUEST)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            names = _ptr_names(address)

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            return json.dumps({"address": address, "names": names})

        def _meta(self, params):
            # Condensed observable store lookup: "have I ever seen this domain/ip, since when, how often".
            # O(1) PK lookup against meta.sqlite. Returns the aggregate row, or {} if never observed.
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            # Per-user network scope, and the one endpoint where it cannot be applied: the
            # observables table is (observable, flags, first_seen, last_seen, count) with no
            # network dimension at all, so there is nothing to filter on. An answer here is
            # necessarily about the WHOLE estate - "something, somewhere, talked to this, N times
            # since T" - which is exactly what a restricted analyst is not entitled to.
            #
            # Refused rather than answered with {}: an empty body would read as "never observed",
            # which is a different and worse thing to tell an analyst than "not yours to ask".
            # Unrestricted users (and every deployment without USERS) are unaffected.
            if getattr(session, "netfilters", None) is not None:
                self.send_response(_http_client.FORBIDDEN)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            try:
                day = params.get("new")
                if day is not None:
                    # registered domains first seen on this network on that (server-local) day, or range
                    days = _selected_days(day)
                    if not days:
                        return json.dumps({"error": "bad date"})
                    # local midnights: a DST day is 23 or 25 hours, not 86400 s
                    midnight = lambda d, plus=0: int(time.mktime(d.timetuple()[:2] + (d.day + plus, 0, 0, 0, 0, 0, -1)))
                    first, last = [datetime.datetime.strptime(_, "%Y-%m-%d") for _ in (days[0], days[-1])]
                    return json.dumps(dict(meta.new_domains(midnight(first), midnight(last, 1)) or {}, available=meta.available(), date=day))
                batch = params.get("observables")
                if batch is not None:
                    # Many at once (the hunt modal's pasted IOC list), one connection. The client sends
                    # them already reduced to bare hosts, one per line; normalize() runs again here for
                    # any other caller.
                    # Cut before splitting: lookup_many stops at 1000 anyway, and splitting a 10 MB body
                    # first cost ~240 MB a request (6 at once: 1.4 GB). No JSONP here: nothing needs a
                    # thousand answers cross-origin, and with USERS unset any page could read them.
                    values = [_ for _ in re.split(r"[\s,;]+", batch[:256 * 1024]) if _]
                    return json.dumps({"available": meta.available(), "results": meta.lookup_many(values)})
                observable = meta.normalize(params.get("observable") or "")
                row = meta.lookup(observable, params.get("under") == "1") if observable else None
                if row:
                    # local passive DNS: the addresses a name resolved to, the names an address served
                    relations = meta.related(observable, limit=8)
                    if relations:
                        row["resolved" if row.get("kind") == "dns" else "resolved_from"] = relations
                if row and row.get("kind") == "ip":
                    # automatic enrichment: same category/reputation/country the /check_ip tooltip uses (air-gap safe).
                    # wrapped so an enrichment hiccup never breaks the first-seen/count payload.
                    try:
                        worst = worst_asns(observable)
                        if worst:
                            cat = worst
                        else:
                            _ = (ipcat_lookup(observable) or "").lower().split(' ')
                            cat = _[1] if _[0] == 'the' else _[0]
                        row["category"] = cat or ""
                        row["reputation"] = "bad" if worst else ""
                        row["country"] = ip_to_country(observable) or ""
                    except Exception:
                        pass
                payload = json.dumps(row if row else {})
                return payload
            except meta.Busy:
                # Not {} and not all-misses: that would read as "never seen on this network".
                return json.dumps({"error": "network memory is busy (the sensor is writing it) or damaged, try again shortly"})
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

        def _reference(self, params):
            # On-demand source citation for a trail: the '# Reference:' header of the static-trails pile it
            # belongs to (e.g. the abuse.ch/feed URL that flagged it). Scanned from the shipped trail files
            # only when asked, so nothing is stored per-trail and it works whether or not a sensor is co-located.
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            try:
                trail = (params.get("trail") or "").strip()
                if not trail or len(trail) > 256:
                    return json.dumps({})
                ref, src = _lookup_trail_reference(trail)
                # How many independent sources agree on this indicator (trails.confidence sidecar,
                # see /check). None when there is no opinion - the trail predates the sidecar or
                # the sidecar was never built - and the UI then says nothing about it.
                confidence = _confidence_lookup(trail)
                told = community.told({"trail": params.get("raw") or "", "info": params.get("info") or "", "reference": params.get("ref") or "", "type": params.get("type") or "", "src_ip": params.get("src") or "", "dst_ip": params.get("dst") or ""}) if params.get("raw") else None
                payload = json.dumps({"reference": ref, "source": src, "confidence": confidence, "community": community.seen(trail), "confirmed": community.confirmed(trail, params.get("ref") or ""), "told": told})
                return payload
            except Exception:
                if config.SHOW_DEBUG:
                    traceback.print_exc()

        def _aliases(self, params):
            # {info: [other names]} from the trail files' "# Aliases:" lines, so that a search for "hidden
            # cobra" finds "apt lazarus" (#1472). Public knowledge, the same for every account.
            if self.get_session() is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            return json.dumps(getattr(_provenance_open(), "aliases", None) or {})

        def _false_alarms(self, params):
            """{trail: why} of what the Maltrail community found to be a false alarm. Public knowledge too."""

            if self.get_session() is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            return json.dumps(community.false_alarms()).replace("<!", "<\\u0021")

        def _report(self, params):
            """Somebody reports a threat by hand (core/community.py:tip). Without `send` it only answers what would be sent."""

            session = self.get_session()
            status = _http_client.UNAUTHORIZED if session is None else _http_client.METHOD_NOT_ALLOWED if self.command != "POST" else _http_client.FORBIDDEN if self._foreign() or config.ENABLE_REPORTS is False else _http_client.OK
            self.send_response(status)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            if status != _http_client.OK:
                return None
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            def number(name):
                return min(int(params[name]), 10 ** 9) if re.match(r"\d{1,12}\Z", params.get(name) or "", re.A) else 0

            try:
                content = community.tip(params.get("kind"), {"trail": (params.get("raw") or "")[:4096], "info": params.get("info") or "", "reference": params.get("ref") or "", "type": params.get("type") or "",
                                                             "src_ip": params.get("src") or "", "dst_ip": params.get("dst") or ""}, params.get("note") or "", number("events"), number("devices"))
                return json.dumps({"told": community.tell(content)} if params.get("send") else {"content": content})
            except (ValueError, IOError, OSError) as ex:
                return json.dumps({"error": "%s" % ex})

        def _names(self, params):
            """{address: name} of the devices (IP_ALIASES), those in the user's own networks."""

            session = self.get_session()
            scope = self._scope(session)
            if session is None or scope is None:
                self.send_response(_http_client.UNAUTHORIZED if session is None else _http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
            self.send_header(HTTP_HEADER.CACHE_CONTROL, "no-store")

            restricted, addresses, netmasks, regex = scope
            def visible(ip):
                if not restricted or ip in addresses or regex and re.search(regex, ip):
                    return True
                return ":" not in ip and any(addr_to_int(ip) & mask == network for network, mask in netmasks)
            return json.dumps(dict(_ for _ in (options.alias(_) for _ in config.IP_ALIASES or ()) if visible(_[0])))

        def _countries(self, params):
            # {ip: country} for a list of addresses, from the table the world map counts with, so that a
            # "country:de" filter and the map agree (#19577). Nothing leaves the server, unlike /ripe.
            if self.get_session() is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            ips = (params.get("ips") or "").split(',')[:MAX_COUNTRY_IPS]
            return json.dumps(dict((ip, cc) for ip, cc in ((_, ip_to_country(_)) for _ in ips) if cc))

        def _trails(self, params):
            """The whole trail set, as CSV. This is how a sensor pulls from UPDATE_SERVER.

            Custom trails are stripped for anyone who is not entitled to see them. update_trails()
            merges trails/custom into the SAME file as the public sources (core/update.py), so
            serving the file verbatim handed every caller the operator's private indicators -
            internal hostnames, internal addresses, an ongoing investigation's IOCs - while
            /check and /events go to real trouble to mask exactly those. It was the one place the
            masking was simply absent.

            Entitlement is the rule /check already uses, so there is one definition of "may see
            custom trails" rather than two: a session that is not mask_custom. With USERS unset
            get_session() returns the anonymous session, so an unauthenticated deployment - which
            is the usual UPDATE_SERVER setup - still gets the complete set and nothing changes
            for it.

            Conditional: an `If-None-Match` matching the current set gets 304 and no body. The
            set is ~84 MB and a poll almost never finds it changed, so an UPDATE_SERVER
            deployment was re-sending the whole thing to every sensor on every cycle.
            """

            global _trails_gz
            global _trails_custom

            session = self.get_session()
            reveal_custom = session is not None and not getattr(session, "mask_custom", False)

            # NOTE: TRAILS_FILE may not exist yet (fresh server with USE_SERVER_UPDATE_TRAILS off, or a first
            # update that produced no trails). A bare open() would raise -> 500 + traceback, and a sensor pulling
            # from UPDATE_SERVER would fail. Return an empty body instead; the sensor then keeps its current trails.
            # Opening rather than isfile()-then-opening also collapses the race between the two.
            try:
                handle = open(config.TRAILS_FILE, "rb")
            except (IOError, OSError):
                self.send_response(_http_client.OK)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                return b""

            with handle as f:
                try:    # from THIS handle, so the validator and the cache key describe the bytes just read
                    stat = os.fstat(f.fileno())
                    key = (stat.st_mtime, stat.st_size)
                except OSError:
                    stat, key = None, None

                etag = _trails_etag(stat, reveal_custom)

                # An UPDATE_SERVER poll that would re-send an unchanged ~84 MB answers in a few
                # bytes instead. Compared verbatim: this is a strong validator with exactly one
                # producer, so weak comparison and multi-tag lists would buy nothing.
                if etag is not None and self.headers.get(HTTP_HEADER.IF_NONE_MATCH, "").strip() == etag:
                    self.send_response(_http_client.NOT_MODIFIED)
                    self.send_header(HTTP_HEADER.CONNECTION, "close")
                    self.send_header(HTTP_HEADER.ETAG, etag)
                    self.send_header(HTTP_HEADER.VARY, HTTP_HEADER.ACCEPT_ENCODING)
                    return None     # None, not b"": a 304 carries no body and no Content-Length

                # The set was read whole and gzipped at level 9 on EVERY compressed request: 2.1 s
                # of CPU and ~110 MB of transient memory per poll of a 95 MB set, and the first
                # poll of every sensor after a restart pays it. The compressed representation is
                # kept for the validator it was made from, so a hit does not even read the file.
                # The validator already names the entitlement, so a masked caller's copy and an
                # admin's never share an entry.
                # Without a copy the file itself is sent, a piece at a time: 20 slow readers of a
                # 109 MB set, which nobody has to log in for, held 2 GB.
                gz = "gzip" in self.headers.get(HTTP_HEADER.ACCEPT_ENCODING, "")
                with _trails_lock:
                    content = _trails_gz[1] if gz and etag is not None and _trails_gz[0] == etag else None
                    if content is None:
                        masked = False
                        if not reveal_custom:
                            if key is None or _trails_custom[0] != key:
                                _trails_custom = (key, any(_.rstrip(b"\r\n").endswith(CUSTOM_TRAIL_MARKERS) for _ in f))
                                f.seek(0)
                            masked = _trails_custom[1]
                        if masked:
                            content = _public_trails(f.read(), key)
                        if gz:
                            packed = io.BytesIO()
                            with gzip.GzipFile(fileobj=packed, mode="wb", compresslevel=6) as out:
                                shutil.copyfileobj(io.BytesIO(content) if masked else f, out, 1 << 20)
                            content = packed.getvalue()
                            if etag is not None:
                                _trails_gz = (etag, content)

                self.send_response(_http_client.OK)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

                if etag is not None:
                    self.send_header(HTTP_HEADER.ETAG, etag)
                    self.send_header(HTTP_HEADER.LAST_MODIFIED, time.strftime(HTTP_TIME_FORMAT, time.gmtime(stat.st_mtime)))
                    # The tag names one encoding of the set, not the set.
                    self.send_header(HTTP_HEADER.VARY, HTTP_HEADER.ACCEPT_ENCODING)

                if gz:
                    self.send_header(HTTP_HEADER.CONTENT_ENCODING, "gzip")
                self.send_header(HTTP_HEADER.CONTENT_LENGTH, str(os.fstat(f.fileno()).st_size if content is None else len(content)))
                self.end_headers()
                try:
                    shutil.copyfileobj(f if content is None else io.BytesIO(content), self.wfile, 1 << 16)
                except Exception:
                    pass
            return None     # sent here; do_GET's generic path must not compress it again

        def _check(self, params):
            """Is one observable in the trail set? GET /check?q=<domain|ip|url>

            Requested for years (issue #17742) so that other tooling can ask Maltrail about a
            single indicator instead of downloading and grepping the whole set.

            Unauthenticated for the PUBLIC trail set only. /trails already serves that to anyone
            who asks - it is how a sensor pulls from UPDATE_SERVER - so a single-key lookup over
            static and feed trails discloses strictly less than what is already on the same port.
            (Contrast /blacklist, gated because it reads the EVENT LOG and reveals which of your
            own hosts were flagged. Trail data is the input; event data is the finding.)

            CUSTOM trails are the exception and require a session that is allowed to see them.
            They are the operator's own indicators, not public data, and the server already
            treats their names as sensitive: ENABLE_MASK_CUSTOM (default on) redacts them from
            authenticated non-admin users in /events. An unauthenticated endpoint that answered
            "yes, that internal hostname is in your private list" would bypass a control this
            server deliberately applies to logged-in analysts - so it does not answer, and a
            custom-only match is reported exactly as a miss rather than as a masked hit, since
            confirming membership IS the disclosure here.

            """
            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            query = (params.get("q") or params.get("query") or "").strip().lower()
            query = re.sub(r"\Ahxxp", "http", query.replace("[.]", ".").replace("[:]", ":"))     # as a report writes it

            # Bounded, and no wildcard characters: this is an exact-key lookup, not a search.
            if not query or len(query) > 256:
                return json.dumps({"query": query[:256], "found": False, "error": "missing or oversized 'q'"})

            if not os.path.isfile(config.TRAILS_FILE or ""):
                return json.dumps({"query": query, "found": False, "error": "there are no trails yet"})

            # A URL is checked as host/path and then as the bare host, which is how the sensor
            # matches URL trails; a domain additionally matches when any PARENT domain is listed,
            # the same walk _check_domain_member() does, so a subdomain of a listed domain is
            # reported rather than missed.
            candidates = []
            probe = re.sub(r"\A[a-z]{2,10}://", "", query).rstrip('/')
            if probe:
                candidates.append(probe)
            host = probe.split('/')[0]
            if host and host != probe:
                candidates.append(host)
            # the sensor reads the name out of the traffic, where it has no port and no final dot
            bare = re.sub(r"\A([^:]*):\d+\Z", r"\1", host).rstrip('.')
            if bare and bare != host:
                candidates.extend((bare + probe[len(host):], bare) if probe != host else (bare,))
                host = bare
            if host and '.' in host and not re.search(r"\A\d+\.\d+\.\d+\.\d+\Z", host):
                parts = host.split('.')
                for i in xrange(1, len(parts) - 1):
                    candidates.append('.'.join(parts[i:]))

            # Admins and, when no USERS are configured, everyone; the same rule /events applies.
            session = self.get_session()
            reveal_custom = session is not None and not getattr(session, "mask_custom", False)

            seen = set()
            for candidate in candidates + [canonical_ip_trail(_) for _ in candidates]:      # 2a00:a1::5 is listed as the sensor writes it
                if candidate in seen:
                    continue
                seen.add(candidate)
                result = trail_lookup(candidate)
                if result:
                    if "custom)" in (result[1] or "") and not reveal_custom:
                        continue
                    confidence = _confidence_lookup(candidate)  # None = sidecar absent: no opinion
                    return json.dumps({"query": query, "found": True, "trail": candidate,
                                       "info": result[0], "reference": result[1],
                                       "confidence": confidence})

            return json.dumps({"query": query, "found": False})

        def _sensors(self, params):
            """Which sensors are still reporting in, and what they are running (issue #19627).

            The server cannot tell a dead sensor from a quiet one by looking at the event log -
            both produce no events - so this answers from the heartbeats core/log.py collects on
            the LOG_SERVER channel instead.

            `now` is served alongside the timestamps deliberately: "last seen 4 minutes ago" is
            the whole point of the page, and computing it against the BROWSER's clock would
            silently turn a skewed workstation into a fleet-wide outage on screen.
            """

            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            now, sensors = time.time(), []
            for row in _log.sensor_status():
                stale = _log.sensor_stale(row, now)
                sensors.append(dict(row, stale=stale, older=_release.older(row.get("version")), problem="" if stale else (_log.sensor_problem(row) or ("", ""))[1]))
            # Senders whose datagrams were refused (bad secret, clock skew): a sensor in that state
            # sends nothing that gets through, heartbeats included, so it is not in `sensors` at all.
            rejected = _log.rejected_status()

            # A network-restricted analyst is told which sensors are healthy - that is operational
            # and harmless - but not the addresses of collection infrastructure outside their scope.
            if getattr(session, "netfilters", None) is not None:
                sensors = [dict(_, address="") for _ in sensors]
                rejected = []

            # Events the receiver received but could not write: lost, while every sensor looks healthy.
            return json.dumps({"now": int(time.time()), "tz": int(self._tzoffset()), "building": bool(config.TRAILS_FILE and (config.USE_SERVER_UPDATE_TRAILS or sensors) and not os.path.isfile(config.TRAILS_FILE)), "sensors": sensors, "rejected": rejected, "write": _log.write_status(), "stale_after": SENSOR_STALE_AFTER,
                               "skewed": [] if getattr(session, "netfilters", None) is not None else _log.skew_status(), "alert": _alert.delivery_status()})

        def _ping(self, params):
            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

            return PING_RESPONSE

        def __is_allowlisted(self, *options):
            """Is the caller's IP in the first configured allowlist among `options`?

            Deny when none of them is set: these endpoints hand out source IPs from the event log,
            so an unset allowlist has to mean "nobody", not "everybody".
            """
            allowlist = None
            for option in options:
                allowlist = getattr(config, option, None)
                if allowlist:
                    break
            if not allowlist:
                return False  # secure by default

            # allowlist can be multi-line AttribDict list or string
            if isinstance(allowlist, (list, tuple, set)):
                items = []
                for entry in allowlist:
                    items.extend([_.strip() for _ in re.split(r"[,\s;]+", str(entry)) if _.strip()])
            else:
                items = [_.strip() for _ in re.split(r"[,\s;]+", str(allowlist)) if _.strip()]

            if not items:
                return False

            ip = self.client_address[0]
            if ip.lower().startswith("::ffff:"):
                ip = ip[7:]     # an IPv4 caller, as a server listening on '::' sees it

            return any(addr_in(ip, _) for _ in items)

        def _fail2ban(self, params):
            global _fail2ban_cache
            global _fail2ban_key

            if not self.__is_allowlisted("FAIL2BAN_ALLOWLIST"):
                self.send_response(_http_client.NOT_FOUND)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            try:
                re.compile(config.FAIL2BAN_REGEX or "(")    # empty: nobody chose what to block
            except re.error:        # not a 200: a firewall script would take the sentence for the list, and stop blocking
                _log.log_error("/fail2ban does not work, FAIL2BAN_REGEX is empty or not a valid regular expression", single=True)
                self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                return "option FAIL2BAN_REGEX is empty or not a valid regular expression"

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

            content = ""
            # Load the cleared list FIRST: it is part of the cache key, so reading the key before
            # refreshing it would serve the stale answer for up to 8 seconds after an edit - which
            # looks exactly like the feature not working.
            cleared = _cleared_sources()
            key = (int(time.time()) >> 3, _cleared_cache[0], community.false_alarms_tag())

            if key == _fail2ban_key:
                content = _fail2ban_cache
            else:
                # logfmt.fields(), not line.split(): the naive split assumed the quoted
                # timestamp costs exactly two tokens and the sensor name exactly one, so a
                # SENSOR_NAME with a space ("DMZ firewall") shifted every field right and
                # this endpoint published a fragment of the sensor name instead of the
                # attacker's address - to fail2ban, which bans what it is given. It also
                # could not read a JSON line at all.
                pattern = re.compile(config.FAIL2BAN_REGEX, re.I)
                _ = os.path.join(config.LOG_DIR, "%s.log" % datetime.datetime.now().strftime("%Y-%m-%d"))
                def attacker(raw):
                    fields = logfmt.fields(raw) if pattern.search(raw) else None
                    return fields if fields and _is_attacker(fields) and not _only_named_so(pattern, fields) and not community.is_false_event(fields) else None
                sources = _matching_sources(("fail2ban", config.FAIL2BAN_REGEX, community.false_alarms_tag()), _, attacker)
                content = "\n".join(_not_cleared(sources, cleared))

                _fail2ban_cache = content
                _fail2ban_key = key

            return content

        def _blacklist(self, params):
            global _blacklist_cache
            global _blacklist_key

            # Access control. This returns the SOURCE IPs of logged events matching the operator's
            # BLACKLIST rules - the same class of data /fail2ban returns, and that every other
            # log-reading endpoint (/events, /counts, /hunt, /meta, /geo) gates behind a session.
            # It was the one endpoint with neither control, which was an oversight rather than a
            # decision: an unauthenticated caller could learn which internal hosts had been flagged.
            #
            # Gated like /fail2ban rather than by session alone, because nothing in the reporting
            # UI calls this - it exists to be pulled by firewall automation, which has no session
            # to present. An authenticated operator is still allowed through, so a logged-in admin
            # can fetch it from anywhere; with USERS unset, get_session() returns the anonymous
            # session and behaviour is unchanged for deployments that run without authentication.
            #
            # BLACKLIST_ALLOWLIST falls back to FAIL2BAN_ALLOWLIST so that existing installs, whose
            # shipped configuration already allowlists loopback and the RFC1918 ranges, keep working
            # without a configuration change. 404, not 401, to match the sibling endpoint.
            session = self.get_session()

            if session is None and not self.__is_allowlisted("BLACKLIST_ALLOWLIST", "FAIL2BAN_ALLOWLIST"):
                self.send_response(_http_client.NOT_FOUND)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            # Per-user network scope. The rules select events; the response is the SOURCE address
            # of each - so a restricted analyst was handed flagged hosts from networks they cannot
            # see in /events. An allowlisted, unauthenticated puller (firewall automation) has no
            # session and therefore no scope: unchanged, it still gets everything.
            scope = self._scope(session)
            if scope is None:   # malformed netfilters -> fail closed
                self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            restricted, addresses, netmasks, regex = scope

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

            bl_name = ""
            if 'subpath' in params:
                bl_name = "_%s" % params['subpath'].split('/')[0].upper()

            content = ""
            cleared = _cleared_sources()   # before the key: see the note in _fail2ban
            key = (bl_name, int(time.time()) >> 3, _cleared_cache[0], self._scope_key(session))  # NOTE: bl_name MUST be part of the key - the single global cache is shared across every /blacklist/<subpath>, so keying on time alone returns one blacklist's results for another within the TTL. The scope key is here for the same reason: one shared cache, results that differ per user.

            # The rules too: changed on the Settings page they apply to the day so far, not only to what comes next
            rules_key = tuple(config.get("BLACKLIST%s" % bl_name) or ())
            key += (rules_key, community.false_alarms_tag())

            if config.get("BLACKLIST%s" % bl_name):
                try:
                    blacklist = []
                    for bl in config["BLACKLIST%s" % bl_name]:
                        rules = []
                        for e in re.split(r"\s+and\s+", bl):      # as options.check() reads it
                            f, n, p = e.strip().split(None, 2)
                            # Indices into logfmt.FIELDS. This used to index a naive
                            # raw.split(' ', 10), which needed three pad entries because the
                            # QUOTED timestamp splits into two tokens on a space - and which
                            # mangled every field after a quoted one containing a space (an info
                            # like "malware (test)" shifted trail and reference along). Splitting
                            # the way the writer quoted removes both problems, and is what lets a
                            # JSON line be read by the same code.
                            regexp = [
                                [
                                    '',
                                    '',
                                    'src_ip',
                                    'src_port',
                                    'dst_ip',
                                    'dst_port',
                                    'protocol',
                                    'type',
                                    'trail',
                                    'filter'
                                ].index(f),
                                (n[0] == '!'),
                                re.compile(p, re.I)
                            ]
                            rules.append(regexp)
                        blacklist.append(rules)
                except Exception:
                    content = "invalid rule in option BLACKLIST%s" % bl_name
                else:
                    if key == _blacklist_key:
                        content = _blacklist_cache
                    else:
                        def match(raw):
                            line = logfmt.fields(raw)
                            if line is None or community.is_false_event(line) or (restricted and not self._line_in_scope(raw, addresses, netmasks, regex)[0]):
                                return None
                            for bl in blacklist:
                                if all((r.search(line[f]) is not None) ^ n for f, n, r in bl):
                                    return line
                            return None

                        _ = os.path.join(config.LOG_DIR, "%s.log" % datetime.datetime.now().strftime("%Y-%m-%d"))
                        sources = _matching_sources(("blacklist", bl_name, rules_key, self._scope_key(session), community.false_alarms_tag()), _, match,
                                                    needles=self._needles if restricted else None)
                        content = "\n".join(_not_cleared(sources, cleared))

                        _blacklist_cache = content
                        _blacklist_key = key
            else:
                content = "configuration option BLACKLIST%s not set" % bl_name
            return content

        def _build_netfilters(self, session):
            addresses, netmasks, regex = set(), [], ""

            for netfilter in session.netfilters or []:
                if not netfilter:
                    continue
                if '/' in netfilter:
                    try:
                        prefix, width = netfilter.split('/')
                        mask = make_mask(int(width))
                        netmasks.append((addr_to_int(prefix) & mask, mask))
                    except (ValueError, TypeError):
                        print("[!] invalid network filter '%s'" % netfilter)
                        return None
                elif re.search(r"\A[\d.]+\Z", netfilter):
                    addresses.add(netfilter)
                elif "\\." in netfilter:
                    regex = re.compile(r"%s(%s)%s" % (_SCOPE_ADDR_LEFT, netfilter, _SCOPE_ADDR_RIGHT))
                else:
                    print("[!] invalid network filter '%s'" % netfilter)
                    return None

            # What a scoped read may skip, decided here because `addresses` is also _line_in_scope's
            # memo and holds every address it proves from now on. A regex scope has no needles.
            self._needles = None if regex else _scope_needles(addresses, netmasks)
            self._needles_text = [_.decode(UNICODE_ENCODING) for _ in self._needles] if self._needles else None
            self._scope_misses = set()
            return addresses, netmasks, regex

        def _line_in_scope(self, line, addresses, netmasks, regex):
            """(visible, matched_ip) for one raw event line under a session's netfilters: an address in
            scope is somewhere on the line, and it is one of the event's parties. The outside party
            writes the rest - a URL naming 10.7.7.1 showed the event to the 10.7.7.0/24 analyst."""

            display, ip = self._line_names_scope(line, addresses, netmasks, regex)
            if display and ip not in _endpoint_fields(line):
                fields = logfmt.fields(line)
                if fields and len(fields) > 8:
                    parties = [fields[2], fields[4]] + ([fields[8]] if fields[7] in ("IP", "IPORT") else [])
                    needles, self._needles_text = getattr(self, "_needles_text", None), None
                    try:
                        return self._line_names_scope(" ".join(parties), addresses, netmasks, regex)
                    finally:
                        self._needles_text = needles
            return display, ip

        def _line_names_scope(self, line, addresses, netmasks, regex):
            """(visible, matched_ip) for one raw event line under a session's netfilters.

            The single definition of "is this event inside the analyst's networks". It used to
            live inline in _filter_events, which meant /events and /hunt enforced the scope and
            /counts, /geo, /blacklist and /meta - all of which read the same logs - did not. A
            restricted analyst could read the global picture out of the endpoints that had no
            copy of this logic. One definition, called from all of them.

            `addresses` is mutated as a memo, exactly as before: an address proven to be inside a
            netmask is remembered so the next line costs a set lookup instead of the CIDR walk.
            """

            display = False
            ip = None

            if regex:
                match = regex.search(line)
                if match:
                    ip = match.group(1)
                    display = True
            else:
                # The needles are a necessary condition (see _scope_needles): a line holding none of
                # them is outside the scope, decided by a few substring tests rather than a regex
                # scan. This is what makes a narrow scope cheap on the lines that are NOT its own.
                needles = getattr(self, "_needles_text", None)
                if needles and not any(needle in line for needle in needles):
                    return False, None

            # Fast accept on the source address. An event line is a fixed shape -
            # "<quoted time>" sensor src sport dst ... - so the first dotted quad on it is the
            # source, which is also the first thing the scan below tests. One find() and one
            # bounded split() cost a fraction of standing up a regex iterator over the whole line,
            # and on a scoped read that iterator runs once per line of the log.
            #
            # It can only ACCEPT early. Anything it does not resolve falls through to the original
            # scan untouched, so the predicate is unchanged; on a hit it returns the same address
            # the scan would have returned, being the first match in line order.
            if not display and (addresses or netmasks):
                misses = getattr(self, "_scope_misses", None)
                if misses is None:
                    misses = self._scope_misses = set()
                for field in _endpoint_fields(line):
                    if field in addresses:
                        return True, field
                    if field in misses or not _plain_ipv4(field):
                        continue    # a known outsider, or a list / IPv6 / junk the full scan must judge
                    field_int = addr_to_int(field)
                    for network, mask in netmasks:
                        if field_int & mask == network:
                            addresses.add(field)
                            return True, field
                    misses.add(field)   # an address proven outside every network: most of a busy day's sources

            if not display and (addresses or netmasks):
                for match in _SCOPE_LINE_IP_REGEX.finditer(line):
                    if not display:
                        ip = match.group(1)
                    else:
                        break

                    if ip in addresses:
                        display = True
                        break
                    elif netmasks:
                        # NOTE: both sides masked - a non-network-aligned CIDR (10.0.5.0/16, as
                        # operators write them) would otherwise never match its own subnet and
                        # would silently hide events the analyst is entitled to. The network side
                        # is masked once, in _build_netfilters.
                        ip_int = addr_to_int(ip)
                        for network, mask in netmasks:
                            if ip_int & mask == network:
                                addresses.add(ip)
                                display = True
                                break

            return display, ip

        def _scope(self, session):
            """(restricted, addresses, netmasks, regex) for `session`.

            `restricted` is False for a session that may see everything, which is the fast path
            every unrestricted deployment takes. Returns None if the netfilters are malformed -
            callers must FAIL CLOSED on that, never fall through to unfiltered data.
            """

            if session is None or getattr(session, "netfilters", None) is None:
                return False, set(), [], ""

            built = self._build_netfilters(session)
            if built is None:
                return None

            addresses, netmasks, regex = built
            return True, addresses, netmasks, regex

        def _scope_key(self, session):
            """Cache-key component identifying a session's scope.

            Any cache holding scope-filtered results MUST include this. The caches here are
            module-global and shared across users, so keying an unrestricted analyst's result and
            then serving it to a restricted one is the same disclosure by another route - which is
            precisely how the first attempt at this fix would have failed.
            """

            netfilters = getattr(session, "netfilters", None) if session is not None else None
            return None if netfilters is None else frozenset(netfilters)

        def _filter_events(self, handle, session, addresses, netmasks, regex):
            # A scoped read of a day was Python over every line of it: 3.8 s against 0.7 s for
            # the same day unscoped, and the whole day for an analyst entitled to a /24 of it.
            # Lines that cannot be in scope are skipped a megabyte at a time (see _scope_needles).
            if session.netfilters is not None and hasattr(handle, "read") and getattr(self, "_needles", None):
                handle = _candidates(handle, self._needles)

            def own(value, source=False):
                """What of an address list this user may see. A source list is a proxy and its client: a client from outside stays."""
                return ",".join(_ for _ in value.split(",") if self._line_names_scope(" %s " % _, addresses, netmasks, regex)[0] or source and ":" not in _ and not is_local(_))

            for line in handle:
                line = line.decode(UNICODE_ENCODING, "ignore")

                if session.netfilters is None:
                    display, ip = True, None
                else:
                    display, ip = self._line_in_scope(line, addresses, netmasks, regex)

                # A JSON line (LOCAL_LOG_FORMAT json) has to be redacted on the parsed object.
                # Both rewrites below are regexes tuned to the text layout: the custom mask matches
                # inside the JSON string and leaves the line unparseable, and the address-list
                # collapse expects spaces the JSON does not have and silently does nothing.
                if logfmt.is_json_line(line):
                    if display:
                        yield logfmt.redact_json(line, session.mask_custom, ip, own)
                    continue

                # `reference` is the LAST field, so a custom trail is "(custom)" at END of line.
                # The guard used to be `"(custom)" in line` with an unanchored global sub, so an
                # info value that merely CONTAINED the literal - "note about (custom) lists" -
                # had the token before it replaced, corrupting the field for masked users on an
                # event with no custom trail at all. redact_json already keys on the reference
                # field; this makes the text path agree with it.
                if session.mask_custom and line.rstrip("\r\n").endswith(("(custom)", '"(remote custom)"')):
                    # a quoted field doubles its quotes ('"a ""b"" c"'): '"[^"]+"' stopped at the first
                    # pair and left the rest of the name in the line
                    # read backwards: searched for from every character of the line, 40 KB of quotes held the whole server for 22 s
                    at = re.search(r' (?:\(custom\)|"\(remote custom\)")\s*\Z', line)
                    line = re.sub(r'\A(?:"(?:[^"]|"")*"|[^ ]+)', "-", line[:at.start()][::-1])[::-1] + line[at.start():] if at else line

                if display:
                    if ip is not None and (",%s" % ip in line or "%s," % ip in line):
                        # a line can stand for many targets: theirs stay (it was only the first), the others' go
                        fields = re.match(r'("[^"]*" (?:"(?:[^"]|"")*"|[^ ]+) )([^ ]+)( [^ ]+ )([^ ]+)', line)
                        if fields:
                            lead, src, port, dst = fields.groups()
                            src, dst = own(src, True) if ip in src.split(",") else src, own(dst) if ip in dst.split(",") else dst
                            line = lead + src + port + dst + line[fields.end():]
                    yield line

        def _events(self, params):
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            start, end, size, total = None, None, -1, None
            content = None
            log_exists = False
            multi_day = False
            dates = params.get("date", "")

            # Through _selected_days, like every other day-reading endpoint, so a range is capped at
            # MAX_RANGE_DAYS. This parsed the range itself and walked it unbounded:
            # `date=0001-01-01_9999-12-31` was 3.65 million stat() calls for one request.
            days = _selected_days(dates)
            if not days:
                if dates:
                    print("[!] invalid date format in request")
            elif '_' in dates:
                paths = [_ for _ in (os.path.join(config.LOG_DIR, "%s.log" % day) for day in days) if os.path.exists(_) and _readable(_)]
                range_handle = io.BufferedReader(_ConcatenatedFiles(paths))
                multi_day = True
                log_exists = True
            else:
                event_log_path = os.path.join(config.LOG_DIR, "%s.log" % days[0])
                if os.path.isfile(event_log_path):      # a FIFO would hold the thread for good
                    if not _readable(event_log_path):
                        self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                        self.send_header(HTTP_HEADER.CONNECTION, "close")
                        return None
                    range_handle = open(event_log_path, "rb")
                    log_exists = True

            if log_exists:
                try:
                    range_handle.seek(0, 2)
                    total = range_handle.tell()
                    range_handle.seek(0)

                    if self.headers.get(HTTP_HEADER.RANGE):
                        # RFC 7233 byte-range forms. This used to be `bytes=(\d+)-(\d+)` only, so an
                        # END WAS MANDATORY - and the natural way to tail a growing log, `bytes=N-`,
                        # matched nothing, fell through, and got 200 with the WHOLE FILE. A client
                        # polling a 100MB day log every few seconds re-downloaded all of it every
                        # time, and had no way to tell from the status code that its range had been
                        # ignored. html/js/main.js knew and worked around it by sending a huge
                        # explicit end (LIVE_MAX_END); nothing else could be expected to.
                        #
                        #   bytes=N-M   an explicit span, as before
                        #   bytes=N-    N to EOF
                        #   bytes=-S    the last S bytes
                        header = self.headers[HTTP_HEADER.RANGE]
                        match = re.search(r"bytes=(\d*)-(\d*)", header)
                        if match and (match.group(1) or match.group(2)):
                            if not match.group(1):                      # suffix form: last S bytes
                                suffix = int(match.group(2))
                                start = max(0, total - suffix) if suffix else total
                                end = max(0, total - 1)
                            else:
                                start = int(match.group(1))
                                end = int(match.group(2)) if match.group(2) else max(0, total - 1)
                            # A caught-up tail-follower asking `bytes=<total>-` gets 416, which is
                            # what RFC 7233 says for a first-byte-pos at or past the length. Clients
                            # must read that as "nothing new yet", not as an error worth reloading on.
                            if end < start or start > total:  # NOTE: reject inverted/out-of-bounds ranges; otherwise a negative size makes read(-n) return the whole file
                                self.send_response(_http_client.REQUESTED_RANGE_NOT_SATISFIABLE)
                                self.send_header(HTTP_HEADER.CONNECTION, "close")
                                self.send_header(HTTP_HEADER.CONTENT_RANGE, "bytes */%d" % total)
                                return content
                            max_size = end - start + 1
                            end = min(total - 1, end)
                            size = end - start + 1

                            # The handle is this request's own. It used to be parked on the session and
                            # reused by the next Range request, so two concurrent requests of one session
                            # (two tabs) seeked and read the same file object, one could close it under the
                            # other, and a request for one day could be served from another day's handle.
                            if session.netfilters is None and not session.mask_custom:
                                range_handle.seek(start)
                                self.send_response(_http_client.PARTIAL_CONTENT)
                                self.send_header(HTTP_HEADER.CONNECTION, "close")
                                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                                self.send_header(HTTP_HEADER.CONTENT_RANGE, "bytes %d-%d/%d" % (start, end, total))
                                content = range_handle.read(size)
                            else:
                                # not 200: the page took the few new lines for the whole day, and showed an empty table
                                self.send_response(_http_client.PARTIAL_CONTENT)
                                self.send_header(HTTP_HEADER.CONNECTION, "close")
                                self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")

                                _ = self._build_netfilters(session)
                                if _ is None:
                                    return content
                                addresses, netmasks, regex = _

                                # Offsets here count the bytes of the FILTERED stream, so the lines before `start`
                                # are filtered again and skipped; a page ends on a line boundary and
                                # the next page's `start` is the previous `end + 1`.
                                buffer = io.BytesIO()
                                skipped = 0
                                for line in self._filter_events(range_handle, session, addresses, netmasks, regex):
                                    line = line.encode(UNICODE_ENCODING)
                                    if skipped < start:
                                        skipped += len(line)
                                        continue
                                    buffer.write(line)
                                    if buffer.tell() >= max_size:
                                        break

                                content = buffer.getvalue()
                                end = start + len(content) - 1
                                self.send_header(HTTP_HEADER.CONTENT_RANGE, "bytes %d-%d/%d" % (start, end, end + 1 + max_size * (len(content) >= max_size)))

                    if size == -1:
                        # Conditional request. A past day's log can never change, yet stepping to the
                        # previous day and back, or simply refreshing, re-downloaded the entire thing -
                        # the largest fetch the dashboard makes. A validator turns the second visit into
                        # a few bytes.
                        #
                        # Single day and unfiltered only. A netfiltered or masked session is served
                        # DIFFERENT bytes out of the same file, so a tag issued to one must never
                        # validate for the other - the hole _trails_etag documents, arriving by another
                        # door. Multi-day ranges are left alone: their reader spans several files and
                        # one fd's stat does not describe the selection.
                        #
                        # `no-cache` is required, not incidental: today's log is still being appended
                        # to, and without it a heuristically-cached copy could be served as fresh. It
                        # means "store it, but always revalidate", which is exactly the intent.
                        etag = None
                        if not multi_day and session.netfilters is None and not session.mask_custom:
                            try:
                                _st = os.fstat(range_handle.fileno())
                                etag = '"%d-%d"' % (_st.st_mtime_ns, _st.st_size)
                            except Exception:
                                etag = None

                        if etag is not None and self.headers.get(HTTP_HEADER.IF_NONE_MATCH, "").strip() == etag:
                            self.send_response(_http_client.NOT_MODIFIED)
                            self.send_header(HTTP_HEADER.CONNECTION, "close")
                            self.send_header(HTTP_HEADER.ETAG, etag)
                            self.send_header(HTTP_HEADER.CACHE_CONTROL, "private, no-cache")
                            self.send_header(HTTP_HEADER.VARY, HTTP_HEADER.ACCEPT_ENCODING)
                            try:
                                range_handle.close()
                            except Exception:
                                pass
                            return content      # None: a 304 carries no body and no Content-Length

                        self.send_response(_http_client.OK)
                        self.send_header(HTTP_HEADER.CONNECTION, "close")
                        self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/plain")
                        if etag is not None:
                            self.send_header(HTTP_HEADER.ETAG, etag)
                            self.send_header(HTTP_HEADER.CACHE_CONTROL, "private, no-cache")
                            # the tag names one ENCODING of the day, not the day
                            self.send_header(HTTP_HEADER.VARY, HTTP_HEADER.ACCEPT_ENCODING)

                        # A full day is by far the largest thing the dashboard ever fetches, and it went
                        # out uncompressed: this branch streams the file straight to the socket, so it
                        # never reached the gzip step every other response passes through. Event logs are
                        # extremely repetitive - a 24MB day is 6MB at level 1 - and for any analyst who
                        # is not on localhost that transfer IS the dashboard's load time.
                        #
                        # Compressed while streaming rather than buffered: a 100MB day must not have to
                        # fit in memory to be sent. Level 1 deliberately - it gives 4x for ~0.1s of CPU,
                        # where the higher levels cost 3-6x that to save another fifth, on a box whose
                        # day job is capturing packets. Only when the client asked for it, so anything
                        # that does not advertise gzip keeps the exact bytes it got before.
                        gz = "gzip" in self.headers.get(HTTP_HEADER.ACCEPT_ENCODING, "")
                        if gz:
                            self.send_header(HTTP_HEADER.CONTENT_ENCODING, "gzip")
                        self.end_headers()

                        # GzipFile.close() flushes the trailer to fileobj but does NOT close it, which is
                        # what we want: the server still owns the socket.
                        out = gzip.GzipFile(fileobj=self.wfile, mode="wb", compresslevel=1) if gz else self.wfile
                        try:
                            if session.netfilters is None and not session.mask_custom:
                                with range_handle as f:
                                    while True:
                                        data = f.read(io.DEFAULT_BUFFER_SIZE)
                                        if not data:
                                            break
                                        else:
                                            out.write(data)
                            else:
                                # NOTE: per-user netfilter restriction and mask_custom redaction must be enforced here too;
                                # otherwise a restricted user could retrieve the full unfiltered log by omitting (or malforming) the Range header
                                _ = self._build_netfilters(session)
                                with range_handle as f:
                                    if _ is not None:
                                        addresses, netmasks, regex = _
                                        for line in self._filter_events(f, session, addresses, netmasks, regex):
                                            out.write(line.encode(UNICODE_ENCODING))
                        finally:
                            if gz:
                                # A client that hangs up mid-stream makes this trailer write fail too,
                                # and that must not mask whatever actually went wrong first.
                                try:
                                    out.close()
                                except Exception:
                                    pass

                finally:
                    range_handle.close()    # every path, the early returns included (a 416 leaked it)

            else:
                self.send_response(_http_client.OK)  # instead of _http_client.NO_CONTENT (compatibility reasons)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                if self.headers.get(HTTP_HEADER.RANGE):
                    self.send_header(HTTP_HEADER.CONTENT_RANGE, "bytes 0-0/0")

            return content

        def _tail(self, params):
            """The event console: the last `n` lines of one day, oldest first, as JSON.

            `from` is a raw byte offset this endpoint returned earlier: only lines after it are
            read, so following a growing day costs what was appended, not the day. `q` is grep:
            every word must appear, a word starting with "-" must not; case-insensitive, plain
            substrings (no regex, so nothing a client sends can backtrack). The grep runs on the
            line AFTER the session's scope and custom-trail masking, never before: matched against
            the raw line, a masked analyst could probe a custom trail's name one guess at a time
            and learn it from which masked lines came back.
            """

            session = self.get_session()
            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            # a range follows its last day, like /live: only the newest file is still growing
            days = _selected_days(params.get("date", ""))
            if not days:
                self.send_response(_http_client.BAD_REQUEST)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            scope = self._scope(session)
            if scope is None:       # malformed netfilters: fail closed, never fall through to everything
                self.send_response(_http_client.FORBIDDEN)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            restricted, addresses, netmasks, regex = scope

            n = _opt_index(params.get("n"))
            n = TAIL_DEFAULT if n is None else max(1, min(n, TAIL_MAX))
            start = _opt_index(params.get("from")) or 0
            words = (params.get("q") or "")[:TAIL_MAX_QUERY].lower().split()[:TAIL_MAX_WORDS]
            want = [_ for _ in words if not _.startswith("-")]
            skip = [_[1:] for _ in words if _.startswith("-") and len(_) > 1]

            path = os.path.join(config.LOG_DIR, "%s.log" % days[-1])
            lines, matched, reset, end = collections.deque(maxlen=n), 0, False, 0

            if os.path.isfile(path):
                if not _readable(path):
                    self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                    self.send_header(HTTP_HEADER.CONNECTION, "close")
                    return None
                with open(path, "rb") as f:
                    f.seek(0, 2)
                    size = f.tell()
                    if start > size:            # rotated or truncated since: read it again from the top
                        start, reset = 0, True
                    end = start
                    f.seek(start)
                    if start:
                        f.seek(start - 1)
                        if f.read(1) != b"\n":  # not a line boundary (never one we handed out): drop the fragment
                            end += len(f.readline())

                    def complete():
                        # whole lines only: a line still being appended is left for the next call,
                        # and `end` stops before it so that call starts on its first byte
                        nonlocal end
                        for raw in f:
                            if not raw.endswith(b"\n"):
                                break
                            end += len(raw)
                            yield raw

                    if restricted or session.mask_custom:
                        visible = self._filter_events(complete(), session, addresses, netmasks, regex)
                    else:
                        visible = (_.decode(UNICODE_ENCODING, "replace") for _ in complete())

                    for line in visible:
                        if words:
                            low = line.lower()
                            if any(_ not in low for _ in want) or any(_ in low for _ in skip):
                                continue
                        line = line.rstrip("\r\n")
                        if line:
                            matched += 1
                            lines.append(line)

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")
            self.send_header(HTTP_HEADER.CACHE_CONTROL, "no-store")
            return json.dumps({"offset": end, "lines": list(lines), "matched": matched, "reset": reset})

        def _live(self, params):
            # Server-Sent Events: push appended log lines in near real time so the UI updates instantly
            # (no 15s poll). EventSource is same-origin -> allowed by CSP connect-src 'self'. Threaded server
            # (ThreadingMixIn) so a held-open stream doesn't block other requests. Restricted/filtered sessions
            # get 204 and the client falls back to Range polling. Each event carries id=<byte offset> so a
            # reconnect (Last-Event-ID) resumes exactly, with no duplicate or skipped lines.
            session = self.get_session()
            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            if session.netfilters is not None or session.mask_custom:
                self.send_response(_http_client.NO_CONTENT)  # per-user redaction can't be byte-streamed -> client polls
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            # A multi-day selection streams the LAST day in it. Live means "what is arriving now",
            # and only the newest day is still being appended to - the earlier files in a range are
            # closed. Passing the range string here used to raise straight into a 400, so a client
            # that opened /live for a range got no stream and no explanation.
            days = _selected_days(params.get("date", ""))
            if not days:
                self.send_response(_http_client.BAD_REQUEST)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            date = days[-1]
            event_log_path = os.path.join(config.LOG_DIR, "%s.log" % date)

            # Resume position, parsed BEFORE the budget slot is claimed. Anything that raises
            # between _live_slot() and the try/finally below leaks a slot for the lifetime of the
            # process, and there are only MAX_LIVE_STREAMS of them - 30 malformed requests
            # refused /live server-wide until a restart, every dashboard silently dropping back
            # to Range polling.
            pos = _opt_index(self.headers.get("Last-Event-ID"))
            if pos is None:
                pos = _opt_index(params.get("pos"))

            # Budget check before the response line: a refused stream must look exactly like the
            # restricted-session case above, which the client already handles.
            if not _live_slot():
                self.send_response(_http_client.NO_CONTENT)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "text/event-stream")
            self.send_header(HTTP_HEADER.CACHE_CONTROL, "no-cache")
            self.send_header("X-Accel-Buffering", "no")  # disable proxy (nginx) response buffering
            self.end_headers()

            def _w(s):
                self.wfile.write(s.encode(UNICODE_ENCODING) if isinstance(s, str) else s)

            try:
                # NOTE: everything from the _live_slot() claim onwards must stay inside this try,
                # whose finally is the only thing that returns the slot to the budget.
                cur = os.path.getsize(event_log_path) if os.path.exists(event_log_path) else 0
                if pos is None or pos > cur:
                    # default: tail only NEW lines (never replay the whole file); also recover if the file
                    # shrank. The file may end mid-append (a line caught half-written): start from that
                    # line's first byte, or it reaches the dashboard as a fragment once completed
                    pos = _line_start(event_log_path, cur)
                _w(": connected\n\n"); self.wfile.flush()
                idle = 0
                while True:
                    session = self.get_session()
                    if session is None or session.netfilters is not None or session.mask_custom:
                        break               # logged out, removed, or the server asks for a login now
                    size = os.path.getsize(event_log_path) if os.path.exists(event_log_path) else 0
                    if size < pos:        # log rotated / truncated -> resync from start
                        pos = 0
                    if size > pos:
                        with open(event_log_path, "rb") as f:
                            f.seek(pos)
                            data = f.read(size - pos)
                        nl = data.rfind(b"\n")
                        if nl >= 0:
                            off = pos
                            for line in data[:nl + 1].split(b"\n"):
                                off += len(line) + 1
                                if line.strip():
                                    _w("id: %d\ndata: %s\n\n" % (off, line.decode(UNICODE_ENCODING, "replace")))
                            pos += nl + 1   # leave any partial trailing line to be re-read next pass
                            self.wfile.flush()
                            idle = 0
                            continue
                    # Notice a closed tab NOW rather than at the next write. Without this the
                    # handler sits in sleep() until the 15s heartbeat fails, and its stream slot
                    # stays claimed that whole time - with a small MAX_LIVE_STREAMS that is the
                    # difference between a budget and a queue. A closed peer reads as EOF.
                    try:
                        if select.select([self.connection], [], [], 0)[0]:
                            if not self.connection.recv(1, socket.MSG_PEEK):
                                break
                    except Exception:
                        pass    # e.g. an SSL socket that will not peek; the heartbeat still catches it
                    idle += 1
                    if idle >= 25:          # ~ every 25 * 0.6s = 15s: heartbeat keeps the conn alive + surfaces disconnects
                        _w(": ping\n\n"); self.wfile.flush(); idle = 0
                    time.sleep(0.6)
            except Exception:
                pass  # client disconnected (write failed) or transient I/O -> end the stream; EventSource will reconnect
            finally:
                _live_release()
            return None

        def _counts(self, params):
            counts = {}

            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            # Per-user network scope. /events has always honoured it; this endpoint reported the
            # GLOBAL daily totals to every authenticated user, so a analyst restricted to one
            # network could read the size of the whole estate's activity off the chart. Same logs,
            # same session, so the same rule applies here.
            scope = self._scope(session)
            if scope is None:   # malformed netfilters -> fail closed, never fall back to global counts
                self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            restricted, addresses, netmasks, regex = scope
            scope_key = self._scope_key(session)

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            # The shape is not the date: r"\d+-\d+-\d+" matches "2026-13-45", which strptime then
            # refuses. Both calls were unguarded and the OK status line has already been written
            # above, so the ValueError left the client with no response at all rather than a
            # bounded range. Every other strptime in this file is guarded; these two were not.
            def _bound(name, default):
                match = re.search(r"\d+\-\d+\-\d+", params.get(name, ""))
                if not match:
                    return default
                try:
                    return datetime.datetime.strptime(match.group(0), DATE_FORMAT)
                except ValueError:
                    return default      # unparseable -> the open end, as if it were absent

            min_ = _bound("from", datetime.datetime.fromtimestamp(0))
            max_ = _bound("to", datetime.datetime.now())
            needles = self._needles if restricted else None

            min_ = min_.replace(hour=0, minute=0, second=0, microsecond=0)
            max_ = max_.replace(hour=23, minute=59, second=59, microsecond=999999)

            for filepath in sorted(glob.glob(os.path.join(config.LOG_DIR, "*.log"))):
                filename = os.path.basename(filepath)
                if not re.search(r"\A\d{4}-\d{2}-\d{2}\.log\Z", filename) or not _readable(filepath):
                    continue
                try:
                    current = datetime.datetime.strptime(os.path.splitext(filename)[0], DATE_FORMAT)
                except Exception:
                    if config.SHOW_DEBUG:
                        traceback.print_exc()
                else:
                    if min_ <= current <= max_:
                        daystr = os.path.splitext(filename)[0]  # key by the log's date ("YYYY-MM-DD"); the client maps it directly, no timezone/DST math
                        size = os.path.getsize(filepath)
                        mtime = os.path.getmtime(filepath)
                        # NOTE: scope_key is part of the cache key. This cache is a module global
                        # shared by every request, so keying it on the filepath alone would let an
                        # unrestricted user's total be served to a restricted one (and vice versa)
                        # - reintroducing the very disclosure through the cache.
                        cache_key = (filepath, scope_key)
                        cached = _counts_cache.get(cache_key)
                        if cached and cached[0] == mtime and cached[1] == size:  # immutable (past-day) log -> reuse, skip the open+read
                            counts[daystr] = cached[2]
                        else:
                            if restricted:
                                # No estimating here: the estimate extrapolates from a sample of
                                # the file, and a scoped count has to be of the lines the analyst
                                # may actually see. Exact, and cached like the rest.
                                count = 0
                                try:
                                    with open(filepath, "rb") as f_log:
                                        for raw in (_candidates(f_log, needles) if needles else f_log):
                                            if self._line_in_scope(raw.decode(UNICODE_ENCODING, "ignore"), addresses, netmasks, regex)[0]:
                                                count += logfmt.events_in(raw)
                                except (OSError, IOError):
                                    count = 0
                            else:
                                # Exact, and cheap: counting newlines a megabyte at a time is
                                # ~60 ms per 65 MB, cached per (mtime, size) like the rest.
                                count = 0
                                try:
                                    # events, not lines: a condensed line stands for several (logfmt.events_in)
                                    with open(filepath, "rb") as f_log:
                                        count = logfmt.count_events(f_log)
                                except (OSError, IOError):
                                    count = estimate_event_count(filepath, size)
                            counts[daystr] = count
                            _counts_cache[cache_key] = (mtime, size, count)

            return json.dumps(counts)

        def _seen(self, params):
            # The dashboard's "novel" toggle: every seen_key() logged on the _SEEN_LOOKBACK_DAYS
            # days before `date`. Scoped and cached exactly like _counts - a restricted analyst must
            # not learn what the rest of the estate saw.
            session = self.get_session()
            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            scope = self._scope(session)
            if scope is None:
                self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            restricted, addresses, netmasks, regex = scope
            scope_key = self._scope_key(session)
            mask = bool(getattr(session, "mask_custom", False))   # /events shows such a user '-' for a custom trail's name; so must this

            match = re.search(r"\d+-\d+-\d+", params.get("date", ""))
            try:
                until = datetime.datetime.strptime(match.group(0), DATE_FORMAT) if match else datetime.datetime.now()
            except ValueError:
                until = datetime.datetime.now()

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            within = (lambda raw: self._line_in_scope(raw.decode(UNICODE_ENCODING, "ignore"), addresses, netmasks, regex)[0]) if restricted else None
            return _seen_answer(until, scope_key, mask, within)[1]

        def _geo(self, params):
            # Per-country event density for one day's log, for the world map. Which IP to place depends on the trail
            # type (IP vs domain-URL vs inbound-scan heuristic vs DNS), so the per-event decision lives in
            # core.geo.event_country() - it places the external malicious endpoint and honestly leaves DNS /
            # internal-only events unmapped. Result is cached per immutable past-day log, like _counts.
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            # Per-user network scope, as in /events and /counts. Without it the map showed a
            # restricted analyst every country the WHOLE estate talked to - a coarse picture, but
            # still the global one, and derived from log lines they may not read.
            scope = self._scope(session)
            if scope is None:   # malformed netfilters -> fail closed
                self.send_response(_http_client.INTERNAL_SERVER_ERROR)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None
            restricted, addresses, netmasks, regex = scope
            scope_key = self._scope_key(session)

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            result = {"counts": {}, "mapped": 0, "unmapped": 0}
            needles = self._needles if restricted else None
            # A selected RANGE has to aggregate every day in it. This used to take the FIRST
            # date it could find in the parameter, so a range would have mapped day one while the
            # table beside it showed all seven - a quietly wrong picture rather than an error.
            days = _selected_days(params.get("date", ""))
            for day in days:
                filepath = os.path.join(config.LOG_DIR, "%s.log" % day)
                if os.path.exists(filepath) and _readable(filepath):
                    with _geo_lock:
                        size = os.path.getsize(filepath)
                        mtime = os.path.getmtime(filepath)
                        inode = os.stat(filepath).st_ino
                        cache_key = (filepath, scope_key)   # NOTE: shared global cache - see the note in _counts
                        c = _geo_cache.get(cache_key)
                        if c and c["inode"] != inode:      # another file took its place
                            c = None
                        if c and c["size"] == size and c["mtime"] == mtime:
                            counts, mapped, unmapped = c["counts"], c["mapped"], c["unmapped"]  # unchanged -> reuse
                        else:
                            if c and size > c["size"]:                                          # grew (append) -> scan only new bytes
                                counts, mapped, unmapped, start = dict(c["counts"]), c["mapped"], c["unmapped"], c["offset"]
                            else:                                                               # new / rotated / shrank -> full scan
                                counts, mapped, unmapped, start = {}, 0, 0, 0
                            offset = start
                            try:
                                with open(filepath, "rb") as f:
                                    f.seek(start)
                                    pending = b""
                                    while True:
                                        buf = f.read(1024 * 1024)   # 1 MB chunks -> bounded memory even on a huge full scan
                                        if not buf:
                                            break
                                        pending += buf
                                        nl = pending.rfind(b"\n")
                                        if nl < 0:
                                            continue
                                        chunk, pending = pending[:nl + 1], pending[nl + 1:]     # only COMPLETE lines; keep a partial tail for next time
                                        offset += len(chunk)
                                        for line in chunk.split(b"\n"):
                                            if not line:
                                                continue
                                            if needles and not any(needle in line for needle in needles):
                                                continue    # cannot be in scope: not worth parsing
                                            # Fast path: a text line whose sensor name is a single
                                            # unquoted token, which is every ordinary line. The byte
                                            # split is what keeps a full-day scan cheap.
                                            fields = None
                                            cut = line.find(b'" ')  # end of the quoted leading timestamp
                                            parts = line[cut + 2:].split(b' ', 8) if cut >= 0 and line[cut + 2:cut + 3] != b'"' else ()  # sensor,src,sport,dst,dport,proto,type,TRAIL,...
                                            # a quoted trail ('"1.2.3.4:443 (c2.example)"') has spaces of its own
                                            if len(parts) > 7 and not parts[7].startswith(b'"'):
                                                trail_type = parts[6].decode("latin-1")
                                                src_ip = parts[1].decode("latin-1")
                                                dst_ip = parts[3].decode("latin-1")
                                                trail = parts[7].decode("latin-1")
                                            else:
                                                # A JSON line has no '" ' at all, so it used to be
                                                # skipped and a LOCAL_LOG_FORMAT json LOG_DIR drew an
                                                # EMPTY map. A quoted SENSOR_NAME ("DMZ firewall")
                                                # shifted every field the split indexes - src became
                                                # `firewall"`, dst became the source port - so the
                                                # event was placed by garbage. Parse it properly.
                                                fields = logfmt.fields(line.decode(UNICODE_ENCODING, "ignore"))
                                                if fields is None:
                                                    continue
                                                trail_type = fields[7]
                                                src_ip = fields[2]
                                                dst_ip = fields[4]
                                                trail = fields[8]
                                            if restricted and not self._line_in_scope(line.decode(UNICODE_ENCODING, "ignore"), addresses, netmasks, regex)[0]:
                                                continue
                                            # place the external malicious endpoint per trail type (see core.geo.event_country)
                                            cc = event_country(trail_type, src_ip, dst_ip, trail)
                                            events = logfmt.events_in(line)     # not lines: a brute force of 138,392 was an "8"
                                            if cc:
                                                counts[cc] = counts.get(cc, 0) + events
                                                mapped += events
                                            else:
                                                unmapped += events
                            except Exception:
                                if config.SHOW_DEBUG:
                                    traceback.print_exc()
                            _geo_cache[cache_key] = {"inode": inode, "mtime": mtime, "size": size, "offset": offset, "counts": counts, "mapped": mapped, "unmapped": unmapped}
                        # merge this day into the running total
                        for _cc, _n in counts.items():
                            result["counts"][_cc] = result["counts"].get(_cc, 0) + _n
                        result["mapped"] += mapped
                        result["unmapped"] += unmapped

            out = dict(result)
            out["home"] = _geo_home()  # config, not part of the per-day cache: cheap and may change on reload
            return json.dumps(out)

        def _contacts(self, params):
            """Which devices had to do with a name or an address, each with the first and the last time.

            From the event logs, and from network memory, which also has the time before it was listed. A user
            who sees only a part of the network gets the logs of that part, as the memory cannot be divided."""

            session = self.get_session()
            built = self._build_netfilters(session) if session is not None else None

            if session is None or built is None:
                self.send_response(_http_client.UNAUTHORIZED if session is None else _http_client.FORBIDDEN)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            observable = meta.normalize(params.get("observable") or "")
            if not observable:
                return json.dumps({"error": "not a domain or an address"})

            return json.dumps(devices(observable, lambda lines: self._filter_events(lines, session, *built), getattr(session, "netfilters", None) is None))

        def _hunt(self, params):
            # Retro-hunt: sweep historical daily logs for an IOC and return per-day hit counts + capped sample lines.
            # HARD-bounded so a broad query can't self-DoS: newest-first, streamed, and it stops at whichever of
            # {HUNT_MAX_DAYS, HUNT_TIME_BUDGET, HUNT_MAX_SAMPLES} trips first (reporting truncated=true). Scope is
            # enforced per session by reusing _filter_events, identical to /events (a restricted analyst only ever
            # hunts within their own netmasks). Matching is IOC-shaped only (IP/CIDR or literal substring) - no
            # user-supplied regex, so there's no ReDoS surface.
            session = self.get_session()

            if session is None:
                self.send_response(_http_client.UNAUTHORIZED)
                self.send_header(HTTP_HEADER.CONNECTION, "close")
                return None

            self.send_response(_http_client.OK)
            self.send_header(HTTP_HEADER.CONNECTION, "close")
            self.send_header(HTTP_HEADER.CONTENT_TYPE, "application/json")

            query = (params.get("q") or "").replace('"', "").strip()       # the log doubles a quote, and nobody types it so
            if len(query) < HUNT_MIN_QUERY:
                return json.dumps({"error": "query too short (min %d chars)" % HUNT_MIN_QUERY, "counts": {}, "samples": [], "truncated": False, "scanned": 0})

            if re.match(r"\A[0-9a-fA-F]*:[0-9a-fA-F:.]*/\d{1,3}\Z", query):     # "No hits" would be a lie
                return json.dumps({"error": "Only an IPv4 network can be searched. Search for the address, or for its beginning", "counts": {}, "samples": [], "truncated": False, "scanned": 0})

            q_v6 = meta.normalize(query) if ":" in query and "/" not in query else None
            q_v6 = canonical_ip_trail(q_v6) if q_v6 and ":" in q_v6 else None       # as the log spells it
            q_exact = re.compile(r"(?<![\w:.])%s(?![\w:])" % re.escape(q_v6)) if q_v6 else None     # 2001:db8::1 is not in 2001:db8::1f
            q_lower = q_v6 or query.lower()
            q_plain = _unbracket(q_lower)
            q_prefix, q_mask, q_needle = _hunt_ip_query(query)   # None,None,None for a non-IP query

            def _bound(name):
                mm = re.search(r"\d{4}-\d{2}-\d{2}", params.get(name, ""))
                return mm.group(0) if mm else None
            lo, hi = _bound("from"), _bound("to")

            files = []
            for filepath in glob.glob(os.path.join(config.LOG_DIR, "*.log")):
                base = os.path.basename(filepath)
                if not re.search(r"\A\d{4}-\d{2}-\d{2}\.log\Z", base):
                    continue
                daystr = base[:-4]
                if (lo and daystr < lo) or (hi and daystr > hi):
                    continue
                files.append((daystr, filepath))
            files.sort(reverse=True)          # newest-first: most relevant, and the cap keeps recent history
            files = files[:HUNT_MAX_DAYS]

            # Fail closed, like every other consumer of _scope/_build_netfilters. A restricted
            # session whose netfilters do not parse must not hunt with an empty scope - an empty
            # scope here is not "no results", it is "sweep every log line".
            built = self._build_netfilters(session)
            if built is None:
                return json.dumps({"error": "invalid network filter", "counts": {}, "samples": [], "truncated": False, "scanned": 0})
            addresses, netmasks, regex = built

            counts, samples, truncated = {}, [], False
            # Config may raise or lower the budget: the default suits local SSD, and a deployment
            # whose event logs live on network storage reasonably wants longer before a hunt
            # starts returning partial answers.
            try:
                budget = float(config.HUNT_TIME_BUDGET)
            except (TypeError, ValueError):
                budget = HUNT_TIME_BUDGET
            budget = budget if budget > 0 else HUNT_TIME_BUDGET
            # A caller may ask for less than that, never more: the drawer's 30-day strip is asked for on
            # every threat opened, and wants the counts only.
            if re.match(r"\A\d{1,3}\Z", params.get("budget") or ""):
                budget = min(budget, int(params["budget"]))
            max_samples = 0 if params.get("samples") == "0" else HUNT_MAX_SAMPLES
            deadline = time.time() + budget

            scanned = 0        # days scanned TO COMPLETION, which is what a per-day count can be trusted for
            partial = None     # the one day the budget cut short, if any
            for daystr, filepath in files:
                if time.time() > deadline:
                    truncated = True
                    break
                if not _readable(filepath):     # not counted in `scanned`: it said "no hits" for a day never read
                    continue
                hits, seen, cut_short = 0, 0, False

                # Only lines that can contain the query reach the parser (see _hunt_candidates);
                # for a CIDR query, the prefix that any match must contain. Wide masks have no
                # fixed text and are read in full.
                needle = _hunt_needle(q_lower) if q_prefix is None else q_needle

                try:
                    if needle:
                        with open(filepath, "rb") as f:
                            for line in self._filter_events(_hunt_candidates(f, needle), session, addresses, netmasks, regex):
                                seen += 1
                                if (seen & 0xFF) == 0 and time.time() > deadline:
                                    truncated = True
                                    cut_short = True
                                    break
                                hit = (_hunt_line_has_ip(line, q_prefix, q_mask, q_needle) if q_prefix is not None else q_exact.search(line) is not None if q_exact else q_plain in _unbracket(line.lower()).replace('"', ""))
                                if hit:
                                    hits += 1
                                    if len(samples) < max_samples:
                                        samples.append({"date": daystr, "line": _hunt_sample(line)})
                    else:
                        with open(filepath, "rb") as f:
                            for line in self._filter_events(f, session, addresses, netmasks, regex):  # scope-enforced, same as /events
                                seen += 1
                                if (seen & 0x3FFF) == 0 and time.time() > deadline:   # periodic budget check inside a huge day
                                    truncated = True
                                    cut_short = True
                                    break
                                hit = False
                                if q_prefix is not None:
                                    hit = _hunt_line_has_ip(line, q_prefix, q_mask, q_needle)
                                elif q_plain in _unbracket(line.lower()).replace('"', ""):
                                    hit = True
                                if hit:
                                    hits += 1
                                    if len(samples) < max_samples:
                                        samples.append({"date": daystr, "line": _hunt_sample(line)})
                except Exception:
                    if config.SHOW_DEBUG:
                        traceback.print_exc()
                # A day the budget cut short has a count that is NOT the day's total, and nothing
                # in the response used to say so: `counts` reported it exactly like a finished
                # day. Measured on three 40k-line days with a small budget, the middle day came
                # back as 16383 hits against a true 40000 - a 59% undercount an analyst would
                # read straight off the chart as that day's answer. `truncated` was set, but it
                # said only "something was cut", not which day was short.
                #
                # Undercounting a retro-hunt is the wrong direction to be wrong in, so the
                # partial day is reported separately instead of being passed off as complete.
                if cut_short:
                    partial = {"date": daystr, "hits": hits, "note": "budget expired mid-file; not a complete count"}
                elif hits:
                    counts[daystr] = hits
                    scanned += 1
                else:
                    scanned += 1
                if truncated:
                    break

            # `scanned` used to be len(files) - the number of logs SELECTED, not the number read.
            # On the run above it said 3 when one day was never opened at all.
            return json.dumps({"counts": counts, "samples": samples, "truncated": truncated,
                               "scanned": scanned, "selected": len(files), "partial": partial,
                               "capped_samples": len(samples) >= HUNT_MAX_SAMPLES})

    # IPv6 support
    if ':' in (address or ""):
        address = address.strip("[]")

        _BaseHTTPServer.HTTPServer.address_family = socket.AF_INET6
        _address = resolve_address(address, port)
    else:
        _address = (address or '', int(port) if str(port or "").isdigit() else 0)

    try:
        if pem:
            server = SSLThreadingServer(_address, pem, ReqHandler)
        else:
            server = ThreadingServer(_address, ReqHandler)
    except Exception as ex:
        if "Address already in use" in str(ex):
            holder = port_holder(_address[1])
            sys.exit("[!] port %d is already in use%s" % (_address[1], " by %s" % holder if holder else " (is Maltrail running already?)"))
        elif "Name or service not known" in str(ex):
            sys.exit("[!] 'HTTP_ADDRESS' ('%s') is not an address" % config.HTTP_ADDRESS)
        elif "Cannot assign requested address" in str(ex):
            sys.exit("[!] this machine does not have the address '%s' ('HTTP_ADDRESS')" % config.HTTP_ADDRESS)
        else:
            raise

    # an address to click on: 0.0.0.0 is none
    print("[i] dashboard: %s/" % users.dashboard({"DASHBOARD_URL": config.get("DASHBOARD_URL"), "HTTP_ADDRESS": server.server_address[0],
                                                  "HTTP_PORT": server.server_address[1], "USE_SSL": bool(pem)}))

    print("[^] running...")

    if join:
        server.serve_forever()
    else:
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
