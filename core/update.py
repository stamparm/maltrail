#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import atexit
import codecs
import contextlib
from array import array
import csv
import glob
import heapq
import io
import gzip
import hashlib
import inspect
import json
import os
import re
import socket
import sqlite3
import sys
import time

sys.dont_write_bytecode = True
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))  # to enable calling from current directory too

from core.addr import addr_to_int
from core.addr import canonical_ip_trail
from core.addr import int_to_addr
from core.addr import leading_ipv4
from core.addr import make_mask
from core import assemble
from core import custom_trails
from core import common
from core import listing
from core.common import bogon_ip
from core.common import cdn_ip
from core.common import check_whitelisted
from core.common import retrieve_content
from core.common import retrieve_to_file
from core.compat import xrange
from core.enums import HTTP_HEADER
from core.geo import GEO_DELTA_MAGIC
from core.settings import config
from core.settings import USER_AGENT
from core.settings import read_config
from core.settings import read_drop
from core.settings import read_whitelist
from core.settings import BAD_TRAIL_PREFIXES
from core.settings import DROP6_URL
from core.settings import DROP_FILE
from core.settings import DROP_URL
from core.settings import FRESH_DROP_DELTA_DAYS
from core.settings import FRESH_IPCAT_DELTA_DAYS
from core.settings import FRESH_GEO_DELTA_DAYS
from core.settings import GEO_IP2CC_FILE
from core.settings import GEO_IP2CC6_FILE
from core.settings import RIR_DELEGATED_URLS
from core.settings import LOW_PRIORITY_INFO_KEYWORDS
from core.settings import HIGH_PRIORITY_INFO_KEYWORDS
from core.settings import HIGH_PRIORITY_REFERENCES
from core.settings import IPCAT_CSV_FILE
from core.settings import IPCAT_SQLITE_FILE
from core.settings import IPCAT_URL
from core.settings import IS_WIN
from core.settings import LOCAL_STATIC_TRAIL_FILES
from core.settings import MIN_TRAILS
from core.settings import ROOT_DIR
from core.settings import UNICODE_ENCODING
from core.settings import USERS_DIR
from core.trailsdict import TrailsDict
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
import urllib as _urllib

# NOTE: post-processing walks every trail (millions), so these per-key regexes are precompiled once instead of
# being recompiled/cache-looked-up via re.search(<string>, ...) on each iteration
_ALPHA_ONLY_REGEX = re.compile(r"(?i)\A\.?[a-z]+\Z")
_IPV4_REGEX = re.compile(r"\A\d+\.\d+\.\d+\.\d+\Z")

_CUSTOM_STATIC_REGEX = re.compile(r"\b(custom|static)\b")

# str.isascii() is 3.7+, and this ONE call was the whole reason the project claimed a 3.7 floor -
# which wrote off RHEL 8, CentOS 7, openSUSE Leap 15 / SLE 15 and Amazon Linux 2, whose default
# `python3` is 3.6. It did not degrade gracefully either: the updater died with "'str' object has
# no attribute 'isascii'", so the trail set stayed empty and the sensor detected nothing (#19596's
# neighbour, and the reason sensor/src/trailupdate.rs went looking for a versioned interpreter).
#
# 3.7+ keeps the C method; 3.6 gets a precompiled regex. Both answer identically, including for the
# empty string (True) and for lone surrogates (False).
_NON_ASCII_REGEX = re.compile(r"[^\x00-\x7f]")

# seconds to wait before each attempt at a feed that came back empty or raised
FEED_RETRY_DELAYS = (0, 10, 30)
# after so many dead feeds in a row it is the network, not a blip: behind a firewall that lets only GitHub
# through, the first start waited 17 minutes for retries before it detected anything
DEAD_FEEDS_IN_A_ROW = 3
_dead_feeds = 0


def _fetch_feed(function, filename):
    """
    A feed's results, or None if every attempt raised.

    Retried in place, not at the end of the run: the merge rule depends on order, so a late retry
    would build a different set than a clean run. The first live run lost sslbl (cert + JA3) and
    Tor exits for a whole day to one network blip - all three fetched fine moments later.
    """

    global _dead_feeds
    results = None
    for delay in FEED_RETRY_DELAYS[:1] if _dead_feeds >= DEAD_FEEDS_IN_A_ROW else FEED_RETRY_DELAYS:
        if delay:
            time.sleep(delay)
        common.last_retrieve_error = None
        try:
            results = function()
        except Exception as ex:
            print("[x] something went wrong during processing of feed file '%s' ('%s')" % (filename, ex))
            continue
        # half a minute per address is spent by then, and a feed can have a dozen
        if results or "timed out" in (common.last_retrieve_error or ""):
            break
    _dead_feeds = 0 if results or not common.last_retrieve_error else _dead_feeds + 1
    return results

LAST_GOOD_PERIOD = 7 * 86400

def _age(path):
    """Seconds since `path` was written, infinite when it is missing or dated in the future: a file
    written while the clock was wrong counted as fresh until the clock got there."""

    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return float("inf")
    return age if age >= 0 else float("inf")

def until_next_update():
    """Seconds until TRAILS_FILE is UPDATE_PERIOD old, the rule of sensor/src/trailupdate.rs. Counted
    from the start of the server, a file already 23 hours old was not due and got 47 hours old."""

    age = _age(config.TRAILS_FILE)
    return config.UPDATE_PERIOD - age + 1 if age < config.UPDATE_PERIOD else config.UPDATE_PERIOD

UPDATE_LOCK_WAIT = 1800
UPDATE_RETRY = 3600

def _due_soon(path):
    """Without the static trails almost nothing is detected: `path` is due again in an hour, not in UPDATE_PERIOD."""

    if config.UPDATE_PERIOD > UPDATE_RETRY:
        due = time.time() - config.UPDATE_PERIOD + UPDATE_RETRY
        os.utime(path, (due, due))

@contextlib.contextmanager
def _one_update_at_a_time():
    """The sensor, the server and 'Update now' can all update the same TRAILS_FILE. Two at once wrote
    into one temporary file, and trails.csv was a mix of both or half of one."""

    try:
        import fcntl
        handle = os.open("%s.lock" % config.TRAILS_FILE, os.O_RDONLY | os.O_CREAT, 0o644)
    except (ImportError, OSError):      # Windows. Or an unwritable directory, which the update itself reports
        yield True
        return

    try:
        deadline = time.monotonic() + UPDATE_LOCK_WAIT
        waiting = locked = False
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError:
                if not waiting:
                    waiting = True
                    print("[i] waiting for another trail update to finish...")
                if time.monotonic() < deadline:
                    time.sleep(0.5)
                    continue
            except OSError:             # a file system without locks
                locked = True
            break
        yield locked
    finally:
        os.close(handle)

def _reload_min_ratio():
    """TRAIL_RELOAD_MIN_RATIO: under this share of its old size a set is a broken one, not a change."""

    try:
        ratio = float(config.get("TRAIL_RELOAD_MIN_RATIO"))
        return ratio if 0 <= ratio <= 1 else 0.5
    except (TypeError, ValueError):
        return 0.5

def _last_good(name):
    """(what the feed held at its last good fetch, how many seconds ago)"""

    path = os.path.join("%s.feeds" % config.TRAILS_FILE, "%s.json.gz" % name)
    try:
        with gzip.open(path, "rb") as f:
            return dict((key, tuple(value)) for key, value in json.loads(f.read().decode(UNICODE_ENCODING)).items()), _age(path)
    except Exception:       # none yet, or damaged
        return {}, 0

def _or_last_good(name, results):
    """`results`, or what the feed held at its last good fetch when it is now empty, unreachable or lost
    most of its indicators - for LAST_GOOD_PERIOD, after which the new state is taken as the truth.

    One bad hour of a provider used to cost a day of its trails, and nothing said so: a list that comes
    back at a third of its size is not an error to anybody."""

    from core.log import log_error
    path = os.path.join("%s.feeds" % config.TRAILS_FILE, "%s.json.gz" % name)
    last, age = _last_good(name)

    if last and age < LAST_GOOD_PERIOD and len(results or ()) < max(1, len(last) * _reload_min_ratio()):
        message = "feed '%s' returned %d indicators; using the %d it had %.1f day(s) ago" % (name, len(results or ()), len(last), age / 86400.0)
        print("[!] %s" % message)
        log_error(message)
        return last

    if results:
        try:
            if not os.path.isdir(os.path.dirname(path)):
                os.makedirs(os.path.dirname(path), 0o755)
                _chown(os.path.dirname(path))
            with gzip.open(path + ".new", "wb") as f:
                f.write(json.dumps(results).encode(UNICODE_ENCODING))
            _atomic_replace(path + ".new", path)
        except Exception as ex:
            print("[!] unable to keep a copy of feed '%s' ('%s')" % (name, ex))
    return results

if hasattr(str, "isascii"):
    def _is_ascii(value):
        return value.isascii()
else:
    def _is_ascii(value):                       # the 3.6 path; equivalence is asserted in tests/test_update.py
        return _NON_ASCII_REGEX.search(value) is None

def _chown(filepath):
    if not IS_WIN and os.path.exists(filepath):
        try:
            os.chown(filepath, int(os.environ.get("SUDO_UID", -1)), int(os.environ.get("SUDO_GID", -1)))
        except Exception as ex:
            print("[!] chown problem with '%s' ('%s')" % (filepath, ex))

def _fopen(filepath, mode="rb", opener=open):
    retval = opener(filepath, mode)
    if 'w' in mode:
        _chown(filepath)
    return retval

NOT_MODIFIED = 304   # the only status this module reasons about beyond "did the body arrive"

def _stored_etag(path):
    """The validator for the trail set we are holding, or None.

    Deliberately conditional on the trail set still being there and non-empty: an `If-None-Match`
    we cannot back with content would earn a 304 and leave the deployment with no trails at all.
    A validator without its bytes is worse than no validator.
    """

    try:
        if not os.path.isfile(config.TRAILS_FILE) or os.path.getsize(config.TRAILS_FILE) == 0:
            return None
        with open(path, "r") as f:
            return f.read().strip() or None
    except (IOError, OSError):
        return None

def _store_etag(path, etag):
    """Record `etag` for the set just written, or clear a stale one when the server sent none.

    Leaving the previous file in place when the server stops sending validators would offer a tag
    describing a trail set we no longer hold.
    """

    try:
        if etag:
            with open(path, "w") as f:
                f.write(etag.strip())
            _chown(path)
        elif os.path.exists(path):
            os.remove(path)
    except (IOError, OSError):
        pass

def _atomic_replace(src, dst):
    # NOTE: rename within the same directory is atomic on POSIX, so concurrent readers (sensor worker reloads,
    # the httpd '/trails' endpoint, downstream UPDATE_SERVER sensors) always see either the old or the new
    # complete file - never a half-written truncation.
    os.replace(src, dst)  # atomic, and overwrites an existing destination on both POSIX and Windows

def confidence_score(reference, agreeing_sources):
    """
    0-100 confidence for one trail, from how many distinct feeds listed it.

    `duplicates` in update_trails() collects the references of every feed that re-listed an
    already-known trail, so its length is the agreement count (0 = single source). One feed
    saying "malware" is exactly how a park page or a vendored blocklist mistake gets into
    trails.csv; four feeds independently agreeing is not. The floor of 40 keeps every published
    trail actionable - this is a prioritization signal, not a second verdict - and the operator's
    own custom/static entries score full marks by definition.
    """

    if any(_ in (reference or "") for _ in ("custom", "static")):
        return 100
    return min(100, 40 + 15 * max(0, min(agreeing_sources, 4)))

def write_confidence_file(trails, duplicates):
    """
    Write the sorted trail<TAB>confidence sidecar next to TRAILS_FILE.

    Deliberately NOT a column in trails.csv: that file's format is a cross-version contract with
    deployed sensors, downstream UPDATE_SERVER consumers and third-party tooling, and a missing
    sidecar must degrade to "no opinion" rather than break a trail load.
    """

    items = trails.sorted_items() if hasattr(trails, "sorted_items") else ((_, trails[_]) for _ in sorted(trails.keys()))
    return _write_scores((key, confidence_score(value[1], len(duplicates.get(key, ())))) for key, value in items)


def _write_scores(scores):
    """Write (trail, confidence) pairs, already sorted by trail, as the confidence sidecar."""

    path = "%s.confidence" % config.TRAILS_FILE
    tmp_file = "%s.new" % path
    try:
        with _fopen(tmp_file, "w", codecs.open) as f:     # "w", not "w+": a read/write text file resets its encoder on every write
            for key, score in scores:
                f.write("%s\t%s\n" % (key, score))
        _atomic_replace(tmp_file, path)
        return True
    except Exception as ex:
        print("[x] something went wrong during confidence file write '%s' ('%s')" % (path, ex))
        try:
            if os.path.exists(tmp_file):
                os.remove(tmp_file)
        except Exception:
            pass
        return False

def _lines(path):
    try:
        with open(path, "rb") as f:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 20), b""))
    except (OSError, IOError):
        return 0

def _rejected(path, current):
    # Why a downloaded trail set must not replace `current`, or None. A captive portal or a WAF answers 200
    # with an HTML page, which has the commas _usable() asks for: sample the first rows and
    # require the trail CSV the loader reads (csv dialect, three fields, '#' header lines).
    rows = 0
    try:
        with io.open(path, "r", encoding=UNICODE_ENCODING, errors="replace", newline="") as f:
            for row in csv.reader(f):
                if not row or row[0].startswith('#'):
                    continue
                if len(row) != 3 or row[0].lstrip().startswith('<'):
                    return "it is not a trail list (%r...)" % ",".join(row)[:40]
                rows += 1
                if rows >= 100:
                    break
    except csv.Error as ex:     # one endless line
        return "it is not a trail list (%s)" % ex
    if not rows:
        return "it holds no trails"
    # The sensor's floor for a reload (TRAIL_RELOAD_MIN_RATIO, default 0.5, 0 disables) applied
    # here too: a set that lost most of its rows is a truncated or wrong file, not a change.
    ratio = _reload_min_ratio()
    old, new = _lines(current), _lines(path)
    if ratio and old and new < old * ratio:
        return "it has %d lines against %d of the present one (under TRAIL_RELOAD_MIN_RATIO %s)" % (new, old, ratio)
    return None

def _sha256(path):
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha.update(chunk)
    except (OSError, IOError):
        return None
    return sha.hexdigest()

def fetch_static_trails(offline=False):
    """The static trail aggregate: fetched from STATIC_TRAILS_URL, cached next to TRAILS_FILE.

    Static content lives in its own repository now, so the engine pulls one assembled file instead
    of carrying 1.6M indicators in its own git history. The cache is what makes an air-gapped or
    offline run work, and what stops a failed download from quietly producing a sensor that detects
    nothing.

    Two things keep this from being 78 MB per update per install. The payload is GZIPPED - GitHub
    serves release assets as application/octet-stream with no Content-Encoding, so nothing
    compresses it for us and 81 MB goes on the wire as 81 MB. And the published sha256 (65 bytes)
    is checked FIRST: a deployment that updates more often than the content changes transfers those
    65 bytes and stops. The hash is over the UNCOMPRESSED csv deliberately, so it identifies the
    trail set rather than one particular compression of it.
    """

    cache = "%s.static" % config.TRAILS_FILE
    stamp = "%s.sha256" % cache

    if not config.STATIC_TRAILS_URL and not os.path.isfile(cache):
        # Matching known-bad infrastructure IS Maltrail. Without a static trail source it keeps the
        # heuristics and whatever the feeds return - a fraction of the indicators - and every
        # symptom of that looks like a quiet network. An upgrade from before the trails split is
        # the way to arrive here: the option simply is not in an older maltrail.conf.
        print("")
        print("!" * 79)
        print("!!  MOST TRAILS ARE MISSING - MALTRAIL WILL DETECT ALMOST NOTHING")
        print("!!")
        print("!!  'STATIC_TRAILS_URL' is empty, so Maltrail's own list of trails is not downloaded.")
        print("!!  This brings it back:")
        print("!!")
        print("!!      sudo maltrail reset STATIC_TRAILS_URL")
        print("!" * 79)
        print("")

    def _cached_sha():
        try:
            with open(stamp, "r") as f:
                return f.read().split(" ")[0].strip()       # install.sh wrote "<digest>  <name>"
        except (OSError, IOError):
            return None

    def _usable(path):
        # what `content.count(',') > 1` asked of the whole payload, without holding it
        try:
            with open(path, "rb") as f:
                commas = 0
                for chunk in iter(lambda: f.read(1 << 16), b""):
                    commas += chunk.count(b',')
                    if commas > 1:
                        return True
        except (OSError, IOError):
            pass
        return False

    usable = False
    refreshed = False

    if not offline and config.STATIC_TRAILS_URL:
        url = config.STATIC_TRAILS_URL
        # The digest is published for the trail SET, so it is named after the uncompressed file:
        # trails.csv.gz -> trails.csv.sha256. Appending .sha256 to the url as given asks for
        # trails.csv.gz.sha256, which 404s - and a missing digest silently costs the skip, so the
        # 11 MB gets pulled on every update even when nothing changed.
        sha_url = "%s.sha256" % (url[:-len(".gz")] if url.endswith(".gz") else url)
        published_text = (retrieve_content(sha_url) or "").strip()
        published = published_text.split(' ')[0].strip()
        # Empty is "no digest published". Anything else that is not a digest (an HTML page served
        # with 200) is a broken source, not permission to skip the check.
        bogus_digest = bool(published) and not re.match(r"\A[0-9a-f]{64}\Z", published)
        published = None if bogus_digest else (published or None)

        if published and published == _cached_sha() and published == _sha256(cache):      # the file too: a damaged one stayed until the next publication
            print(" [o] '%s' (unchanged, %s)" % (url, published[:12]))
            usable = refreshed = _usable(cache)
            # The cache's mtime is when the static set was last confirmed current - the trail age
            # every health check reports - so a confirmation counts as a refresh.
            try:
                os.utime(cache, None)
            except (OSError, IOError):
                pass
        else:
            print(" [o] '%s'" % url)
            raw = retrieve_content(url, binary=True)
            failure = common.last_retrieve_error

            # Decompressed straight to disk and hashed on the way. The payload is ~87 MB unpacked,
            # and holding it (plus a decoded copy, plus the dict built from it) is what used to put
            # a trail update past the memory of a small box.
            tmp = "%s.new" % cache
            sha = hashlib.sha256()
            size = 0
            try:
                with open(tmp, "wb") as f:
                    source = gzip.GzipFile("", "rb", 9, io.BytesIO(raw)) if raw[:2] == b"\x1f\x8b" else io.BytesIO(raw)  # gzip magic; a plain .csv URL still works
                    raw = None
                    try:
                        for chunk in iter(lambda: source.read(1 << 20), b""):
                            sha.update(chunk)
                            f.write(chunk)
                            size += len(chunk)
                            if size > common.MAX_DOWNLOAD:
                                raise IOError("over %d bytes" % common.MAX_DOWNLOAD)
                    except Exception as ex:
                        print("[x] the static trails could not be decompressed ('%s')" % ex)
                        size = 0
            except (OSError, IOError) as ex:
                print("[x] unable to cache the static trails ('%s')" % ex)
                size = 0

            digest = sha.hexdigest() if size else None
            rejected = _rejected(tmp, cache) if size else None

            if bogus_digest:
                print("[x] '%s' is not a sha256 digest (%r...) - keeping the cache" % (sha_url, published_text[:40]))
            elif published and digest and digest != published:
                # Refuse a payload that is not the one that was published. A truncated download is
                # the dangerous case: it parses fine and is simply missing indicators.
                print("[x] the static trails do not match their published sha256 (%s != %s) - keeping the cache" % (digest[:12], published[:12]))
            elif rejected:
                print("[x] the static trails from '%s' were rejected: %s - keeping the cache" % (url, rejected))
            elif size and _usable(tmp):
                try:
                    _atomic_replace(tmp, cache)
                    usable = refreshed = True
                    if digest:
                        with open("%s.new" % stamp, "w") as f:
                            f.write(digest)
                        _atomic_replace("%s.new" % stamp, stamp)
                except (OSError, IOError) as ex:
                    print("[x] unable to cache the static trails ('%s')" % ex)
            else:
                print("[x] unable to retrieve the static trails from '%s'%s" % (url, " (%s)" % failure if failure else ""))

            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except (OSError, IOError):
                pass

    if not usable and os.path.isfile(cache):
        usable = _usable(cache)
        if usable:
            print("[i] using the cached static trails ('%s')" % cache)

    global last_refusal

    if usable and not refreshed and config.STATIC_TRAILS_URL and not config.offline:
        # The build still goes ahead - the feeds in it are fresh - but it is not a successful
        # update: the static set is as old as the cache, and the updater exits non-zero so the
        # sensor says so. An offline run by choice (--offline) is not a failure.
        last_refusal = "the static trails could not be refreshed from '%s'; built with the cached set from %s" % (config.STATIC_TRAILS_URL, time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(cache))))
        print("[x] %s" % last_refusal)

    if not usable:
        # Loudly. An empty static set is 1.6M missing indicators, and every symptom of it - a
        # server that starts, a dashboard that renders, a sensor that reports healthy - looks
        # exactly like a quiet network.
        print("[!] the list of trails could not be downloaded from '%s', and there is no earlier copy ('%s')" % (config.STATIC_TRAILS_URL or "<STATIC_TRAILS_URL unset>", cache))
        if config.STATIC_TRAILS_URL:
            last_refusal = "no static trails: '%s' could not be retrieved and there is no cache" % config.STATIC_TRAILS_URL
        return {}

    return _StaticTrails(cache)

class _StaticTrails(object):
    """
    The cached static aggregate as the {trail: (info, reference)} mapping _merge() consumes, read
    from disk row by row instead of built as a 1.7M-entry dict first. The aggregate is published with
    unique keys, so streaming it merges exactly what the dict did.
    """

    def __init__(self, path):
        self.path = path

    def items(self):
        # csv.reader, not split(','): 24 trails contain a comma of their own (regex trails such as
        # `[0-9]{2,3}\.ru`, URL trails such as `/44285,5327891204.dat`). This is the same dialect
        # load_trails() uses on trails.csv.
        with io.open(self.path, "r", encoding=UNICODE_ENCODING, newline="") as f:
            for row in csv.reader(f, delimiter=',', quotechar='"'):
                if row and len(row) == 3:
                    yield row[0], (row[1], row[2])

def fetch_provenance(offline=False):
    """Download the provenance sidecar next to TRAILS_FILE, if it has changed.

    Only the SERVER asks for this: it exists so the trail drawer can cite a detection's source, and
    a sensor never renders anything. One host paying ~18 MB when the content changes, rather than
    every deployed sensor paying it for a feature it does not have.
    """

    if offline or not config.STATIC_TRAILS_URL or str(config.STATIC_TRAILS_PROVENANCE).lower() in ("false", "0"):
        return

    # Published beside the aggregate: .../trails.csv.gz -> .../trails-provenance.bin.gz
    base = config.STATIC_TRAILS_URL
    base = base[:-len(".gz")] if base.endswith(".gz") else base
    url = "%s-provenance.bin.gz" % base[:-len(".csv")] if base.endswith(".csv") else None
    if not url:
        return

    path = "%s.provenance" % config.TRAILS_FILE
    stamp = "%s.sha256" % path
    # The digest is of the decompressed file and named after it. Asked for as "....bin.gz.sha256" it was
    # a 404, so every update downloaded the whole sidecar again and checked it against nothing.
    published = (retrieve_content("%s.sha256" % url[:-len(".gz")]) or "").strip().split(' ')[0].strip()
    published = published if re.match(r"\A[0-9a-f]{64}\Z", published) else None

    try:
        with open(stamp, "r") as f:
            if published and f.read().strip() == published and os.path.isfile(path):
                return
    except (OSError, IOError):
        pass

    print(" [o] '%s'" % url)
    raw = retrieve_content(url, binary=True)
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.GzipFile("", "rb", 9, io.BytesIO(raw)).read()
        except Exception as ex:
            print("[x] the provenance sidecar could not be decompressed ('%s')" % ex)
            return

    if not raw:
        print("[x] the sources of the trails could not be downloaded from '%s', so the dashboard cannot name them" % url)
        return

    digest = hashlib.sha256(raw).hexdigest()
    if published and digest != published:
        print("[x] the provenance sidecar does not match its published sha256 - discarding it")
        return

    try:
        tmp = "%s.new" % path
        with open(tmp, "wb") as f:
            f.write(raw)
        _atomic_replace(tmp, path)
        with open("%s.new" % stamp, "w") as f:
            f.write(digest)
        _atomic_replace("%s.new" % stamp, stamp)
        print("[i] sources of the trails updated")
    except (OSError, IOError) as ex:
        print("[x] unable to store the provenance sidecar ('%s')" % ex)


def _available_memory():
    """
    Bytes this process could still allocate: MemAvailable, capped by the cgroup limit of every
    cgroup (v2 or v1) it sits in - a container or a systemd MemoryMax= is the limit that kills it,
    and /proc/meminfo knows nothing about either. None when neither can be read (non-Linux).
    """

    candidates = []
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    candidates.append(int(line.split()[1]) * 1024)
    except (OSError, IOError, ValueError):
        pass

    def _read(path):
        try:
            with open(path) as f:
                value = f.read().strip()
            return None if value in ("", "max") else int(value)
        except (OSError, IOError, ValueError):
            return None

    def _cache(path, field):
        # page cache is charged to the cgroup but given back under pressure, so it is not "used"
        try:
            with open(path) as f:
                for line in f:
                    if line.split()[0] == field:
                        return int(line.split()[1])
        except (OSError, IOError, ValueError, IndexError):
            pass
        return 0

    try:
        with open("/proc/self/cgroup") as f:
            entries = [line.strip().split(':', 2) for line in f if line.strip()]
    except (OSError, IOError):
        entries = []

    for hierarchy, controllers, path in (_ for _ in entries if len(_) == 3):
        if hierarchy == "0":
            root, limit_name, usage_name, cache_field = "/sys/fs/cgroup", "memory.max", "memory.current", "file"
        elif "memory" in controllers.split(','):
            root, limit_name, usage_name, cache_field = "/sys/fs/cgroup/memory", "memory.limit_in_bytes", "memory.usage_in_bytes", "total_cache"
        else:
            continue
        # every ancestor's limit applies; inside a container the namespace root is the own cgroup
        parts = [_ for _ in path.split('/') if _]
        for i in xrange(len(parts), -1, -1):
            directory = os.path.join(root, *parts[:i])
            limit, usage = _read(os.path.join(directory, limit_name)), _read(os.path.join(directory, usage_name))
            if limit is not None and usage is not None and limit < (1 << 60):
                candidates.append(max(0, limit - usage + _cache(os.path.join(directory, "memory.stat"), cache_field)))

    return min(candidates) if candidates else None

def _low_memory():
    """Whether update_trails() builds with `_StreamBuild` rather than in one dict.

    One dict of 1.9M trails peaks at ~230 MB on a 64-bit host and ~160 MB on 32-bit ARM, about 2.6
    and 1.8 times the static aggregate's size; the streaming build needs a few tens of MB. A host
    that can spend three quarters of its available memory on the dict gets the dict, the fastest
    build. Not half: on a Pi Zero next to a running sensor, 226 MB is available and most of the rest
    is the sensor's mapped trail store - clean page cache the kernel drops and re-reads - and half
    sent it to the 27-minute streaming build instead of the 13-minute dict.
    """

    available = _available_memory()
    if not available:
        return False
    try:
        size = os.path.getsize("%s.static" % config.TRAILS_FILE)
    except OSError:
        size = 100 * 1024 * 1024
    return size * (2.6 if sys.maxsize > 2 ** 32 else 1.8) > available * 3 // 4


# Why the last update_trails() did not refresh the trail set (kept the existing trails.csv, or
# built it from a static cache that could not be refreshed), or None. Non-None = exit non-zero.
last_refusal = None


# Answers per distinct string. ~3,100 distinct (info, reference) pairs carry 1.9M trails, so the
# keyword scans below were asked the same question about the same string hundreds of times each.
_ANY_CACHE = {}


def _has_any(text, needles):
    """`any(_ in text for _ in needles)`, remembered per (text, needles)."""

    key = (text, needles)
    answer = _ANY_CACHE.get(key)
    if answer is None:
        answer = _ANY_CACHE[key] = any(_ in text for _ in needles)
    return answer


_ENCODABLE_CACHE = {}


def _encodable(value):
    """Whether both strings of an (info, reference) value encode as UTF-8, remembered per value."""

    answer = _ENCODABLE_CACHE.get(value)
    if answer is None:
        try:
            for _ in value[:2]:
                _.decode("utf8") if hasattr(_, "decode") else _.encode("utf8")
            answer = True
        except UnicodeError:
            answer = False
        _ENCODABLE_CACHE[value] = answer
    return answer


_SLASH_RUN_REGEX = re.compile(r"/+")
_LEADING_WWW_REGEX = re.compile(r"\A(?:www\.|\.)+")


def _group(key):
    """The key every ASCII rename in the post-processing can turn `key` into, or a coarser one.

    update_trails() looks at one key at a time, except where it renames one (lower case, "www.",
    "?query", "//"). Two keys with the same group may meet; two with different groups never do, so
    a group seen once can be built on its own. A non-ASCII key is also renamed by idna, which does
    not commute with the rest (it encodes a whole label, '/' and '?' included) - so _StreamBuild
    never streams one, and holds back both groups it could reach (`_idn_groups()`).
    """

    key = key.lower()
    if '/' in key or '?' in key:
        key = _SLASH_RUN_REGEX.sub('/', key.split('?')[0])
    # every leading "www." and dot at once, in whatever order they come, then trailing dots
    return _LEADING_WWW_REGEX.sub("", key).rstrip('.')


def _idn_groups(key):
    """The groups a non-ASCII key can reach: the one its ASCII renames keep, and - when idna takes
    it, which the post-processing tries first - the one of the name idna gives it."""

    groups = set((_group(key),))
    try:
        groups.add(_group(key.encode("idna").decode(UNICODE_ENCODING)))
    except Exception:
        pass
    return groups


class _Shard(object):
    """One shard of the trail build: a plain dict, plus each entry's place in the global order when
    there is more than one shard (`stamps`), so the shards' outputs can be merged back into the
    exact order one dict would have produced."""

    def __init__(self, stamped):
        self.store = {}
        self.pairs = {}
        self.duplicates = {}
        self.stamps = {} if stamped else None
        self.now = 0

    def put(self, key, value):
        pair = (value[0], value[1])
        pair = self.pairs.setdefault(pair, pair)
        store = self.store
        if self.stamps is not None and key not in store:
            self.stamps[key] = self.now
            self.now += 1
        store[key] = pair

    def delete(self, key):
        del self.store[key]
        if self.stamps is not None:
            del self.stamps[key]

    def apply(self, op, key, value, check=None):
        """One source row. 'M': the merge rule every source goes through. 'R': a remote custom
        trail, which never displaces a custom or static one (`check` is the form it is checked as).
        'S': set unconditionally."""

        get = self.store.get
        if op == 'M':
            current = get(key)
            if current is not None:
                seen = self.duplicates.get(key)
                if seen is None:
                    seen = self.duplicates[key] = set((current[1],))
                seen.add(value[1])
            info = value[0]
            if not (current is not None and (_has_any(info, LOW_PRIORITY_INFO_KEYWORDS) or current[1] in HIGH_PRIORITY_REFERENCES)) or (value[1] in HIGH_PRIORITY_REFERENCES and "history" not in info) or _has_any(info, HIGH_PRIORITY_INFO_KEYWORDS):
                self.put(key, value)
        elif op == 'R':
            current = get(check)
            if current is not None and _has_any(current[1], ("custom", "static")):
                return
            self.put(key, value)
        else:
            self.put(key, value)

    def post_process(self, disabled_info_regex, ip_minimum_feeds):
        """The basic cleanup and the whitelist/bogon pass, on this shard."""

        get, put, delete, duplicates = self.store.get, self.put, self.delete, self.duplicates
        stamped = self.stamps is not None
        # Re-insertions during the cleanup go to the end, in the order the walk makes them: after
        # every entry the merge left, ordered by the entry being visited, then by step.
        late = 1 << 62

        # basic cleanup - `value` is the current key's value, held instead of looked up again
        # at every step (it was up to nine lookups per trail)
        for key in list(self.store):
            value = get(key)
            if value is None:
                continue
            if stamped:
                self.now = late + (self.stamps[key] << 4)

            if disabled_info_regex is not None:
                if disabled_info_regex.search(value[0]):
                    delete(key)
                    continue

            if _is_ascii(key):
                # NAMEPREP (the only effect of idna on an already-ASCII name) just lowercases it, so skip the
                # ~20x slower idna codec for the ~all-ASCII majority; non-ASCII names (e.g. IDN phishing) still go through idna
                _key = key.lower()
                if _key != key:
                    put(_key, value)
                    delete(key)
                    key = _key
            else:
                try:
                    _key = key.decode(UNICODE_ENCODING) if isinstance(key, bytes) else key
                    _key = _key.encode("idna")
                    _key = _key.decode(UNICODE_ENCODING)
                    if _key != key:  # for domains with non-ASCII letters (e.g. phishing)
                        put(_key, value)
                        delete(key)
                        key = _key
                except Exception:
                    pass

            if not key or _ALPHA_ONLY_REGEX.search(key) and not _has_any(value[1], ("custom", "static")):
                delete(key)
                continue

            if _IPV4_REGEX.search(key):
                if _has_any(value[0], ("parking site", "sinkhole")) and key in duplicates:    # Note: delete (e.g.) junk custom trails if static trail is a sinkhole
                    del duplicates[key]

                if value[0] == "malware":
                    value = ("potential malware site", value[1])
                    put(key, value)

                if ip_minimum_feeds > 1:
                    if (key not in duplicates or len(duplicates[key]) < ip_minimum_feeds) and _CUSTOM_STATIC_REGEX.search(value[1]) is None \
                            and "(malware)" not in value[0] and "torproject.org" not in duplicates.get(key, (value[1],)):
                        # Corroboration is for the reputation lists. The Tor project knows its own relays,
                        # and a tracker that names the family knows its C2; nobody else lists either, so
                        # asking for three left 200 of 10,000 relays and no C2 at all.
                        delete(key)
                        continue

                if any(int(_) > 255 for _ in key.split('.')):
                    delete(key)
                    continue

            if value[0] == "ransomware":
                value = ("ransomware (malware)", value[1])
                put(key, value)

            if key.startswith("www.") and '/' not in key:
                delete(key)
                key = key[len("www."):]
                if key:
                    put(key, value)

            if '?' in key and not key.startswith('/'):
                delete(key)
                key = key.split('?')[0]
                if key:
                    put(key, value)

            if '//' in key:
                delete(key)
                key = key.replace('//', '/')
                put(key, value)

            if key != key.lower():
                delete(key)
                key = key.lower()
                put(key, value)

            if key in duplicates:
                others = sorted(duplicates[key] - set((value[1],)))
                if others and " (+" not in value[1]:
                    put(key, (value[0], "%s (+%s)" % (value[1], ','.join(others))))

        for key in list(self.store):
            # leading_ipv4(), not a `\b`-bounded prefix match: `\b` also matches the dot of a digit-leading
            # DOMAIN, so a reverse-DNS style trail was judged by its first four labels. Two static trails
            # (`10.53.154.104.bc.googleusercontent.com`, `224.185.60.34...`) were deleted from every build
            # as bogons, while their neighbours with a routable leading quad survived - a detection lost to
            # a filter meant for address trails.
            address = leading_ipv4(key)
            if check_whitelisted(key) or key.startswith(BAD_TRAIL_PREFIXES):
                delete(key)
            elif address and (bogon_ip(address) or cdn_ip(address)) and not _has_any(get(key)[0], ("parking", "sinkhole")):
                delete(key)
            else:
                try:
                    key.decode("utf8") if hasattr(key, "decode") else key.encode("utf8")
                    if not _encodable(get(key)):
                        delete(key)
                except UnicodeError:
                    delete(key)

    def rows(self):
        """(order, trail, info, reference) in this shard's order. The order is fixed-width hex, so
        rows from several shards compare correctly as the strings they are read back as."""

        stamps = self.stamps
        for key, value in self.store.items():
            yield ("%016x" % stamps[key] if stamps is not None else ""), key, value[0], value[1]

    def scores(self):
        """(trail, confidence) sorted by trail."""

        cache = {}
        for key in sorted(self.store):
            value = self.store[key]
            agreeing = len(self.duplicates.get(key, ()))
            score = cache.get((value[1], agreeing))
            if score is None:
                score = cache[(value[1], agreeing)] = confidence_score(value[1], agreeing)
            yield key, score


class _TrailBuild(object):
    """The trail set update_trails() builds, in one dict: the fastest way, for every host that has
    the memory. A smaller host gets `_StreamBuild`, the same rules in a fraction of the memory."""

    def __init__(self):
        self.one = _Shard(stamped=False)

    def merge(self, results):
        """Merge one source's {trail: (info, reference)}: ONE rule for feeds, custom and static
        alike - where a source comes from must not change which of two labels a trail ends up with."""

        apply = self.one.apply
        for key, value in results.items():
            # one address, one key: an IPv6 trail spelled any other way than the sensor
            # renders it never matched, and two spellings would not have merged here
            if ':' in key:
                key = canonical_ip_trail(key)
            if key.startswith("www.") and '/' not in key:
                key = key[len("www."):]
            apply('M', key, value)

    def remote(self, key, value, check):
        self.one.apply('R', key, value, check)

    def set(self, key, value):
        self.one.apply('S', key, value)

    def size(self):
        return len(self.one.store)

    def build(self, disabled_info_regex, ip_minimum_feeds):
        """Post-process. Returns (rows, scores): every (order, trail, info, reference) in the order
        trails.csv is written, and every (trail, confidence) sorted by trail."""

        self.one.post_process(disabled_info_regex, ip_minimum_feeds)
        return self.one.rows(), self.one.scores()

    def close(self):
        pass


class _StreamBuild(object):
    """The trail build with a cheap miss and an expensive hit.

    Almost every row the merge sees is a trail it has not seen before: 1,762,779 of 1,763,354 on the
    real set. So nothing is stored on the way in: the sources are kept as they are (the static set
    is a file read again, the rest are small) and a bit filter over the rows' groups (`_group()`, two
    bits per group in 4 MB) notes the groups seen more than once - the real repeats and ~0.2% false
    positives. Then the repeated groups, a few thousand trails, are built in one small dict, and
    every other row - a group seen once cannot meet any other row - is built in batches and streamed
    out, merged with the small dict's rows by order stamp. Same `_Shard` rules, so the result is
    byte for byte the one-dict build.
    """

    FILTER_BITS = 1 << 25
    BATCH = 50000
    RUN = 100000

    def __init__(self, prefix):
        self.prefix = prefix
        self.sources = []
        self.seq = 0
        self.bits = bytearray(self.FILTER_BITS >> 3)
        self.repeat = set()
        # each row's group hash, 32 bits: the later passes ask `hashes[seq] in repeat` instead of
        # computing the group again. A collision only sends a singleton down the exact path.
        self.hashes = array('I')
        self.runs = []
        self.late_path = prefix + ".late"
        # an updater stopped mid-build (Ctrl-C, or the sensor that ran it dying) still cleans up
        atexit.register(self.close)

    def _hold(self, key):
        self.repeat.add(hash(_group(key)) & 0xFFFFFFFF)

    def _seen(self, key):
        h = hash(_group(key))
        mask = self.FILTER_BITS - 1
        a, b = h & mask, (h >> 32) & mask
        self.hashes.append(h & 0xFFFFFFFF)
        if not _is_ascii(key):
            # never streamed, and nothing it can be renamed onto is streamed either
            for group in _idn_groups(key):
                self.repeat.add(hash(group) & 0xFFFFFFFF)
        bits = self.bits
        if (bits[a >> 3] >> (a & 7)) & (bits[b >> 3] >> (b & 7)) & 1:
            self.repeat.add(h & 0xFFFFFFFF)
        else:
            bits[a >> 3] |= 1 << (a & 7)
            bits[b >> 3] |= 1 << (b & 7)
        self.seq += 1

    def _rows(self):
        """Every source row again, in the order and with the sequence numbers of the first pass."""

        seq = 0
        for source in self.sources:
            if source[0] == 'M':
                for key, value in source[1].items():
                    if ':' in key:
                        key = canonical_ip_trail(key)
                    if key.startswith("www.") and '/' not in key:
                        key = key[len("www."):]
                    yield seq, 'M', key, value, None
                    seq += 1
            else:
                yield seq, source[0], source[1], source[2], source[3]
                seq += 1

    def merge(self, results):
        """Merge one source's {trail: (info, reference)}: ONE rule for feeds, custom and static
        alike - where a source comes from must not change which of two labels a trail ends up with."""

        self.sources.append(('M', results))
        for key in (_[0] for _ in results.items()):
            if ':' in key:
                key = canonical_ip_trail(key)
            if key.startswith("www.") and '/' not in key:
                key = key[len("www."):]
            self._seen(key)

    def remote(self, key, value, check):
        # Checked in one form, stored in another: always the exact path, whatever the groups. A
        # remote custom list is short.
        self.sources.append(('R', key, value, check))
        self._seen(key)
        self._hold(key)
        self._hold(check)

    def set(self, key, value):
        self.sources.append(('S', key, value, None))
        self._seen(key)

    def build(self, disabled_info_regex, ip_minimum_feeds):
        self.bits = None
        repeat = self.repeat
        late_mark = "%016x" % (1 << 62)
        scores = []

        def run_out():
            if scores:
                scores.sort()
                path = "%s.run%d" % (self.prefix, len(self.runs))
                with io.open(path, "w", encoding=UNICODE_ENCODING, newline="") as f:
                    csv.writer(f).writerows(scores)
                self.runs.append(path)
                del scores[:]

        def finish(shard):
            shard.post_process(disabled_info_regex, ip_minimum_feeds)
            scores.extend(shard.scores())
            if len(scores) >= self.RUN:
                run_out()
            return shard.rows()

        # the expensive path: every row of a repeated group, in one dict
        repeated = _Shard(stamped=True)
        hashes = self.hashes
        for seq, op, key, value, check in self._rows():
            if hashes[seq] in repeat:
                repeated.now = seq
                repeated.apply(op, key, value, check)
        held = sorted(finish(repeated))
        del repeated

        def rows():
            # the cheap path: groups seen once, in batches, merged with `held` by stamp. Rows a
            # rename moved to the end come after every other row, so they wait in a file.
            pending = iter(held)
            nxt = next(pending, None)
            late = io.open(self.late_path, "w", encoding=UNICODE_ENCODING, newline="")
            late_writer = csv.writer(late)
            batch = _Shard(stamped=True)

            def drain(shard):
                for row in finish(shard):
                    if row[0] >= late_mark:
                        late_writer.writerow(row)
                    else:
                        yield row

            for seq, op, key, value, check in self._rows():
                if hashes[seq] in repeat:
                    continue
                batch.now = seq
                batch.apply(op, key, value, check)
                if len(batch.store) >= self.BATCH:
                    for row in drain(batch):
                        while nxt is not None and nxt[0] < row[0] and nxt[0] < late_mark:
                            yield nxt
                            nxt = next(pending, None)
                        yield row
                    batch = _Shard(stamped=True)
            for row in drain(batch):
                while nxt is not None and nxt[0] < row[0] and nxt[0] < late_mark:
                    yield nxt
                    nxt = next(pending, None)
                yield row
            late.close()
            run_out()

            def late_rows():
                with io.open(self.late_path, "r", encoding=UNICODE_ENCODING, newline="") as f:
                    for row in csv.reader(f):
                        yield tuple(row)

            rest = ([nxt] if nxt is not None else []) + list(pending)
            for row in heapq.merge(late_rows(), rest):
                yield row

        def all_scores():
            for row in heapq.merge(*[_csv_rows(_) for _ in self.runs]):
                yield row

        return rows(), all_scores()

    def size(self):
        return self.seq

    def close(self):
        for path in [self.late_path] + self.runs:
            try:
                os.remove(path)
            except OSError:
                pass


def _csv_rows(path):
    with io.open(path, "r", encoding=UNICODE_ENCODING, newline="") as f:
        for row in csv.reader(f):
            yield row


def update_trails(force=False, offline=False):
    """
    Update trails from feeds
    """

    global last_refusal

    with _one_update_at_a_time() as mine:
        if mine:
            return _update_trails(force, offline)
        last_refusal = "another trail update has been running for over %d minutes" % (UPDATE_LOCK_WAIT // 60)
        print("[x] %s" % last_refusal)
        return TrailsDict()

def _update_trails(force, offline):
    global last_refusal
    last_refusal = None
    success = False
    trails = TrailsDict()
    duplicates = {}

    try:
        if not os.path.isdir(USERS_DIR):
            os.makedirs(USERS_DIR, 0o755)
    except Exception as ex:
        sys.exit("[!] something went wrong during creation of directory '%s' ('%s')" % (USERS_DIR, ex))

    _chown(USERS_DIR)

    if config.UPDATE_SERVER:
        print("[i] retrieving trails from provided 'UPDATE_SERVER' server...")

        etag_file = "%s.etag" % config.TRAILS_FILE
        etag = _stored_etag(etag_file)

        headers = {"User-agent": USER_AGENT, "Accept-encoding": "gzip, deflate"}
        if etag:
            headers[HTTP_HEADER.IF_NONE_MATCH] = etag

        response = {}
        tmp_trails_file = "%s.new" % config.TRAILS_FILE
        # Streamed to disk: the set is ~100 MB, and a small sensor box is exactly the deployment
        # that pulls it from a server instead of building it.
        size = retrieve_to_file(config.UPDATE_SERVER, tmp_trails_file, headers=headers, response=response, own=True)

        if response.get("code") == NOT_MODIFIED:
            # The server says the set we already hold is current, so the ~84 MB is not sent and
            # not rebuilt. _stored_etag() only offers a validator while that set is still on disk,
            # so this branch cannot leave us with nothing.
            print("[i] trails from '%s' are unchanged" % config.UPDATE_SERVER)
        elif not size or _rejected(tmp_trails_file, config.TRAILS_FILE):
            # The current file stays, untouched and with its old mtime (the age every health check
            # reports), and the updater exits non-zero.
            last_refusal = "no trails from '%s' (%s); keeping '%s'" % (config.UPDATE_SERVER, _rejected(tmp_trails_file, config.TRAILS_FILE) if size else common.last_retrieve_error or "empty response", config.TRAILS_FILE)
            print("[x] %s" % last_refusal)
        else:
            _atomic_replace(tmp_trails_file, config.TRAILS_FILE)
            # A downloaded set carries no provenance, so any sidecar from a previous self-update
            # describes a different trail set now; drop it rather than serve stale scores.
            try:
                if os.path.exists("%s.confidence" % config.TRAILS_FILE):
                    os.remove("%s.confidence" % config.TRAILS_FILE)
            except Exception:
                pass
            # Written only after the trails it describes are in place. The other order would
            # leave a validator on disk for a set we failed to store, and the next poll would be
            # told it is current.
            _store_etag(etag_file, (response.get("headers") or {}).get("etag"))
            print("[i] trails stored to '%s'" % config.TRAILS_FILE)
            listing.after_update()

        try:
            if os.path.exists(tmp_trails_file):
                os.remove(tmp_trails_file)
        except OSError:
            pass

    else:
        trail_files = set()
        for dirpath, dirnames, filenames in os.walk(os.path.abspath(os.path.join(ROOT_DIR, "feeds"))):
            for filename in filenames:
                trail_files.add(os.path.abspath(os.path.join(dirpath, filename)))

        for _ in LOCAL_STATIC_TRAIL_FILES:
            _ = os.path.abspath(os.path.join(ROOT_DIR, "data", _))
            if os.path.isfile(_):
                trail_files.add(_)

        if config.CUSTOM_TRAILS_DIR:
            for dirpath, dirnames, filenames in os.walk(os.path.abspath(os.path.join(ROOT_DIR, os.path.expanduser(config.CUSTOM_TRAILS_DIR)))):
                for filename in filenames:
                    trail_files.add(os.path.abspath(os.path.join(dirpath, filename)))

        try:
            written = max(os.stat(config.TRAILS_FILE).st_mtime, os.stat(config.TRAILS_FILE).st_ctime)     # _due_soon() dates it back
        except OSError:
            written = 0
        if not trails and (force or not os.path.isfile(config.TRAILS_FILE) or _age(config.TRAILS_FILE) >= config.UPDATE_PERIOD or os.stat(config.TRAILS_FILE).st_size == 0 or any(os.stat(_).st_mtime > written for _ in trail_files)):
            if not config.offline:
                print("[i] updating trails (this can take a while)...")
            else:
                print("[i] checking trails...")

            if _low_memory():
                print("[i] %d MB of memory available - building the trail set streamed" % ((_available_memory() or 0) // (1024 * 1024)))
                build = _StreamBuild("%s.build" % config.TRAILS_FILE)
            else:
                build = _TrailBuild()
            _merge = build.merge

            if config.USE_FEED_UPDATES:
                _ = os.path.abspath(os.path.join(ROOT_DIR, "feeds"))
                if _ not in sys.path:
                    sys.path.append(_)

                filenames = sorted(glob.glob(os.path.join(_, "*.py")))
            else:
                filenames = []

            filenames = [_ for _ in filenames if "__init__.py" not in _]

            # DISABLED_FEEDS names FEEDS. `custom` and `static` used to be appended to this same
            # list and filtered by it, so `DISABLED_FEEDS static` silently dropped all 1.6M static
            # trails and nothing said so. They are explicit phases below now, and unreachable from
            # here.
            if config.DISABLED_FEEDS:
                filenames = [filename for filename in filenames if os.path.splitext(os.path.split(filename)[-1])[0] not in re.split(r"[^\w]+", config.DISABLED_FEEDS)]

            empty_feeds = []

            for i in xrange(len(filenames)):
                filename = filenames[i]

                try:
                    module = __import__(os.path.basename(filename).split(".py")[0])
                except (ImportError, SyntaxError) as ex:
                    print("[x] something went wrong during import of feed file '%s' ('%s')" % (filename, ex))
                    continue

                for name, function in inspect.getmembers(module, inspect.isfunction):
                    if name == "fetch":
                        url = module.__url__  # Note: to prevent "SyntaxError: can not delete variable 'module' referenced in nested scope"

                        print(" [o] '%s'%s" % (url, " " * 20 if len(url) < 20 else ""))
                        sys.stdout.write("[?] progress: %d/%d (%d%%)\r" % (i, len(filenames), i * 100 // len(filenames)))
                        sys.stdout.flush()

                        if config.DISABLED_TRAILS_INFO_REGEX and re.search(config.DISABLED_TRAILS_INFO_REGEX, getattr(module, "__info__", "")):
                            continue

                        # A feed whose provider wants a key nobody configured is not a dead feed:
                        # say once how to enable it, and keep it out of the "no indicators" list
                        required = getattr(module, "__requires__", None)
                        if required and not (config.get(required) or "").strip():
                            print("[i] feed '%s' skipped, it needs '%s' (%s)" % (os.path.splitext(os.path.basename(filename))[0], required, getattr(module, "__requires_hint__", "see docs/settings.md")))
                            continue

                        # Without a network the feeds are what they were: a build of only the static and
                        # custom trails threw every feed trail away for a day, over one lost connection.
                        if offline:
                            last, age = _last_good(os.path.splitext(os.path.basename(filename))[0])
                            if last and age < LAST_GOOD_PERIOD:
                                _merge(last)
                            continue

                        fetched = _fetch_feed(function, filename)
                        results = _or_last_good(os.path.splitext(os.path.basename(filename))[0], fetched)
                        if results is not None:
                            _merge(results)
                            # A feed that yields nothing is reported, whatever the host. This used
                            # to skip abuse.ch and cobaltstrike URLs, presumably because a tracker
                            # with no live C2s legitimately returns an empty list - but the
                            # exemption also silenced feeds whose service had been RETIRED, and six
                            # of them (Palevo Tracker, Ransomware Tracker x3, ZeuS Tracker x2) sat
                            # in the tree fetching dead hosts for years with nothing ever saying so.
                            # Being told about a feed that is briefly empty is much cheaper than not
                            # being told about one that is permanently dead.
                            if not fetched:
                                empty_feeds.append(url)
                                print("[!] nothing from the feed '%s' (%s)" % (url, common.last_retrieve_error or "empty answer, or its format changed"))

                try:
                    sys.modules.pop(module.__name__)
                    del module
                except Exception:
                    pass

            # One list at the end, because a per-feed line scrolls past in a run this long. A feed
            # that is empty on every update is dead and should be removed, not tolerated.
            if empty_feeds:
                print("[!] these feeds brought nothing this time:")
                for url in empty_feeds:
                    print("[!]     %s" % url)

            # Custom, then static - in THAT order, because it is the order the merge rule above
            # was written against: `static` was the last entry appended to the feed list, and for
            # a key listed by two sources the rule's outcome depends on which it sees first.
            print(" [o] '(custom)'%s" % (" " * 20))
            _merge(custom_trails.fetch())

            print(" [o] '(static)'%s" % (" " * 20))
            static = fetch_static_trails(offline)
            # {} is fetch_static_trails() saying "configured, but neither downloadable nor cached".
            static_missing = isinstance(static, dict) and not static and bool(config.STATIC_TRAILS_URL)
            _merge(static)

            # The engine's own static lists. They merge AFTER the aggregate, which is where they
            # merged before the split - the content tree's root was read after suspicious/ and
            # before malware/ - and that ordering is what keeps 192.64.119.0/24, listed by both
            # mass_scanner_cidr.txt and suspicious/parking_site.txt, labelled 'mass scanner cidr'.
            for _ in LOCAL_STATIC_TRAIL_FILES:
                _ = os.path.abspath(os.path.join(ROOT_DIR, "data", _))
                if os.path.isfile(_):
                    _merge(assemble.merge_file(_, {}))
                else:
                    print("[!] '%s' is missing - those trails will not be loaded" % _)

            # custom trails from remote location
            if config.CUSTOM_TRAILS_URL:
                print(" [o] '(remote custom)'%s" % (" " * 20))
                for url in re.split(r"[;,]", config.CUSTOM_TRAILS_URL):
                    url = url.strip()
                    if not url:
                        continue

                    url = ("http://%s" % url) if "//" not in url else url
                    content = retrieve_content(url, own=True)

                    if not content:
                        print("[x] nothing could be downloaded from '%s'" % url)
                    else:
                        __info__ = "blacklisted"
                        __reference__ = "(remote custom)"  # urlparse.urlsplit(url).netloc
                        for line in content.split('\n'):
                            line = line.strip()
                            if not line or line.startswith('#'):
                                continue
                            line = re.sub(r"\s*#.*", "", line)
                            if '://' in line:
                                line = re.search(r"://(.*)", line).group(1)
                            line = canonical_ip_trail(line.rstrip('/'))

                            # never displaces a custom or static trail of the same name
                            if '/' in line or re.search(r"\A\d+\.\d+\.\d+\.\d+\Z", line):
                                build.remote(line, (__info__, __reference__), line)
                            else:
                                build.remote(line.strip('.'), (__info__, __reference__), line)

                        for match in re.finditer(r"(\d+\.\d+\.\d+\.\d+)/(\d+)", content):
                            prefix, mask = match.groups()
                            mask = int(mask)
                            if mask > 32:
                                continue
                            start_int = addr_to_int(prefix) & make_mask(mask)
                            end_int = start_int | ((1 << 32 - mask) - 1)
                            if 0 <= end_int - start_int <= 1024:
                                address = start_int
                                while start_int <= address <= end_int:
                                    build.set(int_to_addr(address), (__info__, __reference__))
                                    address += 1
                            else:
                                print("[!] '%s/%d' from '%s' matches nothing: a network can have at most 1024 addresses (/22) there" % (prefix, mask, url))

            print("[i] putting the trails together (this can take a while)...")

            disabled_info_regex = re.compile(config.DISABLED_TRAILS_INFO_REGEX) if config.DISABLED_TRAILS_INFO_REGEX else None
            ip_minimum_feeds = config.get("IP_MINIMUM_FEEDS", 3)

            read_whitelist()
            rows, scores = build.build(disabled_info_regex, ip_minimum_feeds)

            tmp_trails_file = "%s.new" % config.TRAILS_FILE
            if os.path.dirname(config.TRAILS_FILE) and not os.path.isdir(os.path.dirname(config.TRAILS_FILE)):
                os.makedirs(os.path.dirname(config.TRAILS_FILE), 0o755)
            # Without the static trails this build is feeds and custom only - a few percent of the
            # set. Writing it would replace a working trails.csv with that, and from there it goes
            # to every sensor that pulls from this server; each would then look healthy while
            # matching almost nothing. Keep the file that works, unchanged and with its old mtime,
            # so the next cycle tries again.
            keep_current = static_missing and os.path.isfile(config.TRAILS_FILE) and os.path.getsize(config.TRAILS_FILE) > 0
            if keep_current:
                message = "the static trails are unavailable, so '%s' was NOT replaced with a feeds-only build (%d trails); keeping the current one" % (config.TRAILS_FILE, build.size())
                last_refusal = message
                print("[x] %s" % message)
                try:
                    from core.log import log_error
                    log_error(message)
                    if _lines(config.TRAILS_FILE) < MIN_TRAILS:     # what is kept is such a build itself
                        _due_soon(config.TRAILS_FILE)
                except Exception:
                    pass
            try:
                if build.size() and not keep_current:
                    written = 0
                    with _fopen(tmp_trails_file, "w", codecs.open) as f:
                        writer = csv.writer(f, delimiter=',', quotechar='\"', quoting=csv.QUOTE_MINIMAL)
                        for _, trail, info, reference in rows:
                            writer.writerow((trail, info, reference))
                            written += 1

                    # an empty build never replaces the trails a deployment has
                    if written:
                        # Built with an old copy: a short outage cost a whole day. One that lasts is asked once a day,
                        # a build takes a small machine many minutes.
                        if static_missing or last_refusal and _age("%s.static" % config.TRAILS_FILE) < 3 * config.UPDATE_PERIOD:
                            _due_soon(tmp_trails_file)
                        _atomic_replace(tmp_trails_file, config.TRAILS_FILE)
                        _write_scores(scores)
                        success = True
            except Exception as ex:
                last_refusal = "something went wrong during trails file write '%s' ('%s')" % (config.TRAILS_FILE, ex)
                print("[x] %s" % last_refusal)
            finally:
                # NOTE: a write that failed mid-way leaves a partial temp file behind; the original TRAILS_FILE is
                # left untouched (and keeps its old mtime, so the next update cycle retries instead of being suppressed)
                try:
                    if os.path.exists(tmp_trails_file):
                        os.remove(tmp_trails_file)
                except Exception:
                    pass

            build.close()
            print("[i] update finished%s" % (40 * " "))

            if success:
                print("[i] trails stored to '%s'" % config.TRAILS_FILE)
                # A first build without the static set (offline, or its URL down) is a few percent of
                # the trails: as the listing baseline, the next full set would all count as new.
                if not static_missing:
                    listing.after_update()

    return trails

def update_drop(force=False):
    """
    Refresh the Spamhaus DROP netblocks into USERS_DIR. Same shape as update_ipcat/update_geo:
    staleness-gated, best-effort (a failed fetch leaves the previous file in place), atomic write.
    The bundled data/drop.txt is the air-gap/first-run seed.

    Short cadence on purpose - Spamhaus republishes continuously, and the whole point of listing a
    hijacked netblock is that it was hijacked recently.

    DROP is an ANNOTATION, surfaced by /check_ip next to worst_asns. It is deliberately not merged
    into the trail set: 1,700 netblocks cover millions of addresses, and every one of them would be
    either inert (a CIDR key matches no address) or, expanded, a false-positive surface far larger
    than anything anyone observed.
    """

    try:
        if not os.path.isdir(USERS_DIR):
            os.makedirs(USERS_DIR, 0o755)
    except Exception as ex:
        sys.exit("[!] something went wrong during creation of directory '%s' ('%s')" % (USERS_DIR, ex))

    _chown(USERS_DIR)

    if not (force or not os.path.isfile(DROP_FILE)
            or _age(DROP_FILE) >= FRESH_DROP_DELTA_DAYS * 24 * 3600):
        return

    print("[i] updating Spamhaus DROP list...")

    entries = []
    for url in (DROP_URL, DROP6_URL):
        try:
            resp = _urllib.request.urlopen(url)  # nosec B310
            try:
                payload = resp.read()
            finally:
                resp.close()
        except Exception as ex:
            print("[x] something went wrong during retrieval of '%s' ('%s')" % (url, ex))
            return                                  # keep whatever is cached over a partial list

        for line in payload.decode(UNICODE_ENCODING, "replace").split('\n'):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            # the last record is metadata, not a netblock
            if isinstance(record, dict) and record.get("cidr"):
                entries.append("%s # %s" % (record["cidr"], record.get("sblid", "")))

    # A DROP list that came back tiny is a failure that answered 200; the cached copy is better.
    if len(entries) < 100:
        print("[x] Spamhaus DROP returned %d netblock(s) - keeping the previous list" % len(entries))
        return

    tmp = "%s.new" % DROP_FILE
    try:
        with open(tmp, "w+b") as f:
            f.write(("# Spamhaus DROP + DROPv6, (c) The Spamhaus Project SLU\n"
                     "# https://www.spamhaus.org/blocklists/do-not-route-or-peer/\n\n").encode(UNICODE_ENCODING))
            f.write(("\n".join(entries) + "\n").encode(UNICODE_ENCODING))
        os.replace(tmp, DROP_FILE)                  # atomic; the old copy survives until this
        _chown(DROP_FILE)
        print("[i] %d Spamhaus DROP netblock(s)" % len(entries))
    except Exception as ex:
        print("[x] something went wrong while writing '%s' ('%s')" % (DROP_FILE, ex))
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass

    read_drop()

def update_ipcat(force=False):
    try:
        if not os.path.isdir(USERS_DIR):
            os.makedirs(USERS_DIR, 0o755)
    except Exception as ex:
        sys.exit("[!] something went wrong during creation of directory '%s' ('%s')" % (USERS_DIR, ex))

    _chown(USERS_DIR)

    if force or not os.path.isfile(IPCAT_CSV_FILE) or not os.path.isfile(IPCAT_SQLITE_FILE) or _age(IPCAT_CSV_FILE) >= FRESH_IPCAT_DELTA_DAYS * 24 * 3600 or os.stat(IPCAT_SQLITE_FILE).st_size == 0:
        print("[i] updating ipcat database...")

        # Download to a temporary file and swap it in, rather than truncating the cached copy and
        # writing into it. Opening IPCAT_CSV_FILE "w+b" first meant a network failure - or a
        # download that died halfway - left a truncated file behind with a fresh mtime, so the
        # freshness check below then skipped the update and the empty file stayed. This is the
        # pattern the static-trail and provenance fetches in this file already use.
        tmp_ipcat = "%s.new" % IPCAT_CSV_FILE
        try:
            resp = _urllib.request.urlopen(IPCAT_URL)  # nosec B310
            try:
                payload = resp.read()
            finally:
                resp.close()

            if not payload.strip():
                raise ValueError("empty response")   # keep the cached copy over nothing

            with open(tmp_ipcat, "wb") as f:
                f.write(payload)
            os.replace(tmp_ipcat, IPCAT_CSV_FILE)    # atomic; the old copy survives until this
        except Exception as ex:
            try:
                if os.path.exists(tmp_ipcat):
                    os.remove(tmp_ipcat)
            except OSError:
                pass
            print("[x] something went wrong during retrieval of '%s' ('%s')" % (IPCAT_URL, ex))

        else:
            try:
                if os.path.exists(IPCAT_SQLITE_FILE):
                    os.remove(IPCAT_SQLITE_FILE)

                with sqlite3.connect(IPCAT_SQLITE_FILE, isolation_level=None, check_same_thread=False) as con:
                    cur = con.cursor()
                    cur.execute("BEGIN TRANSACTION")
                    cur.execute("CREATE TABLE ranges (start_int INT, end_int INT, name TEXT)")

                    with open(IPCAT_CSV_FILE) as f:
                        for row in f:
                            if not row.startswith('#') and not row.startswith('start'):
                                row = row.strip().split(",")
                                cur.execute("INSERT INTO ranges VALUES (?, ?, ?)", (addr_to_int(row[0]), addr_to_int(row[1]), row[2]))

                    cur.execute("COMMIT")
                    cur.close()
                    con.commit()
            except Exception as ex:
                print("[x] something went wrong during ipcat database update ('%s')" % ex)

    _chown(IPCAT_CSV_FILE)
    _chown(IPCAT_SQLITE_FILE)

def _ip6_to_int(text):
    value = 0
    for byte in bytearray(socket.inet_pton(socket.AF_INET6, text)):
        value = (value << 8) | byte
    return value

def _geo_rows(records):
    """records = list of (start_int, end_int, CC) -> sorted rows of (start_int, CC) with empty-CC gap sentinels."""

    records.sort()
    merged = []  # collapse adjacent same-country ranges
    for start, end, cc in records:
        if merged and merged[-1][2] == cc and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, cc])

    rows, prev = [], -1
    for start, end, cc in merged:
        if prev < start - 1:  # gap -> unallocated -> resolves to None on lookup
            rows.append((prev + 1 if prev >= 0 else 0, ""))
        rows.append((start, cc)); prev = end
    rows.append((prev + 1, ""))
    return rows

def _write_geo(path, rows, family=4):
    """Write a geo table in the hex-delta format core/geo.py reads (see its STORAGE note)."""

    shift = 64 if family == 6 else 0     # every RIR IPv6 allocation is coarser than a /64
    lines = ["%s:%d" % (GEO_DELTA_MAGIC, family)]
    previous = 0
    for start, cc in rows:
        value = start >> shift
        lines.append("%x,%s" % (value - previous, cc))
        previous = value

    tmp = path + ".tmp"
    with gzip.open(tmp, "wb") as f:
        f.write("\n".join(lines).encode("latin-1"))
    try:
        os.replace(tmp, path)  # atomic (py3.3+)
    except AttributeError:
        if os.path.exists(path):
            os.remove(path)
        os.rename(tmp, path)
    _chown(path)

def update_geo(force=False):
    """
    Refresh the attack-map's IP -> country tables from the public-domain RIR delegation stats into USERS_DIR (the bundled
    data/ IPv4 snapshot remains the air-gap/first-run seed; IPv6 is runtime-only). Same shape as update_ipcat:
    staleness-gated, best-effort (a failed fetch leaves the previous tables in place), atomic writes. Country allocations
    move slowly, hence the long FRESH_GEO_DELTA_DAYS cadence.
    """

    try:
        if not os.path.isdir(USERS_DIR):
            os.makedirs(USERS_DIR, 0o755)
    except Exception as ex:
        sys.exit("[!] something went wrong during creation of directory '%s' ('%s')" % (USERS_DIR, ex))

    _chown(USERS_DIR)

    if not (force or not os.path.isfile(GEO_IP2CC_FILE) or _age(GEO_IP2CC_FILE) >= FRESH_GEO_DELTA_DAYS * 24 * 3600):
        _chown(GEO_IP2CC_FILE)
        return

    print("[i] updating geolocation (IP->country) database...")

    v4, v6 = [], []
    try:
        for url in RIR_DELEGATED_URLS:
            content = retrieve_content(url)
            if not content:
                raise Exception("empty response from '%s'" % url)
            if isinstance(content, bytes):
                content = content.decode("latin-1", "ignore")
            for line in content.splitlines():
                parts = line.split('|')
                if len(parts) < 7 or parts[2] not in ("ipv4", "ipv6") or parts[6] not in ("allocated", "assigned"):
                    continue
                cc = parts[1]
                if len(cc) != 2 or not cc.isalpha():
                    continue
                try:
                    if parts[2] == "ipv4":
                        start = addr_to_int(parts[3]); v4.append((start, start + int(parts[4]) - 1, cc.upper()))
                    else:  # ipv6: parts[4] is the prefix length
                        start = _ip6_to_int(parts[3]); v6.append((start, start + (1 << (128 - int(parts[4]))) - 1, cc.upper()))
                except Exception:
                    continue
    except Exception as ex:
        print("[x] something went wrong during retrieval of RIR delegation stats ('%s')" % ex)
        return

    try:
        _write_geo(GEO_IP2CC_FILE, _geo_rows(v4), family=4)
        if v6:
            _write_geo(GEO_IP2CC6_FILE, _geo_rows(v6), family=6)
    except Exception as ex:
        print("[x] something went wrong during geolocation database update ('%s')" % ex)
        return

    print("[i] ...%d IPv4 + %d IPv6 country ranges" % (len(v4), len(v6)))

def main():
    if "-c" in sys.argv:
        read_config(sys.argv[sys.argv.index("-c") + 1])

    try:
        offline = config.offline = "--offline" in sys.argv
        update_trails(force=True, offline=offline)
        if not offline:
            update_ipcat()
            update_geo()
            update_drop()
    except KeyboardInterrupt:
        print("\r[x] Ctrl-C pressed")
        return 1
    else:
        if "-r" in sys.argv:
            results = []
            with _fopen(config.TRAILS_FILE, 'r', codecs.open) as f:
                for line in f:
                    if line and line[0].isdigit():
                        items = line.split(',', 2)
                        if re.search(r"\A[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\Z", items[0]):
                            ip = items[0]
                            reputation = 1
                            lists = items[-1]
                            if '+' in lists:
                                reputation = 2 + lists.count(',')
                            if "(custom)" in lists:
                                reputation -= 1
                            if "(static)" in lists:
                                reputation -= 1
                            reputation -= max(0, lists.count("prox") + lists.count("maxmind") + lists.count("spys.ru") + lists.count("rosinstrument") - 1)      # remove duplicate proxy hits
                            reputation -= max(0, lists.count("blutmagie") + lists.count("torproject") - 1)                                                      # remove duplicate tor hits
                            reputation -= max(0, lists.count("rulez.sk") + lists.count("emergingthreats") - 1)                                                  # remove duplicate bruteforceblocker hits
                            if reputation > 0:
                                results.append((ip, reputation))
            results = sorted(results, key=lambda _: _[1], reverse=True)
            for result in results:
                sys.stderr.write("%s\t%s\n" % (result[0], result[1]))
                sys.stderr.flush()

        if "--console" in sys.argv:
            with _fopen(config.TRAILS_FILE, 'r', codecs.open) as f:
                for line in f:
                    sys.stdout.write(line)

    # 'Update now' in the dashboard and 'maltrail trails update' go by this
    return 1 if last_refusal else 0

if __name__ == "__main__":
    sys.exit(main())
