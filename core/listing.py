#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

# Retro events: a trail listed today that this network already contacted before today.
#
# The condensed store (LOG_DIR/meta.sqlite) remembers every name and address seen on the wire. What
# it cannot say on its own is which of those became an indicator only LATER. So update_trails()
# keeps a small memory of when each trail entered the set (TRAILS_FILE.listed: a 64-bit hash, the
# first listing time, and when it left the set), and after every update crosses the trails that are
# new against the store. An observation whose first_seen predates the listing is a contact made
# before intelligence knew about it, and it is written as an ordinary event - so the dashboard, the
# alert webhook, LOG_SERVER and LOGSTASH_SERVER/SYSLOG_SERVER all get it with nothing new to learn.
#
# What is reported, and why (measured on tripice, 47 days of store against the live trail set):
#   * Only medium/high severity per REMOTE_SEVERITY_REGEX. 98% of the IP matches were "known
#     attacker", "mass scanner" and "tor exit": inbound scanners hitting the box, not contacts.
#   * A trail that leaves the set and comes back within GRACE is not new again (feeds flap).
#   * The first run ever is a baseline: an upgrade must not call the whole existing set "new".

import collections
import csv
import hashlib
import os
import re
import socket
import sqlite3
import struct
import time
import traceback

from core import log as _log
from core import meta
from core.settings import config
from core.settings import CEF_FORMAT
from core.settings import HOSTNAME
from core.settings import META_DB_FILENAME
from core.settings import NAME
from core.settings import TIME_FORMAT
from core.settings import UNICODE_ENCODING
from core.settings import VERSION

GRACE = 30 * 86400          # a trail gone for less than this is not "new" when it comes back
MAX_EVENTS = 200            # per update; the rest is counted, not written
MAX_NEW = 200000            # more new trails than this in one update is a new baseline, not news

_DOMAIN_RE = re.compile(r"\A(?=.{4,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
_V4_RE = re.compile(r"\A\d{1,3}(?:\.\d{1,3}){3}\Z")


def history_path(trails_file=None):
    return "%s.listed" % (trails_file or config.TRAILS_FILE)


_UNPACK_Q = struct.Struct("<q").unpack_from


def _hash(trail, _md5=hashlib.md5, _unpack=_UNPACK_Q):
    """A hash of a trail as a signed 64-bit SQLite INTEGER. Spelled out: it runs 2M times an update."""
    return _unpack(_md5(trail.encode("utf-8", "replace")).digest())[0]


def _rows(path):
    with open(path, "r", encoding=UNICODE_ENCODING, newline="") as f:
        for row in csv.reader(f, delimiter=",", quotechar='"'):
            if len(row) == 3 and row[0] and not row[0].startswith("#"):
                yield row


def record(trails_file=None, now=None):
    """Remember the current trail set; return {"baseline", "listed_at", "new": [(trail, info, reference)]}.

    Only the difference is written (new trails, trails that left, trails that came back), so a daily
    update of a 2M-trail set rewrites a few thousand rows, not the whole file. Plain SQL that runs on
    the SQLite of CentOS 7 (3.7.17): no upsert, no row values. None when the trail file is missing or
    empty - the last known set is kept rather than replaced by nothing."""

    path = trails_file or config.TRAILS_FILE
    if not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return None
    now = int(time.time()) if now is None else int(now)
    hpath = history_path(path)
    con = sqlite3.connect(hpath, timeout=30)
    try:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA temp_store=MEMORY")   # the 2M-row "current" table: ~40 MB of RAM, not a pass through the disk
        con.execute("CREATE TABLE IF NOT EXISTS listed (hash INTEGER PRIMARY KEY, first_seen INTEGER NOT NULL, removed INTEGER)")
        con.execute("CREATE TEMP TABLE current (hash INTEGER PRIMARY KEY)")
        batch = []
        for row in _rows(path):
            batch.append((_hash(row[0]),))
            if len(batch) >= 50000:
                con.executemany("INSERT OR IGNORE INTO temp.current VALUES (?)", batch)
                batch = []
        con.executemany("INSERT OR IGNORE INTO temp.current VALUES (?)", batch)
        if not con.execute("SELECT 1 FROM temp.current LIMIT 1").fetchone():
            return None
        baseline = not con.execute("SELECT 1 FROM listed LIMIT 1").fetchone()
        new = set() if baseline else set(_[0] for _ in con.execute("SELECT hash FROM temp.current WHERE hash NOT IN (SELECT hash FROM listed)"))
        if len(new) > MAX_NEW:
            # A set that grew by this much in one update (the previous one was partial, or many feeds
            # were just enabled) is a new baseline: hunting it would hold every new row in RAM and
            # report the whole difference as "newly listed".
            print("[i] %d trails are new in this update: taken as a new baseline, no retro check" % len(new))
            new, baseline = set(), True
        con.execute("INSERT OR IGNORE INTO listed (hash, first_seen) SELECT hash, ? FROM temp.current", (now,))
        con.execute("UPDATE listed SET removed = NULL WHERE removed IS NOT NULL AND hash IN (SELECT hash FROM temp.current)")
        con.execute("UPDATE listed SET removed = ? WHERE removed IS NULL AND hash NOT IN (SELECT hash FROM temp.current)", (now,))
        con.execute("DELETE FROM listed WHERE removed < ?", (now - GRACE,))
        con.commit()
    finally:
        con.close()
    try:
        os.chmod(hpath, 0o644)
    except OSError:
        pass
    rows = [tuple(row) for row in _rows(path) if _hash(row[0]) in new] if new else []
    return {"baseline": baseline, "listed_at": now, "new": rows}


def forget(new, listed_at, trails_file=None):
    """Undo record()'s listing of the `new` rows, so they are new again at the next update."""
    con = sqlite3.connect(history_path(trails_file), timeout=30)
    try:
        con.executemany("DELETE FROM listed WHERE hash = ? AND first_seen = ?", ((_hash(row[0]), int(listed_at)) for row in new))
        con.commit()
    finally:
        con.close()


def _kind(trail):
    trail = trail.lower()
    if _V4_RE.match(trail):
        try:
            socket.inet_aton(trail)
            return "ip"
        except socket.error:
            return None
    if ":" in trail:
        try:
            socket.inet_pton(socket.AF_INET6, trail)
            return "ip"
        except (socket.error, ValueError):
            return None
    return "dns" if _DOMAIN_RE.match(trail) else None


def _asked(con, address):
    """{device: the name it asked for that led to this address}, the latest one. The address of a sinkhole says nothing, the
    name says which malware. Only a name the device itself asked for: another one may share the address."""

    retval = {}
    for pair in meta._related_with(con, address):       # the latest first
        if _DOMAIN_RE.match(pair["observable"]):
            for host in meta._contacts_with(con, pair["observable"], under=False):
                retval.setdefault(host, pair["observable"].lower())
    return retval


def hunt(new, listed_at, db_path=None):
    """The retro hits among `new` trails: observations in the store first seen before `listed_at`."""

    db_path = db_path or os.path.join(config.LOG_DIR or "", META_DB_FILENAME)
    domains, ips = {}, {}
    for trail, info, reference in new:
        if _log.severity_of(info, reference) == "low":
            continue
        kind = _kind(trail)
        if kind == "dns":
            domains[trail.lower()] = (trail, info, reference)
        elif kind == "ip":
            ips[trail] = (trail, info, reference)
    if not (domains or ips) or not os.path.isfile(db_path):
        return []

    # An unreadable store raises (meta.Busy) rather than reading as no hits: the caller then retries
    # these trails on the next update instead of losing them. The store is read in two short
    # snapshots with the suffix matching in between, not one around everything: a read held open
    # through matching 1M names (15.7 s on tripice) outlasted the sensor's 8 s wait to commit a window.
    con = meta._connect(db_path)
    if con is None:
        return []
    try:
        resolved_ips = set()
        if ips:
            # The store keeps both ends of every packet, so an address alone is mostly inbound noise: on
            # tripice every listed address it had ever seen (2,784) was a scanner or tor exit hitting the
            # box, and the first live run wrote 5 of 5 such. An address a local client RESOLVED a name to
            # (dns_pairs and its unfolded delta, schema 2) is one this network chose to contact, and so is one
            # a local host opened a connection to (contacts).
            for table, column in (("dns_pairs", "address"), ("dns_pairs_delta", "address"), ("contacts", "observable"), ("contacts_delta", "observable")):
                if meta._columns(con, table):
                    for trail in ips:
                        key = meta._pack_lookup(trail)[0]
                        if trail not in resolved_ips and con.execute("SELECT 1 FROM %s WHERE %s = ? LIMIT 1" % (table, column), (key,)).fetchone():  # nosec B608 (both from a literal tuple)
                            resolved_ips.add(trail)
        names = []
        if domains:
            for table in ("observables", "observables_delta"):
                if meta._columns(con, table):
                    names.extend(_[0] for _ in con.execute("SELECT observable FROM %s WHERE flags & 1" % table).fetchall())  # nosec B608
    finally:
        con.close()

    candidates = [(trail, ips[trail], meta._pack_lookup(trail)[0]) for trail in resolved_ips]
    if domains:
        labels = max(_.count('.') for _ in domains) + 1
        seen = set()
        for name in names:
            if name in seen or not isinstance(name, str):
                continue
            seen.add(name)
            parts = name.split('.')
            for i in range(max(0, len(parts) - labels), len(parts) - 1):
                suffix = '.'.join(parts[i:])
                if suffix in domains:
                    candidates.append((name, domains[suffix], name))
                    break
    del names

    hits = []
    if not candidates:
        return hits
    con = meta._connect(db_path)
    if con is None:
        return hits
    try:
        for observable, (trail, info, reference), key in candidates:
            row = meta._read(con, key)
            if row and row["first_seen"] < listed_at:
                kind = "ip" if observable in ips else "dns"
                resolved = meta._related_with(con, observable, limit=1) if kind == "dns" else []
                hit = dict(row, observable=observable, trail=trail, info=info, reference=reference, kind=kind,
                           resolved=resolved[0]["observable"] if resolved else None)
                devices = [(host, first or row["first_seen"]) for host, (first, _) in meta._contacts_with(con, observable, under=False).items()]
                if kind == "ip" and not devices:
                    # Known only from a DNS answer. One that sent us packets before anybody here looked its name up is a
                    # scanner somebody got curious about, and the device it had knocked at stood there as the one that
                    # contacted it. Otherwise it was whoever asked for the name, and then.
                    pairs = [_ for _ in meta._related_with(con, observable) if _["first_seen"] <= row["first_seen"] + 60]
                    if not pairs:
                        continue
                    since = min(_["first_seen"] for _ in pairs)
                    askers = set(host for _ in pairs for host in meta._contacts_with(con, _["observable"], under=False))
                    devices = [(host, since) for host in sorted(askers)] or [(row.get("peer"), since)]
                asked = _asked(con, observable) if kind == "ip" else {}
                hits.extend(dict(hit, peer=host, first_seen=first, asked=asked.get(host)) for host, first in devices or [(row.get("peer"), row["first_seen"])] if first < listed_at)
    finally:
        con.close()
    # One event per trail and device, the earliest contact, with how many names it stands for: every
    # label of a DNS tunnel is a name, and 600 of those pushed the other trails out of MAX_EVENTS.
    hits.sort(key=lambda _: _["first_seen"])
    merged = collections.OrderedDict()
    for hit in hits:
        first = merged.setdefault((hit["trail"], hit.get("peer")), hit)
        first["names"] = first.get("names", 0) + 1
    # The first device of every trail comes before the second of any: a name that half of the network used must
    # not push the others out either.
    devices = collections.Counter()
    for hit in merged.values():
        hit["nth"] = devices[hit["trail"]]
        devices[hit["trail"]] += 1
    return sorted(merged.values(), key=lambda _: ({"high": 0, "medium": 1}.get(_log.severity_of(_["info"], _["reference"]), 2), _["nth"], _["first_seen"]))


def _event(hit, sec):
    """The event tuple core/log.py's event_json takes (sec, usec, src_ip, src_port, dst_ip, dst_port, proto, type, trail, info, reference)."""

    observable, trail = hit["observable"], hit["trail"]
    if hit["kind"] == "ip":
        dst, shown, trail_type = observable, "%s (%s)" % (observable, hit["asked"]) if hit.get("asked") else observable, "IP"
    else:
        dst = hit.get("resolved") or "-"
        shown = observable if observable == trail.lower() else "(%s).%s" % (observable[:-len(trail) - 1], trail)
        trail_type = "DNS"
    names = hit.get("names", 1)
    info = "%s (retro, seen since %s%s)" % (hit["info"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(hit["first_seen"])), ", %d names" % names if names > 1 else "")
    return (sec, 0, hit.get("peer") or "-", "-", dst, "-", "-", trail_type, shown, info, hit["reference"])


def emit(hits, now=None):
    """Write the hits as events: the local log, LOG_SERVER, SYSLOG_SERVER, LOGSTASH_SERVER - the sinks
    the sensor writes a detection to (sensor/src/output.rs:write_line). Returns the number written."""

    now = int(time.time()) if now is None else int(now)
    sensor = getattr(config, "SENSOR_NAME", None) or HOSTNAME
    localtime = "%s.%06d" % (time.strftime(TIME_FORMAT, time.localtime(now)), 0)
    written = 0
    for hit in hits[:MAX_EVENTS]:
        event = _event(hit, now)
        line = " ".join(_log.safe_value(_) for _ in (localtime, sensor) + event[2:]) + "\n"
        severity = _log.severity_of(event[9], event[10])
        try:
            if not getattr(config, "DISABLE_LOCAL_LOG_STORAGE", False):
                if (getattr(config, "LOCAL_LOG_FORMAT", None) or "").lower() == "json":
                    text = _log.event_json(event, severity, sensor, localtime) + "\n"
                else:
                    text = line
                handle = _log.get_event_log_handle(now, reuse=False)
                try:
                    os.write(handle, text.encode(UNICODE_ENCODING))
                finally:
                    os.close(handle)
            if getattr(config, "LOG_SERVER", None):
                payload = ("%d %s" % (now, line)).encode(UNICODE_ENCODING)
                _log._send_datagram(config.LOG_SERVER, _log.mts_sign(getattr(config, "LOG_SERVER_SECRET", None), payload))
            if getattr(config, "SYSLOG_SERVER", None):
                extension = "src=%s spt=%s dst=%s dpt=%s trail=%s ref=%s" % (event[2], event[3], event[4], event[5], _log._cef_escape(event[8], True), _log._cef_escape(event[10], True))
                payload = CEF_FORMAT.format(syslog_time=time.strftime("%b %d %H:%M:%S", time.localtime(now)), host=HOSTNAME,
                                            device_vendor=NAME, device_product="sensor", device_version=VERSION, signature_id="retro",
                                            name=_log._cef_escape(event[9]), severity={"low": 0, "medium": 1, "high": 2}[severity],
                                            extension=extension).encode(UNICODE_ENCODING)
                for endpoint in _log._endpoints(config.SYSLOG_SERVER):
                    _log._send_datagram(endpoint, payload)
            if getattr(config, "LOGSTASH_SERVER", None):
                payload = _log.event_json(event, severity, HOSTNAME).encode(UNICODE_ENCODING)
                for endpoint in _log._endpoints(config.LOGSTASH_SERVER):
                    _log._send_datagram(endpoint, payload)
            written += 1
        except Exception:
            if config.SHOW_DEBUG:
                traceback.print_exc()
    return written


def after_update(trails_file=None):
    """update_trails()'s hook: remember the set, hunt what is new, write the hits. Never raises."""

    try:
        try:
            result = record(trails_file)
        except sqlite3.DatabaseError as ex:
            if type(ex) is not sqlite3.DatabaseError:       # the subclasses are: locked, no space, ...
                raise
            print("[!] '%s' is damaged (%s), starting it over" % (history_path(trails_file), ex))
            os.remove(history_path(trails_file))
            result = record(trails_file)
        if not result or result["baseline"] or not result["new"]:
            return 0
        if not config.LOG_DIR or not os.path.isfile(os.path.join(config.LOG_DIR, META_DB_FILENAME)):
            return 0
        try:
            hits = hunt(result["new"], result["listed_at"])
        except Exception as ex:
            forget(result["new"], result["listed_at"], trails_file)
            print("[!] retro check put off to the next trail update: network memory could not be read ('%s')" % ex)
            return 0
        written = emit(hits, result["listed_at"])
        if hits:
            print("[!] %d newly listed trail(s) had been seen on this network before they were listed (written as events)" % len(set(_["trail"] for _ in hits)))
        if len(hits) > MAX_EVENTS:
            cut = sorted(set(_["trail"] for _ in hits[MAX_EVENTS:]) - set(_["trail"] for _ in hits[:MAX_EVENTS]))
            _log.log_error("%d retro detections are over the limit of %d for one update and were not written as events. Trails without any: %s" %
                           (len(hits) - MAX_EVENTS, MAX_EVENTS, " ".join(cut) or "none"))
        return written
    except Exception as ex:
        print("[!] retro check after the trail update failed ('%s')" % ex)
        return 0
