#!/usr/bin/env python3
# coding: utf-8
"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission

The Maltrail community: once a day, a server whose admin said yes (ENABLE_COMMUNITY) reports which PUBLIC trails
were hit the day before, and is told how many other networks saw the same ones.

What may leave is decided in one place, report(): a trail goes in only when the list of trails has it from
Maltrail's own public trails or from a public feed (PUBLIC). Own trails, names found by heuristics, local
addresses, sensors and times of day are never in it. The dashboard and 'maltrail community' show the very
same report that is sent.
"""

import csv
import gzip
import json
import os
import re
import threading
import time
import traceback

from core import common
from core import store
from core import verdict
from core.alert import parse_event_line
from core.log import log_error
from core.logfmt import events_in
from core.settings import config
from core.settings import UNICODE_ENCODING
from core.settings import USER_AGENT
from core.settings import VERSION

DEFAULT_URL = "https://community.sekuripy.hr"
STATE_FILE = "community.json"
CHECK_PERIOD = 60           # seconds
RETRY_PERIOD = 3600         # after a failed report
SPREAD = 6 * 3600           # the reports of a day arrive over this many hours after midnight, not all at once
MAX_TRAILS = 5000           # per report, the busiest first
MAX_FOLLOWED = 50000        # trails of a day kept in memory while its log is read
MAX_DEVICES = 1000

# The references of trails anybody can download: Maltrail's own (static) and those of feeds/ (tests/test_community.py
# compares). Not read from feeds/, where an admin may have put a feed of his own.
PUBLIC = frozenset(("static", "abuse.ch", "abuseipdb.com", "binarydefense.com", "blocklist.de", "botscout.com", "cinsscore.com", "dataplane.org", "dshield.org",
                    "emergingthreats.net", "gpf-comics.com", "greensnow.co", "ip.blackhole.monster", "ipnoise.sekuripy.hr", "malwaredomains.com", "myip.ms", "openphish.com",
                    "rulez.sk", "rutgers.edu", "socks-proxy.net", "sslproxies.org", "torproject.org", "turris.cz", "viriback.com"))

_lock = threading.Lock()        # the state file
_failed = {"at": 0, "why": None}
_wake = threading.Event()


def _path():
    return os.path.join(config.LOG_DIR, STATE_FILE)


def state():
    """{"id": ..., "date": last day reported, "at": when, "networks": how many take part, "seen": {trail: other networks}}"""

    try:
        with open(_path(), encoding="utf8") as f:
            retval = json.load(f)
        return retval if isinstance(retval, dict) else {}
    except (IOError, OSError, ValueError):
        return {}


def _save(content):
    with open(_path() + ".tmp", "w", encoding="utf8") as f:
        json.dump(content, f)
    os.replace(_path() + ".tmp", _path())


def _is_public(reference):
    """
    >>> _is_public("abuseipdb.com (+blocklist.de,dshield.org)"), _is_public("(custom)"), _is_public("(remote custom)"), _is_public("")
    (True, False, False, False)
    """

    names = [_ for _ in re.split(r"[\s(+,)]+", reference) if _]
    if "static" in names and (config.UPDATE_SERVER or config.STATIC_TRAILS_URL != _static_default()):
        return False        # somebody's own list has the same label
    return bool(names) and PUBLIC.issuperset(names)


def _static_default():
    from core import options
    return options.get("STATIC_TRAILS_URL").default


def _public_among(wanted):
    """Which of these trails are public?"""

    retval = set()
    try:
        with open(config.TRAILS_FILE, encoding=UNICODE_ENCODING, errors="replace", newline="") as f:
            for line in f:
                # splitting off the first field is ten times faster than csv, for millions of lines
                if line.split(",", 1)[0].strip('"') in wanted:
                    for row in csv.reader([line]):
                        if len(row) >= 3 and _is_public(row[2]):
                            retval.add(row[0])
    except (IOError, OSError):
        pass
    return retval


def report(date):
    """What is sent about one day, without the id that goes with it."""

    day, found = verdict.Day(), {}
    try:
        with open(os.path.join(config.LOG_DIR, "%s.log" % date), "rb") as f:
            for line in f:
                event = parse_event_line(line.decode(UNICODE_ENCODING, "replace"))
                threat = day.add(event) if event and "heuristic" not in event["reference"] and "custom" not in event["reference"] else None
                if threat is None or threat.norm not in found and len(found) >= MAX_FOLLOWED:
                    continue
                entry = found.setdefault(threat.norm, {"type": threat.type, "events": 0, "devices": set(), "threats": {}})
                entry["events"] += events_in(line)
                if len(entry["devices"]) < MAX_DEVICES:
                    entry["devices"].add(threat.dst if verdict.from_outside(threat) else threat.src)
                if len(entry["threats"]) < MAX_DEVICES:
                    entry["threats"][threat.key] = threat
    except (IOError, OSError):
        pass            # a day without an event has no log

    trails = []
    public = _public_among(set(found))
    for trail in sorted(public, key=lambda _: (-found[_]["events"], _))[:MAX_TRAILS]:
        entry = found[trail]
        threats = list(entry["threats"].values())
        landed = [verdict.landed(_) for _ in threats]
        trails.append({"trail": trail, "type": entry["type"], "events": entry["events"], "devices": len(entry["devices"]),
                       "inbound": all(verdict.from_outside(_) for _ in threats),
                       "connected": True if True in landed else None if None in landed else False})
    return {"version": VERSION, "date": date, "trails": trails}


def yesterday(now=None):
    # noon, so that a day of 23 or 25 hours does not matter
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    return time.strftime("%Y-%m-%d", time.localtime(time.mktime(time.strptime(today + " 12", "%Y-%m-%d %H")) - 86400))


def send(date):
    """Report one day. Returns the new state, raises ValueError with the reason when it did not arrive."""

    with _lock:
        present = state()
        ident = present.get("id") or os.urandom(16).hex()
        if not present.get("id"):
            _save({"id": ident})        # first: a second one after a lost answer would count as another network
    content = gzip.compress(json.dumps(dict(report(date), id=ident)).encode("utf8"))
    url, response = (config.COMMUNITY_URL or DEFAULT_URL).rstrip("/") + "/v1/report", {}
    text = common.retrieve_content(url, data=content, headers={"User-agent": USER_AGENT, "Content-Type": "application/json", "Content-Encoding": "gzip"}, response=response)
    try:
        answer = json.loads(text)
        networks, seen = int(answer["networks"]), dict((str(trail), int(count)) for trail, count in answer["seen"].items())
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError(common.last_retrieve_error or "HTTP %s, not the answer of a community server" % response.get("code"))
    present = {"id": ident, "date": date, "at": int(time.time()), "networks": networks, "seen": seen}
    with _lock:
        if config.ENABLE_COMMUNITY:
            _save(present)
    return present


def seen(trail):
    """{"others": how many other networks reported this trail, "networks": how many take part}, or None"""

    if not config.ENABLE_COMMUNITY:
        return None
    present = _cached()
    others = present.get("seen", {}).get(trail)
    return {"others": others, "networks": present.get("networks")} if others else None


_cache = {"sig": None, "state": {}}


def _cached():
    try:
        info = os.stat(_path())
        sig = (info.st_mtime, info.st_size, info.st_ino)
    except OSError:
        return {}
    if _cache["sig"] != sig:
        _cache.update(state=state(), sig=sig)
    return _cache["state"]


def status():
    """For the Settings page and the command line."""

    present = state()
    return {"answered": config.ENABLE_COMMUNITY is not None, "on": bool(config.ENABLE_COMMUNITY), "date": present.get("date"), "at": present.get("at"), "networks": present.get("networks"),
            "problem": _failed["why"] if config.ENABLE_COMMUNITY else None, "url": config.COMMUNITY_URL or DEFAULT_URL}


def forget():
    """The id goes with the consent: whoever joins again is a new network."""

    with _lock:
        try:
            os.unlink(_path())
        except OSError:
            pass


def step(now=None):
    """One look at whether there is something to do. Returns True when a report was sent."""

    now = time.time() if now is None else now
    if not config.ENABLE_COMMUNITY:
        if os.path.exists(_path()):
            forget()
        _failed.update(at=0, why=None)
        return False
    present, date = state(), yesterday(now)
    if present.get("date") and present["date"] >= date or now - _failed["at"] < RETRY_PERIOD and now >= _failed["at"]:
        return False
    if present.get("date"):         # the first one goes at once, so that one sees that it works
        clock = time.localtime(now)
        if clock.tm_hour * 3600 + clock.tm_min * 60 < int(present["id"][:8], 16) % SPREAD:
            return False
    try:
        send(date)
    except (ValueError, IOError, OSError) as ex:
        _failed.update(at=now, why="%s" % ex)
        log_error("the community report could not be sent (%s)" % ex, single=True)
        return False
    _failed.update(at=0, why=None)
    return True


def wake():
    """The setting has changed: look now, not in a minute."""

    _failed.update(at=0, why=None)
    _wake.set()


def start():
    def run():
        while True:
            try:
                step()
            except Exception as ex:
                log_error("community: %s: %s" % (type(ex).__name__, ex), single=True)
                if config.SHOW_DEBUG:
                    traceback.print_exc()
            _wake.wait(CHECK_PERIOD)
            _wake.clear()

    if config.ENABLE_COMMUNITY:
        print("[i] taking part in the Maltrail community ('maltrail community' shows what is sent)")
    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()
