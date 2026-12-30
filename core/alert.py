#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import collections
import json
import os
import threading
import time
import traceback
import urllib.parse

from core import channels
from core import logfmt
from core import notify
from core import users
from core import verdict
from core.log import load_sensor_status
from core.log import read_local_heartbeats
from core.log import log_error
from core.log import save_sensor_status
from core.log import saved_problems
from core.log import sensor_problem
from core.log import sensor_stale
from core.log import sensor_status
from core.settings import config
from core.settings import ALERT_POLL_PERIOD
from core.settings import SENSOR_DROP_ALERT
from core.settings import SENSOR_DROP_WINDOW
from core.settings import SENSOR_FORGET_AFTER
from core.settings import MAX_ALERT_QUEUE
from core.settings import ALERT_SEVERITY_ORDER
from core.settings import MAX_ALERT_THROTTLE_KEYS
from core.settings import UNICODE_ENCODING
from core.verdict import another_got_through
from core.verdict import threat_key

# Outbound notification for events worth waking someone up for.
#
# It tails the daily event log rather than hooking the event path, because there is no single event
# path to hook: a local Rust sensor writes its own log file, and a remote one arrives as a UDP datagram
# handled in log.py. The log file is the one place every event passes through, whoever produced it.
#
# Severity comes from REMOTE_SEVERITY_REGEX, the same classification SYSLOG_SERVER and
# LOGSTASH_SERVER already use, so an operator tunes one regex, not two.

_throttle = {}
_throttle_lock = threading.Lock()

# The event log's fields after the leading quoted timestamp. safe_value() writes them CSV-style with
# a space delimiter, so a value containing a space (an info like "apt darkhotel (malware)") is
# quoted - which is why this parses with csv rather than str.split().
_FIELDS = ("time", "sensor", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference")


def parse_event_line(line):
    """One event-log line -> dict, or None when it is not one.

    >>> event = parse_event_line('"2026-01-01 10:00:00.000000" box 10.0.0.5 4421 8.8.8.8 53 UDP DNS evil.biz "apt x (malware)" (static)')
    >>> event["src_ip"], event["type"], event["trail"], event["info"]
    ('10.0.0.5', 'DNS', 'evil.biz', 'apt x (malware)')
    >>> parse_event_line("garbage") is None
    True

    A JSON line (LOCAL_LOG_FORMAT json) reads the same way:

    >>> event = parse_event_line('{"timestamp": 1767261600, "time": "2026-01-01 10:00:00.000000", "sensor": "box", "severity": "medium", "src_ip": "10.0.0.5", "src_port": 4421, "dst_ip": "8.8.8.8", "dst_port": 53, "proto": "UDP", "type": "DNS", "trail": "evil.biz", "info": "apt x (malware)", "reference": "(static)"}')
    >>> event["src_ip"], event["type"], event["trail"], event["info"]
    ('10.0.0.5', 'DNS', 'evil.biz', 'apt x (malware)')
    """

    values = logfmt.fields(line.rstrip("\r\n"))
    if values is None:
        return None

    event = dict(zip(_FIELDS, values))
    # A JSON line carries the severity the writer computed. Prefer it: recomputing here would use
    # THIS process's REMOTE_SEVERITY_REGEX, which is not necessarily the one the event was rated
    # with, and an alert threshold is exactly where that difference would show up.
    event["severity"] = logfmt.severity_of_line(line) or verdict.severity(event)
    # A time that does not start with a digit already falls back to 0; one that starts with a
    # digit but does not parse ("2026-13-45 ...") used to raise ValueError instead, out of a
    # function whose contract is "-> dict, or None when it is not one". Same fallback for both.
    try:
        event["timestamp"] = (int(time.mktime(time.strptime(event["time"].split('.')[0], "%Y-%m-%d %H:%M:%S")))
                              if event["time"][:1].isdigit() else 0)
    except (ValueError, OverflowError):
        event["timestamp"] = 0
    return event


def _murmur3(text, seed=13):
    # engine.js:murmur3 hashes the low byte of each UTF-16 code unit, so this does too
    data = bytearray(text.encode("utf-16-le")[0::2])
    c1, c2, h1, n = 0xcc9e2d51, 0x1b873593, seed, len(data)
    rotl = lambda x, r: ((x << r) | (x >> (32 - r))) & 0xffffffff
    for i in range(0, n - n % 4, 4):
        k1 = data[i] | data[i + 1] << 8 | data[i + 2] << 16 | data[i + 3] << 24
        k1 = (rotl((k1 * c1) & 0xffffffff, 15) * c2) & 0xffffffff
        h1 = (rotl(h1 ^ k1, 13) * 5 + 0xe6546b64) & 0xffffffff
    k1, tail = 0, n - n % 4
    for j in reversed(range(n % 4)):
        k1 = k1 << 8 | data[tail + j]
    if n % 4:
        h1 ^= (rotl((k1 * c1) & 0xffffffff, 15) * c2) & 0xffffffff
    h1 ^= n
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    return h1 ^ (h1 >> 16)


def threat_uid(event):
    """The threat id the dashboard shows for this event's threat (engine.js:threatUID)."""

    key, info = threat_key(event), event.get("info", "")
    hexed = "%x" % _murmur3(key)
    if " dns exhaustion " in info:
        return hexed.zfill(6)[:6] + "N0"
    if " dga " in info:
        return hexed.zfill(6)[:6] + "D0"
    return hexed.zfill(8)


def _in_order(severity):
    severity = (severity or "high").strip().lower()
    return severity if severity in ALERT_SEVERITY_ORDER + ("none",) else "high"


def wanted(event, channel):
    """Is this event at or above the channel's severity?"""

    minimum = _in_order(channel["severity"])
    return minimum != "none" and ALERT_SEVERITY_ORDER.index(event["severity"]) >= ALERT_SEVERITY_ORDER.index(minimum)


def throttled(event, now=None, channel=""):
    """True when the same threat, on the same day, was already sent there inside ALERT_THROTTLE seconds.

    Keyed on the threat (threat_key), not the line, so a changing port, timestamp or heuristic
    spelling does not defeat it; and on the day, because that is what the dashboard shows - a
    threat still going after midnight is a threat of the new day there, and gets a message here.
    """

    try:
        period = int(config.ALERT_THROTTLE)
    except (TypeError, ValueError):
        period = 0
    if period <= 0:
        return False

    now = time.time() if now is None else now
    key = (str(event.get("time", ""))[:10], (channel and channel + "\x01") + threat_key(event) + ("\x01through" if another_got_through(event) else ""))

    with _throttle_lock:
        last = _throttle.get(key)
        if last is not None and now - last < period:
            return True

        # Bounded: an estate under a scan storm must not turn this dict into the process's memory
        # ceiling. Oldest first, same shape as the event-throttle table in the sensor.
        if len(_throttle) >= MAX_ALERT_THROTTLE_KEYS:
            for old in sorted(_throttle, key=_throttle.get)[:len(_throttle) // 4 or 1]:
                del _throttle[old]

        _throttle[key] = now
        if key[1].endswith("\x01through"):      # told as connected: what it does next is no news
            _throttle[(key[0], key[1][:-len("\x01through")])] = now
        return False


# ---- what a message says ----

_ACTS = {"DNS": "looked up", "URL": "opened", "HTTP": "opened", "UA": "used a known bad program:", "PATH": "asked for"}


def _shorter(text, limit=120):
    return text if len(text) <= limit else text[:limit - 1] + u"\u2026"


def link(event):
    """The threat in the dashboard. Its search finds the id."""

    return "%s/#date=%s&q=%s" % (_dashboard(), str(event.get("time", ""))[:10], threat_uid(event))


def _dashboard():
    # of the running configuration, which with '-c' is not what the settings say
    return users.dashboard(dict((name, "" if config.get(name) is None else "%s" % config.get(name)) for name in ("DASHBOARD_URL", "HTTP_ADDRESS", "HTTP_PORT", "USE_SSL")))


def message(event, threat=None):
    """What core/notify.py sends for an event: a sentence, how it ended, the facts, a link."""

    src, trail, info = threat.src if threat else event["src_ip"], event["trail"], event["info"]
    if src == "-":
        title = "Seen here before it was listed: %s: %s" % (_shorter(verdict.full_name(trail)), info)
    elif verdict.from_outside(threat) if threat else verdict.outside(src):
        title = "%s reached %s: %s" % (src, event["dst_ip"], info) if threat and verdict.is_noise(threat) else "%s sent %s a suspicious request: %s" % (src, event["dst_ip"], info)
    elif verdict.is_infected(info):
        title = "%s looks infected: %s" % (src, _shorter(trail.partition(" (")[2].rstrip(")")))
    else:
        # a name as it was asked for: the threat of '(shop).xin' is 'xin', which says nothing
        what = verdict.full_name(trail) if event["type"] == "DNS" else threat.norm if threat and threat.norm not in ("", "*") else trail
        title = "%s %s %s: %s" % (src, "contacted" if threat and "connected" in threat.facts else _ACTS.get(event["type"], "contacted"), _shorter(what), info)
    return {
        "kind": "threat", "title": title, "severity": event["severity"], "link": link(event),
        "text": "%s\nMute this alert: %s/settings#mute=%s" % (verdict.sentence(threat) + "\n" if threat else "", _dashboard(), urllib.parse.quote("%s;%s" % (threat.src, verdict.subject(event, verdict.normalized(trail))) if threat else "%s;%s" % (src, trail), safe="")),
        "fields": [("Trail", trail), ("Found by", "%s %s" % (info, event["reference"])), ("From", "%s:%s" % (src, event["src_port"]) if event["src_port"] not in ("-", "") else src),
                   ("To", "%s:%s" % (event["dst_ip"], event["dst_port"]) if event["dst_port"] not in ("-", "") else event["dst_ip"]),
                   ("Seen", "%s by %s" % (event["time"].split(".")[0], event["sensor"])), ("Threat", threat_uid(event))],
        "event": dict(event, threat=threat_uid(event)),
    }


# ---- delivery: a queue and a thread for each channel, so that a dead one holds back nobody else ----

# How long a failing channel waits before the next attempt, doubling up to the cap.
RETRY_MIN, RETRY_MAX = 1, 60
# A message that is refused for what it says is given up after REFUSED_TRIES: kept at the head of the queue,
# it held back every later one, across restarts too. Refused settings are different, they get corrected.
REFUSED_TRIES = 3
# A channel that keeps failing is reported at most this often, not once per attempt.
FAILURE_REPORT_PERIOD = 3600


class Outbox(object):
    def __init__(self, ident):
        self.ident = ident
        self.queue = collections.deque()    # oldest first
        self.changed = threading.Condition()
        self.thread = None
        self.status = {"sent": 0, "dropped": 0, "failures": 0, "last_error": None, "last_sent": None}
        # The outage being reported: when it started, when it was last reported, and the drop counter at
        # its start - so a line says how many alerts THIS outage has cost, not the process's lifetime.
        self.outage = {"since": None, "reported": 0, "dropped": 0, "told": 0}

    def channel(self):
        return next((_ for _ in channels.active() if _["id"] == self.ident), None)

    def put(self, content):
        with self.changed:
            if len(self.queue) >= MAX_ALERT_QUEUE:
                self.queue.popleft()
                self.status["dropped"] += 1
            self.queue.append(content)
            self.changed.notify()
            if self.thread is None:
                self.thread = threading.Thread(target=self.run)
                self.thread.daemon = True
                self.thread.start()

    def done(self, content, counter):
        with self.changed:
            if self.queue and self.queue[0] is content:
                self.queue.popleft()
            self.status[counter] += 1

    def failed(self, error, now):
        """One failed attempt: count it, and say so - at the start, at the first drop, then hourly."""

        outage, status = self.outage, self.status
        status["failures"] += 1
        status["last_error"] = error
        if outage["since"] is None:
            outage.update(since=now, reported=None, dropped=status["dropped"], told=0)
        dropped = status["dropped"] - outage["dropped"]
        if outage["reported"] is None or now - outage["reported"] >= FAILURE_REPORT_PERIOD or (dropped and not outage["told"]):
            outage.update(reported=now, told=dropped)
            log_error("alert channel '%s' failed (%s); %d alert(s) waiting, %d dropped (queue full at %d, oldest first), retrying" % (self.name(), error, len(self.queue), dropped, MAX_ALERT_QUEUE))

    def recovered(self):
        outage, status = self.outage, self.status
        if outage["since"] is not None:
            dropped = status["dropped"] - outage["dropped"]
            log_error("alert channel '%s' delivering again after %d failed attempt(s)%s" % (self.name(), status["failures"], "; %d alert(s) were dropped" % dropped if dropped else ""))
            outage["since"], status["failures"], status["last_error"] = None, 0, None

    def name(self):
        return (self.channel() or {}).get("name") or self.ident

    def run(self):
        """Send in order; on failure keep the message and retry with a growing delay."""

        delay, refused = RETRY_MIN, 0
        while True:
            with self.changed:
                while not self.queue:
                    self.changed.wait()
                content = self.queue[0]

            channel, now = self.channel(), time.time()
            if channel is None:             # removed or switched off
                with self.changed:
                    self.queue.clear()
                continue
            try:
                notify.send(channel["kind"], channel["settings"], content)
            except Exception as ex:
                settings, error = getattr(ex, "settings", False), "%s" % ex
                self.failed(error, now)
                refused = refused + 1 if getattr(ex, "permanent", not isinstance(ex, notify.Failed)) and not settings else 0
                if refused >= REFUSED_TRIES or (refused and "the others got" in error):
                    self.done(content, "dropped")
                    log_error("alert channel '%s' refused a message (%s), given up: %s" % (self.name(), error, content.get("title")))
                    delay, refused = RETRY_MIN, 0
                    continue
                time.sleep(max(delay, getattr(ex, "retry_after", None) or 0))
                delay = min(delay * 2, RETRY_MAX)
                continue
            self.done(content, "sent")
            self.status["last_sent"] = now
            self.recovered()
            delay, refused = RETRY_MIN, 0


_outboxes = {}
_outboxes_lock = threading.Lock()


def outbox(ident):
    with _outboxes_lock:
        if ident not in _outboxes:
            _outboxes[ident] = Outbox(ident)
        return _outboxes[ident]


def deliver(content, channel):
    """Queue a message for one channel. Never raises: an outage must not stop the server or the tailer."""

    outbox(channel["id"]).put(content)
    return True


def send(event, channel, threat=None):
    return deliver(message(event, threat), channel)


def delivery_status():
    """For every channel in force: sent, dropped (queue full or refused), consecutive failures, last error, queued."""

    ids = [_["id"] for _ in channels.active()]
    with _outboxes_lock:
        boxes = [_ for _ in _outboxes.values() if _.ident in ids]
    each = dict((_.ident, dict(_.status, queued=len(_.queue))) for _ in boxes)
    total = {"sent": 0, "dropped": 0, "failures": 0, "last_error": None, "last_sent": None, "queued": 0}
    for status in each.values():
        for key in ("sent", "dropped", "failures", "queued"):
            total[key] += status[key]
        total["last_error"] = status["last_error"] or total["last_error"]
        total["last_sent"] = max(status["last_sent"] or 0, total["last_sent"] or 0) or None
    return dict(total, channels=each)


# ---- which events ----
#
# At once when the severity is reached, unless denoise hides it. Whatever is lower counts for a channel with `landed` when it is what
# the dashboard shows with denoise, novel and landed on: not noise, not seen on an earlier day, and it got
# through. How a threat ended can be written after it, so such a one is watched for LANDED_WAIT seconds.

LANDED_WAIT = 60
_watched = collections.OrderedDict()    # threat key -> (event, threat, until)
_day = {"date": None, "day": None, "previous": None}
_known = {"date": None, "keys": None}


def _threat_of(event):
    date = str(event.get("time", ""))[:10]
    if _day["date"] is None or date > _day["date"]:
        _day.update(date=date, previous=(_day["date"], _day["day"]) if _day["day"] else None, day=verdict.Day())
    if date == _day["date"]:
        return _day["day"].add(event)
    if _day["previous"] and date == _day["previous"][0]:
        return _day["previous"][1].add(event)


def _novel(event):
    """Not seen on the days before, by the rule and from the logs of the dashboard's 'novel'."""

    from core import httpd      # it imports this module
    date = str(event.get("time", ""))[:10]
    if _known["date"] != date:
        _known.update(date=date, keys=httpd.seen_before(date))
    return httpd.seen_key(event["trail"], event["info"]) not in _known["keys"]


def process(line):
    """Take one log line in. Returns True when a message was queued."""

    event = parse_event_line(line)
    if event is None:
        return False
    threat, sent = _threat_of(event), False
    from core import community  # it imports this module
    norm = verdict.normalized(event["trail"])       # not threat.norm: a family has several names
    if threat and community.is_false_alarm(norm, event["reference"]):
        return False
    if channels.muted(config.ALERT_MUTED, threat.src if threat else event["src_ip"], verdict.subject(event, norm) if threat else event["trail"]):
        return False
    if threat and (verdict.is_noise(threat) or verdict.is_background(threat)):      # what the dashboard's denoise hides rings nobody's phone
        return False
    waiting = False
    for channel in channels.active():
        if wanted(event, channel):
            if not throttled(event, channel=channel["id"]):
                sent = send(event, channel, threat) or sent
        elif channel["landed"]:
            waiting = True
    if waiting and threat:
        _watched[threat.key] = (event, threat, time.time() + LANDED_WAIT)
        while len(_watched) > MAX_ALERT_QUEUE:
            _watched.popitem(last=False)
    return sent


def check_landed(now=None):
    """Alert on what got through meanwhile. Returns the number of alerts."""

    now, sent = time.time() if now is None else now, 0
    for key, (event, threat, until) in list(_watched.items()):
        if verdict.landed(threat):
            del _watched[key]
            if _novel(event):
                for channel in channels.active():
                    if channel["landed"] and not wanted(event, channel) and not throttled(event, now, channel["id"]):
                        sent += bool(send(event, channel, threat))
        elif now > until:
            del _watched[key]
    return sent


# ---- the daily summary ----

_summaries = {}         # channel id -> the date its last summary was sent on


def summary(date, day):
    """A message about one day, from its threats (verdict.Day)."""

    from core import community
    threats = [_ for _ in day.threats.values() if not verdict.is_noise(_) and not verdict.is_background(_) and not all(community.is_false_alarm(name, _.ref) for name in _.names)] if day else []
    tor = [_ for _ in day.threats.values() if verdict.is_tor_visit(_)] if day else []
    threats += tor[:1] if len(tor) >= verdict.TOR_THRESH else []    # one, as the dashboard counts them
    ranks = [(threat, "low" if threat.low else "medium" if threat.medium else "high") for threat in threats]
    count = dict((severity, sum(1 for _ in ranks if _[1] == severity)) for severity in ALERT_SEVERITY_ORDER)
    through = [_ for _ in ranks if verdict.landed(_[0]) and _novel_on(date, _[0])]
    through.sort(key=lambda _: -ALERT_SEVERITY_ORDER.index(_[1]))
    silent = sorted(_silent)
    title = "%s: %d threat%s, %d of them new and got through" % (date, len(threats), "" if len(threats) == 1 else "s", len(through)) if threats else "%s: nothing found" % date
    # every high one, then what is new at medium, then what got through: one line for a device and what it did
    groups = collections.OrderedDict()
    for threat, severity in [_ for _ in ranks if _[1] == "high"] + [_ for _ in ranks if _[1] == "medium" and _novel_on(date, _[0])] + through:
        group = groups.setdefault((severity, threat.src, threat.info), [])
        if threat not in group:
            group.append(threat)
    lines = []
    for (severity, src, info), group in sorted(groups.items(), key=lambda _: (-ALERT_SEVERITY_ORDER.index(_[0][0]), -len(_[1])))[:10]:
        first = next((_ for _ in group if verdict.landed(_)), group[0])     # if one of them got through, that one
        names = sum(len(_.names) for _ in group)
        lines.append("%s: %s %s %s%s. %s" % (severity, src, "reached" if verdict.from_outside(first) else "contacted" if verdict.landed(first) else "asked for" if first.type == "DNS" else "tried",
                                         _shorter("%s (%s)" % (verdict.full_name(first.trail) if first.type == "DNS" else first.trail, info), 160), " and %d more" % (names - 1) if names > 1 else "", verdict.sentence(first).split(". ")[0]))
    if len(groups) > 10:
        lines.append("and %d more" % (len(groups) - 10))
    lines += ["Silent sensor: %s" % _ for _ in silent]
    from core import release
    newer = release.notice()
    if newer:
        lines.append("Maltrail %s is available: %s" % (newer["version"], newer["url"]))
    return {"kind": "summary", "title": title, "text": "\n".join(lines), "severity": "high" if count["high"] or silent else "low", "link": "%s/#date=%s" % (_dashboard(), date),
            "fields": [("High", "%d" % count["high"]), ("Medium", "%d" % count["medium"]), ("Low", "%d" % count["low"])]}


def _novel_on(date, threat):
    from core import httpd
    return any(httpd.seen_key(_, threat.info) not in httpd.seen_before(date) for _ in threat.names.values())


def check_summaries(now=None):
    """Yesterday's, at the time each channel wants it. Returns the number sent."""

    now, sent, built = time.time() if now is None else now, 0, None
    today, clock = time.strftime("%Y-%m-%d", time.localtime(now)), time.strftime("%H:%M", time.localtime(now))
    for channel in channels.active():
        if not channel["summary"]:
            continue
        last = _summaries.get(channel["id"])
        if last is None:        # just set up: the first one comes when its time comes, not at once
            _summaries[channel["id"]] = today if clock >= channel["summary"] else ""
        elif last != today and clock >= channel["summary"]:
            _summaries[channel["id"]] = today
            if built is None:
                # noon, so that a day of 23 or 25 hours does not matter
                yesterday = time.strftime("%Y-%m-%d", time.localtime(time.mktime(time.strptime(today + " 12", "%Y-%m-%d %H")) - 86400))
                built = summary(yesterday, _read_day(yesterday))
            sent += bool(deliver(built, channel))
    return sent


def _read_day(date):
    """The day's threats: from what was followed as it happened, or from the log."""

    # ponytail: a log of 1M events takes some 20 s here, in the tailer's thread. Keep per-day totals if that ever hurts
    day = verdict.Day()
    try:
        with open(os.path.join(config.LOG_DIR, "%s.log" % date), "rb") as f:
            for line in f:
                event = parse_event_line(line.decode(UNICODE_ENCODING, "replace"))
                if event:
                    day.add(event)
    except (IOError, OSError):
        return None
    return day


def _log_path(sec=None):
    localtime = time.localtime(time.time() if sec is None else sec)
    return os.path.join(config.LOG_DIR, "%d-%02d-%02d.log" % (localtime.tm_year, localtime.tm_mon, localtime.tm_mday))


def _tail_once(state, now=None):
    """Read whatever is new in today's log. `state` is a dict of {path, offset}.

    After midnight yesterday's log is read to its end first, and for PREVIOUS_LOG_PERIOD more: the
    last second of a day, and an event that arrives late, are written to it after the day changed."""

    now = time.time() if now is None else now
    path = _log_path(now)
    if state.get("path") not in (None, path):
        state["previous"] = dict((key, state.get(key)) for key in ("path", "inode", "offset"))
        state["previous"]["until"] = now + PREVIOUS_LOG_PERIOD

    sent, previous = 0, state.get("previous")
    if previous:
        before = previous["offset"]
        sent = _read_new(previous, previous["path"])
        if now > previous["until"] and previous["offset"] == before:
            del state["previous"]
    return sent + _read_new(state, path)


def _read_new(state, path):
    if path != state.get("path"):
        # A new day, or the first pass. Start at the END on the first pass: a restart must not
        # replay a day's worth of events as a day's worth of pages.
        state["offset"] = os.path.getsize(path) if (state.get("path") is None and os.path.isfile(path)) else 0
        state["path"] = path
        state["inode"] = None

    try:
        stat = os.stat(path)
    except OSError:
        return 0                    # not created yet today

    # Rotation, two shapes. `mv log log.1 && touch log` keeps the size but changes the INODE;
    # truncating in place keeps the inode but shrinks the size. Checking only one of them loses
    # events after the other. (A truncate that lands on exactly the same size is undetectable
    # from metadata and is not defended against.)
    if state.get("inode") not in (None, stat.st_ino):
        state["offset"] = 0
    state["inode"] = stat.st_ino

    size = stat.st_size
    if size < state["offset"]:
        state["offset"] = 0
    if size == state["offset"]:
        state.pop("resume", None)   # caught up
        return 0

    sent = 0
    with open(path, "rb") as f:
        f.seek(state["offset"])
        data = f.read(min(size - state["offset"], MAX_TAIL_READ))   # a long backlog is read over several passes
    cut = data.rfind(b'\n')
    if cut < 0:
        if len(data) == MAX_TAIL_READ:      # no line is that long: a hole a crash left in the file
            state["offset"] += len(data)
        return 0                    # a partial line; wait for the rest

    budget = state.get("resume")
    for raw in data[:cut].split(b'\n'):
        state["offset"] += len(raw) + 1
        if not raw:
            continue
        try:
            if process(raw.decode(UNICODE_ENCODING, "replace")):
                sent += 1
        except Exception:
            if config.SHOW_DEBUG:
                traceback.print_exc()
        if budget is not None and sent >= budget:
            break

    if budget is not None:
        state["resume"] -= sent
        if state["resume"] <= 0:
            # The catch-up after a restart has alerted as much as one full queue: the rest of what
            # was written while the server was down is skipped, to the last complete line.
            with open(path, "rb") as f:
                f.seek(max(state["offset"], size - 65536))
                tail = f.read(size - f.tell())
            skipped = size - len(tail) + tail.rfind(b'\n') + 1 - state["offset"]
            if skipped > 0:
                state["offset"] += skipped
                log_error("alert catch-up after restart stopped at %d alert(s); %d byte(s) of '%s' skipped" % (MAX_ALERT_QUEUE, skipped, path))
            state.pop("resume")

    return sent


# Where the tailer is, and the alerts still waiting, kept in LOG_DIR so a restart neither loses the
# queue nor skips what was written to today's log while the server was down (a local sensor writes
# the log directly). Written like sensors.json: atomic replace, at most every TAIL_SAVE_PERIOD - but
# at once after a message and by keep(), or a restart within that time sent the message again.
TAIL_STATE_FILE = "alerts.json"
TAIL_SAVE_PERIOD = 5
MAX_TAIL_READ = 16 * 1024 * 1024
PREVIOUS_LOG_PERIOD = 3600
# ponytail: the newest threats only, so a scan storm does not rewrite 10,000 keys every 5 s on an SD card
MAX_SAVED_THROTTLE = 1000
_tail_saved = {"at": 0, "sig": None}
_tail = {"state": None}
_tail_lock = threading.Lock()       # held for a pass: saved in the middle of one, an event read but not alerted on would be skipped


def keep():
    """Just before the server ends or starts over: what has been sent is not sent again."""

    if _tail["state"] is not None and _tail_lock.acquire(timeout=3):       # not released: no pass after this one
        _save_tail(_tail["state"], last=True)


def _save_tail(state, now=None, last=False):
    now = time.time() if now is None else now
    with _outboxes_lock:
        boxes = list(_outboxes.values())
    queues = {}
    for box in boxes:
        with box.changed:
            if box.queue:
                queues[box.ident] = list(box.queue)
    alerts = (sorted((_.ident, _.status["sent"], _.status["dropped"], len(_.queue)) for _ in boxes), sorted(_summaries.items()))
    sig = (alerts, state.get("path"), state.get("inode"), state.get("offset"), (state.get("previous") or {}).get("offset"))
    if sig == _tail_saved["sig"] or not last and _tail_saved["sig"] and _tail_saved["sig"][0] == alerts and now - _tail_saved["at"] < TAIL_SAVE_PERIOD:
        return False
    path = os.path.join(config.LOG_DIR, TAIL_STATE_FILE)
    with _throttle_lock:
        throttle = sorted(((when, day, key) for (day, key), when in _throttle.items()), reverse=True)[:MAX_SAVED_THROTTLE]
    try:
        with open(path + ".tmp", "w") as f:
            json.dump({"path": state.get("path"), "inode": state.get("inode"), "offset": state.get("offset"), "previous": state.get("previous"), "throttle": throttle, "queues": queues, "summaries": _summaries}, f)
        os.replace(path + ".tmp", path)
    except (IOError, OSError) as ex:
        log_error("unable to write '%s' (%s)" % (path, ex), single=True)
    _tail_saved.update(at=now, sig=sig)
    return True


def _load_tail():
    """The tailer's starting state: resume the log where the last run stopped, if it is still the same
    file. Stopped on an earlier day, today's log is read from its start, after the rest of
    yesterday's. A first start or a rotated file starts at its end. The saved queue is put back
    either way, and so is what ALERT_THROTTLE holds back."""

    state = {"path": None, "offset": 0}
    try:
        with open(os.path.join(config.LOG_DIR, TAIL_STATE_FILE)) as f:
            saved = json.load(f)
        queues = dict((ident, [_ for _ in queue if isinstance(_, dict)][-MAX_ALERT_QUEUE:]) for ident, queue in (saved.get("queues") or {}).items())
        summaries = dict((str(ident), str(date)) for ident, date in (saved.get("summaries") or {}).items())
        path, inode, offset = saved.get("path"), saved.get("inode"), saved.get("offset")
        previous = saved.get("previous")
        throttle = dict(((str(day), str(key)), float(when)) for when, day, key in saved.get("throttle") or [])
    except Exception:
        return state

    with _throttle_lock:
        _throttle.update(throttle)

    _summaries.update(summaries)
    for ident in set(queues) & set(_["id"] for _ in channels.active()):
        for content in queues[ident]:
            outbox(ident).put(content)

    def resume(path, inode, offset):
        try:
            stat = os.stat(path)
        except (OSError, TypeError):
            return None
        if stat.st_ino != inode or not isinstance(offset, int) or not 0 <= offset <= stat.st_size:
            return None
        if offset < stat.st_size:
            log_error("alert tailer resuming '%s': %d byte(s) written while the server was down" % (path, stat.st_size - offset))
        # A resume alerts on at most one queue's worth (MAX_ALERT_QUEUE) of each log's backlog.
        return {"path": path, "inode": inode, "offset": offset, "resume": MAX_ALERT_QUEUE}

    now = time.time()
    today, yesterday = _log_path(now), _log_path(now - 86400)
    if path == today:
        state.update(resume(path, inode, offset) or {})
        if isinstance(previous, dict) and previous.get("path") == yesterday:
            state["previous"] = resume(yesterday, previous.get("inode"), previous.get("offset"))
    elif isinstance(path, str) and os.path.basename(path) < os.path.basename(today):
        state.update(path=today, inode=None, offset=0, resume=MAX_ALERT_QUEUE)
        if path == yesterday:
            state["previous"] = resume(path, inode, offset)
    if state.get("previous"):
        state["previous"]["until"] = now + PREVIOUS_LOG_PERIOD
    return state


# ---- sensor liveness: a sensor that stops sending heartbeats is itself an alert ----
#
# A dead sensor and a quiet network look the same in the event log, so silence is checked here,
# against the heartbeat table (core/log.py), and reported ONCE when it starts and once when it
# ends. Which sensors were already reported is kept in LOG_DIR/sensors.json with the table, so a
# restart neither forgets a sensor that died before it nor reports it a second time.
_silent = set()
_liveness = {"saved": 0, "known": set()}
# A sensor that is up but dropping packets is partly blind, and nothing else shows it: per sensor,
# the (time, captured, dropped) its current SENSOR_DROP_WINDOW started from, and who is alerted on.
_drops = {}
_dropping = set()
_problems = {}      # {sensor: what sensor_problem() last said}


def _sensor_alert(row, silent, now, info=None):
    """Report a sensor problem starting (`silent`) or ending: error.log always, the webhook when set.
    Without `info` the problem is silence."""

    if not info and silent:
        info = "sensor silent since %s (no heartbeat for %d min)" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["last_seen"])), max(0, now - row["last_seen"]) // 60)
    elif not info:
        info = "sensor reporting again"
    log_error("sensor '%s' (%s): %s" % (row["sensor"], row.get("address") or "-", info))

    # Severity and ALERT_THROTTLE gate detections, and a dead sensor is not a "low" detection - it is
    # every detection stopping. So only the channel's own switch counts here.
    for channel in channels.active():
        if channel["sensors"]:
            deliver(sensor_message(row, silent, now, info), channel)


def test_message():
    return {"kind": "test", "title": "A test from Maltrail", "severity": "low", "link": _dashboard() + "/", "text": "Alerts sent to this channel arrive.", "fields": []}


def sensor_message(row, silent, now, info):
    event = dict.fromkeys(_FIELDS, "-")
    event.update(timestamp=int(now), time=time.strftime("%Y-%m-%d %H:%M:%S.000000", time.localtime(now)),
                 sensor=row["sensor"], severity="high" if silent else "medium", src_ip=row.get("address") or "-",
                 type="SENSOR", trail=row["sensor"], info=info, reference="(liveness)")
    return {"kind": "sensor", "title": "Sensor %s: %s" % (row["sensor"], info), "severity": event["severity"], "link": _dashboard() + "/",
            "text": "Nothing is detected there until it is back." if silent and "silent" in info else "", "fields": [("Sensor", row["sensor"]), ("Address", row.get("address") or "-")],
            "event": dict(event, threat=threat_uid(event))}


def check_sensors(now=None):
    """Alert on sensors that went silent or came back, and persist the table. Returns the alerts sent."""

    now = int(time.time() if now is None else now)
    read_local_heartbeats()
    # A sensor silent past SENSOR_FORGET_AFTER is taken as retired: not alerted on, not kept.
    rows = [_ for _ in sensor_status() if now - _.get("last_seen", 0) < SENSOR_FORGET_AFTER]
    names, alerts = set(_["sensor"] for _ in rows), 0
    for row in rows:
        stale = sensor_stale(row, now)
        if stale != (row["sensor"] in _silent):
            (_silent.add if stale else _silent.discard)(row["sensor"])
            _sensor_alert(row, stale, now)
            alerts += 1
        # A silent sensor's counters are frozen, which would read as "no longer dropping".
        if not stale:
            alerts += _check_drops(row, now) + _check_problem(row, now)
    _silent.intersection_update(names)
    _dropping.intersection_update(names)
    for name in set(_problems) - names:
        del _problems[name]

    if alerts or names != _liveness["known"] or (rows and now - _liveness["saved"] >= 60):
        save_sensor_status(rows, _silent, _problems)
        _liveness.update(saved=now, known=names)
    return alerts


def _check_problem(row, now):
    """Alert once when a sensor reports but cannot do its job, and once when it can again. Returns the alerts sent."""

    what, info = sensor_problem(row) or (None, None)
    if what == _problems.get(row["sensor"]):
        return 0
    _problems[row["sensor"]] = what
    _sensor_alert(row, bool(what), now, info or "sensor works normally again")
    return 1


def _check_drops(row, now):
    """Alert once when a sensor starts dropping more than SENSOR_DROP_ALERT of its packets over a
    SENSOR_DROP_WINDOW, and once when it stops. Returns the alerts sent."""

    name, captured, dropped = row["sensor"], row.get("captured"), row.get("dropped")
    if captured is None or dropped is None:
        return 0
    base = _drops.get(name)
    # Counters going down mean the sensor restarted: start a new window rather than misread it.
    if base is None or captured < base[1] or dropped < base[2]:
        _drops[name] = (now, captured, dropped)
        return 0
    if now - base[0] < SENSOR_DROP_WINDOW:
        return 0
    _drops[name] = (now, captured, dropped)
    # libpcap on Linux counts a dropped packet as received too, so dropped/captured is the share lost.
    seen, lost = captured - base[1], dropped - base[2]
    if (seen > 0 and lost > SENSOR_DROP_ALERT * seen) == (name in _dropping):
        return 0
    if name in _dropping:
        _dropping.discard(name)
        _sensor_alert(row, False, now, "capture no longer dropping packets")
    else:
        _dropping.add(name)
        _sensor_alert(row, True, now, "capture dropped %.1f%% of packets (%d of %d) in the last %d min" % (100.0 * lost / seen, lost, seen, (now - base[0]) // 60))
    return 1


def _catch_up(state):
    """The threats of today so far, for what is asked of whole threats (landed, the day's resolver). Alerts on nothing."""

    path, end = state.get("path") or _log_path(), state.get("offset")
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            end = size if state.get("path") is None or end is None else end
            if end > MAX_CATCH_UP:
                f.seek(end - MAX_CATCH_UP)
                f.readline()
            while f.tell() < end:
                event = parse_event_line(f.readline().decode(UNICODE_ENCODING, "replace"))
                if event:
                    _threat_of(event)
    except (IOError, OSError):
        pass


MAX_CATCH_UP = 64 * 1024 * 1024


def start(join=False):
    """Start following the event log for the alert channels, and the check for silent sensors."""

    _silent.update(load_sensor_status())
    _problems.update(saved_problems)
    names = ["%s (%s)" % (_["name"], _["kind"]) for _ in channels.active()]
    if names:
        print("[i] sending alerts to %s" % ", ".join(names))

    def run():
        state = None
        while True:
            try:
                check_sensors()     # first, also when the log cannot be read. One pass over at most MAX_SENSOR_STATUS rows; it writes only on change or once a minute
                with _tail_lock:
                    if channels.active():
                        if state is None:
                            state = _load_tail()
                            _catch_up(state)
                        _tail["state"] = state
                        _tail_once(state)
                        check_landed()
                        check_summaries()
                        _save_tail(state)
                    else:
                        state = _tail["state"] = None
            except Exception as ex:
                log_error("alerts: %s: %s" % (type(ex).__name__, ex), single=True)
                if config.SHOW_DEBUG:
                    traceback.print_exc()
            time.sleep(ALERT_POLL_PERIOD)

    if join:
        run()
    else:
        thread = threading.Thread(target=run)
        thread.daemon = True
        thread.start()

    return True
