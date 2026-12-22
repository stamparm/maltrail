#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import collections
import csv
import json
import os
import re
import threading
import time
import traceback
import urllib.request

from core import logfmt
from core.log import load_sensor_status
from core.log import read_local_heartbeats
from core.log import log_error
from core.log import save_sensor_status
from core.log import sensor_status
from core.log import severity_of
from core.settings import config
from core.settings import ALERT_POLL_PERIOD
from core.settings import SENSOR_DROP_ALERT
from core.settings import SENSOR_DROP_WINDOW
from core.settings import SENSOR_FORGET_AFTER
from core.settings import SENSOR_STALE_AFTER
from core.settings import ALERT_TIMEOUT
from core.settings import MAX_ALERT_QUEUE
from core.settings import ALERT_SEVERITY_ORDER
from core.settings import MAX_ALERT_THROTTLE_KEYS
from core.settings import UNICODE_ENCODING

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
    event["severity"] = logfmt.severity_of_line(line) or severity_of(event["info"], event.get("reference", ""))
    # A time that does not start with a digit already falls back to 0; one that starts with a
    # digit but does not parse ("2026-13-45 ...") used to raise ValueError instead, out of a
    # function whose contract is "-> dict, or None when it is not one". Same fallback for both.
    try:
        event["timestamp"] = (int(time.mktime(time.strptime(event["time"].split('.')[0], "%Y-%m-%d %H:%M:%S")))
                              if event["time"][:1].isdigit() else 0)
    except (ValueError, OverflowError):
        event["timestamp"] = 0
    return event


# An alert is about a THREAT, the unit the dashboard shows: html/js/engine.js:aggregateRows groups
# events by this key, and threat_uid() is the 8-hex id it displays (and its search finds). Keyed on
# the raw (source, trail) instead, every heuristic or alias spelling of one threat - "(a8f3k).com",
# "(b91x).com" - was a message of its own: 8,978 at ALERT_SEVERITY low over a week of a home
# network, 2,427 threats. A flood is the one grouping left out: whether a trail is one depends on
# the whole day, which an alert sent as the event happens cannot know.
_PATH_LIST_RE = re.compile(r"\A/\S*(?:, /\S*){2,}\Z")
_MORE_RE = re.compile(r" \(\+\d+ more\)\Z")


_FWD_CLIENT_RE = re.compile(r"\A(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F.]*:[0-9a-fA-F:.]*)\Z")


def _fwd_client(src):
    """engine.js:fwdClient - "edge,client" (a request through a CDN) is the client's threat; a tail that
    is not an address ("2", an IPv6 client a sensor before the fix cut short) leaves the edge.

    >>> _fwd_client("172.71.247.142,2a02:8388:1:2::9"), _fwd_client("172.71.247.142,2"), _fwd_client("10.0.0.5")
    ('2a02:8388:1:2::9', '172.71.247.142', '10.0.0.5')
    """

    edge, sep, client = src.partition(",")
    if not sep:
        return src
    return client if _FWD_CLIENT_RE.match(client) else edge


def threat_key(event):
    """The dashboard's threat_text for one event (engine.js: normTrail, infoKey, the ttext ladder).

    >>> threat_key({"src_ip": "10.0.0.5", "trail": "(api).ipify.org", "info": "ipinfo (suspicious)", "reference": "(static)"})
    '10.0.0.5~>ipify.org'
    >>> threat_key({"src_ip": "10.0.0.5", "trail": "(a8f3k).com", "info": "long domain (suspicious)", "reference": "(heuristic)"})
    '10.0.0.5~>comlong domain (suspicious)'
    """

    src, info, ref = _fwd_client(event.get("src_ip", "")), event.get("info", ""), event.get("reference", "")
    trail = event.get("trail", "")
    trail = "*" if _PATH_LIST_RE.match(trail) else re.sub(r"\([^)]+\)", "", re.sub(r"\\([\\()])", lambda m: m.group(0) if m.group(1) == "\\" else "", trail)).strip(" ").strip(".")
    ikey = _MORE_RE.sub("", info)
    if " dns exhaustion " in info:
        return "%s~>%s" % (ikey, trail)
    if " dga " in info:
        return "%s~>%s" % (src, ikey)
    if "heuristic" in ref:
        return "%s~>%s%s" % (src, trail, ikey)
    return "%s~>%s" % (src, trail)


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


def wanted(event):
    """Is this event at or above the configured severity threshold?"""

    minimum = (config.ALERT_SEVERITY or "high").strip().lower()
    if minimum not in ALERT_SEVERITY_ORDER:
        minimum = "high"
    return ALERT_SEVERITY_ORDER.index(event["severity"]) >= ALERT_SEVERITY_ORDER.index(minimum)


def throttled(event, now=None):
    """True when the same threat, on the same day, was already sent inside ALERT_THROTTLE seconds.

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
    key = (str(event.get("time", ""))[:10], threat_key(event))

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
        return False


def body(event):
    """The request body, from ALERT_FORMAT.

    A format string rather than a fixed structure, for the same reason CEF_FORMAT is one: there is
    no webhook standard. Slack, Mattermost, Rocket.Chat and Google Chat take {"text": ...}, Discord
    takes {"content": ...}, Teams wants an Adaptive Card, and a SIEM wants the event itself.
    """

    template = config.ALERT_FORMAT or ""
    fields = dict(event)
    if template.lstrip()[:1] in ("{", "["):
        # A value inside a JSON template is escaped like any JSON string. The sensor writes a POST as
        # "\\(POST ...\\)", which is not a legal JSON escape, so a malware check-in was an invalid body.
        fields = dict((key, json.dumps(value)[1:-1] if isinstance(value, str) else value) for key, value in fields.items())
    fields["json"] = json_line(event)
    fields["threat"] = threat_uid(event)
    try:
        return template % fields
    except (KeyError, TypeError, ValueError) as ex:
        log_error("invalid 'ALERT_FORMAT' ('%s')" % ex, single=True)
        return None


def json_line(event):
    """The event as LOGSTASH_SERVER sends it, so anything already parsing that keeps working."""

    from collections import OrderedDict
    return json.dumps(OrderedDict((key, event.get(key, "")) for key in
                                  ("timestamp", "sensor", "severity", "src_ip", "src_port", "dst_ip",
                                   "dst_port", "proto", "type", "trail", "info", "reference")))


# Alerts waiting for the webhook, oldest first. Delivery is its own thread: a POST used to run on
# the tailer with a 30 s timeout, so a slow webhook held every later alert back by that much each.
_queue = collections.deque()
_queue_cond = threading.Condition()
_deliverer = []
_delivery = {"sent": 0, "dropped": 0, "failures": 0, "last_error": None, "last_sent": None}

# How long a failing webhook waits before the next attempt, doubling up to the cap.
RETRY_MIN, RETRY_MAX = 1, 60
# The answers that are about this one body, not about the webhook. Such an alert is given up after
# REFUSED_TRIES: kept at the head of the queue, it held back every later one, across restarts too.
REFUSED, REFUSED_TRIES = ("HTTP 400", "HTTP 413", "HTTP 422"), 3
# A webhook that keeps failing is reported at most this often, not once per attempt.
FAILURE_REPORT_PERIOD = 3600


def send(event):
    """Queue one event for the webhook. Never raises: an outage must not stop the server or the tailer."""

    payload = body(event)
    if payload is None:
        return False

    with _queue_cond:
        if len(_queue) >= MAX_ALERT_QUEUE:
            _queue.popleft()
            _delivery["dropped"] += 1
        _queue.append(payload)
        _queue_cond.notify()
        _start_deliverer()
    return True


def _start_deliverer():
    # caller holds _queue_cond
    if not _deliverer:
        thread = threading.Thread(target=_deliver)
        thread.daemon = True
        thread.start()
        _deliverer.append(thread)


def post(payload):
    """POST one payload. Returns None on a 2xx answer, otherwise why it failed.

    This used to go through retrieve_content(), which swallows every error and returns empty
    bytes - so a 404, a 500, a refused connection and a timeout all looked like a delivered
    alert, and the "failed" branch could not run.
    """

    request = urllib.request.Request(config.ALERT_WEBHOOK_URL, data=payload.encode(UNICODE_ENCODING),
                                     headers={"Content-Type": "application/json"})
    try:
        response = urllib.request.urlopen(request, timeout=ALERT_TIMEOUT)  # nosec B310
        try:
            code = response.getcode()
        finally:
            response.close()
    except Exception as ex:     # HTTPError (4xx/5xx) included
        return "%s" % (getattr(ex, "code", None) and "HTTP %s" % ex.code or ex)
    return None if 200 <= (code or 0) < 300 else "HTTP %s" % code


# The outage being reported: when it started, when it was last reported, and the drop counter at
# its start - so a line says how many alerts THIS outage has cost, not the process's lifetime.
_outage = {"since": None, "reported": 0, "dropped": 0, "told": 0}


def _failed(error, now):
    """One failed POST: count it, and say so - at the start, at the first drop, then hourly."""

    _delivery["failures"] += 1
    _delivery["last_error"] = error
    if _outage["since"] is None:
        _outage.update(since=now, reported=None, dropped=_delivery["dropped"], told=0)
    dropped = _delivery["dropped"] - _outage["dropped"]
    if _outage["reported"] is None or now - _outage["reported"] >= FAILURE_REPORT_PERIOD or (dropped and not _outage["told"]):
        _outage.update(reported=now, told=dropped)
        log_error("alert webhook POST failed (%s); %d alert(s) waiting, %d dropped (queue full at %d, oldest first), retrying" % (error, len(_queue), dropped, MAX_ALERT_QUEUE))


def _recovered():
    if _outage["since"] is not None:
        dropped = _delivery["dropped"] - _outage["dropped"]
        log_error("alert webhook delivering again after %d failed attempt(s)%s" % (_delivery["failures"], "; %d alert(s) were dropped" % dropped if dropped else ""))
        _outage["since"], _delivery["failures"] = None, 0


def _deliver():
    """Send queued alerts in order; on failure keep the alert and retry with a growing delay."""

    delay, refused = RETRY_MIN, 0
    while True:
        with _queue_cond:
            while not _queue:
                _queue_cond.wait()
            payload = _queue[0]

        error = post(payload)
        now = time.time()
        if error is None:
            with _queue_cond:
                if _queue and _queue[0] is payload:
                    _queue.popleft()
                _delivery["sent"] += 1
                _delivery["last_sent"] = now
            _recovered()
            delay, refused = RETRY_MIN, 0
            continue

        _failed(error, now)
        refused = refused + 1 if error in REFUSED else 0
        if refused >= REFUSED_TRIES:
            with _queue_cond:
                if _queue and _queue[0] is payload:
                    _queue.popleft()
                    _delivery["dropped"] += 1
            log_error("alert webhook refused an alert %d times (%s), given up: %s" % (refused, error, payload[:500]))
            delay, refused = RETRY_MIN, 0
            continue
        time.sleep(delay)
        delay = min(delay * 2, RETRY_MAX)


def delivery_status():
    """Counters for the webhook: sent, dropped (queue full), consecutive failures, last error."""

    with _queue_cond:
        return dict(_delivery, queued=len(_queue))


def process(line):
    """Filter, throttle and queue one log line. Returns True when a message was queued."""

    event = parse_event_line(line)
    if event is None or not wanted(event) or throttled(event):
        return False
    return send(event)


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
# the log directly). Written like sensors.json: atomic replace, at most every TAIL_SAVE_PERIOD.
TAIL_STATE_FILE = "alerts.json"
TAIL_SAVE_PERIOD = 5
MAX_TAIL_READ = 16 * 1024 * 1024
PREVIOUS_LOG_PERIOD = 3600
# ponytail: the newest threats only, so a scan storm does not rewrite 10,000 keys every 5 s on an SD card
MAX_SAVED_THROTTLE = 1000
_tail_saved = {"at": 0, "sig": None}


def _save_tail(state, now=None):
    now = time.time() if now is None else now
    with _queue_cond:
        queue = list(_queue)
    sig = (state.get("path"), state.get("inode"), state.get("offset"), (state.get("previous") or {}).get("offset"), _delivery["sent"], _delivery["dropped"], len(queue))
    if sig == _tail_saved["sig"] or now - _tail_saved["at"] < TAIL_SAVE_PERIOD:
        return False
    path = os.path.join(config.LOG_DIR, TAIL_STATE_FILE)
    with _throttle_lock:
        throttle = sorted(((when, day, key) for (day, key), when in _throttle.items()), reverse=True)[:MAX_SAVED_THROTTLE]
    try:
        with open(path + ".tmp", "w") as f:
            json.dump({"path": state.get("path"), "inode": state.get("inode"), "offset": state.get("offset"), "previous": state.get("previous"), "throttle": throttle, "queue": queue}, f)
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
        queue = [_ for _ in saved.get("queue") or [] if isinstance(_, str)][-MAX_ALERT_QUEUE:]
        path, inode, offset = saved.get("path"), saved.get("inode"), saved.get("offset")
        previous = saved.get("previous")
        throttle = dict(((str(day), str(key)), float(when)) for when, day, key in saved.get("throttle") or [])
    except Exception:
        return state

    with _throttle_lock:
        _throttle.update(throttle)

    if queue:
        with _queue_cond:
            _queue.extendleft(reversed(queue[:MAX_ALERT_QUEUE - len(_queue)]))
            _queue_cond.notify()
            _start_deliverer()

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


def _sensor_alert(row, silent, now, info=None):
    """Report a sensor problem starting (`silent`) or ending: error.log always, the webhook when set.
    Without `info` the problem is silence."""

    if not info and silent:
        info = "sensor silent since %s (no heartbeat for %d min)" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["last_seen"])), (now - row["last_seen"]) // 60)
    elif not info:
        info = "sensor reporting again"
    log_error("sensor '%s' (%s): %s" % (row["sensor"], row.get("address") or "-", info))

    if config.ALERT_WEBHOOK_URL:
        # Through send() directly: ALERT_SEVERITY and ALERT_THROTTLE gate detections, and a dead
        # sensor is not a "low" detection - it is every detection stopping.
        event = dict.fromkeys(_FIELDS, "-")
        event.update(timestamp=int(now), time=time.strftime("%Y-%m-%d %H:%M:%S.000000", time.localtime(now)),
                     sensor=row["sensor"], severity="high" if silent else "medium", src_ip=row.get("address") or "-",
                     type="SENSOR", trail=row["sensor"], info=info, reference="(liveness)")
        send(event)


def check_sensors(now=None):
    """Alert on sensors that went silent or came back, and persist the table. Returns the alerts sent."""

    now = int(time.time() if now is None else now)
    read_local_heartbeats()
    # A sensor silent past SENSOR_FORGET_AFTER is taken as retired: not alerted on, not kept.
    rows = [_ for _ in sensor_status() if now - _.get("last_seen", 0) < SENSOR_FORGET_AFTER]
    names, alerts = set(_["sensor"] for _ in rows), 0
    for row in rows:
        stale = now - row["last_seen"] > SENSOR_STALE_AFTER
        if stale != (row["sensor"] in _silent):
            (_silent.add if stale else _silent.discard)(row["sensor"])
            _sensor_alert(row, stale, now)
            alerts += 1
        # A silent sensor's counters are frozen, which would read as "no longer dropping".
        if not stale:
            alerts += _check_drops(row, now)
    _silent.intersection_update(names)
    _dropping.intersection_update(names)

    if alerts or names != _liveness["known"] or (rows and now - _liveness["saved"] >= 60):
        save_sensor_status(rows, _silent)
        _liveness.update(saved=now, known=names)
    return alerts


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


def start(join=False):
    """Start the alert tailer (only with ALERT_WEBHOOK_URL) and the sensor liveness check (always)."""

    _silent.update(load_sensor_status())

    if config.ALERT_WEBHOOK_URL:
        print("[i] alerting on '%s' events to '%s'" % (config.ALERT_SEVERITY or "high", config.ALERT_WEBHOOK_URL))

    def run():
        state = _load_tail() if config.ALERT_WEBHOOK_URL else {"path": None, "offset": 0}
        while True:
            try:
                if config.ALERT_WEBHOOK_URL:
                    _tail_once(state)
                    _save_tail(state)
                check_sensors()     # one pass over at most MAX_SENSOR_STATUS rows; it writes only on change or once a minute
            except Exception:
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
