#!/usr/bin/env python3

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

# Does it detect anything? This computer asks for a harmless name that is on the list of trails, and the event has to
# arrive in the log: capture, trails, matching, sending and writing in one go. Behind "Test detection" in the dashboard
# and `maltrail test`. (`server.py --detect-test` replays packets through a sensor of its own and says nothing about
# the one that runs.)

import glob
import os
import random
import re
import socket
import struct
import threading
import time

from core import alert
from core import log
from core.settings import config

NAME = "maltrail-test.example.org"      # data/detection_test.txt
NOWHERE = ("192.0.2.53", 53)            # reserved for documentation (RFC 5737): the question leaves this computer and reaches nobody
EXPECTED = 25                           # seconds, a sensor waits up to 13 of them for the answer to a question
LISTEN = 300                            # and as long somebody can ask from another device
PAUSE = 20                              # between two tests: a sensor writes three events a minute for one trail

_lock = threading.Lock()
_current = None


def _question(name):
    labels = b"".join(struct.pack("B", len(_)) + _.encode("ascii") for _ in name.split('.'))
    return struct.pack(">HHHHHH", random.randint(0, 0xffff), 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">HH", 1, 1)


def _logs():
    return sorted(_ for _ in glob.glob(os.path.join(config.LOG_DIR or "", "*.log")) if re.search(r"\A\d{4}-\d\d-\d\d\.log\Z", os.path.basename(_)))[-3:]


def _listed():
    """Is the name in the trails of this server? None when it has none of its own."""

    from core import httpd
    try:
        return bool(httpd.trail_lookup(NAME))
    except (IOError, OSError):
        return None


def start():
    """Asks for a name of its own below NAME. Whoever else does it in the same moment gets that same test."""

    global _current
    with _lock:
        if _current and time.time() - _current["started"] < PAUSE:
            return
        sizes = {}
        for path in _logs():
            try:
                sizes[path] = os.path.getsize(path)
            except OSError:
                pass
        label = "t%08x" % random.getrandbits(32)
        test = {"label": label, "name": "%s.%s" % (label, NAME), "started": time.time(), "read": sizes, "found": None, "unsent": None}
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(_question(test["name"]), NOWHERE)
        except OSError as ex:
            test["unsent"] = ex.strerror or str(ex)
        _current = test


def _read(test):
    needle = test["label"].encode("ascii")
    for path in _logs():
        try:
            with open(path, "rb") as f:
                f.seek(test["read"].get(path, 0))
                for line in f:
                    if not line.endswith(b"\n"):
                        break
                    test["read"][path] = test["read"].get(path, 0) + len(line)
                    if needle in line:
                        event = alert.parse_event_line(line.decode("utf8", "replace").rstrip("\n"))
                        if event:
                            test["found"] = {"sensor": event["sensor"], "source": event["src_ip"], "seconds": max(1, int(round(time.time() - test["started"])))}
                            return
        except (IOError, OSError):
            continue


def state():
    """What is known about the last test: found, or after a while why not."""

    with _lock:
        test = _current
        if test is None:
            return {}
        age = time.time() - test["started"]
        if test["found"] is None and age < LISTEN:
            _read(test)
        late = test["found"] is None and (age > EXPECTED or bool(test["unsent"]))
        return {"name": test["name"], "age": int(age), "found": test["found"], "late": late, "over": age >= LISTEN, "why": _why(test) if late else []}


def _why(test):
    now, reasons = time.time(), []
    if config.DISABLE_LOCAL_LOG_STORAGE:
        return ["Events are not kept here, DISABLE_LOCAL_LOG_STORAGE is on. Look for %s where they are sent to" % NAME]
    rows = [_ for _ in log.sensor_status() if not log.sensor_stale(_, now)]
    if not rows:
        reasons.append("No sensor reports to this server. One that has just started needs up to five minutes")
    for row in rows:
        problem = log.sensor_problem(row)
        if problem:
            reasons.append("Sensor '%s': %s" % (row["sensor"], problem[1]))
    if _listed() is False:
        reasons.append("The trails are older than this test, update them first ('maltrail trails update')")
    else:
        try:
            if os.path.getmtime(config.TRAILS_FILE) > test["started"] - 60:     # after an upgrade: the sensor had not read them yet
                reasons.append("The trails were updated just now, and a sensor needs a minute to read them. Try again")
        except (IOError, OSError, TypeError):
            pass
    if test["unsent"]:
        reasons.append("This computer could not send the question (%s)" % test["unsent"])
    return reasons
