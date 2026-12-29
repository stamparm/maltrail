#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission

`server.py --doctor`: validate a deployment BEFORE the events matter.

The sensor has `-T/--test-config` for exactly this reason: the only
way to learn that LOG_DIR is unwritable or the trails file is months old used to be to start
capturing and watch. A server has the same failure modes - plus its own: the reporting port taken
by another process, an empty USERS table that serves everything without login, an intake address the dashboard can
never reach. Every finding here is something that otherwise surfaces as a silent half-working
server hours or days after the operator walked away.

Usage: server.py --doctor [-c maltrail.conf]. Exits 0 when healthy, 1 when any [x] problem was
found; [!] warnings do not change the exit code.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

from core import custom_trails
from core import log
from core import store
from core.common import port_holder
from core.common import user_name
from core.settings import config
from core.settings import MIN_TRAILS
from core.settings import SENSOR_FORGET_AFTER

OK = 0
WARN = 1
FAIL = 2


def _free_bytes(path):
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


def check_log_dir():
    """Exists, writable, and enough headroom for daily event logs."""
    findings = []
    path = config.LOG_DIR
    if not os.path.isdir(path):
        return [(FAIL, "LOG_DIR '%s' does not exist%s" % (path, "" if os.path.exists(os.path.dirname(path)) else " (and neither does its parent)"))]
    if not os.access(path, os.W_OK):
        findings.append((FAIL, "LOG_DIR '%s' is not writable by the current user" % path))
    today = os.path.join(path, time.strftime("%Y-%m-%d.log"))
    if os.path.lexists(today):
        try:
            os.close(os.open(today, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)))
        except OSError as ex:
            findings.append((FAIL, "today's log '%s' cannot be written (%s), so its events are lost" % (today, ex.strerror)))
        else:
            # root can write everything, the service cannot: one `sudo maltrail-sensor` by hand leaves such a file
            info, folder = os.stat(today), os.stat(path)
            if info.st_uid != folder.st_uid and not info.st_mode & 0o002 and not (info.st_mode & 0o020 and info.st_gid == folder.st_gid):
                findings.append((WARN, "today's log '%s' belongs to another user than its folder. If Maltrail runs as the owner of the folder it cannot save events\n[?] (hint: chown --reference='%s' '%s')" % (today, path, today)))
    free = _free_bytes(path)
    if free is not None:
        gb = free / (1024 ** 3)
        if free < 20 * 1024 ** 2:
            findings.append((FAIL, "'%s' has only %.0f MB free, soon events are lost" % (path, free / (1024 ** 2))))
        elif gb < 1:
            findings.append((WARN, "'%s' has less than 1 GB free (%.0f MB)" % (path, free / (1024 ** 2))))
    return findings


def check_trails_freshness():
    """A stale trails.csv looks perfectly healthy while quietly missing every new IOC."""
    path = config.TRAILS_FILE
    if not os.path.isfile(path):
        return [(FAIL, "trails file '%s' does not exist, so nothing is detected\n[?] (hint: the first download takes a few minutes after the start. 'maltrail trails update' does it now)" % path)]
    # The age of the trail CONTENT: the older of trails.csv and the static cache it was built from
    # (whose mtime is the last successful static refresh). Every rebuild rewrites trails.csv, also
    # one around a cache that could not be refreshed. When the file is not built here (UPDATE_SERVER,
    # DISABLE_TRAIL_UPDATES) no cache is refreshed here either, and a leftover one (the installer
    # seeds it) must not count: trails.csv alone. The sensor applies the same rule
    # (trailupdate::trails_age_secs).
    cache = "%s.static" % path
    if not config.UPDATE_SERVER and not config.DISABLE_TRAIL_UPDATES and os.path.isfile(cache) and os.path.getmtime(cache) < os.path.getmtime(path):
        path = cache
    age_days = (time.time() - os.path.getmtime(path)) / 86400.0
    period = int(config.UPDATE_PERIOD or 0)
    if period <= 0 or age_days * 86400 <= 4 * period:
        return []
    message = "the trails are %s old ('%s'), what was listed since then is not detected\n[?] (hint: 'maltrail trails update' says why)" % (_human_age(age_days), path)
    if config.DISABLE_TRAIL_UPDATES:
        message += " (or is 'DISABLE_TRAIL_UPDATES' on because something else updates them?)"
    return [(WARN, message)]


def check_trails():
    """A cut file, or the login page of a proxy, loads without an error and detects nothing."""

    try:
        with open(config.TRAILS_FILE, "rb") as f:
            count = sum(block.count(b"\n") for block in iter(lambda: f.read(1 << 20), b""))
    except (IOError, OSError) as ex:
        return [(FAIL, "'%s' cannot be read (%s)" % (config.TRAILS_FILE, ex.strerror))] if os.path.exists(config.TRAILS_FILE or "") else []
    if count < (MIN_TRAILS if config.STATIC_TRAILS_URL else 1):
        return [(FAIL, "'%s' has only %d trails, almost nothing can be detected\n[?] (hint: 'maltrail trails update')" % (config.TRAILS_FILE, count))]
    return [(OK, "%d trails" % count)]


def check_own_trails():
    if not config.CUSTOM_TRAILS_DIR and store.old_custom_trails():
        return [(WARN, "'%s' in the installation has own trails, but nothing reads them\n[?] (hint: 'maltrail set CUSTOM_TRAILS_DIR %s')" % (store.OLD_CUSTOM_TRAILS, store.OLD_CUSTOM_TRAILS))]
    missed = custom_trails.unread()
    return [(WARN, "not read: %s in '%s'\n[?] (hint: only files directly in there and named like 'name.txt' are)" % (", ".join("'%s'" % _ for _ in missed[:5]) + (" and %d more" % (len(missed) - 5) if len(missed) > 5 else ""), custom_trails.directory()))] if missed else []


def check_settings():
    """A broken settings.json does not stop a server that runs, but the next start uses an older copy."""

    if not store.is_settings(config.SETTINGS_FILE or "") or not os.path.isfile(config.SETTINGS_FILE):
        return []
    try:
        store.load(config.SETTINGS_FILE)
    except (IOError, OSError, ValueError) as ex:
        return [(FAIL, "%s" % ex)]
    return []


def check_sensors():
    """Is somebody watching? The server can be in perfect order while nothing is detected."""

    log.load_sensor_status()
    log.read_local_heartbeats()
    now = time.time()
    rows = [_ for _ in log.sensor_status() if now - _.get("last_seen", 0) < SENSOR_FORGET_AFTER]
    if not rows:
        return [(WARN, "no sensor has reported in, so nothing is detected\n[?] (hint: one that has just started needs up to five minutes)")]
    findings, alive = [], [_ for _ in rows if not log.sensor_stale(_, now)]
    for row in rows:
        problem = log.sensor_problem(row)
        if row not in alive:
            findings.append((WARN if alive else FAIL, "'%s' is offline, last heard %s" % (row["sensor"], time.strftime("%Y-%m-%d %H:%M", time.localtime(row["last_seen"])))))
        elif problem:
            findings.append((WARN if problem[0] == "age" else FAIL, "'%s': %s" % (row["sensor"], problem[1])))
        else:
            findings.append((OK, "'%s' is online" % row["sensor"]))
    return findings


def check_sensor_test():
    """What the sensor on this computer says about these settings (`maltrail-sensor -T`, which changes nothing)."""

    from core.testing import find_sensor
    binary = find_sensor()
    if not binary or not config.SETTINGS_FILE:
        return []
    ours = store.is_settings(config.SETTINGS_FILE)
    environment = dict(os.environ, MALTRAIL_STATE_DIR=os.path.dirname(config.SETTINGS_FILE)) if ours else None
    try:
        process = subprocess.Popen([binary, "-T"] + ([] if ours else ["-c", config.SETTINGS_FILE]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        killer = threading.Timer(120, process.kill)
        killer.start()
        try:
            output = process.communicate()[0].decode("utf8", "replace")
        finally:
            killer.cancel()
    except OSError as ex:
        return [(WARN, "'%s' does not start (%s)" % (binary, ex.strerror))]
    dropped = store.WAS_ROOT in os.environ
    root = not hasattr(os, "geteuid") or os.geteuid() == 0 or dropped
    lines = output.splitlines()
    if dropped and any(line.startswith("[x] capture privileges") for line in lines):
        # The service gets that right from systemd and its user has it nowhere else, so it is no finding here.
        # Whether the sensor captures is what check_sensors() knows.
        lines = [line for line in lines if not line.startswith(("[x] capture privileges", "[!] configuration test FAILED"))]
        process.returncode = 0
    findings = [(FAIL if line.startswith("[x]") and root else WARN, " ".join(line[3:].split())) for line in lines if line.startswith(("[x]", "[!]"))]
    if process.returncode and not root:
        findings.append((WARN, "run this with sudo for the full test, a normal user may not capture"))
    elif process.returncode and not any(level == FAIL for level, _ in findings):
        findings.append((FAIL, "'%s -T' failed (exit code %d)" % (binary, process.returncode)))
    return findings


def _sensor_only():
    """A computer with a sensor whose events go to a server elsewhere, and no server of its own."""

    return bool(config.LOG_SERVER) and not _answers()


def check_users():
    """Is it open to anyone, and is there somebody who can change the settings?"""
    if _sensor_only():
        return []
    from core.httpd import _is_loopback, open_viewing
    users = config.USERS or []
    if not open_viewing() and not users:
        return [(WARN, "there is no user yet, so nobody can log in\n[?] (hint: 'maltrail setup' prints a link for creating the first admin)")]
    if open_viewing():
        address = config.HTTP_ADDRESS or "0.0.0.0"
        level = WARN if _is_loopback(address) else FAIL
        return [(level, "%s, so whoever reaches %s:%s sees the dashboard and all events\n[?] (hint: 'maltrail set USE_LOGIN true')" % ("logins are switched off" if config.USE_LOGIN is False else "there are no users", address, config.HTTP_PORT))]
    from core.password import parse
    legacy = [_.split(':', 3)[0].strip() for _ in users if len(_.split(':', 3)) == 4 and not parse(re.sub(r"\s", "", _).split(':', 3)[1])]
    if legacy:
        return [(WARN, "the password of %s is stored in the old, unsafe way: who reads the settings can log in with it\n[?] (hint: 'maltrail user password NAME' sets a new one, or with a maltrail.conf 'python3 server.py --hash-password')" % ", ".join(legacy))]
    return [(OK, "%d can log in" % len(users))]


def check_ssl_pem():
    """Same refusal as startup: a PEM that does not exist, or the one published key, protects nothing."""
    if not config.USE_SSL:
        return []
    from core.common import uses_published_key
    pem = config.SSL_PEM
    hint = "openssl req -new -x509 -keyout %s -out %s -days 365 -nodes -subj '/O=Maltrail CA/C=EU'" % (pem or "server.pem", pem or "server.pem")
    if not pem or not os.path.isfile(pem):
        return [(FAIL, "HTTPS is on, but there is no certificate at 'SSL_PEM' ('%s')\n[?] (hint: 'maltrail certificate' makes one, or: %s)" % (pem, hint))]
    if not uses_published_key(pem):
        from core.webconfig import certificate_problem
        problem = certificate_problem(pem)
        if problem:
            return [(FAIL, "HTTPS is on, but the certificate '%s' %s\n[?] (hint: 'maltrail certificate' makes one, or: %s)" % (pem, problem, hint))]
    else:
        return [(FAIL, "the certificate '%s' is the example Maltrail once came with. Everybody has its key, so it protects nothing\n[?] (hint: 'maltrail certificate' makes your own, or: %s)" % (pem, hint))]
    return [(OK, "'%s' is there" % pem)]


def unwritable(path):
    """Why events could not be stored in `path`, or None. One that is not there yet has to be possible to create."""
    there = path
    while not os.path.exists(there) and os.path.dirname(there) != there:
        there = os.path.dirname(there)
    if os.path.isdir(there) and os.access(there, os.W_OK | os.X_OK):
        return None
    if not os.path.isdir(there):
        return "'%s' is not a folder" % there
    who = user_name()
    return "'%s' cannot be written by the user '%s', who runs this. As root: mkdir -p '%s' && chown %s '%s'" % (path, who, path, who, path)


def _port_free(kind, family, address, port):
    """True when a listening socket can still be bound to address:port (the usual port-taken diagnosis)."""
    try:
        s = socket.socket(family, kind)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((address, port))
            return None
        finally:
            s.close()
    except OSError as ex:
        if ex.errno == 13:  # EACCES: privileged port, or a sandbox - not "in use"
            return "port %d needs root, or is blocked here" % port
        holder = port_holder(port, udp=kind == socket.SOCK_DGRAM)
        return "%s port %s:%d cannot be used (%s), %s" % ("UDP" if kind == socket.SOCK_DGRAM else "TCP", address, port, ex.strerror or str(ex),
                                                               "held by %s" % holder if holder else "is Maltrail running already?")


def check_http_endpoint():
    if _sensor_only():
        return [(OK, "no dashboard runs here, events go to %s" % config.LOG_SERVER)]
    if config.HTTP_ADDRESS in (None, "0.0.0.0"):
        family = socket.AF_INET
    elif ":" in str(config.HTTP_ADDRESS):
        family = socket.AF_INET6
    else:
        family = socket.AF_INET
    problem = _port_free(socket.SOCK_STREAM, family, str(config.HTTP_ADDRESS or "0.0.0.0"), int(config.HTTP_PORT or 0))
    if problem and _answers():
        return [(OK, "the server is running and answers on port %s" % config.HTTP_PORT)]
    return [] if problem is None else [(WARN, problem)]


def _answers():
    from core.common import dashboard_answers
    try:
        return dashboard_answers(config.USE_SSL, config.HTTP_ADDRESS, config.HTTP_PORT, 2)
    except Exception:
        return None


def check_udp_intake():
    """The sensor ships events to UDP_ADDRESS:UDP_PORT - if nothing can bind there, the dashboard stays empty."""
    if not (config.UDP_ADDRESS and config.UDP_PORT):
        if _sensor_only():
            return []
        return [(OK, "off, so a sensor on another computer cannot send events here\n[?] (hint: 'maltrail set UDP_ADDRESS 0.0.0.0' accepts them)")]
    family = socket.AF_INET6 if ":" in str(config.UDP_ADDRESS) else socket.AF_INET
    problem = _port_free(socket.SOCK_DGRAM, family, str(config.UDP_ADDRESS), int(config.UDP_PORT))
    if problem and "server.py" in problem and _answers():
        return [(OK, "the server is running and receives events on port %s" % config.UDP_PORT)]
    return [] if problem is None else [(WARN, problem)]


def check_update_reachability():
    """Only a TCP connect, not a fetch: answers 'will tonight's update work' without downloading anything."""
    if not config.USE_SERVER_UPDATE_TRAILS:
        return []
    host = "www.github.com"
    try:
        s = socket.create_connection((host, 443), timeout=5)
        s.close()
    except OSError as ex:
        return [(WARN, "%s cannot be reached (%s), so trails are not updated" % (host, ex.strerror or str(ex)))]
    return []


def check_static_trails():
    """Is there a source for the static trail set at all?

    Matching known-bad infrastructure is the point of Maltrail, and the static set is the large
    majority of what it matches on. A deployment without a source for it starts, serves a
    dashboard, reports healthy and detects a fraction of what the operator thinks it does - so this
    is a FAILURE, not a warning.
    """

    if config.STATIC_TRAILS_URL:
        return []

    cache = "%s.static" % config.TRAILS_FILE
    if os.path.isfile(cache):
        return [(WARN, "'STATIC_TRAILS_URL' is empty, so the copy of the trails at '%s' never gets newer\n[?] (hint: 'maltrail reset STATIC_TRAILS_URL')" % cache)]

    return [(FAIL, "'STATIC_TRAILS_URL' is empty, so most trails are missing and little is detected\n[?] (hint: 'maltrail reset STATIC_TRAILS_URL')")]


CHECKS = (
    ("settings", check_settings),
    ("log folder", check_log_dir),
    ("source of the trails", check_static_trails),
    ("trails", check_trails),
    ("own trails", check_own_trails),
    ("age of the trails", check_trails_freshness),
    ("sensors", check_sensors),
    ("sensor test", check_sensor_test),
    ("users", check_users),
    ("HTTPS certificate", check_ssl_pem),
    ("dashboard", check_http_endpoint),
    ("events from others", check_udp_intake),
    ("way to the updates", check_update_reachability),
)


def run(out=sys.stdout):
    """Run every check; print findings; return the process exit code."""
    print("[i] checking the server and the sensors\n", file=out)
    failures = 0
    warnings = 0
    for label, check in CHECKS:
        findings = check()
        if not findings:
            print("[i] %-20s ok" % label, file=out)
            continue
        worst = max(level for level, _ in findings)
        failures += 1 if worst == FAIL else 0
        warnings += 1 if worst == WARN else 0
        for level, message in findings:
            prefix = {OK: "[i]", WARN: "[!]", FAIL: "[x]"}[level]
            print("%s %-20s %s" % (prefix, label, message), file=out)
    print(file=out)
    if failures:
        print("[x] %d problem(s), %d warning(s) found" % (failures, warnings), file=out)
    else:
        print("[i] no problems found%s" % (", %d warning(s)" % warnings if warnings else ""), file=out)
    return 1 if failures else 0


def _human_age(days):
    if days >= 365:
        return "%.1f years" % (days / 365.0)
    if days >= 1:
        return "%.0f days" % days
    return "%.0f hours" % (days * 24)
