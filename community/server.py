#!/usr/bin/env python3
"""
The other end of core/community.py: takes the daily reports of the servers whose admins said yes, and
tells each how many other networks saw the same trails.

    python3 community/server.py DATABASE

Port 8080 is for everybody. Port 8081 shows what the reports say about our trails (false alarms, what is
spreading) and must only be reachable by the maintainers.

What is kept: the report, under a hash of its random id. The address it came from is used to refuse a
flood, in memory only, and is never written down or logged.
"""

import collections
import gzip
import hashlib
import html
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

MAX_BODY = 512 * 1024
MAX_UNPACKED = 8 * 1024 * 1024
MAX_TRAILS = 5000
MAX_TRAIL = 1024
MIN_OTHERS = 3              # fewer are not told: with one or two, somebody could tell who
WINDOW = 30                 # days a network and what it saw count
KEEP = 90                   # days of single reports, then only the day's totals stay
MAX_REPORTS = 60            # per address and hour
MAX_NEW = 20                # networks an address may bring per day. ponytail: a botnet gets around it, so nothing here may ever become or remove a trail without a person

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (id INTEGER PRIMARY KEY, hash TEXT UNIQUE, first TEXT, last TEXT, version TEXT);
CREATE TABLE IF NOT EXISTS trails (id INTEGER PRIMARY KEY, trail TEXT UNIQUE, type TEXT, first TEXT, last TEXT);
CREATE TABLE IF NOT EXISTS hits (day TEXT, network INTEGER, trail INTEGER, events INTEGER, devices INTEGER, inbound INTEGER, connected INTEGER, PRIMARY KEY (day, network, trail)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS latest (trail INTEGER, network INTEGER, day TEXT, PRIMARY KEY (trail, network)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS totals (day TEXT, trail INTEGER, networks INTEGER, events INTEGER, devices INTEGER, PRIMARY KEY (day, trail)) WITHOUT ROWID;
"""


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


def checked(content):
    """The report in the only form that is let in: (id, version, date, {trail: (type, events, devices, inbound, connected)})"""

    try:
        report = json.loads(content.decode("utf8"))
        ident, date, version, trails = report["id"], report["date"], report["version"], report["trails"]
        if not (isinstance(ident, str) and re.match(r"[0-9a-f]{32}\Z", ident) and isinstance(version, str) and re.match(r"[\w.-]{1,20}\Z", version)):
            raise Refused(400, "the id or the version is wrong")
        if not (isinstance(date, str) and re.match(r"\d{4}-\d\d-\d\d\Z", date, re.A) and _day(4) <= date <= _day(-1)):
            raise Refused(400, "only the last days are taken")
        if not isinstance(trails, list) or len(trails) > MAX_TRAILS:
            raise Refused(400, "too many trails")
        found = {}
        for entry in trails:
            trail, kind = entry["trail"], entry["type"]
            if not (isinstance(trail, str) and 0 < len(trail) <= MAX_TRAIL and trail.isprintable() and isinstance(kind, str) and re.match(r"[A-Z]{1,10}\Z", kind)):
                raise Refused(400, "a trail is wrong")
            trail.encode("utf8")
            if entry["inbound"] not in (True, False) or entry["connected"] not in (True, False, None):
                raise Refused(400, "a trail is wrong")
            found[trail] = (kind, _number(entry["events"]), _number(entry["devices"]), int(entry["inbound"]), None if entry["connected"] is None else int(entry["connected"]))
        return ident, version, date, found
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Refused(400, "this is not a report")


class Store(object):
    def __init__(self, path):
        self.lock = threading.Lock()        # ponytail: one writer and reader at a time, some 50 reports a second
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.salt, self.since, self.seen = os.urandom(16), 0, collections.Counter()
        self.trimmed = None

    def _flood(self, address, new):
        hour = int(time.time() // 3600)
        if hour // 24 != self.since // 24:
            self.salt, self.seen = os.urandom(16), collections.Counter()
        self.since = hour
        who = hashlib.sha256(self.salt + address.encode("utf8", "replace")).digest()[:8]
        for key, limit in ((("reports", hour, who), MAX_REPORTS),) + ((("new", who), MAX_NEW),) * bool(new):
            if self.seen[key] >= limit:
                raise Refused(429, "too many reports from this address")
            self.seen[key] += 1

    def take(self, address, content):
        ident, version, date, found = checked(content)
        digest, today = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32], _day()
        with self.lock, self.db:
            row = self.db.execute("SELECT id FROM networks WHERE hash = ?", (digest,)).fetchone()
            self._flood(address, row is None)
            if row is None:
                network = self.db.execute("INSERT INTO networks (hash, first, last, version) VALUES (?, ?, ?, ?)", (digest, today, today, version)).lastrowid
            else:
                network = row[0]
                self.db.execute("UPDATE networks SET last = ?, version = ? WHERE id = ?", (today, version, network))
            self.db.execute("DELETE FROM hits WHERE day = ? AND network = ?", (date, network))      # sent again: it replaces the first one
            retval = {}
            for trail, (kind, events, devices, inbound, connected) in found.items():
                row = self.db.execute("SELECT id FROM trails WHERE trail = ?", (trail,)).fetchone()
                if row is None:
                    key = self.db.execute("INSERT INTO trails (trail, type, first, last) VALUES (?, ?, ?, ?)", (trail, kind, today, today)).lastrowid
                else:
                    key = row[0]
                    self.db.execute("UPDATE trails SET last = ? WHERE id = ?", (today, key))
                self.db.execute("INSERT INTO hits VALUES (?, ?, ?, ?, ?, ?, ?)", (date, network, key, events, devices, inbound, connected))
                self.db.execute("INSERT OR REPLACE INTO latest VALUES (?, ?, ?)", (key, network, today))
                others = self.db.execute("SELECT COUNT(*) FROM latest WHERE trail = ? AND network <> ? AND day >= ?", (key, network, _day(WINDOW))).fetchone()[0]
                if others >= MIN_OTHERS:
                    retval[trail] = others
            self._trim(today)
            return {"networks": self._networks(), "seen": retval}

    def _trim(self, today):
        if self.trimmed == today:
            return
        old = _day(KEEP)
        self.db.execute("INSERT OR IGNORE INTO totals SELECT day, trail, COUNT(*), SUM(events), SUM(devices) FROM hits WHERE day < ? GROUP BY day, trail", (old,))
        self.db.execute("DELETE FROM hits WHERE day < ?", (old,))
        self.db.execute("DELETE FROM latest WHERE day < ?", (old,))
        self.db.execute("DELETE FROM networks WHERE last < ?", (old,))
        self.trimmed = today

    def _networks(self):
        return self.db.execute("SELECT COUNT(*) FROM networks WHERE last >= ?", (_day(WINDOW),)).fetchone()[0]

    def networks(self):
        with self.lock:
            return self._networks()

    def review(self):
        """What the last month says about the trails: [(title, note, [(trail, type, networks, networks the week before, events, devices, connected)])]"""

        query = """SELECT t.trail, t.type, COUNT(DISTINCT h.network) n, COUNT(DISTINCT CASE WHEN h.day >= :week THEN h.network END) week,
                   COUNT(DISTINCT CASE WHEN h.day < :week AND h.day >= :before THEN h.network END) before, SUM(h.events), MAX(h.devices), COUNT(DISTINCT CASE WHEN h.connected = 1 THEN h.network END)
                   FROM hits h JOIN trails t ON t.id = h.trail WHERE h.day >= :month AND h.inbound = :inbound GROUP BY h.trail ORDER BY %s LIMIT 200"""
        days = {"week": _day(7), "before": _day(14), "month": _day(WINDOW)}
        with self.lock:
            out = lambda order, inbound: self.db.execute(query % order, dict(days, inbound=inbound)).fetchall()
            return self._networks(), [
                ("False alarms?", "Contacted from inside on the most networks. A trail that a large share of them hits is hardly malware.", out("n DESC, 6 DESC", 0)),
                ("Spreading?", "More networks this week than the week before.", [_ for _ in out("week - before DESC, week DESC", 0) if _[3] > _[4]]),
                ("Attackers", "Came from outside to the most networks.", out("n DESC, 6 DESC", 1))]

    def ever_seen(self):
        with self.lock:
            return [_[0] for _ in self.db.execute("SELECT trail FROM trails ORDER BY trail")]


STYLE = "body{font:16px/1.6 system-ui,sans-serif;max-width:%s;margin:40px auto;padding:0 20px;color:#1d2733;background:#fff}h1{font-size:26px}h2{font-size:19px;margin-top:34px}table{border-collapse:collapse;width:100%%;font-size:14px}td,th{text-align:left;padding:4px 14px 4px 0;border-bottom:1px solid #8883}td:first-child{word-break:break-all}a{color:#0b72c4}code{background:#8882;padding:1px 5px;border-radius:4px}@media(prefers-color-scheme:dark){body{background:#10161f;color:#d6dee8}a{color:#5db4ff}}"

FRONT = """<h1>The Maltrail community</h1>
<p><a href="https://github.com/stamparm/maltrail">Maltrail</a> finds malicious traffic in your network. Servers whose admins said yes report here once a day which of Maltrail's public trails were hit. <b>%s</b> in the last %d days.</p>
<h2>What for</h2>
<ul><li>A trail that is hit on a large share of all networks is most likely a false alarm, and we can fix it for everybody.</li>
<li>One that shows up on more networks every day is something that spreads.</li>
<li>Everybody who takes part sees in the dashboard how many other networks saw the same threat.</li></ul>
<h2>What is in a report</h2>
<p>For each trail of the public lists that was hit on the day before: how many events, on how many devices, from outside or from inside, and whether a connection was made. The version of Maltrail and a random id that tells one network from another go with it.</p>
<p>Never in it: your own trails, local addresses, names of devices, sensors or users, times of day, and any other traffic. The address a report comes from is not kept. Single reports are deleted after %d days, then only totals stay.</p>
<h2>Join or leave</h2>
<p>In the dashboard under Settings, or with <code>sudo maltrail community on</code> and <code>off</code>. <code>maltrail community</code> prints the whole report. The code of both sides is open: <a href="https://github.com/stamparm/maltrail/blob/master/core/community.py">client</a>, <a href="https://github.com/stamparm/maltrail/tree/master/community">server</a>.</p>"""


def page(title, body, width="720px"):
    return "<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>%s</title><style>%s</style>%s</html>" % (title, STYLE % width, body)


def unpack(content):
    try:
        content = gzip.GzipFile(fileobj=io.BytesIO(content)).read(MAX_UNPACKED + 1)
    except Exception:
        raise Refused(400, "this is not gzip")
    if len(content) > MAX_UNPACKED:
        raise Refused(413, "the report is too large")
    return content


class Handler(BaseHTTPRequestHandler):
    timeout = 20
    store = None
    server_version, sys_version = "maltrail-community", ""

    def log_message(self, *_):      # who sent something is not written down
        pass

    def answer(self, status, content, kind="application/json"):
        content = (json.dumps(content) if kind == "application/json" else content).encode("utf8")
        self.send_response(status)
        for name, value in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(content))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def safely(self, function):
        try:
            function()
        except Refused as ex:
            self.close_connection = True        # what is left of the body is not read
            self.answer(ex.status, {"error": "%s" % ex})
        except (IOError, OSError, sqlite3.Error) as ex:
            self.close_connection = True
            print("%s: %s" % (type(ex).__name__, ex), file=sys.stderr, flush=True)
            if isinstance(ex, sqlite3.Error):
                self.answer(503, {"error": "try again later"})


class Public(Handler):
    def do_GET(self):
        def function():
            if self.path == "/":
                count = self.store.networks()
                self.answer(200, page("The Maltrail community", FRONT % ("%d %s part" % (count, "network took" if count == 1 else "networks took"), WINDOW, KEEP)), "text/html")
            elif self.path == "/v1/status":
                self.answer(200, {"networks": self.store.networks()})
            else:
                raise Refused(404, "there is nothing here")
        self.safely(function)

    do_HEAD = do_GET

    def do_POST(self):
        def function():
            if self.path != "/v1/report":
                raise Refused(404, "there is nothing here")
            size = self.headers.get("Content-Length") or ""
            if not re.match(r"\d{1,9}\Z", size, re.A):
                raise Refused(411, "the length is missing")
            if int(size) > MAX_BODY:
                raise Refused(413, "the report is too large")
            content = self.rfile.read(int(size))
            # the last one is the proxy's own word, the others are the sender's
            address = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
            self.answer(200, self.store.take(address, unpack(content)))
        self.safely(function)


class Review(Handler):
    def do_GET(self):
        def function():
            if self.path == "/seen.txt":
                return self.answer(200, "\n".join(self.store.ever_seen()) + "\n", "text/plain")
            if self.path != "/":
                raise Refused(404, "there is nothing here")
            total, parts = self.store.review()
            body = "<h1>What the community says about our trails</h1><p>%d networks in the last %d days. Anybody can send a report, so look before you act on one. <a href='/seen.txt'>Every trail ever hit</a>: what is on the lists and not in there may be dead.</p>" % (total, WINDOW)
            for title, note, rows in parts:
                body += "<h2>%s</h2><p>%s</p><table><tr><th>Trail<th>Type<th>Networks<th>Share<th>This week<th>Week before<th>Events<th>Most devices<th>Connected on</tr>" % (title, note)
                for trail, kind, networks, week, before, events, devices, connected in rows:
                    body += "<tr><td>%s<td>%s<td>%d<td>%d%%<td>%d<td>%d<td>%d<td>%d<td>%d</tr>" % (html.escape(trail), html.escape(kind), networks, round(100.0 * networks / max(total, 1)), week, before, events, devices, connected)
                body += "</table>" if rows else "<tr><td>Nothing yet</table>"
            self.answer(200, page("Maltrail community, review", body, "1150px"), "text/html")
        self.safely(function)

    do_HEAD = do_GET


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 128


def serve(path, public=("0.0.0.0", 8080), review=("0.0.0.0", 8081)):
    store = Store(path)
    servers = [Server(address, type(kind.__name__, (kind,), {"store": store})) for address, kind in ((public, Public), (review, Review))]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return servers


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: server.py DATABASE")
    serve(sys.argv[1])
    print("listening on 8080 (reports) and 8081 (review)", flush=True)
    threading.Event().wait()
