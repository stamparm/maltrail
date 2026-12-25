#!/usr/bin/env python3
"""What leaves the network (core/community.py) and what the other end makes of it (community/server.py)."""

import glob
import gzip
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import community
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
        names = ("LOG_DIR", "TRAILS_FILE", "ENABLE_COMMUNITY", "COMMUNITY_URL", "UPDATE_SERVER", "STATIC_TRAILS_URL")
        before = dict((_, config.get(_)) for _ in names)
        self.addCleanup(lambda: config.update(before))
        config.LOG_DIR, config.TRAILS_FILE = self.dir, os.path.join(self.dir, "trails.csv")
        config.ENABLE_COMMUNITY, config.UPDATE_SERVER, config.STATIC_TRAILS_URL = True, None, community._static_default()
        community._failed.update(at=0, why=None)
        community._cache.update(sig=None, state={})
        with open(config.TRAILS_FILE, "w") as f:
            f.write('evil.example,"some malware","(static)"\n9.8.7.6,known attacker,"blocklist.de (+dshield.org)"\nown.example,mine,(custom)\n'
                    'remote.example,mine,(remote custom)\nfeed.example,mine,my-feed.example\n')
        with open(os.path.join(self.dir, "%s.log" % DATE), "w") as f:
            f.write(_line("192.168.77.1", "4001", "10.0.0.53", "53", "UDP", "DNS", "evil.example", "some malware", "(static)"))
            f.write(_line("192.168.77.2", "4002,4003", "10.0.0.53", "53", "UDP", "DNS", "(host-of-user.).evil.example", "some malware", "(static)"))
            f.write(_line("9.8.7.6", "4004", "192.168.77.3", "22", "TCP", "IP", "9.8.7.6", "known attacker", "blocklist.de (+dshield.org)"))
            for trail, reference in (("own.example", "(custom)"), ("own.example", "(static)"), ("remote.example", "(remote custom)"), ("feed.example", "my-feed.example"),
                                     ("intranet.corp", "(static)"), ("intranet.corp", "(heuristic)")):
                f.write(_line("192.168.77.9", "4005", "10.0.0.53", "53", "UDP", "DNS", trail, "mine", reference))


class ReportTest(Base):
    def test_only_public_trails(self):
        report = community.report(DATE)
        found = dict((_["trail"], _) for _ in report["trails"])
        self.assertEqual(set(found), {"evil.example", "9.8.7.6"})
        self.assertEqual((found["evil.example"]["events"], found["evil.example"]["devices"], found["evil.example"]["inbound"]), (3, 2, False))
        self.assertEqual((found["9.8.7.6"]["events"], found["9.8.7.6"]["devices"], found["9.8.7.6"]["inbound"]), (1, 1, True))
        self.assertEqual(set(report), {"version", "date", "trails"})
        self.assertEqual(set(found["9.8.7.6"]), {"trail", "type", "events", "devices", "inbound", "connected"})

    def test_nothing_of_the_network(self):
        text = json.dumps(community.report(DATE))
        self.assertIn("evil.example", text)
        for secret in ("192.168.", "10.0.0.", "secret-sensor", "host-of-user", "intranet", "own.example", "mine", "10:11"):
            self.assertNotIn(secret, text)

    def test_a_list_from_elsewhere(self):
        # its owner's trails carry the label of ours
        config.STATIC_TRAILS_URL = "https://trails.corp.example/trails.csv"
        self.assertEqual([_["trail"] for _ in community.report(DATE)["trails"]], ["9.8.7.6"])
        config.STATIC_TRAILS_URL, config.UPDATE_SERVER = community._static_default(), "http://10.0.0.1:8338/trails"
        self.assertEqual([_["trail"] for _ in community.report(DATE)["trails"]], ["9.8.7.6"])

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
        servers = server.serve(os.path.join(self.dir, "c.sqlite"), ("127.0.0.1", 0), ("127.0.0.1", 0))
        for _ in servers:
            self.addCleanup(_.server_close)
            self.addCleanup(_.shutdown)
        self.public, self.review = ["http://127.0.0.1:%d" % _.server_address[1] for _ in servers]
        config.COMMUNITY_URL = self.public + "/"

    def post(self, content, pack=True, address=None, path="/v1/report"):
        content = content if isinstance(content, bytes) else json.dumps(content).encode("utf8")
        request = urllib.request.Request(self.public + path, gzip.compress(content) if pack else content, dict({"X-Forwarded-For": "1.1.1.1, %s" % address} if address else {}))
        try:
            with urllib.request.urlopen(request, timeout=20) as reply:
                return reply.getcode(), json.loads(reply.read().decode("utf8"))
        except urllib.error.HTTPError as ex:
            return ex.code, json.loads(ex.read().decode("utf8"))

    def network(self, number, **more):
        return dict({"id": "%032x" % number, "version": "4.0", "date": DATE, "trails": [{"trail": "evil.example", "type": "DNS", "events": 5, "devices": 1, "inbound": False, "connected": True}]}, **more)

    def test_the_whole_way(self):
        self.assertTrue(community.step())
        self.assertEqual((community.status()["networks"], community.status()["date"], community.seen("evil.example")), (1, DATE, None))
        self.assertFalse(community.step())                              # once a day
        for number in range(1, 3):
            self.assertEqual(self.post(self.network(number))[0], 200)
        community.send(DATE)
        self.assertIsNone(community.seen("evil.example"))               # two others: that could tell who
        self.post(self.network(3))
        self.post(self.network(3))                                      # sent twice, counted once
        community.send(DATE)
        self.assertEqual(community.seen("evil.example"), {"others": 3, "networks": 4})
        self.assertIsNone(community.seen("9.8.7.6"))
        with urllib.request.urlopen(self.review + "/", timeout=20) as reply:
            self.assertIn("evil.example", reply.read().decode("utf8"))
        with urllib.request.urlopen(self.public + "/", timeout=20) as reply:
            text = reply.read().decode("utf8")
        self.assertIn("4 networks took part", text)
        self.assertNotIn("evil.example", text)

        ident = community.state()["id"]
        config.ENABLE_COMMUNITY = False
        self.assertIsNone(community.seen("evil.example"))
        self.assertFalse(community.step())
        self.assertFalse(os.path.exists(community._path()))
        config.ENABLE_COMMUNITY = True
        self.assertTrue(community.step())
        self.assertNotEqual(community.state()["id"], ident)

    def test_nothing_without_a_yes(self):
        for answer in (None, False):
            config.ENABLE_COMMUNITY = answer
            self.assertFalse(community.step())
        self.assertEqual(json.loads(urllib.request.urlopen(self.public + "/v1/status", timeout=20).read().decode("utf8")), {"networks": 0})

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

    def test_hostile_reports(self):
        entry = self.network(1)["trails"][0]
        bad = [b"", b"[]", b"{}", b"null", b"[" * 100000, b"\xff\xfe", self.network(1, id="x"), self.network(1, id=5), self.network(1, date="2020-01-01"), self.network(1, date="9999-01-01"),
               self.network(1, version="<b>"), self.network(1, trails={}), self.network(1, trails=[1]), self.network(1, trails=[entry] * 5001)]
        bad += [self.network(1, trails=[dict(entry, **_)]) for _ in ({"trail": ""}, {"trail": "x" * 1025}, {"trail": "a\nb"}, {"trail": "\ud800"}, {"trail": 5}, {"type": "<i>"}, {"events": -1}, {"events": 1e400},
                                                                   {"events": True}, {"events": 10 ** 13}, {"devices": "5"}, {"inbound": 7}, {"inbound": [1]}, {"connected": "yes"})]
        for content in bad:
            self.assertEqual(self.post(content)[0], 400, repr(content)[:200])
        self.assertEqual(self.post(b"not gzip", pack=False)[0], 400)
        self.assertEqual(self.post(b" " * (9 * 1024 * 1024))[0], 413)       # small when packed
        self.assertEqual(self.post(os.urandom(600 * 1024), pack=False)[0], 413)
        self.assertEqual(self.post(self.network(1), path="/v1/other")[0], 404)
        self.assertEqual(self.post(self.network(1, trails=[dict(entry, trail="<script>alert(1)</script>'); DROP TABLE hits;--")]))[0], 200)
        with urllib.request.urlopen(self.review + "/", timeout=20) as reply:
            text = reply.read().decode("utf8")
        self.assertIn("&lt;script&gt;", text)
        self.assertNotIn("<script", text)

    def test_one_address_cannot_be_many_networks(self):
        codes = [self.post(self.network(_), address="5.5.5.5")[0] for _ in range(server.MAX_NEW + 5)]
        self.assertEqual(codes, [200] * server.MAX_NEW + [429] * 5)
        self.assertEqual(self.post(self.network(0), address="5.5.5.5")[0], 200)     # a known one still may
        self.assertEqual(self.post(self.network(999), address="5.5.5.6")[0], 200)
        with open(os.path.join(self.dir, "c.sqlite"), "rb") as f:
            self.assertNotIn(b"5.5.5.", f.read())

    def test_old_reports_become_totals(self):
        store = server.Store(os.path.join(self.dir, "old.sqlite"))
        store.take("x", json.dumps(self.network(1)).encode("utf8"))
        store.db.execute("UPDATE hits SET day = '2020-01-01'")
        store.trimmed = None
        store.take("x", json.dumps(self.network(2)).encode("utf8"))
        self.assertEqual(store.db.execute("SELECT day, networks, events FROM totals").fetchall(), [("2020-01-01", 1, 5)])
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hits").fetchone(), (1,))
        store.db.close()


if __name__ == "__main__":
    unittest.main()
