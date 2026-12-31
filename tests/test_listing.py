# coding: utf-8
"""core/listing.py: the trail-listing memory and the retro events written after a trail update.
Pure stdlib, no network. The store fixtures are schema 2 as sensor/src/meta.rs writes it."""
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import listing as L
from core import logfmt
from core import meta as M
from core.settings import config

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_meta import write_store_v2

SEVERITY = r"(?P<high>(remote )?custom\)|malware(?! (distribution|site))|adversary|ransomware)|(?P<medium>potential malware site|malware distribution)|(?P<low>mass scanner|reputation|attacker|spammer)"
DAY = 86400


class ListingTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.trails = os.path.join(self.tmp, "trails.csv")
        self.log_dir = os.path.join(self.tmp, "log")
        os.mkdir(self.log_dir)
        self.db = os.path.join(self.log_dir, "meta.sqlite")
        self.saved = dict((_, getattr(config, _, None)) for _ in ("TRAILS_FILE", "LOG_DIR", "REMOTE_SEVERITY_REGEX", "SENSOR_NAME", "LOG_SERVER", "SYSLOG_SERVER", "LOGSTASH_SERVER", "DISABLE_LOCAL_LOG_STORAGE", "LOCAL_LOG_FORMAT"))
        config.TRAILS_FILE, config.LOG_DIR, config.REMOTE_SEVERITY_REGEX, config.SENSOR_NAME = self.trails, self.log_dir, SEVERITY, "s1"
        for _ in ("LOG_SERVER", "SYSLOG_SERVER", "LOGSTASH_SERVER", "DISABLE_LOCAL_LOG_STORAGE", "LOCAL_LOG_FORMAT"):
            setattr(config, _, None)

    def tearDown(self):
        for key, value in self.saved.items():
            setattr(config, key, value)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_trails(self, rows):
        with open(self.trails, "w") as f:
            for row in rows:
                f.write("%s,%s,%s\n" % row)

    def events(self):
        out = []
        for name in sorted(os.listdir(self.log_dir)):
            if name.endswith(".log"):
                with open(os.path.join(self.log_dir, name), "rb") as f:
                    out.extend(logfmt.fields(line) for line in f)
        return out


class TestRecord(ListingTestCase):
    def test_baseline_then_only_the_difference(self):
        self.write_trails([("a.com", "x (malware)", "f"), ("1.2.3.4", "y (malware)", "f")])
        first = L.record(now=1000)
        self.assertEqual((first["baseline"], first["new"]), (True, []), "an upgrade must not call the existing set new")
        self.write_trails([("a.com", "x (malware)", "f"), ("b.com", "z (malware)", "g")])
        second = L.record(now=2000)
        self.assertEqual((second["baseline"], second["listed_at"], second["new"]), (False, 2000, [("b.com", "z (malware)", "g")]))
        self.assertEqual(L.record(now=3000)["new"], [], "nothing changed, nothing new")

    def test_a_flapping_trail_is_new_only_after_the_grace(self):
        self.write_trails([("a.com", "x (malware)", "f"), ("flap.com", "x (malware)", "f")])
        L.record(now=0)
        self.write_trails([("a.com", "x (malware)", "f")])
        L.record(now=DAY)
        self.write_trails([("a.com", "x (malware)", "f"), ("flap.com", "x (malware)", "f")])
        self.assertEqual(L.record(now=2 * DAY)["new"], [], "back within the grace: not new")
        self.write_trails([("a.com", "x (malware)", "f")])
        L.record(now=3 * DAY)
        L.record(now=3 * DAY + L.GRACE + 1)
        self.write_trails([("a.com", "x (malware)", "f"), ("flap.com", "x (malware)", "f")])
        self.assertEqual(L.record(now=4 * DAY + L.GRACE)["new"], [("flap.com", "x (malware)", "f")])

    def test_a_huge_difference_is_a_new_baseline(self):
        self.write_trails([("a.com", "x (malware)", "f")])
        L.record(now=1000)
        self.write_trails([("a.com", "x (malware)", "f"), ("b.com", "x (malware)", "f"), ("c.com", "x (malware)", "f")])
        saved, L.MAX_NEW = L.MAX_NEW, 1
        try:
            got = L.record(now=2000)
        finally:
            L.MAX_NEW = saved
        self.assertEqual((got["baseline"], got["new"]), (True, []))
        self.write_trails([("a.com", "x (malware)", "f"), ("b.com", "x (malware)", "f"), ("c.com", "x (malware)", "f"), ("d.com", "x (malware)", "f")])
        self.assertEqual(L.record(now=3000)["new"], [("d.com", "x (malware)", "f")], "and the set was remembered")

    def test_a_missing_or_empty_trail_file_keeps_the_memory(self):
        self.assertIsNone(L.record(now=1))
        self.write_trails([])
        self.assertIsNone(L.record(now=1))


class TestHunt(ListingTestCase):
    def setUp(self):
        ListingTestCase.setUp(self)
        dns, remote = M.FLAG_DNS, M.SCOPE_REMOTE << 1
        write_store_v2(self.db,
                       [("www.evil.com", dns, 10 * DAY, 12 * DAY, 5, "192.168.0.7", 3),
                        ("evil.com.example.org", dns, 10 * DAY, 10 * DAY, 1, None, 1),
                        ("203.0.113.5", remote, 11 * DAY, 11 * DAY, 2, "192.168.0.9", 1),
                        ("198.51.100.66", remote, 11 * DAY, 11 * DAY, 9, "192.168.0.200", 1),
                        ("198.51.100.77", remote, 11 * DAY, 11 * DAY, 3, "192.168.0.9", 1),
                        ("late.com", dns, 30 * DAY, 30 * DAY, 1, None, 1)],
                       [("www.evil.com", dns, 13 * DAY, 13 * DAY, 1, "192.168.0.8")],
                       pairs=[("www.evil.com", "198.51.100.1", 10 * DAY, 13 * DAY, 4),
                              ("c2.example", "203.0.113.5", 11 * DAY, 11 * DAY, 1)])

    def test_pre_listing_contacts_are_hits_and_nothing_else(self):
        new = [("evil.com", "apt x (malware)", "(static)"),       # a subdomain was seen
               ("203.0.113.5", "c2 y (malware)", "feed"),         # an address a local client resolved
               ("198.51.100.77", "tor exit node", "feed"),        # seen, never resolved: an inbound scanner
               ("198.51.100.66", "known attacker", "feed"),       # LOW: inbound noise, skipped
               ("late.com", "z (malware)", "feed"),               # seen only after listing
               ("never.com", "z (malware)", "feed"),
               ("evil.com/gate.php", "z (malware)", "feed")]      # a URL: not in the store
        hits = L.hunt(new, 20 * DAY, self.db)
        self.assertEqual([(_["observable"], _["trail"]) for _ in hits], [("www.evil.com", "evil.com"), ("203.0.113.5", "203.0.113.5")])
        self.assertEqual((hits[0]["count"], hits[0]["peer"], hits[0]["days"]), (6, "192.168.0.8", 4))
        self.assertNotIn("evil.com.example.org", [_["observable"] for _ in hits], "a suffix match, not a substring one")

    def test_every_device_gets_its_event(self):
        con = sqlite3.connect(self.db)
        key = lambda address: M._pack_lookup(address)[0]
        con.execute("CREATE TABLE contacts (observable, host BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable, host)) WITHOUT ROWID")
        con.executemany("INSERT INTO contacts VALUES (?, ?, ?, ?, 1)", [
            ("www.evil.com", key("192.168.0.7"), 10 * DAY, 12 * DAY), ("www.evil.com", key("192.168.0.8"), 13 * DAY, 13 * DAY),
            ("www.evil.com", key("192.168.0.9"), 21 * DAY, 21 * DAY),                # after it was listed: the sensor's own event
            (key("198.51.100.77"), key("192.168.0.9"), 11 * DAY, 11 * DAY)])         # contacted without asking for a name
        con.commit()
        con.close()
        hits = L.hunt([("evil.com", "apt x (malware)", "(static)"), ("198.51.100.77", "c2 y (malware)", "feed")], 20 * DAY, self.db)
        self.assertEqual([(_["trail"], _["peer"], _["first_seen"] // DAY) for _ in hits],
                         [("evil.com", "192.168.0.7", 10), ("198.51.100.77", "192.168.0.9", 11), ("evil.com", "192.168.0.8", 13)])

    def test_a_scanner_somebody_looked_up_was_not_contacted(self):
        # 609 scanners of one network, their names looked up later for a log: each was a high event against the
        # server they had knocked at
        remote = M.SCOPE_REMOTE << 1
        os.remove(self.db)
        write_store_v2(self.db, [("192.0.2.1", remote, 5 * DAY, 12 * DAY, 9, "192.168.0.200", 1),       # knocked, then looked up
                                 ("192.0.2.2", remote, 11 * DAY + 2, 12 * DAY, 9, "192.168.0.200", 1),   # looked up, then contacted
                                 ("asked.example", M.FLAG_DNS, 11 * DAY, 11 * DAY, 1, "192.168.0.7", 1)],
                       [], pairs=[("scan.example", "192.0.2.1", 11 * DAY, 11 * DAY, 1), ("asked.example", "192.0.2.2", 11 * DAY, 11 * DAY, 1)])
        hits = L.hunt([("192.0.2.1", "x (malware)", "f"), ("192.0.2.2", "x (malware)", "f")], 20 * DAY, self.db)
        self.assertEqual([(_["trail"], _["peer"], _["first_seen"]) for _ in hits], [("192.0.2.2", "192.168.0.7", 11 * DAY)])

    def test_one_tunnel_does_not_use_up_the_events(self):
        dns = M.FLAG_DNS
        os.remove(self.db)
        write_store_v2(self.db, [("x%d.tunnel.top" % i, dns, 10 * DAY + i, 11 * DAY, 1, "192.168.0.7", 1) for i in range(600)] +
                       [("up.box.top", dns, 12 * DAY, 12 * DAY, 1, "192.168.0.13", 1), ("y.tunnel.top", dns, 13 * DAY, 13 * DAY, 1, "192.168.0.8", 1)], [])
        hits = L.hunt([("tunnel.top", "x (malware)", "f"), ("box.top", "y (malware)", "f")], 20 * DAY, self.db)
        self.assertEqual([(_["trail"], _["peer"], _["names"]) for _ in hits], [("tunnel.top", "192.168.0.7", 600), ("box.top", "192.168.0.13", 1), ("tunnel.top", "192.168.0.8", 1)])
        self.assertIn(", 600 names)", L._event(hits[0], 20 * DAY)[9])
        saved, L.MAX_EVENTS, said = L.MAX_EVENTS, 1, []
        self.write_trails([("old.com", "a (malware)", "f")])
        L.after_update()
        self.write_trails([("old.com", "a (malware)", "f"), ("tunnel.top", "x (malware)", "f"), ("box.top", "y (malware)", "f")])
        original, L._log.log_error = L._log.log_error, said.append
        try:
            self.assertEqual(L.after_update(), 1)
        finally:
            L.MAX_EVENTS, L._log.log_error = saved, original
        self.assertTrue(said and said[0].endswith("Trails without any: box.top"), said)

    def test_an_address_resolved_only_in_the_unfolded_delta_counts(self):
        remote = M.SCOPE_REMOTE << 1
        os.remove(self.db)
        write_store_v2(self.db, [("192.0.2.9", remote, 11 * DAY, 11 * DAY, 2, "192.168.0.9", 1)], [],
                       pairs_delta=[("fresh-c2.example", "192.0.2.9", 11 * DAY, 11 * DAY, 1)])
        hits = L.hunt([("192.0.2.9", "c2 z (malware)", "feed")], 20 * DAY, self.db)
        self.assertEqual([_["observable"] for _ in hits], ["192.0.2.9"])

    def test_an_address_comes_with_the_name_that_led_to_it(self):
        """A sinkhole's address says nothing, the name says which malware. Never a name that only another device asked for"""

        dns, remote = M.FLAG_DNS, M.SCOPE_REMOTE << 1
        os.remove(self.db)
        write_store_v2(self.db, [("192.0.2.9", remote, 11 * DAY, 11 * DAY, 2, None, 1), ("cc.taken-over.com", dns, 11 * DAY, 11 * DAY, 1, None, 1)], [], pairs=[("cc.taken-over.com", "192.0.2.9", 11 * DAY, 11 * DAY, 1)])
        con, pack = sqlite3.connect(self.db), lambda _: M._pack_lookup(_)[0]
        con.execute("CREATE TABLE contacts (observable, host BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable, host)) WITHOUT ROWID")
        con.executemany("INSERT INTO contacts VALUES (?, ?, ?, ?, 1)", [(pack("192.0.2.9"), pack("192.168.0.7"), 11 * DAY, 11 * DAY), (pack("192.0.2.9"), pack("192.168.0.8"), 11 * DAY + 5, 11 * DAY + 5), ("cc.taken-over.com", pack("192.168.0.7"), 11 * DAY, 11 * DAY)])
        con.commit()
        con.close()
        hits = L.hunt([("192.0.2.9", "sinkhole unknown (malware)", "(static)")], 20 * DAY, self.db)
        self.assertEqual([(_["peer"], L._event(_, 20 * DAY)[4], L._event(_, 20 * DAY)[8]) for _ in hits], [("192.168.0.7", "192.0.2.9", "192.0.2.9 (cc.taken-over.com)"), ("192.168.0.8", "192.0.2.9", "192.0.2.9")])

    def test_hits_are_written_as_events_a_reader_parses(self):
        hits = L.hunt([("evil.com", "apt x (malware)", "(static)"), ("203.0.113.5", "c2 y (malware)", "feed")], 20 * DAY, self.db)
        self.assertEqual(L.emit(hits, now=20 * DAY + 3600), 2)
        events = self.events()
        self.assertEqual(len(events), 2)
        sensor, src, dst, kind, trail, info, reference = [events[0][_] for _ in (1, 2, 4, 7, 8, 9, 10)]
        self.assertEqual((sensor, src, dst, kind, trail, reference), ("s1", "192.168.0.8", "198.51.100.1", "DNS", "(www).evil.com", "(static)"))
        self.assertTrue(info.startswith("apt x (malware) (retro, seen since "), info)
        self.assertEqual([events[1][_] for _ in (2, 4, 7, 8)], ["192.168.0.9", "203.0.113.5", "IP", "203.0.113.5"])

    def test_after_update_end_to_end(self):
        self.write_trails([("old.com", "a (malware)", "f")])
        self.assertEqual(L.after_update(), 0, "baseline")
        self.write_trails([("old.com", "a (malware)", "f"), ("evil.com", "apt x (malware)", "(static)")])
        self.assertEqual(L.after_update(), 1)
        self.assertEqual([_[8] for _ in self.events()], ["(www).evil.com"])
        self.assertEqual(L.after_update(), 0, "reported once")

    def test_a_damaged_memory_is_started_over_and_a_busy_one_is_not(self):
        import sqlite3
        self.write_trails([("old.com", "a (malware)", "f")])
        L.after_update()
        self.write_trails([("old.com", "a (malware)", "f"), ("evil.com", "apt x (malware)", "(static)")])
        original = L.record
        try:
            def locked(*_, **__):
                raise sqlite3.OperationalError("database is locked")
            L.record = locked
            L.after_update()
        finally:
            L.record = original
        self.assertEqual(L.after_update(), 1, "it was thrown away")
        with open(L.history_path(), "wb") as f:
            f.write(b"\0garbage" * 5000)
        L.after_update()
        self.write_trails([("old.com", "a (malware)", "f"), ("evil.com", "apt x (malware)", "(static)"), ("bad.com", "apt x (malware)", "(static)")])
        self.assertEqual([_[0] for _ in L.record()["new"]], ["bad.com"], "it never worked again")

    def test_a_busy_store_puts_the_check_off_to_the_next_update(self):
        import sqlite3
        self.write_trails([("old.com", "a (malware)", "f")])
        L.after_update()
        self.write_trails([("old.com", "a (malware)", "f"), ("evil.com", "apt x (malware)", "(static)")])
        holder = sqlite3.connect(self.db, isolation_level=None)
        holder.execute("BEGIN EXCLUSIVE")       # a fold chunk of the sensor's, committing
        saved, M._TIMEOUT = M._TIMEOUT, 0.2
        try:
            self.assertEqual(L.after_update(), 0)
        finally:
            M._TIMEOUT = saved
            holder.execute("ROLLBACK")
            holder.close()
        self.assertEqual(L.after_update(), 1, "the trail is still new at the next update, and found then")
        self.assertEqual([_[8] for _ in self.events()], ["(www).evil.com"])

    def test_no_store_no_events(self):
        os.remove(self.db)
        self.write_trails([("old.com", "a (malware)", "f")])
        L.after_update()
        self.write_trails([("old.com", "a (malware)", "f"), ("evil.com", "apt x (malware)", "(static)")])
        self.assertEqual(L.after_update(), 0)
        self.assertEqual(self.events(), [])


if __name__ == "__main__":
    unittest.main()
