# coding: utf-8
"""Unit tests for core/meta.py, the READ side of the condensed observable store (LOG_DIR/meta.sqlite).
The sensor writes and prunes the store (sensor/src/meta.rs, tested in sensor/tests/meta.rs, which
also checks the schema against this reader); these lock what the server reads back: key packing
(v4/v6/domain), the kind/scope decoding, and the read-only open. Pure stdlib, no network."""
import os
import sqlite3
import stat
import sys
import shutil
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import meta as M


def write_store(path, rows):
    """A store shaped exactly like the sensor writes it: rows of (observable, flags, first, last, count)."""
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("CREATE TABLE observables (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(observable)) WITHOUT ROWID")
    con.execute("CREATE TABLE meta_info (key TEXT PRIMARY KEY, value)")
    con.execute("INSERT INTO meta_info (key, value) VALUES ('schema_version', 1)")
    for observable, flags, first_seen, last_seen, count in rows:
        key = observable if flags & M.FLAG_DNS else M._pack_lookup(observable)[0]
        con.execute("INSERT INTO observables VALUES (?, ?, ?, ?, ?)", (key, flags, first_seen, last_seen, count))
    con.commit()
    con.close()


class MetaTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "meta.sqlite")
        M.configure(self.db)

    def tearDown(self):
        M.configure(None)
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestPackLookup(MetaTestCase):
    def test_addresses_pack_to_blobs_and_names_stay_text(self):
        self.assertEqual(M._pack_lookup("1.2.3.4"), (sqlite3.Binary(b"\x01\x02\x03\x04"), "ip"))
        key, kind = M._pack_lookup("2001:db8::5")
        self.assertEqual((len(bytes(key)), kind), (16, "ip"))
        self.assertEqual(M._pack_lookup("example.org"), ("example.org", "dns"))
        # an all-digit-but-not-4-octet string is NOT a v4 address -> domain
        self.assertEqual(M._pack_lookup("12345")[1], "dns")


class TestLookup(MetaTestCase):
    def setUp(self):
        MetaTestCase.setUp(self)
        local, remote = M.SCOPE_LOCAL << 1, M.SCOPE_REMOTE << 1
        write_store(self.db, [("192.168.0.5", local, 100, 200, 3),
                              ("8.8.8.8", remote, 50, 250, 7),
                              ("2001:db8::1", remote, 10, 20, 1),
                              ("evil.com", M.FLAG_DNS, 1000, 2000, 42)])

    def test_an_address_reads_back_with_its_scope(self):
        self.assertEqual(M.lookup("192.168.0.5"), {"observable": "192.168.0.5", "kind": "ip", "scope": "local",
                                                   "first_seen": 100, "last_seen": 200, "count": 3})
        self.assertEqual(M.lookup("8.8.8.8")["scope"], "remote")
        self.assertEqual(M.lookup("2001:db8::1")["count"], 1)

    def test_a_name_reads_back_as_dns(self):
        row = M.lookup("evil.com")
        self.assertEqual((row["kind"], row["scope"], row["count"]), ("dns", "", 42))

    def test_unknown_and_empty_answer_none(self):
        self.assertIsNone(M.lookup("9.9.9.9"))
        self.assertIsNone(M.lookup("nothing.example"))
        self.assertIsNone(M.lookup(""))

    def test_a_read_only_store_is_still_read(self):
        # The sensor writes it as root and the server reads it as another user: no write access.
        os.chmod(self.db, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.chmod(self.tmp, stat.S_IRUSR | stat.S_IXUSR)
        try:
            self.assertEqual(M.lookup("evil.com")["count"], 42)
        finally:
            os.chmod(self.tmp, stat.S_IRWXU)


class TestContacts(MetaTestCase):
    def test_devices_of_a_name_and_the_names_below_it(self):
        write_store(self.db, [("evil.com", M.FLAG_DNS, 100, 200, 5), ("a.evil.com", M.FLAG_DNS, 100, 200, 5), ("notevil.com", M.FLAG_DNS, 100, 200, 5)])
        self.assertEqual(M.contacts("evil.com"), {}, "a store from before the table")
        con = sqlite3.connect(self.db)
        key = lambda address: M._pack_lookup(address)[0]
        for table in ("contacts", "contacts_delta"):
            con.execute("CREATE TABLE %s (observable, host BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER)" % table)
        con.executemany("INSERT INTO contacts VALUES (?, ?, ?, ?, 1)", [("evil.com", key("10.0.0.1"), 100, 150), ("notevil.com", key("10.0.0.9"), 1, 2)])
        con.executemany("INSERT INTO contacts_delta VALUES (?, ?, ?, ?, 1)", [("a.evil.com", key("10.0.0.1"), 50, 60), ("evil.com", key("fd00::1"), 160, 200)])
        con.commit()
        con.close()
        self.assertEqual(M.contacts("EVIL.com"), {"10.0.0.1": (50, 150), "fd00::1": (160, 200)})


class TestNoStore(MetaTestCase):
    def test_a_missing_store_answers_none_and_is_not_created(self):
        self.assertIsNone(M.lookup("evil.com"))
        self.assertFalse(os.path.exists(self.db), "a lookup must never create the sensor's store")

    def test_unconfigured_answers_none(self):
        M.configure(None)
        self.assertIsNone(M.lookup("evil.com"))


class TestDelta(MetaTestCase):
    def test_unfolded_delta_rows_are_combined_with_the_main_row(self):
        # The sensor appends each flush to observables_delta; the stores above (no such table) are what
        # every install had before it, and keep reading as they did.
        write_store(self.db, [("evil.com", M.FLAG_DNS, 100, 200, 5)])
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE observables_delta (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER)")
        con.executemany("INSERT INTO observables_delta VALUES (?, ?, ?, ?, ?)",
                        [("evil.com", M.FLAG_DNS, 50, 150, 2), ("evil.com", M.FLAG_DNS, 300, 400, 3), ("new.com", M.FLAG_DNS, 500, 600, 1)])
        con.commit()
        con.close()
        got = M.lookup("evil.com")
        self.assertEqual((got["first_seen"], got["last_seen"], got["count"], got["kind"]), (50, 400, 10, "dns"))
        got = M.lookup("new.com")
        self.assertEqual((got["first_seen"], got["last_seen"], got["count"]), (500, 600, 1))
        self.assertIsNone(M.lookup("other.com"))



class TestNamesBelow(MetaTestCase):
    def test_a_domain_is_seen_through_the_names_below_it(self):
        # a report lists evil.com, the network talked to cdn.evil.com: "not seen" is the wrong answer
        dns = M.FLAG_DNS
        write_store_v2(self.db, [("cdn.evil.com", dns, 100, 200, 5, "10.0.0.7", 1), ("notevil.com", dns, 1, 2, 1, None, 1), ("own.example", dns, 50, 60, 1, "10.0.0.9", 1)],
                       [("a.b.evil.com", dns, 150, 300, 2, "10.0.0.8"), ("x.own.example", dns, 70, 80, 1, None)])
        evil, own, missing, address = [_["row"] for _ in M.lookup_many(["evil[.]com", "own.example", "vil.com", "1.2.3.4"])]
        self.assertEqual((evil["first_seen"], evil["last_seen"], evil["count"], evil["peer"]), (100, 300, 7, "10.0.0.8"))
        self.assertEqual((evil["names"], evil["names_total"]), (["a.b.evil.com", "cdn.evil.com"], 2))
        self.assertEqual((own["first_seen"], own["last_seen"], own["names_total"]), (50, 80, 1))
        self.assertEqual((missing, address), (None, None), "notevil.com is not below vil.com or evil.com")
        self.assertIsNone(M.lookup("evil.com"), "an exact question stays one")
        self.assertEqual(M.lookup("evil.com", under=True), evil)


def write_store_v2(path, main, delta, pairs=(), pairs_delta=()):
    """Schema 2 as sensor/src/meta.rs creates it. main: (observable, flags, first, last, count, peer, days);
    delta: (observable, flags, first, last, count, peer); pairs: (name, address, first, last, count)."""
    pack = lambda value: None if value is None else M._pack_lookup(value)[0]
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE observables (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, peer BLOB, days INTEGER DEFAULT 1, PRIMARY KEY(observable)) WITHOUT ROWID;
        CREATE TABLE observables_delta (observable, flags INTEGER, first_seen INTEGER, last_seen INTEGER, count INTEGER, peer BLOB);
        CREATE TABLE dns_pairs (name TEXT, address BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER, PRIMARY KEY(name, address)) WITHOUT ROWID;
        CREATE TABLE dns_pairs_delta (name TEXT, address BLOB, first_seen INTEGER, last_seen INTEGER, count INTEGER);
        CREATE TABLE meta_info (key TEXT PRIMARY KEY, value);
        INSERT INTO meta_info VALUES ('schema_version', 2);""")
    key = lambda observable, flags: observable if flags & M.FLAG_DNS else pack(observable)
    for o, f, fs, ls, c, peer, days in main:
        con.execute("INSERT INTO observables VALUES (?, ?, ?, ?, ?, ?, ?)", (key(o, f), f, fs, ls, c, pack(peer), days))
    for o, f, fs, ls, c, peer in delta:
        con.execute("INSERT INTO observables_delta VALUES (?, ?, ?, ?, ?, ?)", (key(o, f), f, fs, ls, c, pack(peer)))
    for table, rows in (("dns_pairs", pairs), ("dns_pairs_delta", pairs_delta)):
        for name, address, fs, ls, c in rows:
            con.execute("INSERT INTO %s VALUES (?, ?, ?, ?, ?)" % table, (name, pack(address), fs, ls, c))  # nosec B608
    con.commit()
    con.close()


class TestSchema2(MetaTestCase):
    DAY = 86400

    def test_days_and_peer_combine_like_the_sensor_fold(self):
        # the same rows as src/meta.rs:days_and_peer_combine_main_and_delta_like_a_fold
        d = self.DAY
        write_store_v2(self.db, [("a.com", M.FLAG_DNS, 10, 10, 1, "192.168.0.1", 1)],
                       [("a.com", M.FLAG_DNS, 20, 20, 1, None), ("a.com", M.FLAG_DNS, 2 * d, 2 * d, 1, "192.168.0.2"),
                        ("a.com", M.FLAG_DNS, 2 * d + 9, 2 * d + 9, 1, None)])
        got = M.lookup("a.com")
        self.assertEqual((got["count"], got["days"], got["peer"]), (4, 2, "192.168.0.2"))

    def test_delta_only_and_address_peers(self):
        write_store_v2(self.db, [], [("203.0.113.9", M.SCOPE_REMOTE << 1, 5, 5, 1, "fd00::7")])
        got = M.lookup("203.0.113.9")
        self.assertEqual((got["scope"], got["days"], got["peer"]), ("remote", 1, "fd00::7"))

    def test_a_v1_store_keeps_the_v1_shape(self):
        write_store(self.db, [("evil.com", M.FLAG_DNS, 1, 2, 3)])
        self.assertNotIn("days", M.lookup("evil.com"))
        self.assertEqual(M.related("evil.com"), [])

    def test_a_store_of_a_later_version_reads_as_before(self):
        # whoever goes back a version keeps the store, with the columns and tables the later one added
        write_store_v2(self.db, [("evil.com", M.FLAG_DNS, 1, 2, 3, None, 1)], [], pairs=[("evil.com", "198.51.100.1", 10, 20, 2)])
        before = M.lookup("evil.com"), M.related("evil.com")
        con = sqlite3.connect(self.db)
        for table in ("observables", "observables_delta", "dns_pairs"):
            con.execute("ALTER TABLE %s ADD COLUMN sent INTEGER DEFAULT 5" % table)
        con.execute("CREATE TABLE volumes (host BLOB, day INTEGER)")
        con.commit()
        con.close()
        self.assertEqual(before[0]["count"], 3)
        self.assertEqual((M.lookup("evil.com"), M.related("evil.com")), before)

    def test_passive_dns_both_ways(self):
        write_store_v2(self.db, [], [], pairs=[("cdn.example", "198.51.100.1", 10, 20, 2), ("other.example", "198.51.100.1", 5, 30, 1)],
                       pairs_delta=[("cdn.example", "198.51.100.1", 40, 50, 1), ("cdn.example", "2001:db8::1", 60, 60, 1)])
        self.assertEqual(M.related("cdn.example"), [{"observable": "2001:db8::1", "first_seen": 60, "last_seen": 60, "count": 1},
                                                    {"observable": "198.51.100.1", "first_seen": 10, "last_seen": 50, "count": 3}])
        self.assertEqual([_["observable"] for _ in M.related("198.51.100.1")], ["cdn.example", "other.example"])
        self.assertEqual(M.related("CDN.example")[0]["observable"], "2001:db8::1")
        self.assertEqual(M.related("nothing.example"), [])


    def test_new_domains_are_registered_domains_never_seen_before_that_day(self):
        d, n = self.DAY, M.FLAG_DNS
        write_store_v2(self.db,
                       [("www.known.com", n, 1, 9, 5, None, 1),            # known since day 0
                        ("cdn.known.com", n, 2 * d + 5, 2 * d + 5, 1, None, 1),   # new name, known domain
                        ("a.bbc.co.uk", n, 2 * d + 7, 2 * d + 9, 2, None, 1),
                        ("r94.75.215.179", n, 2 * d + 1, 2 * d + 1, 1, None, 1),  # numeric "TLD": not a domain
                        ("198.51.100.1", M.SCOPE_REMOTE << 1, 2 * d, 2 * d, 1, None, 1)],
                       [("b.bbc.co.uk", n, 2 * d + 3, 2 * d + 3, 1, None),
                        ("late.example", n, 3 * d + 1, 3 * d + 1, 1, None),        # the next day
                        ("old.example", n, 2 * d + 2, 2 * d + 2, 1, None),
                        ("old.example", n, d, d, 1, None)])                       # first seen the day before
        got = M.new_domains(2 * d, 3 * d)
        self.assertEqual(got["domains"], [{"domain": "bbc.co.uk", "first_seen": 2 * d + 3, "names": ["a.bbc.co.uk", "b.bbc.co.uk"]}])
        self.assertEqual((got["total"], got["subdomains"]), (1, 1))
        self.assertEqual([_["domain"] for _ in M.new_domains(d, 2 * d)["domains"]], ["old.example"])
        self.assertEqual(M.registered_domain("x.y.example.com.hr"), "example.com.hr")
        self.assertEqual(M.registered_domain("foo.duckdns.org"), "duckdns.org")



class TestConcurrency(MetaTestCase):
    """What a reader sees while the sensor writes: never "not seen" for "could not look"."""

    def setUp(self):
        MetaTestCase.setUp(self)
        self.saved_timeout = M._TIMEOUT
        M._TIMEOUT = 0.2
        write_store_v2(self.db, [("main.com", M.FLAG_DNS, 1, 2, 1, None, 1)], [("delta.com", M.FLAG_DNS, 5, 6, 1, None)],
                       pairs=[("main.com", "198.51.100.1", 1, 2, 1)])

    def tearDown(self):
        M._TIMEOUT = self.saved_timeout
        MetaTestCase.tearDown(self)

    def test_a_locked_store_is_busy_not_never_seen(self):
        holder = sqlite3.connect(self.db, isolation_level=None)
        holder.execute("BEGIN EXCLUSIVE")    # what a fold chunk holds at commit
        try:
            for call in (lambda: M.lookup("main.com"), lambda: M.lookup_many(["main.com"]),
                         lambda: M.related("main.com"), lambda: M.new_domains(0, 10)):
                self.assertRaises(M.Busy, call)
        finally:
            holder.execute("ROLLBACK")
            holder.close()
        self.assertEqual(M.lookup("main.com")["count"], 1)

    def test_a_fold_between_the_main_and_the_delta_read_is_not_seen(self):
        # The fold moves delta.com into the main table and commits between _read's two SELECTs. In one
        # snapshot the reader still holds its shared lock, so the fold waits (here: gives up) and the
        # reader sees the delta row; in autocommit the key read as never seen.
        columns, folded = M._columns, []

        def fold_in_between(con, table):
            if table == "observables_delta" and not folded:
                folded.append(True)
                other = sqlite3.connect(self.db, timeout=0.1)
                try:
                    other.execute("INSERT INTO observables SELECT observable, flags, first_seen, last_seen, count, peer, 1 FROM observables_delta")
                    other.execute("DELETE FROM observables_delta")
                    other.commit()
                except sqlite3.OperationalError:
                    pass
                finally:
                    other.close()
            return columns(con, table)

        M._columns = fold_in_between
        try:
            got = M.lookup("delta.com")
        finally:
            M._columns = columns
        self.assertTrue(folded)
        self.assertIsNotNone(got, "a key mid-fold read as never seen")
        self.assertEqual(got["count"], 1, "and not counted twice")

    def test_a_hot_journal_is_rolled_back_not_read_as_empty(self):
        # A writer killed inside a transaction (as a sensor stopped mid-write) leaves a hot journal; a
        # mode=ro connection cannot roll it back and every read fails.
        import subprocess
        script = ("import os, sqlite3; con = sqlite3.connect(%r, isolation_level=None); con.execute('PRAGMA cache_size=1'); "  # nosec B608
                  "con.execute('BEGIN IMMEDIATE'); con.execute('DELETE FROM observables'); "
                  "con.executemany('INSERT INTO observables_delta VALUES (?, 1, 1, 1, 1, NULL)', (('n%%d.example' %% i,) for i in range(3000))); "
                  "os._exit(0)") % self.db
        subprocess.check_call([sys.executable, "-c", script])
        self.assertTrue(os.path.exists(self.db + "-journal"), "the harness left no journal")
        ro = sqlite3.connect(M._ro_uri(self.db), uri=True)
        self.assertRaises(sqlite3.OperationalError, ro.execute, "SELECT COUNT(*) FROM observables")    # positive control
        ro.close()
        self.assertEqual(M.lookup("main.com")["count"], 1, "rolled back: the store reads as before the killed write")
        self.assertIsNone(M.lookup("n5.example"))


if __name__ == "__main__":
    unittest.main()
