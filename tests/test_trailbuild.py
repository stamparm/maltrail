# coding: utf-8
"""update_trails()'s two builds: one dict, and the streaming build a small host gets (_StreamBuild:
a bit filter finds the few trails seen more than once, only those are held, the rest streamed). The
post-processing renames keys while it walks them and which of two colliding keys wins depends on
insertion order, so both builds must write the same trails.csv, byte for byte."""
import contextlib
import io
import os
import random
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import update as U
from core.settings import config


class GroupTest(unittest.TestCase):
    # _StreamBuild streams a trail whose group is seen once. That is only exact if no rename the
    # post-processing makes can take a key into another group - checked here, step by step, with the
    # steps the post-processing really takes: an ASCII key is lower-cased and loses "www.", a
    # "?query" and doubled slashes; a non-ASCII key goes through idna first.
    ASCII_STEPS = (
        lambda k: k.lower(),
        lambda k: k[len("www."):] if k.startswith("www.") and '/' not in k else k,
        lambda k: k.split('?')[0] if '?' in k and not k.startswith('/') else k,
        lambda k: k.replace('//', '/'),
    )

    def test_no_rename_leaves_its_group(self):
        rnd = random.Random(20261030)
        parts = ["www.", "WWW.", "Evil", "evil", ".", "//", "/", "?", "q=1", u"bücher", "x", "1.2.3.4", ":8080", "-", u"ü"]
        checked = idn = 0
        for _ in range(20000):
            key = "".join(rnd.choice(parts) for _ in range(rnd.randint(1, 7)))
            if all(ord(_) < 128 for _ in key):
                for step in self.ASCII_STEPS:
                    renamed = step(key)
                    if renamed and renamed != key:
                        self.assertEqual(U._group(renamed), U._group(key), "%r -> %r left its group" % (key, renamed))
                        checked += 1
            else:
                # held back with every group it can reach: whatever the post-processing turns it
                # into - idna's name, or (when idna refuses it) its own ASCII-style renames - is in one
                try:
                    first = key.encode("idna").decode("ascii")
                except Exception:
                    first = key
                forms = [first] + [step(first) for step in self.ASCII_STEPS]
                for form in forms:
                    if form:
                        self.assertIn(U._group(form), U._idn_groups(key), "%r -> %r reaches a group not held back" % (key, form))
                        idn += 1
        self.assertGreater(checked, 5000, "the generator must produce ASCII renames to check")
        self.assertGreater(idn, 5000, "and non-ASCII ones")


class UpdateTrailsParityTest(unittest.TestCase):
    """update_trails() must write the same trails.csv whichever build it uses."""

    STATIC = (
        u"Evil.example,malware,(static)\n"
        u"evil.example,phishing,(static)\n"
        u"www.both.example,c2,(static)\n"
        u"both.example,c2 (other),(static)\n"
        u"WWW.Upper.example,malware,(static)\n"
        u"query.example/x?y=1,malware,(static)\n"
        u"double//slash.example/a,malware,(static)\n"
        u"\"[0-9]{2,3}\\.ru\",suspicious,(static)\n"
        u"bücher-phish.example,phishing,(static)\n"
        u"1.2.3.4,malware,(static)\n"
        u"203.0.113.9,ransomware,(static)\n"
        u"10.0.0.1,bogon,(static)\n"
        u"plainword,suspicious,(static)\n"
    )

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._saved = dict((_, getattr(config, _, None)) for _ in ("TRAILS_FILE", "STATIC_TRAILS_URL", "UPDATE_SERVER", "CUSTOM_TRAILS_URL", "offline"))
        config.TRAILS_FILE = os.path.join(self.tmp, "trails.csv")
        config.STATIC_TRAILS_URL = "http://127.0.0.1:9/trails.csv.gz"
        config.UPDATE_SERVER = None
        config.CUSTOM_TRAILS_URL = None
        config.offline = True
        with io.open("%s.static" % config.TRAILS_FILE, "w", encoding="utf8") as f:
            f.write(self.STATIC * 1)
        self._low_memory = U._low_memory
        self._sizes = (U._StreamBuild.FILTER_BITS, U._StreamBuild.BATCH, U._StreamBuild.RUN)

    def tearDown(self):
        U._low_memory = self._low_memory
        U._StreamBuild.FILTER_BITS, U._StreamBuild.BATCH, U._StreamBuild.RUN = self._sizes
        for key, value in self._saved.items():
            setattr(config, key, value)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _build(self, streamed, sizes=None):
        U._low_memory = lambda: streamed
        if sizes:
            U._StreamBuild.FILTER_BITS, U._StreamBuild.BATCH, U._StreamBuild.RUN = sizes
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            U.update_trails(force=True, offline=True)
        finally:
            sys.stdout.close()
            sys.stdout = _so
        result = []
        for suffix in ("", ".confidence"):
            with open(config.TRAILS_FILE + suffix, "rb") as f:
                result.append(f.read())
        os.remove(config.TRAILS_FILE)
        leftovers = [_ for _ in os.listdir(self.tmp) if ".build" in _]
        self.assertEqual(leftovers, [], "the build leaves nothing behind")
        return result

    def test_streamed_and_in_memory_builds_are_byte_identical(self):
        memory = self._build(False)
        # positive control: the build really did the renames and drops this fixture is made of
        text = memory[0].decode("utf8")
        self.assertIn("evil.example,", text)
        self.assertNotIn("Evil.example", text)
        self.assertNotIn("www.", text)
        self.assertIn("xn--bcher-phish-", text, "IDN keys go through idna")
        self.assertNotIn("10.0.0.1,", text, "bogons are dropped")
        self.assertIn("1.2.3.4,potential malware site", text)
        # assertTrue, not assertEqual: a byte diff of two trail files sends difflib off for minutes
        self.assertTrue(self._build(True) == memory, "the streamed build differs from the in-memory one")
        # Squeezed: a 64-bit filter calls nearly every group repeated, batches of 2 and score runs
        # of 3 put the streaming, interleaving and external-sort paths under every row.
        self.assertTrue(self._build(True, (64, 2, 3)) == memory, "the squeezed streamed build differs")
        self.assertTrue(self._build(True, (1 << 20, 2, 3)) == memory, "the streamed build with few repeats differs")

    def _update_quietly(self):
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            U.update_trails(force=True, offline=True)
        finally:
            sys.stdout.close()
            sys.stdout = _so

    def test_a_missing_static_set_does_not_replace_a_working_trails_file(self):
        # No download (offline) and no cache: the build is feeds and custom only. Writing it would
        # turn the full set into a few percent of it, for this host and every sensor pulling here.
        os.remove("%s.static" % config.TRAILS_FILE)
        working = b"kept-by-the-guard.example,malware,(static)\n" * 3
        with open(config.TRAILS_FILE, "wb") as f:
            f.write(working)
        self._update_quietly()
        with open(config.TRAILS_FILE, "rb") as f:
            self.assertEqual(f.read(), working, "a feeds-only build replaced a working trails file")
        self.assertTrue(U.last_refusal, "the refusal was not reported")

        # The control: with no static source configured at all, the operator chose this - build.
        config.STATIC_TRAILS_URL = None
        self._update_quietly()
        with open(config.TRAILS_FILE, "rb") as f:
            self.assertNotEqual(f.read(), working, "with no static source configured the build must still be written")
        self.assertIsNone(U.last_refusal)

    def test_a_build_without_the_static_set_is_due_again_in_an_hour(self):
        # GitHub down at the first start: the sensor ran a day with a few percent of the trails, and a restart did not help
        os.remove("%s.static" % config.TRAILS_FILE)
        self.addCleanup(setattr, config, "UPDATE_PERIOD", config.get("UPDATE_PERIOD"))
        config.UPDATE_PERIOD = 86400
        for attempt in ("the first start", "the next try, that fails too"):
            self._update_quietly()
            self.assertTrue(U.last_refusal, attempt)
            self.assertAlmostEqual(U.until_next_update(), 3600, delta=60, msg=attempt)
            # ...and not before: dated back it looked older than feeds/*.py, and every start fetched all of them again
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                U.update_trails(offline=True)
            self.assertNotIn("checking trails", said.getvalue(), attempt)
            os.utime(config.TRAILS_FILE, (time.time() - 86400 - 5,) * 2)
        # a whole set that is kept says how old it is
        with open(config.TRAILS_FILE, "w") as f:
            f.write("".join("t%d.example,malware,(static)\n" % _ for _ in range(100000)))
        os.utime(config.TRAILS_FILE, (time.time() - 3 * 86400,) * 2)
        self._update_quietly()
        self.assertGreater(U._age(config.TRAILS_FILE), 2 * 86400)

    def test_static_trails_stream_with_the_csv_dialect(self):
        static = U._StaticTrails("%s.static" % config.TRAILS_FILE)
        rows = dict(static.items())
        self.assertEqual(rows["[0-9]{2,3}\\.ru"], ("suspicious", "(static)"), "a quoted trail with a comma of its own")
        self.assertEqual(len(rows), self.STATIC.count("\n"))


class RemoteCheckParityTest(unittest.TestCase):
    def _build(self, streamed, sizes=None):
        tmp = tempfile.mkdtemp()
        try:
            if streamed:
                build = U._StreamBuild(os.path.join(tmp, "trails.build"))
                if sizes:
                    build.FILTER_BITS, build.BATCH, build.RUN = sizes
            else:
                build = U._TrailBuild()
            build.merge({"1.2.3.4": ("malware (static)", "(remote custom)")})
            build.remote("www.example.net/x", ("malware", "feed2"), "1.2.3.4")
            rows, scores = build.build(None, 1)
            result = ([tuple(row[1:]) for row in rows], [(trail, str(score)) for trail, score in scores])
            build.close()
            return result
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_streamed_build_holds_the_checked_key(self):
        memory = self._build(False)
        self.assertEqual(memory[0], [("1.2.3.4", "malware (static)", "(remote custom)")], "the custom row wins and the remote row is skipped")
        for sizes in ((64, 2, 3), (1 << 20, 2, 3), (1 << 25, 50000, 100000)):
            self.assertEqual(self._build(True, sizes), memory, "the streamed build differs at sizes %r" % (sizes,))


class StaticRefreshTest(unittest.TestCase):
    """What a static download may replace the cache with, and what a failed refresh reports.

    A captive portal answering 200 with an HTML page for the file and its .sha256 used to become
    the cache, and a 404 or an unreachable UPDATE_SERVER used to end in exit 0 with a fresh
    trails.csv mtime - a frozen trail set reported as current."""

    URL = "http://127.0.0.1:9/trails.csv.gz"
    HTML = u"<html><head><title>Access denied</title></head><body>Sign in, then retry, please.</body></html>\n"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._saved = dict((_, getattr(config, _, None)) for _ in ("TRAILS_FILE", "STATIC_TRAILS_URL", "UPDATE_SERVER", "CUSTOM_TRAILS_URL", "USE_FEED_UPDATES", "TRAIL_RELOAD_MIN_RATIO", "offline"))
        self._retrieve = (U.retrieve_content, U.retrieve_to_file)
        config.TRAILS_FILE = os.path.join(self.tmp, "trails.csv")
        config.STATIC_TRAILS_URL = self.URL
        config.UPDATE_SERVER = None
        config.CUSTOM_TRAILS_URL = None
        config.USE_FEED_UPDATES = False
        config.TRAIL_RELOAD_MIN_RATIO = None
        config.offline = False
        self.cache = "%s.static" % config.TRAILS_FILE
        self.old = self._csv(100, "old")
        with open(self.cache, "wb") as f:
            f.write(self.old)
        U.last_refusal = None

    def tearDown(self):
        U.retrieve_content, U.retrieve_to_file = self._retrieve
        for key, value in self._saved.items():
            setattr(config, key, value)
        U.last_refusal = None
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _csv(rows, tag):
        return (u"# Maltrail Trails - header\n#\n" + u"".join(u"%s%d.example,malware,(static)\n" % (tag, _) for _ in range(rows)) + u"\"[0-9]{2,3}\\.ru\",suspicious,(static)\n").encode("utf8")

    def _serve(self, payload, digest=True):
        import gzip, hashlib
        if digest is True:
            digest = hashlib.sha256(payload).hexdigest() + "  trails.csv\n"
        body = gzip.compress(payload) if payload else payload

        def retrieve(url, binary=False, **kwargs):
            if url.endswith(".sha256"):
                return digest or ""
            return body if binary else body.decode("utf8", "replace")
        U.retrieve_content = retrieve

    def _fetch(self, offline=False):
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            return U.fetch_static_trails(offline)
        finally:
            sys.stdout.close()
            sys.stdout = _so

    def _cache(self):
        with open(self.cache, "rb") as f:
            return f.read()

    def assertKept(self):
        self.assertEqual(self._cache(), self.old, "the cache was replaced")
        self.assertTrue(U.last_refusal, "a failed refresh was not reported")

    def assertTaken(self, payload):
        self.assertEqual(self._cache(), payload, "a valid update was not taken")
        self.assertIsNone(U.last_refusal)

    def test_html_with_200_is_rejected(self):
        self._serve(self.HTML.encode("utf8"), digest=self.HTML)
        self.assertTrue(self._fetch(), "the old cache must still be used")
        self.assertKept()

    def test_html_with_no_digest_published_is_rejected(self):
        self._serve(self.HTML.encode("utf8"), digest=None)
        self._fetch()
        self.assertKept()

    def test_html_digest_is_not_a_missing_digest(self):
        self._serve(self._csv(100, "new"), digest=self.HTML)
        self._fetch()
        self.assertKept()

    def test_a_drastic_shrink_is_rejected(self):
        self._serve(self._csv(10, "new"))
        self._fetch()
        self.assertKept()

    def test_a_smaller_but_reasonable_update_is_taken(self):
        payload = self._csv(80, "new")
        self._serve(payload)
        self._fetch()
        self.assertTaken(payload)

    def test_a_normal_update_is_taken(self):
        payload = self._csv(120, "new")
        self._serve(payload)
        self._fetch()
        self.assertTaken(payload)

    def test_no_digest_published_still_takes_a_valid_update(self):
        payload = self._csv(100, "new")
        self._serve(payload, digest=None)
        self._fetch()
        self.assertTaken(payload)

    def test_a_ratio_of_zero_disables_the_shrink_check(self):
        config.TRAIL_RELOAD_MIN_RATIO = 0
        payload = self._csv(10, "new")
        self._serve(payload)
        self._fetch()
        self.assertTaken(payload)

    def test_an_unchanged_set_marks_the_cache_fresh(self):
        import hashlib
        with open("%s.sha256" % self.cache, "w") as f:
            f.write(hashlib.sha256(self.old).hexdigest())
        os.utime(self.cache, (0, time.time() - 90 * 86400))
        self._serve(self.old)
        self._fetch()
        self.assertTaken(self.old)
        self.assertLess(time.time() - os.path.getmtime(self.cache), 60, "a verified-current cache must read as fresh")

    def test_a_404_falls_back_to_the_cache_and_says_so(self):
        self._serve(b"", digest=None)
        self.assertTrue(self._fetch())
        self.assertKept()

    def test_an_offline_run_by_choice_is_not_a_failure(self):
        config.offline = True
        self._serve(b"", digest=None)
        self.assertTrue(self._fetch(offline=True))
        self.assertIsNone(U.last_refusal)

    def test_a_failed_refresh_still_writes_the_build_but_reports_it(self):
        # Fresh feeds are still worth having; the exit status is what must not say "success".
        self.addCleanup(setattr, config, "UPDATE_PERIOD", config.get("UPDATE_PERIOD"))
        config.UPDATE_PERIOD = 86400
        self._serve(b"", digest=None)
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            U.update_trails()
        finally:
            sys.stdout.close()
            sys.stdout = _so
        with open(config.TRAILS_FILE, "rb") as f:
            self.assertIn(b"old5.example", f.read())
        self.assertTrue(U.last_refusal)
        # an outage of a minute cost a whole day; one that lasts for days is asked once a day
        for days, wait in ((1, 3600), (4, 86400)):
            os.utime(self.cache, (time.time() - days * 86400,) * 2)
            with contextlib.redirect_stdout(io.StringIO()):
                U.update_trails(force=True)
            self.assertAlmostEqual(U.until_next_update(), wait, delta=60)

    def test_an_unreachable_update_server_is_reported_and_leaves_the_file(self):
        config.UPDATE_SERVER = "http://127.0.0.1:9/trails"
        with open(config.TRAILS_FILE, "wb") as f:
            f.write(self.old)
        stamp = time.time() - 3 * 86400
        os.utime(config.TRAILS_FILE, (stamp, stamp))
        U.retrieve_to_file = lambda *args, **kwargs: 0
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            U.update_trails()
        finally:
            sys.stdout.close()
            sys.stdout = _so
        self.assertTrue(U.last_refusal)
        self.assertEqual(os.path.getmtime(config.TRAILS_FILE), stamp, "a failed fetch must not make the file look fresh")


class AvailableMemoryTest(unittest.TestCase):
    def test_reports_something_on_linux(self):
        if not os.path.isfile("/proc/meminfo"):
            self.skipTest("not Linux")
        available = U._available_memory()
        self.assertIsNotNone(available)
        self.assertGreater(available, 0)


if __name__ == "__main__":
    unittest.main()
