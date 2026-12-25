# coding: utf-8
"""core/update.py's ASCII test, which decides whether a trail key is punycoded.

`_is_ascii()` is not cosmetic: an ASCII key takes the fast lowercase path, and a non-ASCII one goes
through `encode("idna")` and becomes punycode. Get it wrong and IDN trails are stored under the
wrong key, which means they never match.

It used to be `str.isascii()` and nothing else - a 3.7+ method. On Python 3.6, still the stock
`python3` of RHEL 8, CentOS 7, openSUSE Leap 15 / SLE 15 and Amazon Linux 2, the whole update died
with "'str' object has no attribute 'isascii'", so the trail set stayed EMPTY and the sensor
detected nothing. One method call, four distribution families.

There are two implementations now, and this compares them against each other on whatever
interpreter the suite happens to be running - so the 3.6 path is covered on 3.13 as well.
"""

import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

try:
    from http.server import BaseHTTPRequestHandler as _BaseHTTPRequestHandler, HTTPServer as _HTTPServer
except ImportError:      # pragma: no cover - Python 2 is not supported, this only keeps the import honest
    from BaseHTTPServer import BaseHTTPRequestHandler as _BaseHTTPRequestHandler, HTTPServer as _HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.addr import leading_ipv4
from core.settings import config
from core.common import retrieve_content
from core.update import _NON_ASCII_REGEX, _is_ascii, _store_etag, _stored_etag, NOT_MODIFIED
import core.update as U

# Both branches must agree here, character for character.
CASES = (
    "",                          # str.isascii() is True for the empty string
    "example.com",
    "EXAMPLE.COM",
    "1.2.3.4",
    "under_score.example",
    "a" * 300,
    "\x00\x1f\x7f",              # control characters and DEL are still ASCII
    "\x80",                      # first non-ASCII byte value
    "évil.com",             # Latin-1 supplement
    "сbербank.com",         # Cyrillic homoglyph - the phishing case idna exists for
    "xn--80ak6aa92e.com",        # already punycode, therefore ASCII
    "例え.テスト",
    "café",
    "\U0001f600.example",        # astral plane (surrogate pair on narrow builds)
)


class TestIsAscii(unittest.TestCase):
    def test_the_two_implementations_agree(self):
        for value in CASES:
            self.assertEqual(_NON_ASCII_REGEX.search(value) is None, _is_ascii(value),
                             "the 3.6 regex path and str.isascii() disagree on %r" % value)

    def test_it_answers_correctly(self):
        # Not just self-consistent: right. ord() < 128 is the definition.
        for value in CASES:
            self.assertEqual(all(ord(c) < 128 for c in value), _is_ascii(value), repr(value))

    def test_the_ascii_verdict_survives_punycoding(self):
        # What the verdict is FOR: a non-ASCII key becomes punycode, an ASCII one is only lowercased.
        for value, expected in (("Example.COM", "example.com"), ("сbербank.com", "xn--bank-b4dx1ff.com")):
            if _is_ascii(value):
                self.assertEqual(expected, value.lower())
            else:
                self.assertEqual(expected, value.encode("idna").decode("ascii"))

    def test_the_3_6_path_exists_at_all(self):
        # If someone deletes the fallback, 3.6 breaks again - and it breaks by building nothing,
        # which is the failure mode nobody notices until a detection is missed.
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core", "update.py"), "rb") as f:
            source = f.read().decode("utf8")
        self.assertIn('hasattr(str, "isascii")', source,
                      "core/update.py no longer chooses an implementation, so it is 3.7+ only again")


class LeadingIPv4Test(unittest.TestCase):
    """The boundary that decides "address trail" from "name that starts with digits".

    The updater's bogon/CDN filter used a `\\b`-bounded prefix match, and `\\b` matches the dot in a
    digit-leading DOMAIN too - so a reverse-DNS style trail was judged by its first four labels. Two static
    trails were deleted from EVERY build as bogons (`10.53.154.104.bc.googleusercontent.com`,
    `224.185.60.34.bc.googleusercontent.com`) while their neighbours with a routable leading quad survived,
    which is why nobody noticed. The rule now lives once, in core.addr, shared with the geolocation path.
    """

    def test_address_shaped_trails_yield_their_address(self):
        for trail, address in (("1.2.3.4", "1.2.3.4"),
                               ("1.2.3.4:8080", "1.2.3.4"),
                               ("1.2.3.4/gate.php", "1.2.3.4"),
                               ("1.2.3.4 (evil.example)", "1.2.3.4"),
                               ("10.0.0.0/8", "10.0.0.0")):
            self.assertEqual(leading_ipv4(trail), address, trail)

    def test_digit_leading_names_are_not_addresses(self):
        for trail in ("10.53.154.104.bc.googleusercontent.com",
                      "224.185.60.34.bc.googleusercontent.com",
                      "1.2.3.4.evil.example",
                      "13.249.87.125.evil.example",     # a CDN range as the leading quad
                      "1.2.3.4-evil.example",
                      "evil.example",
                      "", None):
            self.assertIsNone(leading_ipv4(trail), trail)

    def test_the_two_googleusercontent_trails_would_now_survive_the_filter(self):
        # the exact predicate from update_trails()'s post-processing, on the entries it used to drop
        from core.common import bogon_ip, cdn_ip
        for trail in ("10.53.154.104.bc.googleusercontent.com", "224.185.60.34.bc.googleusercontent.com"):
            address = leading_ipv4(trail)
            self.assertIsNone(address, trail)
            self.assertFalse(address and (bogon_ip(address) or cdn_ip(address)))
        # and a real address trail in the same ranges must STILL be dropped - the filter has to keep working
        for trail in ("10.53.154.104", "224.185.60.34"):
            address = leading_ipv4(trail)
            self.assertIsNotNone(address, trail)
            self.assertTrue(bogon_ip(address), trail)


class StaticFileOrderTest(unittest.TestCase):
    """The same checkout must build the same trail set on every machine.

    An indicator listed in two piles is labelled by whichever file the loader reads LAST, and the
    file list came straight from glob() - directory order. So the label depended on the order the
    filesystem happened to hand back, which changes when files are rewritten or the tree is cloned
    again. Measured on the real pile: rebuilding after a commit that touched only comment lines
    moved 5,950 of 1,632,336 entries to a different family (metamorfo vs latentbot,
    cobaltstrike-1 vs -2). Sorting the globs fixes the winner; this pins it."""

    def _fetch_with(self, root, order):
        """Run the assembler with glob() forced into `order`, over two piles that share a key."""
        import glob as _glob
        from core import assemble as S

        real = _glob.glob

        def fake(pattern):
            hits = real(pattern)
            return order(hits) if pattern.endswith("*.txt") else hits

        S.glob.glob = fake
        try:
            return S.fetch(root)
        finally:
            S.glob.glob = real

    def test_the_label_does_not_depend_on_directory_order(self):
        # trails/static/__init__.py became core/assemble.py and the content became its own
        # repository, so this needs a checkout: beside maltrail, or MALTRAIL_TRAILS_DIR.
        static = os.environ.get("MALTRAIL_TRAILS_DIR") or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "trails")
        if not os.path.isdir(os.path.join(static, "malware")):
            self.skipTest("no stamparm/trails checkout")
        forward = self._fetch_with(static, lambda hits: hits)
        backward = self._fetch_with(static, lambda hits: list(reversed(hits)))
        self.assertEqual(len(forward), len(backward))
        differing = [k for k in forward if forward[k] != backward.get(k)]
        self.assertEqual(differing[:5], [],
                         "%d trail(s) are labelled by whatever order the filesystem returns" % len(differing))


class UpdateServerValidatorTest(unittest.TestCase):
    """The stored ETag for an UPDATE_SERVER trail set.

    The hazard here is asymmetric. Not sending a validator costs one needless download. Sending one
    we cannot back with content earns a 304 - and a deployment that answers "you are current" while
    holding no trails detects nothing, which is the failure mode AGENTS.md opens with. So every one
    of these asserts the refusal, not the offer.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.trails = os.path.join(self.tmp, "trails.csv")
        self.etag_file = "%s.etag" % self.trails
        self._saved = getattr(config, "TRAILS_FILE", None)
        config.TRAILS_FILE = self.trails

    def tearDown(self):
        if self._saved is not None:
            config.TRAILS_FILE = self._saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def test_a_validator_is_offered_when_the_set_backing_it_is_there(self):
        self._write(self.trails, "evil.com,malware,(feed)\n")
        self._write(self.etag_file, '"123-456-public"')
        self.assertEqual(_stored_etag(self.etag_file), '"123-456-public"')

    def test_no_validator_without_the_trail_set(self):
        # the etag outlived its content - offering it would earn a 304 and leave us with nothing
        self._write(self.etag_file, '"123-456-public"')
        self.assertIsNone(_stored_etag(self.etag_file))

    def test_no_validator_for_an_empty_trail_set(self):
        self._write(self.trails, "")
        self._write(self.etag_file, '"123-456-public"')
        self.assertIsNone(_stored_etag(self.etag_file))

    def test_a_missing_validator_is_not_an_error(self):
        self._write(self.trails, "evil.com,malware,(feed)\n")
        self.assertIsNone(_stored_etag(self.etag_file))

    def test_a_blank_validator_file_offers_nothing(self):
        self._write(self.trails, "evil.com,malware,(feed)\n")
        self._write(self.etag_file, "   \n")
        self.assertIsNone(_stored_etag(self.etag_file))

    def test_storing_clears_a_validator_the_server_stopped_sending(self):
        # a server that drops ETag support must not leave us offering the last one it sent
        self._write(self.trails, "evil.com,malware,(feed)\n")
        self._write(self.etag_file, '"123-456-public"')
        _store_etag(self.etag_file, None)
        self.assertFalse(os.path.exists(self.etag_file))
        self.assertIsNone(_stored_etag(self.etag_file))

    def test_storing_records_what_the_server_sent(self):
        self._write(self.trails, "evil.com,malware,(feed)\n")
        _store_etag(self.etag_file, '  "789-10-full"  ')
        self.assertEqual(_stored_etag(self.etag_file), '"789-10-full"')

class ConditionalFetchTest(unittest.TestCase):
    """retrieve_content() must be able to tell a 304 apart from a failed fetch.

    urllib raises on any non-2xx, and this function deliberately answers a failure with EMPTY
    content so that a WAF page or a timeout string can never be parsed into trails. A 304 arrives
    down that same path with an empty body - so without the status it is indistinguishable from
    "the server is down", and the caller would log a failure on every successful skip.
    """

    class _Handler(_BaseHTTPRequestHandler):
        ETAG = '"pinned-set"'
        BODY = b"evil.com,malware,(feed)\n"

        def do_GET(self):
            if self.headers.get("If-None-Match", "").strip() == self.ETAG:
                self.send_response(304)
                self.send_header("ETag", self.ETAG)
                self.send_header("Connection", "close")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("ETag", self.ETAG)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(self.BODY)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(self.BODY)

        def log_message(self, *args):
            pass

    def setUp(self):
        self.httpd = _HTTPServer(("127.0.0.1", 0), self._Handler)
        self.url = "http://127.0.0.1:%d/trails" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever)
        self.thread.daemon = True
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def test_a_first_fetch_reports_200_and_the_validator(self):
        response = {}
        content = retrieve_content(self.url, response=response)
        self.assertEqual(response.get("code"), 200)
        self.assertEqual(response.get("headers", {}).get("etag"), '"pinned-set"')
        self.assertIn("evil.com", content)

    def test_a_matching_validator_reports_304_and_not_a_failure(self):
        response = {}
        content = retrieve_content(self.url, headers={"If-None-Match": '"pinned-set"'}, response=response)
        self.assertEqual(response.get("code"), NOT_MODIFIED, "a 304 must be reported as a 304")
        self.assertFalse(content, "and it carries no body")

    def test_a_stale_validator_still_downloads(self):
        response = {}
        content = retrieve_content(self.url, headers={"If-None-Match": '"something-else"'}, response=response)
        self.assertEqual(response.get("code"), 200)
        self.assertIn("evil.com", content)

    def test_callers_that_pass_no_dict_are_unaffected(self):
        # the 43 feed modules call this with the original signature and must see no change
        self.assertIn("evil.com", retrieve_content(self.url))


class FeedRetryTest(unittest.TestCase):
    def setUp(self):
        self._delays = U.FEED_RETRY_DELAYS
        U.FEED_RETRY_DELAYS = (0, 0, 0)
        self._so = sys.stdout
        sys.stdout = open(os.devnull, "w")

    def tearDown(self):
        U.FEED_RETRY_DELAYS = self._delays
        sys.stdout.close()
        sys.stdout = self._so

    def _feed(self, *answers):
        calls = []

        def fetch():
            calls.append(1)
            answer = answers[len(calls) - 1]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return fetch, calls

    def test_a_blip_is_retried(self):
        fetch, calls = self._feed({}, IOError("reset"), {"1.2.3.4": ("tor", "x")})
        self.assertEqual(U._fetch_feed(fetch, "f.py"), {"1.2.3.4": ("tor", "x")})
        self.assertEqual(len(calls), 3)

    def test_a_good_feed_is_fetched_once(self):
        fetch, calls = self._feed({"a.example": ("i", "r")})
        self.assertEqual(U._fetch_feed(fetch, "f.py"), {"a.example": ("i", "r")})
        self.assertEqual(len(calls), 1)

    def test_a_network_that_answers_nothing_is_not_asked_three_times(self):
        def dead(error):
            def fetch():
                calls.append(1)
                U.common.last_retrieve_error = error
                return {}
            return fetch
        self.addCleanup(setattr, U, "_dead_feeds", 0)
        self.addCleanup(setattr, U.common, "last_retrieve_error", None)
        calls = []
        U._fetch_feed(dead("timed out"), "f.py")
        self.assertEqual(len(calls), 1, "each try can take half a minute per address")
        counts = []
        U._dead_feeds = 0
        for _ in range(4):
            calls = []
            U._fetch_feed(dead("Connection refused"), "f.py")
            counts.append(len(calls))
        self.assertEqual(counts, [3, 3, 3, 1])
        U._fetch_feed(self._feed({"a.example": ("i", "r")})[0], "f.py")      # one that answers: the network is back
        calls = []
        U._fetch_feed(dead("Connection refused"), "f.py")
        self.assertEqual(len(calls), 3)

    def test_an_empty_feed_stays_empty_and_a_dead_one_is_none(self):
        self.assertEqual(U._fetch_feed(self._feed({}, {}, {})[0], "f.py"), {})
        self.assertIsNone(U._fetch_feed(self._feed(*[IOError("x")] * 3)[0], "f.py"))


class LastGoodFeedTest(unittest.TestCase):
    """abuseipdb came back with half of its 14,587 rows one day, and the trails of that day had half."""

    def setUp(self):
        import core.log
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.errors = []
        for owner, name, value in ((U.config, "TRAILS_FILE", os.path.join(self.tmp, "trails.csv")), (core.log, "log_error", self.errors.append),
                                   (sys, "stdout", open(os.devnull, "w"))):
            self.addCleanup(setattr, owner, name, getattr(owner, name))
            setattr(owner, name, value)
        self.addCleanup(sys.stdout.close)

    def test_a_feed_that_breaks_keeps_its_last_good_list_for_a_week(self):
        good = dict(("10.0.%d.%d" % (i // 256, i % 256), ("known attacker", "x")) for i in range(1000))
        less = dict(list(good.items())[:400])
        self.assertEqual(U._or_last_good("f", good), good)
        for broken in (None, {}, less):
            self.assertEqual(U._or_last_good("f", broken), good)
        self.assertEqual(len(self.errors), 3, "and it is said each time")
        most = dict(list(good.items())[:900])
        self.assertEqual(U._or_last_good("f", most), most, "an ordinary change is taken")
        os.utime(os.path.join(self.tmp, "trails.csv.feeds", "f.json.gz"), (0, time.time() - U.LAST_GOOD_PERIOD - 1))
        self.assertEqual(U._or_last_good("f", less), less, "after a week the small list is the list")


class CorroborationTest(unittest.TestCase):
    def test_who_is_believed_without_two_others(self):
        for build in (U._TrailBuild(), U._StreamBuild(os.path.join(tempfile.mkdtemp(), "b"))):
            build.merge({"45.1.1.1": ("known attacker", "a.example"), "45.1.1.2": ("bad reputation (tor node)", "torproject.org"), "45.1.1.3": ("qakbot (malware)", "abuse.ch"),
                         "45.1.1.4": ("bad reputation (tor node)", "torproject.org")})
            build.merge({"45.1.1.4": ("known attacker", "a.example")})
            rows, _ = build.build(None, 3)
            self.assertEqual(sorted(_[1] for _ in rows), ["45.1.1.2", "45.1.1.3", "45.1.1.4"])
            build.close()


class IpcatFetchIsAtomicTest(unittest.TestCase):
    """A failed ipcat download must not destroy the cached copy it would otherwise keep using.

    update_ipcat() opened IPCAT_CSV_FILE "w+b" and only then called urlopen, so any failure -
    network down, or a download that died halfway - left a truncated file with a FRESH mtime. The
    freshness check at the top of the function then skipped the update on every subsequent run,
    so the empty file stayed until the freshness window expired.
    """

    def setUp(self):
        from core import update as U
        self.U = U
        self.sandbox = tempfile.mkdtemp(prefix="mt_ipcat_")
        self._saved = (U.IPCAT_CSV_FILE, U.IPCAT_SQLITE_FILE, U.USERS_DIR,
                       U._urllib.request.urlopen, U._chown)
        U.IPCAT_CSV_FILE = os.path.join(self.sandbox, "ipcat.csv")
        U.IPCAT_SQLITE_FILE = os.path.join(self.sandbox, "ipcat.sqlite")
        U.USERS_DIR = self.sandbox
        U._chown = lambda *a, **k: None
        self.good = "start,end,name\n1.2.3.0,1.2.3.255,goodcorp\n"
        with open(U.IPCAT_CSV_FILE, "w") as f:
            f.write(self.good)
        with open(U.IPCAT_SQLITE_FILE, "wb") as f:
            f.write(b"x" * 100)

    def tearDown(self):
        (self.U.IPCAT_CSV_FILE, self.U.IPCAT_SQLITE_FILE, self.U.USERS_DIR,
         self.U._urllib.request.urlopen, self.U._chown) = self._saved
        shutil.rmtree(self.sandbox, ignore_errors=True)

    def _run_with(self, urlopen):
        self.U._urllib.request.urlopen = urlopen
        _so = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            self.U.update_ipcat(force=True)
        finally:
            sys.stdout.close()
            sys.stdout = _so
        with open(self.U.IPCAT_CSV_FILE) as f:
            return f.read()

    def test_a_failed_fetch_leaves_the_cache_intact(self):
        def boom(*a, **k):
            raise IOError("network unreachable")
        self.assertEqual(self._run_with(boom), self.good,
                         "a failed ipcat fetch truncated the cached CSV it was about to replace")

    def test_an_empty_response_does_not_replace_the_cache(self):
        class _Empty(object):
            def read(self):
                return b""
            def close(self):
                pass
        self.assertEqual(self._run_with(lambda *a, **k: _Empty()), self.good,
                         "an empty 200 response replaced a good cache with nothing")

    def test_a_good_fetch_still_installs(self):
        # positive control: the guard must not have made the fetch a no-op
        fresh = b"start,end,name\n9.9.9.0,9.9.9.255,newcorp\n"

        class _Ok(object):
            def read(self):
                return fresh
            def close(self):
                pass
        self.assertEqual(self._run_with(lambda *a, **k: _Ok()), fresh.decode(),
                         "a successful fetch must still replace the cached copy")

    def test_no_temporary_file_is_left_behind(self):
        def boom(*a, **k):
            raise IOError("network unreachable")
        self._run_with(boom)
        self.assertFalse(os.path.exists("%s.new" % self.U.IPCAT_CSV_FILE),
                         "the staging file must be cleaned up on failure")


class TestReferenceDataInTheDefaultConfiguration(unittest.TestCase):
    """USE_SERVER_UPDATE_TRAILS is off by default, and the citations, the country tables and Spamhaus DROP
    were refreshed only when it was on: a stock install never got any of them."""

    def test_a_server_that_does_not_update_trails_still_refreshes_them(self):
        import subprocess
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        with open(os.path.join(tmp, "c.conf"), "w") as f:
            f.write("HTTP_ADDRESS 127.0.0.1\nHTTP_PORT 18339\nUSE_SERVER_UPDATE_TRAILS false\nUPDATE_PERIOD 86400\nLOG_DIR %s\nMONITOR_INTERFACE any\nCAPTURE_BUFFER 10MB\n" % tmp)
        script = """
import os, runpy, sys
sys.path.insert(0, os.getcwd()); sys.argv = ["server.py", "-c", sys.argv[1]]
import core.common, core.httpd, core.settings, core.update as U
core.settings.REFERENCE_DATA_DELAY = 0
core.common.check_connection = lambda: True
def trails(*a, **k): print("TRAILS")
def bad(): raise OSError("read-only")
U.update_trails, U.fetch_provenance = trails, bad
U.update_ipcat, U.update_geo = (lambda: print("IPCAT")), (lambda: print("GEO"))
def last(): print("DROP", flush=True); os._exit(0)
U.update_drop = last
import time; core.httpd.start_httpd = lambda **k: time.sleep(20)
runpy.run_path("server.py", run_name="__main__")
"""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = subprocess.run([sys.executable, "-B", "-c", script, os.path.join(tmp, "c.conf")], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60).stdout.decode()
        self.assertEqual([_ for _ in out.split() if _ in ("TRAILS", "IPCAT", "GEO", "DROP")], ["IPCAT", "GEO", "DROP"], out)


class _Quiet(unittest.TestCase):
    """A TRAILS_FILE of its own, no output, and everything set through `put()` is put back."""

    def put(self, owner, name, value):
        self.addCleanup(setattr, owner, name, getattr(owner, name, None))
        setattr(owner, name, value)

    def setUp(self):
        import core.log
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.trails = os.path.join(self.tmp, "trails.csv")
        self.put(sys, "stdout", open(os.devnull, "w"))
        self.addCleanup(sys.stdout.close)
        self.put(core.log, "log_error", lambda *_, **__: None)
        self.put(U, "last_refusal", None)
        for name, value in (("TRAILS_FILE", self.trails), ("UPDATE_SERVER", None), ("UPDATE_PERIOD", 86400), ("CUSTOM_TRAILS_DIR", None),
                            ("CUSTOM_TRAILS_URL", None), ("STATIC_TRAILS_URL", None), ("TRAIL_RELOAD_MIN_RATIO", 0.5), ("offline", False)):
            self.put(config, name, value)

    def write(self, rows=100, age=0):
        with open(self.trails, "w") as f:
            f.write("".join("old%d.example,malware,(static)\n" % _ for _ in range(rows)))
        os.utime(self.trails, (time.time() - age,) * 2)

    def read(self):
        with open(self.trails) as f:
            return f.read()


class UpdateServerRepliesTest(_Quiet):
    """A login page, or half of a set, replaced the trails of every sensor with an UPDATE_SERVER, and the
    update was reported as a success."""

    def _update(self, body, length=None, encoding=None):
        class Handler(_BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) if length is None else length))
                if encoding:
                    self.send_header("Content-Encoding", encoding)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = _HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        U.config.UPDATE_SERVER = "http://127.0.0.1:%d/trails" % server.server_port
        U.update_trails()
        thread.join()
        server.server_close()

    def test_only_a_whole_trail_set_replaces_the_present_one(self):
        import gzip
        good = "".join("new%d.example,malware,(static)\n" % _ for _ in range(120)).encode()
        for name, args in (("a login page", (b"<html>\n<body>Please log in, now, ok\n</body>",)), ("cut short", (good[:3000], len(good))),
                           ("gzip cut short", (gzip.compress(good)[:-30], None, "gzip")), ("a few rows", (good[:300].rsplit(b"\n", 1)[0] + b"\n",))):
            self.write()
            old = self.read()
            self._update(*args)
            self.assertEqual(self.read(), old, name)
            self.assertTrue(U.last_refusal, "%s: not reported" % name)
        for args in ((good,), (gzip.compress(good), None, "gzip")):
            self.write()
            self._update(*args)
            self.assertEqual(self.read().encode(), good)
            self.assertIsNone(U.last_refusal)

    def test_a_reply_without_end_is_given_up(self):
        import core.common
        self.put(core.common, "MAX_DOWNLOAD", 10000)
        self.write()
        self._update(b"new.example,malware,(static)\n" * 1000)
        self.assertIn("over 10000 bytes", U.last_refusal)


class UpdateFailureTest(_Quiet):
    def test_a_full_disk_is_a_failed_update(self):
        self.write(age=2 * 86400)
        old = self.read()
        os.mkdir(os.path.join(self.tmp, "own"))
        with open(os.path.join(self.tmp, "own", "a.txt"), "w") as f:
            f.write("evil.example.com\n")
        config.CUSTOM_TRAILS_DIR = os.path.join(self.tmp, "own")

        def full(*_):
            raise OSError(28, "No space left on device")
        self.put(U, "_atomic_replace", full)
        U.update_trails(offline=True)
        self.assertEqual(self.read(), old)
        self.assertIn("No space left", U.last_refusal or "", "said nothing, and the updater exited with 0")

    def test_a_main_trail_list_without_end_is_given_up(self):
        """25 MB of gzip can be 25 GB on the disk."""

        import gzip
        packed = gzip.compress(b"evil.example.com,malware,(static)\n" * 1000)
        self.put(config, "STATIC_TRAILS_URL", "http://127.0.0.1:9/trails.csv.gz")
        self.put(U, "retrieve_content", lambda url, **_: packed if url.endswith(".gz") else "")
        cache = "%s.static" % config.TRAILS_FILE
        limit = U.common.MAX_DOWNLOAD
        self.put(U.common, "MAX_DOWNLOAD", 10000)
        self.assertFalse(U.fetch_static_trails())
        self.assertEqual([_ for _ in os.listdir(self.tmp) if _.startswith(os.path.basename(cache))], [])
        self.put(U.common, "MAX_DOWNLOAD", limit)       # the control
        self.assertTrue(U.fetch_static_trails())
        self.assertTrue(os.path.isfile(cache))

    def test_a_damaged_main_trail_list_is_fetched_again(self):
        import hashlib
        rows = b"evil.example.com,malware,(static)\n" * 1000
        self.put(config, "STATIC_TRAILS_URL", "http://127.0.0.1:9/trails.csv")
        asked = []
        self.put(U, "retrieve_content", lambda url, **_: asked.append(url) or (hashlib.sha256(rows).hexdigest() if url.endswith(".sha256") else rows))
        cache = "%s.static" % config.TRAILS_FILE
        for damage, fetches in ((None, 2), (None, 1), (rows[:20000], 2), (b"\0" * len(rows), 2)):
            if damage:
                with open(cache, "wb") as f:
                    f.write(damage)
            del asked[:]
            U.fetch_static_trails()
            self.assertEqual(len(asked), fetches)
            with open(cache, "rb") as f:
                self.assertEqual(f.read(), rows)

    def test_a_lost_connection_does_not_lose_the_feeds(self):
        self.put(config, "USE_FEED_UPDATES", True)
        self.put(config, "DISABLED_FEEDS", None)
        U._or_last_good("openphish", {"evil.example.com": ("malware", "x")})
        self.write(age=2 * 86400)
        U.update_trails(offline=True)
        self.assertIn("evil.example.com,malware,x", self.read())

    def test_the_exit_code_of_update_py_says_it_failed(self):
        self.put(sys, "argv", ["update.py", "--offline"])
        for refusal, code in (("no static trails", 1), (None, 0)):
            self.put(U, "update_trails", lambda refusal=refusal, **_: setattr(U, "last_refusal", refusal))
            self.assertEqual(U.main(), code)

    def test_one_endless_line_is_not_a_trail_list(self):
        path = os.path.join(self.tmp, "x")
        with open(path, "w") as f:
            f.write("a" * 200000)
        self.assertIn("not a trail list", U._rejected(path, self.trails))


class OneUpdateAtATimeTest(_Quiet):
    @unittest.skipIf(os.name == "nt", "no fcntl")
    def test_a_second_update_waits_for_the_first(self):
        # both wrote into trails.csv.new: the first one published the half the second had written
        with U._one_update_at_a_time() as first:
            self.assertTrue(first)
            self.put(U, "UPDATE_LOCK_WAIT", 0)
            U.update_trails(offline=True)
            self.assertIn("another trail update", U.last_refusal)
        with U._one_update_at_a_time() as after:
            self.assertTrue(after)


class ScheduleTest(_Quiet):
    def test_the_next_update_is_when_the_file_is_a_day_old(self):
        for age, wait in ((180, 86400 - 180), (23 * 3600, 3600), (2 * 86400, 86400), (-10 * 365 * 86400, 86400)):
            self.write(age=age)
            self.assertAlmostEqual(U.until_next_update(), wait, delta=5)

    def test_a_file_from_the_future_is_due(self):
        # written while the clock was wrong: no update until the clock got there
        self.write(age=-10 * 365 * 86400)
        self.assertGreater(U._age(self.trails), config.UPDATE_PERIOD)

    def test_a_detection_test_right_after_an_update_says_so(self):
        # after an upgrade it said that no sensor sees the traffic: the sensor still had the trails from before
        from core import detection
        self.put(detection, "_listed", lambda: True)
        test = {"started": time.time(), "unsent": None}
        told = lambda: [_ for _ in detection._why(test) if "updated just now" in _]
        self.write()
        self.assertEqual(len(told()), 1)
        self.write(age=3600)
        self.assertEqual(told(), [])

    def test_the_server_goes_by_it(self):
        import subprocess
        self.write(age=23 * 3600)
        with open(os.path.join(self.tmp, "c.conf"), "w") as f:
            f.write("HTTP_ADDRESS 127.0.0.1\nHTTP_PORT 18340\nUSE_SERVER_UPDATE_TRAILS true\nUPDATE_PERIOD 86400\nTRAILS_FILE %s\nLOG_DIR %s\nMONITOR_INTERFACE any\nCAPTURE_BUFFER 10MB\n" % (self.trails, self.tmp))
        script = """
import os, runpy, sys, threading, time
sys.path.insert(0, os.getcwd()); sys.argv = ["server.py", "-c", sys.argv[1]]
import core.common, core.httpd, core.update as U
core.common.check_connection = lambda: True
U.update_trails = U.fetch_provenance = U.update_ipcat = U.update_geo = U.update_drop = lambda *a, **k: None
if "FAIL" in os.environ:
    U.update_trails = lambda *a, **k: 1 / 0
real = threading.Timer
def timer(delay, function, *args):
    if function.__name__ == "update_timer":
        print("NEXT %d" % delay, flush=True); os._exit(0)
    return real(delay, function, *args)
threading.Timer = timer
core.httpd.start_httpd = lambda **k: time.sleep(20)
runpy.run_path("server.py", run_name="__main__")
"""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for fail in ({}, {"FAIL": "1"}):    # an update that raised was the last one
            out = subprocess.run([sys.executable, "-B", "-c", script, os.path.join(self.tmp, "c.conf")], cwd=root, env=dict(os.environ, **fail), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60).stdout.decode()
            self.assertIn("NEXT", out)
            self.assertLess(int(out.split("NEXT ")[1].split()[0]), 3700, "a file 23 hours old was left to get 47 hours old")
            self.assertEqual("trail update failed" in out, bool(fail))


class CustomTrailsFormatsTest(_Quiet):
    def fetch(self, content):
        from core import custom_trails
        with open(os.path.join(self.tmp, "mine.txt"), "wb") as f:
            f.write(content)
        config.CUSTOM_TRAILS_DIR = self.tmp
        return custom_trails.fetch()

    def test_a_file_that_cannot_be_read_costs_only_itself(self):
        # each of these stopped every trail update
        from core import custom_trails
        self.put(custom_trails, "log_error", lambda *_, **__: None)
        os.mkdir(os.path.join(self.tmp, "folder.txt"))
        if hasattr(os, "symlink") and os.name != "nt":
            os.symlink(os.path.join(self.tmp, "gone"), os.path.join(self.tmp, "a.txt"))
        self.assertIn("evil.example", self.fetch(b"evil.example\n"))

    def test_a_network_is_its_addresses(self):
        # '203.0.113.0/24' is an example the dashboard gives, and it matched nothing
        found = self.fetch(b"203.0.113.0/24\n198.51.100.1-198.51.100.3\n*.evil.example\n8.8.0.0/8\n")
        self.assertEqual(sum(_.startswith("203.0.113.") and "/" not in _ for _ in found), 256)
        self.assertIn("198.51.100.2", found)
        self.assertIn("evil.example", found)
        self.assertNotIn("8.8.0.1", found)

    def test_what_windows_editors_write(self):
        # one such file stopped every trail update
        for content in (b"\xef\xbb\xbfa.example\r\nb.example\r\n", "a.example\r\nb.example\r\n".encode("utf-16"), b"# caf\xe9\na.example\nb.example\n", b"\xef\xbb\xbf# x\na.example\nb.example\n"):
            self.assertEqual(sorted(self.fetch(content)), ["a.example", "b.example"], content)

    def test_a_file_that_is_not_read_is_named(self):
        # 'list.csv' was skipped without a word
        from core import doctor
        self.fetch(b"a.example\n")
        self.assertEqual(doctor.check_own_trails(), [])
        for name in ("list.csv", "noext", "README.md", ".hidden", "mine.txt.bak"):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write("b.example\n")
        os.mkdir(os.path.join(self.tmp, "sub"))
        (level, message), = doctor.check_own_trails()
        self.assertEqual(level, doctor.WARN)
        self.assertIn("'list.csv', 'noext', 'sub' in", message)


if __name__ == "__main__":
    unittest.main()
