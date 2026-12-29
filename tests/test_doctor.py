# coding: utf-8
"""`server.py --doctor` checks: each finding must fire on the misconfiguration it names.

The doctor exists because these failures otherwise surface as a silently half-working server
(LOG_DIR unwritable, trails months old, the reporting port taken by another process). The tests
build each failure for real - a chmod'd directory, a stale mtime, a bound socket - so the check
cannot pass vacuously.
"""

import http.server
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import doctor
from core import log
from core import settings


class DoctorChecks(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mt-doctor-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self._saved = dict(settings.config)
        self.addCleanup(self._restore)

        cfg = settings.config
        cfg.LOG_DIR = os.path.join(self.dir, "logs")
        cfg.TRAILS_FILE = os.path.join(self.dir, "trails.csv")
        cfg.UPDATE_PERIOD = 86400
        cfg.DISABLE_TRAIL_UPDATES = False
        cfg.USERS = ["admin:<sha256>:1:all"]
        cfg.USE_SSL = False
        cfg.SSL_PEM = None
        cfg.HTTP_ADDRESS = "127.0.0.1"
        cfg.HTTP_PORT = 0  # port 0 always binds, so the endpoint check stays out of the way
        # A healthy deployment has somewhere to fetch static trails from. Without it the baseline
        # is not healthy - which is the point of the check, and why it belongs in the fixture.
        cfg.STATIC_TRAILS_URL = "https://example.invalid/trails.csv.gz"
        cfg.UDP_ADDRESS = None
        cfg.UDP_PORT = None
        cfg.USE_SERVER_UPDATE_TRAILS = False
        cfg.SETTINGS_FILE = None
        self.addCleanup(setattr, doctor, "MIN_TRAILS", doctor.MIN_TRAILS)
        doctor.MIN_TRAILS = 1
        table = dict(log._sensor_status)
        log._sensor_status.clear()
        self.addCleanup(lambda: (log._sensor_status.clear(), log._sensor_status.update(table)))

    def _restore(self):
        settings.config.clear()
        settings.config.update(self._saved)

    # --- log directory ---------------------------------------------------------------

    def test_missing_log_dir_fails(self):
        findings = doctor.check_log_dir()
        self.assertEqual(doctor.FAIL, findings[0][0])
        self.assertIn("does not exist", findings[0][1])

    def test_unwritable_log_dir_fails(self):
        os.makedirs(settings.config.LOG_DIR)
        if os.geteuid() == 0:
            self.skipTest("root writes anywhere")
        os.chmod(settings.config.LOG_DIR, 0o500)
        self.addCleanup(os.chmod, settings.config.LOG_DIR, 0o700)
        findings = doctor.check_log_dir()
        self.assertEqual(doctor.FAIL, findings[0][0])
        self.assertIn("not writable", findings[0][1])

    def test_healthy_log_dir_is_silent(self):
        os.makedirs(settings.config.LOG_DIR)
        self.assertEqual([], doctor.check_log_dir())

    def test_a_broken_certificate_is_not_fine(self):
        path = os.path.join(self.dir, "server.pem")
        with open(path, "w") as f:
            f.write("not a pem")
        settings.config.USE_SSL, settings.config.SSL_PEM = True, path
        (level, text), = doctor.check_ssl_pem()
        self.assertEqual(doctor.FAIL, level)
        self.assertIn("does not contain a valid certificate", text)

    # --- trails freshness ------------------------------------------------------------

    def test_stale_trails_warn_with_age(self):
        open(settings.config.TRAILS_FILE, "w").close()
        month_ago = time.time() - 30 * 86400
        os.utime(settings.config.TRAILS_FILE, (month_ago, month_ago))
        findings = doctor.check_trails_freshness()
        self.assertEqual(doctor.WARN, findings[0][0])
        self.assertIn("30 days", findings[0][1])

    def test_fresh_trails_are_silent(self):
        open(settings.config.TRAILS_FILE, "w").close()
        self.assertEqual([], doctor.check_trails_freshness())

    def test_missing_trails_fail(self):
        findings = doctor.check_trails_freshness()
        self.assertEqual(doctor.FAIL, findings[0][0])

    # --- users -----------------------------------------------------------------------

    def test_empty_users_fails(self):
        # empty USERS does not reject logins, it turns them off: get_session() serves everyone
        settings.config.USERS = []
        settings.config.HTTP_ADDRESS = "0.0.0.0"
        findings = doctor.check_users()
        self.assertEqual(doctor.FAIL, findings[0][0])
        self.assertIn("sees the dashboard", findings[0][1])
        self.assertNotIn("reject", findings[0][1])

    def test_empty_users_on_loopback_only_warns(self):
        settings.config.USERS = []
        for address in ("127.0.0.1", "::1"):
            settings.config.HTTP_ADDRESS = address
            findings = doctor.check_users()
            self.assertEqual(doctor.WARN, findings[0][0], address)
            self.assertIn("sees the dashboard", findings[0][1])

    def test_populated_users_ok(self):
        from core import password
        settings.config.USERS = ["admin:%s:0:" % password.make("s3cret", iterations=1000)]
        findings = doctor.check_users()
        self.assertEqual([(doctor.OK, findings[0][1])], findings)

    def test_an_unsalted_password_warns(self):
        # sha256(password) logs in by itself for anyone who can read the configuration
        settings.config.USERS = ["admin:%s:0:" % ("ab" * 32)]
        findings = doctor.check_users()
        self.assertEqual(doctor.WARN, findings[0][0])
        self.assertIn("--hash-password", findings[0][1])

    # --- endpoints -------------------------------------------------------------------

    def test_taken_http_port_warns(self):
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        self.addCleanup(blocker.close)
        settings.config.HTTP_PORT = blocker.getsockname()[1]
        findings = doctor.check_http_endpoint()
        self.assertEqual(doctor.WARN, findings[0][0])
        self.assertIn("cannot be used", findings[0][1])

    def test_the_running_server_is_not_a_taken_port(self):
        class Pong(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"pong")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Pong)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        settings.config.HTTP_ADDRESS, settings.config.HTTP_PORT = "127.0.0.1", server.server_port
        self.assertEqual([doctor.OK], [_[0] for _ in doctor.check_http_endpoint()])

    def test_a_folder_for_events_has_to_be_writable(self):
        self.assertIsNone(doctor.unwritable(self.dir))
        self.assertIsNone(doctor.unwritable(os.path.join(self.dir, "not", "there", "yet")))
        with open(os.path.join(self.dir, "file"), "w"):
            pass
        self.assertIn("not a folder", doctor.unwritable(os.path.join(self.dir, "file")))
        self.assertIn("not a folder", doctor.unwritable(os.path.join(self.dir, "file", "below")))
        with mock.patch.object(doctor.os, "access", return_value=False):      # root may write everywhere
            self.assertIn("chown", doctor.unwritable(self.dir))

    def test_taken_udp_intake_warns(self):
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", 0))
        self.addCleanup(blocker.close)
        settings.config.UDP_ADDRESS = "127.0.0.1"
        settings.config.UDP_PORT = blocker.getsockname()[1]
        findings = doctor.check_udp_intake()
        self.assertEqual(doctor.WARN, findings[0][0])

    def test_free_udp_intake_is_silent(self):
        settings.config.UDP_ADDRESS = "127.0.0.1"
        settings.config.UDP_PORT = 0
        self.assertEqual([doctor.OK], [_[0] for _ in doctor.check_udp_intake()])
        self.assertIn("another computer cannot send", doctor.check_udp_intake()[0][1])

    # --- would anybody be told? ------------------------------------------------------

    def test_todays_log_somebody_else_made(self):
        os.makedirs(settings.config.LOG_DIR)
        today = os.path.join(settings.config.LOG_DIR, time.strftime("%Y-%m-%d.log"))
        open(today, "w").close()
        self.assertEqual([], doctor.check_log_dir(), "the control")
        folder, real = os.stat(settings.config.LOG_DIR), os.stat
        with mock.patch.object(doctor.os, "stat", side_effect=lambda path, *a, **k: mock.Mock(st_uid=folder.st_uid + 1, st_gid=0, st_mode=0o100644) if path == today else real(path, *a, **k)):
            self.assertEqual([doctor.WARN], [_[0] for _ in doctor.check_log_dir()])
        os.remove(today)
        os.symlink("/dev/null", today)
        self.assertEqual([doctor.FAIL], [_[0] for _ in doctor.check_log_dir()], "a mode stops no root, a link does")

    def test_few_trails(self):
        with open(settings.config.TRAILS_FILE, "w") as f:
            f.write("<html>\n" * 50)
        self.assertEqual([(doctor.OK, "50 trails")], doctor.check_trails(), "the control: that many are expected here")
        doctor.MIN_TRAILS = 100000
        self.assertEqual(doctor.FAIL, doctor.check_trails()[0][0])

    def test_a_broken_settings_file(self):
        path = settings.config.SETTINGS_FILE = os.path.join(self.dir, "settings.json")
        with open(path, "w") as f:
            f.write("{}")
        self.assertEqual([], doctor.check_settings())
        with open(path, "w") as f:
            f.write('{"LOG_DIR": ')
        self.assertEqual(doctor.FAIL, doctor.check_settings()[0][0])

    def test_the_sensors_are_part_of_it(self):
        os.makedirs(settings.config.LOG_DIR)
        beat = os.path.join(settings.config.LOG_DIR, "box.heartbeat")
        self.assertEqual(doctor.WARN, doctor.check_sensors()[0][0], "none at all")
        with open(beat, "w") as f:
            f.write("1 !HB box 4.0 5 0 9 0 unwritten=0 workers=1/1 trails=2100000 trails_age=5")
        self.assertEqual([(doctor.OK, "'box' is online")], doctor.check_sensors())
        with open(beat, "w") as f:
            f.write("1 !HB box 4.0 5 0 9 0 unwritten=3 workers=1/1 trails=2100000 trails_age=5")
        self.assertEqual(doctor.FAIL, doctor.check_sensors()[0][0])
        os.utime(beat, (time.time() - 5000,) * 2)
        self.assertIn("offline", doctor.check_sensors()[0][1])
        self.assertEqual(doctor.FAIL, doctor.check_sensors()[0][0])

    def test_what_the_sensor_says_about_the_settings(self):
        import core.testing
        binary = os.path.join(self.dir, "maltrail-sensor")
        settings.config.SETTINGS_FILE = os.path.join(self.dir, "settings.json")

        def says(script):
            with open(binary, "w") as f:
                f.write("#!/bin/sh\n" + script)
            os.chmod(binary, 0o700)
            with mock.patch.object(core.testing, "find_sensor", return_value=binary), mock.patch.object(doctor.os, "geteuid", return_value=0):
                return doctor.check_sensor_test()

        self.assertEqual([], says("echo '[o] all well'"))
        self.assertEqual([(doctor.FAIL, "interface eth77 not found"), (doctor.WARN, "filter hm")], says("echo '[x] interface    eth77 not found'; echo '[!] filter   hm'; exit 1"))
        self.assertEqual(doctor.FAIL, says("exit 3")[0][0])
        self.assertEqual([], says('test "$MALTRAIL_STATE_DIR" = "%s" || echo "[x] other settings"' % self.dir))
        # 'sudo maltrail doctor' goes on as the service's user, who may capture only when systemd starts the sensor
        alone = "echo '[x] capture privileges: no CAP_NET_RAW'; %s echo '[!] configuration test FAILED'; exit 1"
        self.assertEqual(3, len(says(alone % "echo '[x] log directory: gone';")))
        with mock.patch.dict(os.environ, {doctor.store.WAS_ROOT: "1"}):
            self.assertEqual([], says(alone % ""))
            self.assertEqual([(doctor.FAIL, "log directory: gone")], says(alone % "echo '[x] log directory: gone';"))

    # --- aggregate -------------------------------------------------------------------

    def test_run_exit_code_reflects_failures(self):
        os.makedirs(settings.config.LOG_DIR)
        with open(settings.config.TRAILS_FILE, "w") as f:
            f.write("evil.example,malware,(static)\n")
        self.assertEqual(0, doctor.run())  # healthy baseline (port 0, fresh trails)
        settings.config.USERS = []
        import io
        self.assertEqual(0, doctor.run(io.StringIO()), "empty USERS on loopback is a deliberate setup, not a failure")
        settings.config.HTTP_ADDRESS = "0.0.0.0"
        out = io.StringIO()
        self.assertEqual(1, doctor.run(out))
        self.assertIn("1 problem(s)", out.getvalue())



class StaticTrailSource(unittest.TestCase):
    """Without a static trail source Maltrail matches heuristics and little else.

    That is the whole threat-intelligence half of the product, and every symptom of losing it -
    a server that starts, a dashboard that renders, a sensor that reports healthy - is
    indistinguishable from a quiet network. So it is a FAILURE, and it has to stay one.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mt-static-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self._saved = dict(settings.config)
        self.addCleanup(self._restore)
        settings.config.TRAILS_FILE = os.path.join(self.dir, "trails.csv")

    def _restore(self):
        settings.config.clear()
        settings.config.update(self._saved)

    def test_unset_and_no_cache_is_a_failure(self):
        settings.config.STATIC_TRAILS_URL = None
        findings = doctor.check_static_trails()
        self.assertEqual([level for level, _ in findings], [doctor.FAIL])
        self.assertIn("STATIC_TRAILS_URL", findings[0][1])

    def test_unset_with_a_cache_is_a_warning(self):
        # A cache means detection still works today, but nothing will ever refresh it.
        with open("%s.static" % settings.config.TRAILS_FILE, "w") as f:
            f.write("evil.test,x,(static)\n")
        settings.config.STATIC_TRAILS_URL = None
        findings = doctor.check_static_trails()
        self.assertEqual([level for level, _ in findings], [doctor.WARN])

    def test_configured_is_silent(self):
        settings.config.STATIC_TRAILS_URL = "https://example.invalid/trails.csv.gz"
        self.assertEqual(doctor.check_static_trails(), [])

    def test_the_check_is_registered(self):
        # A check that exists but is not in CHECKS never runs, and the suite would still pass.
        self.assertIn(doctor.check_static_trails, [fn for _, fn in doctor.CHECKS])


class TestEveryCheckIsRegistered(unittest.TestCase):
    """CHECKS is the only thing that runs a check, so an unregistered one runs nowhere.

    The guard above names a single function, which protects the check it was written for and
    nothing else: a check added later and forgotten would run nowhere and this suite would still
    be green. `tests/run.sh` already enforces the generic form of this rule for test files ("A
    test file that is not in TESTS is not run by this script or by CI, and nothing else would ever
    say so - it just sits there passing locally and covering nothing. Fail instead."). Same rule,
    same reason.
    """

    def test_no_check_function_is_left_out_of_CHECKS(self):
        import inspect

        defined = set(name for name, obj in vars(doctor).items()
                      if name.startswith("check_") and inspect.isfunction(obj)
                      and obj.__module__ == doctor.__name__)
        registered = set(fn.__name__ for _, fn in doctor.CHECKS)

        self.assertTrue(defined, "no check_* functions found - has the naming changed?")
        self.assertEqual(sorted(defined - registered), [],
                         "check_* function(s) defined in core/doctor.py but absent from CHECKS, "
                         "so --doctor never runs them and reports the deployment healthy without "
                         "having looked")

    def test_every_registered_entry_is_callable_and_labelled(self):
        for entry in doctor.CHECKS:
            self.assertEqual(len(entry), 2, "CHECKS entries are (label, function): %r" % (entry,))
            label, fn = entry
            self.assertTrue(label and isinstance(label, str), "a check needs a label: %r" % (entry,))
            self.assertTrue(callable(fn), "%r is not callable" % (fn,))

    def test_a_check_returning_nothing_reads_as_healthy_and_exits_zero(self):
        # run() treats an empty finding list as "ok", so a check that silently returns [] on an
        # error path is indistinguishable from a passing one. Pin the contract it relies on.
        import io as _io
        saved = doctor.CHECKS
        doctor.CHECKS = (("always clean", lambda: []),)
        try:
            buf = _io.StringIO()
            self.assertEqual(doctor.run(out=buf), 0)
            self.assertIn("no problems found", buf.getvalue())
        finally:
            doctor.CHECKS = saved

    def test_a_failing_check_exits_nonzero(self):
        import io as _io
        saved = doctor.CHECKS
        doctor.CHECKS = (("broken", lambda: [(doctor.FAIL, "wrong")]),)
        try:
            buf = _io.StringIO()
            self.assertEqual(doctor.run(out=buf), 1,
                             "--doctor must exit non-zero on a FAIL, or a script that gates on it "
                             "cannot tell a healthy deployment from a broken one")
            self.assertIn("problem(s)", buf.getvalue())
        finally:
            doctor.CHECKS = saved

    def test_a_warning_alone_still_exits_zero(self):
        import io as _io
        saved = doctor.CHECKS
        doctor.CHECKS = (("noisy", lambda: [(doctor.WARN, "hmm")]),)
        try:
            buf = _io.StringIO()
            self.assertEqual(doctor.run(out=buf), 0, "a WARN is not a failure")
            self.assertIn("warning(s)", buf.getvalue())
        finally:
            doctor.CHECKS = saved


class TrailsContentAge(unittest.TestCase):
    """Every rebuild rewrites trails.csv, including one built from a static cache that could not be
    refreshed - so its mtime said "fresh" over content months old. The age is the older of
    trails.csv and the static cache it was built from."""

    setUp = DoctorChecks.setUp
    _restore = DoctorChecks._restore

    def _write(self, path, age_days):
        with open(path, "w") as f:
            f.write("evil.test,x,(static)\n")
        stamp = time.time() - age_days * 86400
        os.utime(path, (stamp, stamp))

    def test_an_old_static_cache_is_stale_under_a_fresh_trails_file(self):
        self._write(settings.config.TRAILS_FILE, 0)
        self._write("%s.static" % settings.config.TRAILS_FILE, 90)
        findings = doctor.check_trails_freshness()
        self.assertEqual([level for level, _ in findings], [doctor.WARN])
        self.assertIn("90 days", findings[0][1])

    def test_a_fresh_static_cache_is_fresh(self):
        # the positive control: same files, cache refreshed
        self._write(settings.config.TRAILS_FILE, 0)
        self._write("%s.static" % settings.config.TRAILS_FILE, 0)
        self.assertEqual(doctor.check_trails_freshness(), [])

    def test_a_leftover_cache_does_not_count_where_trails_are_not_built(self):
        # trails.csv arrives finished (UPDATE_SERVER) or is owned by something else
        # (DISABLE_TRAIL_UPDATES); a cache seeded at install time is never refreshed there.
        self._write(settings.config.TRAILS_FILE, 0)
        self._write("%s.static" % settings.config.TRAILS_FILE, 90)
        for option, value in (("UPDATE_SERVER", "http://127.0.0.1:9/trails"), ("DISABLE_TRAIL_UPDATES", True)):
            saved = settings.config.get(option)
            setattr(settings.config, option, value)
            self.assertEqual(doctor.check_trails_freshness(), [], option)
            setattr(settings.config, option, saved)


if __name__ == "__main__":
    unittest.main()
