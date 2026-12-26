#!/usr/bin/env python3
# coding: utf-8
"""The settings: one table (core/options.py), one file (core/store.py), one command (maltrail)."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tests"))

from core import options  # noqa: E402
from core import password  # noqa: E402
from core import settings  # noqa: E402
from core import store  # noqa: E402
from core import users  # noqa: E402
import test_options  # noqa: E402

SHIPPED = os.path.join(REPO, "maltrail.conf")

# Everything an old file may hold that is easy to change by accident on the way
ODD = r"""
HTTP_ADDRESS ::
HTTP_PORT 08443
USE_SSL FALSE
USERS
    bob:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:0:0.0.0.0/0
    eve:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:1000:10.0.0.0/8,::1
IP_ALIASES
    10.0.0.0/30:lan
    8.8.8.8:google
BLACKLIST
    src_ip !~ ^192\.168\. and dst_port ~ ^22$
BLACKLIST_OUT
    src_ip ~ ^10\. and filter ~ malware
UPDATE_PERIOD 3600
MONITOR_INTERFACE eth0,eth1
SENSOR_NAME "01"
LOG_DIR ./logs
CUSTOM_TRAILS_DIR ~/trails
CAPTURE_BUFFER 10%
USE_MULTIPROCESSING 1
LOG_SERVER_SECRET 123456
UDP_ADDRESS 0.0.0.0
UDP_PORT 8337
ALERT_THROTTLE 3600
CHECK_TLS_CERTIFICATES 0
HEADER_LOGO
"""


_time = time.time


class _Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.environ = dict(os.environ)
        for name in list(os.environ):
            if name.startswith("MALTRAIL_"):
                del os.environ[name]
        os.environ["MALTRAIL_STATE_DIR"] = self.dir

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.environ)
        shutil.rmtree(self.dir)

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(content)
        return path

    def config(self, path):
        """(what the code sees, what was printed)"""

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            settings.read_config(path)
        return dict((k, v) for k, v in settings.config.items() if v or v is False or v == 0), out.getvalue()

    def run_cli(self, *arguments):
        p = subprocess.run([sys.executable, os.path.join(REPO, "maltrail")] + list(arguments), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.returncode, p.stdout.decode("utf8")


class TestTheTable(unittest.TestCase):
    def test_it_has_exactly_the_options_the_code_reads(self):
        read = test_options.read_by_python() | test_options.read_by_sensor() | test_options.DYNAMIC
        self.assertEqual(sorted(read - set(options.DEPRECATED) - {"USERS"} - set(options.BY_NAME)), [])
        self.assertEqual(sorted(set(options.BY_NAME) - read - {"BLACKLIST"}), [])

    def test_it_knows_who_reads_what(self):
        # wrong here means a change that is saved and never takes effect
        sensor = test_options.read_by_sensor() - set(options.DEPRECATED)
        self.assertEqual(sorted(_.name for _ in options.OPTIONS if _.sensor), sorted(sensor))
        python = test_options.read_by_python() | test_options.DYNAMIC
        self.assertEqual(sorted(options.SHARED), sorted((python | {"TRAIL_RELOAD_MIN_RATIO"}) & sensor))

    def test_its_defaults_are_the_ones_maltrail_conf_shipped(self):
        with open(SHIPPED) as f:
            raw = store.parse_conf(f.read())
        raw.pop("USERS")
        raw["USE_LOGIN"] = "true"       # not in the file, where having USERS says it
        self.assertEqual(dict((_.name, _.default) for _ in options.OPTIONS if _.default is not None), dict(raw))

    def test_a_default_is_a_value_it_accepts(self):
        for option in options.OPTIONS:
            self.assertIn(option.group, dict(options.GROUPS))
            self.assertTrue(option.help.strip().endswith((".", "^22$. More lists: BLACKLIST_NAME is served at /blacklist/name.")), option.name)
            if option.default is None:
                self.assertTrue(option.unset, "%s does not say what applies without it" % option.name)
            else:
                self.assertIsNone(options.check(option.name, options.clean(option.name, option.default)), option.name)

    def test_what_the_page_shows_fits_the_values(self):
        for option in options.OPTIONS:
            if option.words:
                self.assertEqual(len(option.words), len(option.choices), option.name)
            if option.example and not option.example.startswith("/"):        # a file has to exist
                self.assertIsNone(options.check(option.name, options.clean(option.name, option.example)), option.name)
            if option.columns:
                self.assertEqual(len(option.columns), 2, option.name)
                self.assertTrue(options.check(option.name, options.clean(option.name, "192.168.1.20")), option.name)     # one part of two

    def test_a_named_ipv6_address(self):
        self.assertIsNone(options.check("IP_ALIASES", options.clean("IP_ALIASES", "[2001:db8::5]:v6 box")))
        self.assertEqual(options.alias("[2001:db8::5]:v6 box"), ("2001:db8::5", "v6 box"))

    def test_what_it_says_about_an_absent_option_is_what_maltrail_conf_said(self):
        with open(SHIPPED) as f:
            commented = dict(re.findall(r"^#([A-Z][A-Z0-9_]+) (\S+)$", f.read(), re.M))
        compared = 0
        for option in options.OPTIONS:
            if option.name in commented and option.kind in ("int", "float", "bool", "choice") and re.match(r"\A([\d.]+|true|false|[a-z]+)\Z", option.unset) and option.unset not in ("off", "none", "automatic"):
                said = commented[option.name]
                if option.name == "STATIC_TRAILS_PROVENANCE":       # the file showed how to turn it off
                    said = "true"
                if option.name == "DISABLE_CHECK_SUDO":             # and this one how to turn it on
                    said = "false"
                compared += 1
                self.assertEqual(re.sub(r"\.0\Z", "", said), option.unset, option.name)
        self.assertGreater(compared, 20)


    def test_the_reference_in_docs_is_current(self):
        with open(os.path.join(REPO, "docs", "settings.md"), encoding="utf8") as f:
            self.assertEqual(f.read(), options.markdown(), "run: python3 core/options.py > docs/settings.md")


class TestWho(_Case):
    def test_it_lists_the_devices_of_a_name(self):
        with open(os.path.join(self.dir, "2026-12-01.log"), "w") as f:
            for host, name in (("10.0.0.5", "(cdn).evil.example.org"), ("10.0.0.6", "evil.example.org"), ("10.0.0.7", "notevil.example.org")):
                f.write('"2026-12-01 10:00:00.000000" s %s 4421 9.9.9.9 53 UDP DNS %s "x (malware)" (static)\n' % (host, name))
        self.run_cli("set", "LOG_DIR", self.dir)
        code, text = self.run_cli("who", "evil.example.org")
        self.assertEqual((code, [_.split()[0] for _ in text.splitlines()]), (0, ["DEVICE", "10.0.0.5", "10.0.0.6"]), text)
        self.assertIn("2026-12-01 10:00:00", text)
        self.assertIn("no device", self.run_cli("who", "never.example.org")[1])
        self.assertEqual(self.run_cli("who")[0], 1)


class TestTheDocumentation(unittest.TestCase):
    def test_every_command_is_explained(self):
        from core import cli
        with open(os.path.join(REPO, "docs", "command-line.md"), encoding="utf8") as f:
            text = f.read()
        for command in list(cli.COMMANDS) + ["backup"]:
            self.assertIn("maltrail %s" % command, cli.USAGE)
            self.assertIn("maltrail %s" % command, text)


class TestImport(_Case):
    def same(self, conf, but=()):
        before, _ = self.config(conf)
        self.assertIsNone(before.pop("USE_LOGIN", None))
        stored, notes = store.import_conf(conf, "test", password.is_published, settings.DEFAULT_TRAILS_FILE)
        after, _ = self.config(store.settings_path())
        with open(conf) as f:
            self.assertIs(after.pop("USE_LOGIN"), bool(store.parse_conf(f.read()).get("USERS")), "asked for a login before, or not")
        self.assertEqual((before.pop("SETTINGS_FILE"), after.pop("SETTINGS_FILE")), (conf, store.settings_path()))
        differing = sorted(_ for _ in set(before) | set(after) if before.get(_) != after.get(_))
        self.assertEqual(differing, sorted(but), "changed by the import")
        return stored, notes

    def test_the_shipped_file_changes_nothing_but_the_published_user(self):
        stored, notes = self.same(SHIPPED, but=["USERS"])
        self.assertEqual(list(stored), ["TRAILS_FILE"])     # only because this test has a state directory of its own
        self.assertIn("changeme!", notes[0])

    def test_a_file_with_everything_odd_means_the_same(self):
        stored, notes = self.same(self.write("odd.conf", ODD))
        self.assertEqual(notes, [])
        # the file never mentioned the heuristics, which meant "off"; the default is "on"
        self.assertIsNone(stored["USE_HEURISTICS"])
        self.assertIs(settings.config.USE_HEURISTICS, None)
        self.assertEqual(len(settings.config.USERS), 2)
        self.assertEqual(settings.config.IP_ALIASES[-1], "8.8.8.8:google")

    def test_what_an_old_server_started_with_is_taken_over(self):
        """`yes` always meant false, and a user nobody could log in as did not matter."""

        os.environ["ANY_KEY"] = "abc"
        conf = self.write("old.conf", "USE_SSL yes\nABUSE_CH_AUTH_KEY $ANY_KEY\nPROXY_ADDRESS http://$NOT_SET_ANYWHERE:1\nFAIL2BAN_REGEX (a+)+$\nUSERS\n    ana:%s:0:\n    bob:secret:0:\n" % ("0" * 64))
        stored, notes = store.import_conf(conf, "test")
        self.assertNotIn("USE_SSL", stored)
        self.assertEqual(len(stored["USERS"]), 1)
        self.assertEqual(stored["ABUSE_CH_AUTH_KEY"], "abc")
        self.assertNotIn("FAIL2BAN_REGEX", stored)
        for part in ("USE_SSL yes", "'bob'", "$NOT_SET_ANYWHERE", "FAIL2BAN_REGEX"):
            self.assertEqual(len([_ for _ in notes if part in _]), 1, (part, notes))

    def test_an_untouched_old_default_becomes_todays(self):
        stored, notes = store.import_conf(self.write("old.conf", "ALERT_THROTTLE 300\nCHECK_HOST_DOMAINS false\n"), "test")
        self.assertNotIn("ALERT_THROTTLE", stored)
        self.assertNotIn("CHECK_HOST_DOMAINS", stored)
        self.assertEqual(len([_ for _ in notes if "older version" in _]), 2)
        self.assertGreater(len(options.FORMER_DEFAULTS["CAPTURE_FILTER"]), 4)

    def test_a_file_from_before_an_option_says_nothing_about_it(self):
        """Up to 3.1 the trails came with the program. Its file, taken over, left 4.0 without 1.9 of 2 million."""

        old, _ = store.import_conf(self.write("old.conf", "UPDATE_PERIOD 86400\nUSE_HEURISTICS true\n"), "test")
        self.assertEqual([_ for _ in options.SINCE_3_2 if _ in old], [])
        config, _ = self.config(store.settings_path())
        self.assertIn("trails.csv.gz", config["STATIC_TRAILS_URL"])
        self.assertEqual(config["ALERT_THROTTLE"], 86400)
        off, _ = store.import_conf(self.write("off.conf", "ALERT_THROTTLE 60\nUSE_HEURISTICS true\n"), "test")       # the control: 3.2 or newer
        self.assertIsNone(off["STATIC_TRAILS_URL"])

    def test_an_old_file_read_directly_gets_the_trails_address(self):
        """OPNsense's plugin writes a 3.1-style maltrail.conf and runs with '-c': no STATIC_TRAILS_URL, 5% of the trails."""

        config, _ = self.config(self.write("old.conf", "MONITOR_INTERFACE any\nLOG_DIR %s\nHTTP_PORT 8338\nUPDATE_PERIOD 86400\nUSE_HEURISTICS true\n" % self.dir))
        self.assertIn("trails.csv.gz", config["STATIC_TRAILS_URL"])
        config, _ = self.config(self.write("new.conf", "MONITOR_INTERFACE any\nLOG_DIR %s\nHTTP_PORT 8338\nUPDATE_PERIOD 86400\nALERT_THROTTLE 60\n" % self.dir))
        self.assertNotIn("STATIC_TRAILS_URL", config)      # the control: 3.2 or newer, left empty on purpose
        with open(os.path.join(REPO, "sensor", "src", "selftest.rs")) as f:
            self.assertIn('const SINCE_3_2: &[&str] = &[%s];' % ", ".join('"%s"' % _ for _ in options.SINCE_3_2), f.read())

    def test_own_trails_in_the_old_folder_are_read_again(self):
        with mock.patch.object(store, "old_custom_trails", lambda: ["mine.txt"]):
            stored, notes = store.import_conf(self.write("a.conf", "HTTP_PORT 8111\n"), "test")
            self.assertEqual(stored["CUSTOM_TRAILS_DIR"], "./trails/custom")
            self.assertTrue([_ for _ in notes if "were not read" in _])
            stored, _ = store.import_conf(self.write("b.conf", "CUSTOM_TRAILS_DIR %s\n" % self.dir), "test")
            self.assertEqual(stored["CUSTOM_TRAILS_DIR"], self.dir)
        self.assertNotIn("CUSTOM_TRAILS_DIR", store.import_conf(self.write("c.conf", "HTTP_PORT 8111\n"), "test")[0])

    def test_an_own_trail_on_the_whitelist_is_told(self):
        said = self.run_cli("list", "trails/own", "add", "google.com", "evil-own-trail.com")[1]
        self.assertIn("never detected: google.com\n", said)

    def test_a_filter_somebody_wrote_stays(self):
        stored, _ = store.import_conf(self.write("own.conf", "CAPTURE_FILTER udp port 53\n"), "test")
        self.assertEqual(stored["CAPTURE_FILTER"], "udp port 53")

    def test_a_typo_is_reported(self):
        _, notes = store.import_conf(self.write("typo.conf", "USE_CONDESND_STORAGE true\n"), "test")
        self.assertTrue([_ for _ in notes if "USE_CONDESND_STORAGE" in _])

    def test_start_takes_the_file_over_once_and_says_when_it_is_edited_later(self):
        conf = self.write("maltrail.conf", "HTTP_PORT 8111\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(store.choose(None, conf), store.settings_path())
            self.assertNotIn("no longer used. The settings", out.getvalue())
            with open(conf, "a") as f:
                f.write("HTTP_PORT 8222\n")
            self.assertEqual(store.choose(None, conf), store.settings_path())
        self.assertEqual(store.load()["HTTP_PORT"], "8111")
        self.assertIn("was changed, but it is no longer used", out.getvalue())

    def test_a_file_somebody_chose_is_used_as_it_is(self):
        conf = self.write("mine.conf", "HTTP_PORT 8111\n")
        self.assertEqual(store.choose(conf, SHIPPED), conf)
        self.assertFalse(os.path.exists(store.settings_path()))


class TestTheFile(_Case):
    def test_no_file_yet_means_the_defaults(self):
        # a container with only a sensor: its trail update ended here, and with it the sensor, forever
        config, _ = self.config(store.settings_path())
        self.assertEqual(config["HTTP_PORT"], 8338)
        self.assertRaises(SystemExit, self.config, os.path.join(self.dir, "other.json"))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root reads everything")
    def test_a_file_this_user_may_not_read_is_not_the_defaults(self):
        store.change({"HTTP_PORT": "8555"}, "test")
        os.chmod(self.dir, 0o600)           # as /var/lib/maltrail is for everybody else
        try:
            for command in (("get", "HTTP_PORT"), ("users",), ("settings",)):
                code, said = self.run_cli(*command)
                self.assertEqual((code, "Try it with sudo" in said, "8338" in said), (1, True, False), said)
        finally:
            os.chmod(self.dir, 0o700)
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8555\n"))

    def test_root_leaves_its_home_behind(self):
        done = []
        with mock.patch.object(os, "geteuid", lambda: 0), mock.patch.object(os, "setgroups", done.append), mock.patch.object(os, "setgid", done.append), \
                mock.patch.object(os, "setuid", done.append), mock.patch.dict(os.environ, {"HOME": "/root"}):
            if not os.stat(self.dir).st_uid:
                self.skipTest("the folder is root's")
            self.assertTrue(store.drop_privileges())
            self.assertEqual((len(done), os.environ["HOME"]), (3, os.path.abspath(self.dir)))
            self.assertIn(store.WAS_ROOT, os.environ)       # what `maltrail doctor` turns into has to know it

    def test_it_holds_only_what_differs_and_is_private(self):
        store.change({"HTTP_PORT": "8111", "USE_HEURISTICS": "true"}, "test")
        self.assertEqual(dict(store.load()), {"HTTP_PORT": "8111"})
        self.assertEqual(os.stat(store.settings_path()).st_mode & 0o777, 0o600)
        store.change({"HTTP_PORT": None}, "test")
        self.assertEqual(dict(store.load()), {})

    def test_a_wrong_value_saves_nothing_at_all(self):
        store.change({"HTTP_PORT": "8111"}, "test")
        for changes in ({"HTTP_PORT": "99999"}, {"HTTP_PORT": ""}, {"USE_SSL": "true"}, {"SCAN_WINDOW": "soon"}, {"NO_SUCH": "1"}, {"SENSOR_NAME": "a\nHTTP_PORT 1"}):
            changes = dict(changes, HEADER_LOGO="x")
            with self.assertRaises(store.Refused):
                store.change(changes, "test")
            self.assertEqual(dict(store.load()), {"HTTP_PORT": "8111"})

    def test_a_value_may_hold_what_a_maltrail_conf_could_not(self):
        store.change({"ALERT_WEBHOOK_URL": "https://example.com/#channel 'x'"}, "test")
        config, _ = self.config(store.settings_path())
        self.assertEqual(config["ALERT_WEBHOOK_URL"], "https://example.com/#channel 'x'")

    def test_the_environment_wins_and_locks(self):
        store.change({"HTTP_PORT": "8111"}, "test")
        os.environ["MALTRAIL_HTTP_PORT"] = "8222"
        self.assertEqual(self.config(store.settings_path())[0]["HTTP_PORT"], 8222)
        with self.assertRaises(store.Refused):
            store.change({"HTTP_PORT": "8333"}, "test")

    def test_the_environment_takes_yes_for_a_switch(self):
        # MALTRAIL_USE_LOGIN=yes was false: a dashboard without a login, and the settings had taken the same word
        for word, expected in (("yes", True), ("On", True), ("1", True), ("no", False), ("off", False)):
            os.environ["MALTRAIL_USE_LOGIN"] = word
            self.assertIs(self.config(store.settings_path())[0]["USE_LOGIN"], expected, word)

    def test_one_wrong_value_does_not_keep_the_server_down(self):
        path = self.write(store.SETTINGS_NAME, json.dumps({"HTTP_PORT": "lots", "SCAN_WINDOW": 45, "USE_HEURISTICS": False}))
        config, printed = self.config(path)
        self.assertEqual((config["HTTP_PORT"], config["SCAN_WINDOW"], config["USE_HEURISTICS"]), (8338, 45, False))
        self.assertIn("'HTTP_PORT' is ignored", printed)

    def test_one_wrong_user_does_not_keep_the_server_down(self):
        good = "ana:%s:0:" % ("0" * 64)
        config, printed = self.config(self.write(store.SETTINGS_NAME, json.dumps({"USERS": ["bad", good]})))
        self.assertEqual(config["USERS"], [good])
        self.assertIn("USERS", printed)

    def test_a_pattern_of_digits_stays_text(self):
        config, _ = self.config(self.write(store.SETTINGS_NAME, json.dumps(dict.fromkeys(("IGNORE_EVENTS_REGEX", "FAIL2BAN_REGEX", "DISABLED_TRAILS_INFO_REGEX", "HEADER_LOGO"), "4444"))))
        from core import ignore
        event = (0, 0, "10.0.0.1", 4444, "10.0.0.2", 53, "UDP", "DNS", "x.example", "info", "ref")
        self.assertTrue(ignore.ignore_event(event))
        self.assertFalse(ignore.ignore_event(event[:3] + (1,) + event[4:]))
        self.assertEqual(config["HEADER_LOGO"], "4444")

    def test_a_broken_file_falls_back_to_the_last_good_copy(self):
        store.change({"HTTP_PORT": "8111"}, "test")
        store.change({"HEADER_LOGO": "x"}, "test")
        path = self.write(store.SETTINGS_NAME, "{ broken")
        self.assertEqual(self.config(path)[0]["HTTP_PORT"], 8111)

    def test_history_is_kept_short(self):
        for port in range(8100, 8100 + store.HISTORY_KEEP + 5):
            store.change({"HTTP_PORT": str(port)}, "test")
        self.assertLessEqual(len(store.history()), store.HISTORY_KEEP)

    def test_undo_after_the_clock_went_back(self):
        # also the hour that comes twice in October: the last name was not the last version
        now = time.time()
        try:
            for port, clock in ((8100, now), (8110, now + 60), (8120, now - 3600), (8130, now - 3500)):
                store.time.time = lambda clock=clock: clock
                store.change({"HTTP_PORT": str(port)}, "test")
        finally:
            store.time.time = _time
        self.assertEqual([store.load(_).get("HTTP_PORT") for _ in store.history()][-3:], ["8100", "8110", "8120"])

    def test_a_secret_is_not_written_to_the_log_of_changes(self):
        store.change({"LOG_SERVER_SECRET": "topsecret", "HTTP_PORT": "8111"}, "test")  # nosec B105
        with open(os.path.join(self.dir, store.CHANGES_NAME)) as f:
            text = f.read()
        self.assertNotIn("topsecret", text)
        self.assertIn('HTTP_PORT = "8111"', text)


class TestTheCommand(_Case):
    def test_set_get_undo_reset(self):
        self.assertEqual(self.run_cli("set", "http_port", "8111")[0], 0)
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8111\n"))
        self.assertIn("HTTP_PORT", self.run_cli("settings", "--changed")[1])
        # one nobody set was always 'false', also when it is on
        printed = self.run_cli("settings", "tls")[1]
        self.assertRegex(printed, r"CHECK_TLS_SNI +true")
        self.assertRegex(self.run_cli("settings", "ripe")[1], r"DISABLE_RIPE_LOOKUPS +false")
        self.run_cli("set", "HTTP_PORT", "8222")
        self.run_cli("undo")
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8111\n"))
        self.run_cli("reset", "HTTP_PORT")
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8338\n"))

    def test_it_says_what_is_wrong(self):
        code, text = self.run_cli("set", "HTTPPORT", "1")
        self.assertEqual(code, 1)
        self.assertIn("Did you mean HTTP_PORT", text)
        self.assertEqual(self.run_cli("set", "HTTP_PORT", "x")[0], 1)
        self.assertEqual(self.run_cli("reset", "--all")[0], 1)       # asks, and nobody is there to answer

    def test_names_have_accents_whatever_the_locale(self):
        import subprocess
        environment = dict(os.environ, MALTRAIL_STATE_DIR=os.environ["MALTRAIL_STATE_DIR"], LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0", PYTHONIOENCODING="ascii")
        run = lambda *_: subprocess.check_output([sys.executable, "-B", os.path.join(REPO, "maltrail")] + list(_), env=environment, stderr=subprocess.STDOUT).decode("utf8")
        run("set", "IP_ALIASES", u"10.0.0.5:\u010cvor".encode("utf8"))
        self.assertEqual(run("get", "IP_ALIASES"), u"10.0.0.5:\u010cvor\n")

    def test_backup_and_restore(self):
        self.run_cli("set", "IP_ALIASES", "10.0.0.1:nas", "10.0.0.2:tv")
        backup = os.path.join(self.dir, "backup.json")
        self.run_cli("backup", backup)
        self.assertEqual(os.stat(backup).st_mode & 0o777, 0o600)
        self.run_cli("reset", "--all", "--yes")
        self.assertEqual(self.run_cli("get", "IP_ALIASES"), (0, "\n"))
        self.run_cli("restore", backup)
        self.assertEqual(self.run_cli("get", "IP_ALIASES"), (0, "10.0.0.1:nas\n10.0.0.2:tv\n"))

    def test_a_backup_is_private_and_replaces_the_old_one_only_when_there_is_one(self):
        path = self.write("backup.json", "x" * 5000)
        os.chmod(path, 0o644)
        self.assertEqual(self.run_cli("backup", path)[0], 0)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path) as f:
            before = f.read()
        self.assertEqual(json.loads(before)["maltrail"], "setup")
        self.write(store.SETTINGS_NAME, "{ broken")
        self.assertEqual(self.run_cli("backup", path)[0], 1)
        with open(path) as f:
            self.assertEqual(f.read(), before)

    def test_no_command_drops_the_admin_or_guesses(self):
        users.add("ana", "0" * 64, True, "", "test")
        self.assertEqual(self.run_cli("reset", "USERS")[0], 1)
        self.assertEqual(self.run_cli("import", self.write("no.conf", "{}\n"))[0], 1)
        self.assertEqual(self.run_cli("import", self.write("other.conf", "FOO bar\n"))[0], 1)
        code, text = self.run_cli("import", self.write("old.conf", "HTTP_PORT 8111\n"))
        self.assertEqual((code, [_.name for _ in users.stored()]), (0, ["ana"]), text)
        self.assertEqual(self.run_cli("get", "USE_LOGIN")[1], "true\n")
        self.assertEqual(self.run_cli("get", "HTTP_PORT")[1], "8111\n")
        self.assertEqual(self.run_cli("certificate", self.write("empty.pem", ""))[0], 1)
        self.assertEqual(self.run_cli("alert", "add", "webhook", "url=http://127.0.0.1:1/", "on=maybe")[0], 1)
        self.assertIn("token: ", self.run_cli("alert", "add", "telegram", "chat=1")[1])

    def test_it_repairs_a_broken_file(self):
        self.run_cli("set", "HTTP_PORT", "8111")
        self.run_cli("set", "HTTP_PORT", "8222")
        self.write(store.SETTINGS_NAME, "{ broken")
        self.assertEqual(self.run_cli("undo")[0], 0)
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8111\n"))

    def test_undo_skips_versions_that_differ_only_in_users(self):
        self.run_cli("set", "HTTP_PORT", "8111")
        self.run_cli("set", "HTTP_PORT", "8222")
        field = password.make("a good password")
        users.add("ana", field, True, "", "test")
        self.assertEqual(self.run_cli("undo")[0], 0)
        self.assertEqual(self.run_cli("get", "HTTP_PORT"), (0, "8111\n"))
        self.assertEqual([_.field for _ in users.stored()], [field])
        # a broken file does not cost the users either
        self.write(store.SETTINGS_NAME, "{ broken")
        self.assertEqual(self.run_cli("undo")[0], 0)
        self.assertEqual([_.name for _ in users.stored()], ["ana"])


class TestWhat37Understood(unittest.TestCase):
    def test_a_private_dashboard_stays_private(self):
        # 'localhost' was refused, "the default is used", and the upgrade opened the dashboard to the network
        for value, wanted in (("localhost", "127.0.0.1"), ("no.such.invalid", "127.0.0.1"), ("192.0.2.7", "192.0.2.7")):
            self.assertEqual(store.from_conf(store.parse_conf("HTTP_ADDRESS %s\nUDP_ADDRESS %s\n" % (value, value)))[0]["HTTP_ADDRESS"], wanted)

    def test_lists_and_urls_in_every_old_form(self):
        got = store.from_conf(store.parse_conf("FAIL2BAN_ALLOWLIST 192.0.2.1;192.0.2.2\nBLACKLIST_ALLOWLIST\n    192.0.2.1\n    192.0.2.2\nCUSTOM_TRAILS_URL 192.0.2.3/c.txt\nPROXY_ADDRESS 192.0.2.4:3128\n"))[0]
        self.assertEqual([got.get(_) for _ in ("FAIL2BAN_ALLOWLIST", "BLACKLIST_ALLOWLIST", "CUSTOM_TRAILS_URL", "PROXY_ADDRESS")],
                         ["192.0.2.1, 192.0.2.2"] * 2 + ["http://192.0.2.3/c.txt", "http://192.0.2.4:3128"])


class TestTheProxyIsUsed(unittest.TestCase):
    def test_downloads_go_through_it_but_not_those_from_the_lan(self):
        # an opener of our own replaced the one with the proxy: behind one, no trails since 3.1
        import http.server
        import threading
        from core import common
        asked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        here = "http://127.0.0.1:%d" % server.server_port
        self.addCleanup(settings.PROXIES.clear)
        settings.PROXIES.update({"http": here, "https": here})
        self.assertEqual(common.retrieve_content("http://feed.invalid/x"), "ok")
        self.assertEqual(common.retrieve_content(here + "/lan", own=True), "ok")
        self.assertEqual(asked, ["http://feed.invalid/x", "/lan"])


if __name__ == "__main__":
    unittest.main()
