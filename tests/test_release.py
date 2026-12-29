#!/usr/bin/env python3
# coding: utf-8
"""Is there a newer Maltrail, and 'maltrail update' (core/release.py), against a GitHub of its own on 127.0.0.1"""

import contextlib
import http.server
import io
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from core import release
from core import webconfig
from core.settings import config
from core.settings import VERSION

NEWER = "99.1"
INSTALLER = """#!/bin/sh
echo "$0 $* $MALTRAIL_USER" > '%(tree)s/ran'
%(work)s
[ "${MALTRAIL_INSTALL_SOURCE_ONLY:-}" = 1 ] || : main "$@"
"""
WORKS = """printf 'VERSION = "%%s"\\n' "$2" > '%(tree)s/core/settings.py'; echo "$2" > '%(tree)s/.release'"""


class Installer(unittest.TestCase):
    def test_what_cannot_be_downloaded_changes_nothing(self):
        # An upgrade from 3.x replaced the tree first, and with GitHub out of reach then the machine was left without a sensor
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        os.makedirs(os.path.join(folder, "sensor", "target", "release"))
        for name in ("server.py", "sensor/target/release/maltrail-sensor"):
            with open(os.path.join(folder, name), "w") as f:
                f.write("old")
            os.chmod(os.path.join(folder, name), 0o755)     # nosec B103
        script = '''MALTRAIL_INSTALL_SOURCE_ONLY=1; . ./install.sh
need_root() { :; }; find_conf() { :; }; detect_pkg() { :; }; ensure_deps() { :; }; detect_python() { :; }; resolve_ref() { REF=9.9; }; target_triple() { echo %s; }
fetch() { return 1; }; clone_or_update() { echo CLONED; exit 3; }
main --role %s --prefix %s'''
        for triple, role, code, cloned in (("x86_64-unknown-linux-gnu", "both", 1, False), ("", "both", 3, True), ("x86_64-unknown-linux-gnu", "server", 3, True)):
            done = subprocess.run(["sh", "-c", script % (triple or "''", role, folder)], cwd=release.TREE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual((done.returncode, "CLONED" in done.stdout), (code, cloned), done.stdout)
            self.assertIn("was not changed and goes on as before", done.stdout)

    def test_a_folder_that_cannot_be_swapped_comes_back(self):
        folder = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        os.mkdir(os.path.join(folder, "m"))
        with open(os.path.join(folder, "m", "server.py"), "w") as f:
            f.write("old")
        script = '''cd %s; MALTRAIL_INSTALL_SOURCE_ONLY=1; . %s/install.sh
PREFIX=%s/m; DRY=0; REF=9.9; CONF=""; carry_over() { :; }
clone_tree() { mkdir "$1"; echo new > "$1/server.py"; }; mv() { case $1 in *.new) return 1 ;; esac; command mv "$@"; }
replace_tree 0''' % (folder, release.TREE, folder)
        done = subprocess.run(["sh", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("the old one is back", done.stdout)
        with open(os.path.join(folder, "m", "server.py")) as f:
            self.assertEqual(f.read(), "old")

    def test_a_checksum_is_told_by_whatever_tool_there_is(self):
        digest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"       # hello
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        with open(os.path.join(folder, "f"), "w") as f:
            f.write("hello")
        for tool in [_ for _ in ("sha256sum", "shasum") if shutil.which(_)] + ["none"]:
            script = 'MALTRAIL_INSTALL_SOURCE_ONLY=1; . ./install.sh; have() { [ "$1" = %s ]; }; sha256_of %s/f' % (tool, folder)
            done = subprocess.run(["sh", "-c", script], cwd=release.TREE, stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual((done.returncode, done.stdout.strip()), (0, "" if tool == "none" else digest), tool)


class GitHub(http.server.BaseHTTPRequestHandler):
    newest, installer, days, seen = NEWER, "", 5, []

    def do_GET(self):
        cls = type(self)
        cls.seen.append((self.command, self.path, dict(self.headers.items())))
        if self.path == "/m/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/m/releases/tag/%s" % cls.newest)
        elif self.path == "/m/releases/tag/%s" % cls.newest or (cls.days is not None and self.path.startswith("/m/releases/download/")):
            self.send_response(200)
            self.send_header("Last-Modified", self.date_time_string(time.time() - 86400 * (cls.days or 0)))
        elif cls.installer and self.path == "/m/raw/%s/install.sh" % cls.newest:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(cls.installer.encode())
            return
        else:
            self.send_response(404)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), GitHub)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.tree = os.path.realpath(tempfile.mkdtemp(prefix="maltrail-test-"))
        self.record = os.path.join(self.tree, "record")
        os.mkdir(os.path.join(self.tree, "core"))
        self.put("core/settings.py", 'VERSION = "%s"\n' % VERSION)
        self.put("maltrail", "import sys\nsys.exit(sys.argv[1] == 'ping')\n")
        self.put("record", self.tree + "\n")
        GitHub.newest, GitHub.days, GitHub.seen = NEWER, 5, []
        GitHub.installer = INSTALLER % {"tree": self.tree, "work": WORKS % {"tree": self.tree}}
        self.patches = [mock.patch.object(release, name, value) for name, value in {
            "TREE": self.tree, "RECORD": self.record, "RELEASES": "http://127.0.0.1:%d/m/releases" % self.server.server_port, "START_TIMEOUT": 0,
            "_root": lambda: True, "_running": lambda role: False, "ref": lambda tree=None: self.ref()}.items()]
        for each in self.patches:
            each.start()

    def tearDown(self):
        for each in self.patches:
            each.stop()
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.tree)
        release._newest["version"] = None

    def put(self, name, text):
        with open(os.path.join(self.tree, name), "w") as f:
            f.write(text)

    def ref(self):
        path = os.path.join(self.tree, ".release")
        if os.path.exists(path):
            with open(path) as f:
                return f.read().strip()

    def ran(self):
        path = os.path.join(self.tree, "ran")
        if os.path.exists(path):
            with open(path) as f:
                return f.read().split()

    def update(self, **how):
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                release.update(**how)
        except ValueError as ex:
            return out.getvalue(), str(ex)
        return out.getvalue(), None


class UpdateTest(Base):
    def test_to_the_newest_release_with_the_installer_of_that_release(self):
        said, wrong = self.update()
        self.assertIsNone(wrong)
        self.assertIn("Maltrail %s is available, this is %s" % (NEWER, VERSION), said)
        self.assertIn("/releases/tag/%s" % NEWER, said)
        self.assertIn("Updated from %s to %s" % (VERSION, NEWER), said)
        script, option, name = self.ran()[:3]
        self.assertEqual((option, name), ("--ref", NEWER))
        self.assertFalse(os.path.exists(os.path.dirname(script)), "the folder it ran from is removed")
        self.assertNotEqual(os.path.realpath(os.path.dirname(script)), os.path.realpath(tempfile.gettempdir()), "not in the folder everybody writes to")
        self.assertEqual(self.update()[1], None)

    def test_only_looks(self):
        said, wrong = self.update(check=True)
        self.assertIsNone(wrong)
        self.assertIn("sudo maltrail update", said)
        self.assertIsNone(self.ran())

    def test_nothing_newer_and_never_back(self):
        for newest, words in ((VERSION, "is the newest there is"), ("3.7", "is newer than the newest release")):
            GitHub.newest = newest
            said, wrong = self.update()
            self.assertIsNone(wrong)
            self.assertIn(words, said)
        self.assertIsNone(self.ran())

    def test_a_release_candidate_gets_the_release(self):
        GitHub.newest = VERSION
        self.put(".release", VERSION + "-rc6\n")
        said, wrong = self.update()
        self.assertIsNone(wrong)
        self.assertIn("Updated from %s-rc6 to %s" % (VERSION, VERSION), said)

    def test_a_download_that_fails_changes_nothing(self):
        whole = GitHub.installer
        for content, words in (("", "could not be downloaded, nothing was changed"), (whole[:60], "not the whole install.sh"), ("<html>a login page</html>", "not the whole install.sh")):
            GitHub.installer = content
            self.assertIn(words, self.update()[1])
        GitHub.newest = "login"
        self.assertIn("could not be looked up, nothing was changed", self.update()[1])
        self.assertIsNone(self.ran())

    def test_an_installer_that_did_not_do_it_is_no_success(self):
        for work, words in (("exit 1", "did NOT finish"), (":", "was not updated"),                 # a tree with local changes ends with 0
                            ("echo \"$2\" > '%s/.release'; mkdir -p '%s/sensor/target/release'" % (self.tree, self.tree), "NOT complete")):
            if "sensor" in work:      # the program is new, the sensor could not be downloaded
                os.makedirs(os.path.join(self.tree, "sensor", "target", "release"))
                path = "sensor/target/release/maltrail-sensor"
                self.put(path, "#!/bin/sh\necho 'Maltrail (sensor) #v3.7 {x}'\n")
                os.chmod(os.path.join(self.tree, path), 0o755)  # nosec B103
            GitHub.installer = INSTALLER % {"tree": self.tree, "work": work}
            wrong = self.update()[1]
            self.assertIn(words, wrong)
        self.assertIn("still version 3.7", wrong)

    def test_what_ran_before_has_to_run_after(self):
        answers = [VERSION, NEWER]
        with mock.patch.object(release, "_running", lambda role: role == "server"), mock.patch.object(release, "_dashboard", lambda: answers.pop(0)):
            said, wrong = self.update()
        self.assertIsNone(wrong)
        self.assertIn("the server runs, the dashboard answers", said)
        os.remove(os.path.join(self.tree, ".release"))
        with mock.patch.object(release, "_dashboard", lambda: VERSION):
            self.assertIn("still answers with version %s" % VERSION, self.update()[1])

    def test_unattended_waits_two_days(self):
        for days, words in ((0.5, "at least"), (None, "not known"), (1.9, "2 days")):
            GitHub.days = days
            said, wrong = self.update(unattended=True)
            self.assertIsNone(wrong)
            self.assertIn("Left for later", said)
            self.assertIsNone(self.ran())
        GitHub.days = 2.1
        self.assertIn("Updated", self.update(unattended=True)[0])

    def test_what_the_installer_did_not_put_here_is_left_alone(self):
        self.put("record", "/opt/something/else\n")
        said, wrong = self.update()
        self.assertIn("Nothing was changed", wrong)
        os.mkdir(os.path.join(self.tree, ".git"))
        self.assertIn("git pull", self.update()[0])
        exists = os.path.exists
        with mock.patch.object(release.os.path, "exists", lambda _: _ == "/usr/local/bin/maltrail-entrypoint" or exists(_)):
            self.assertIn("docker compose -f docker/docker-compose.yml up -d --build", self.update()[0])
            self.put(".release", VERSION)
            self.assertIn("docker compose pull && docker compose up -d", self.update()[0])
        self.assertIsNone(self.ran())

    def test_a_branch_is_not_turned_into_a_release(self):
        self.put(".release", "master\n")
        self.assertIn("--ref master", self.update()[1])
        self.assertIsNone(self.ran())

    def test_the_request_tells_nothing(self):
        self.update(check=True)
        self.assertTrue(GitHub.seen, "the control: it was asked")
        for _, _, headers in GitHub.seen:
            self.assertEqual(headers.pop("User-Agent"), "Maltrail")
            self.assertEqual(set(headers) - {"Host", "Connection", "Accept-Encoding"}, set())


class NoticeTest(Base):
    def me(self, admin):
        user = mock.Mock(admin=admin, networks="")
        user.name = "ana"
        with mock.patch.object(webconfig, "_user", lambda _: user):
            return webconfig.me(mock.Mock(), None)["update"]

    def setUp(self):
        Base.setUp(self)
        self.kept = dict((_, getattr(config, _)) for _ in ("CHECK_NEW_VERSION", "USE_LOGIN", "USERS"))
        config.CHECK_NEW_VERSION, config.USE_LOGIN, config.USERS = True, True, ["ana:x:0:"]

    def tearDown(self):
        for name, value in self.kept.items():
            config[name] = value
        Base.tearDown(self)

    def test_who_is_told(self):
        self.assertIsNone(self.me(True), "nothing before the first look")
        release.look()
        self.assertEqual(self.me(True)["version"], NEWER)
        self.assertEqual(self.me(True)["command"], "sudo maltrail update")
        self.assertIsNone(self.me(False))
        config.CHECK_NEW_VERSION = None
        self.assertEqual(self.me(True)["version"], NEWER, "an older maltrail.conf says nothing about it")
        config.USE_LOGIN = False
        self.assertEqual(self.me(False)["version"], NEWER)
        config.CHECK_NEW_VERSION = False
        self.assertIsNone(self.me(True))

    def test_a_candidate_is_told_of_its_release(self):
        GitHub.newest = VERSION
        release.look()
        self.assertIsNone(self.me(True))
        self.put(".release", VERSION + "-rc6")
        self.assertEqual(self.me(True)["version"], VERSION)

    def test_what_was_installed_before_the_release_is_told_of_it(self):
        """From 'master' it carried the version of the release after it, and nobody there would have heard of 4.0"""

        GitHub.newest = VERSION
        release.look()
        self.put("CHANGELOG", "\n- Version 0.1 -> %s (unreleased)\n\n[+] x\n" % VERSION)
        for name in ("master", "0812a3a", None):
            if name:
                self.put(".release", name)
            else:
                os.remove(os.path.join(self.tree, ".release"))
            told = self.me(True)
            self.assertEqual((told["version"], told["now"]), (VERSION, VERSION + "-dev"), name)
            self.assertEqual(told["command"], release.INSTALL if name else "sudo maltrail update")       # 'maltrail update' leaves a branch alone
        self.put(".release", VERSION)       # the release itself
        self.assertIsNone(self.me(True))
        self.put(".release", "master")
        self.put("CHANGELOG", "\n- Version 0.1 -> %s (2027-01-01)\n\n[+] x\n" % VERSION)
        self.assertIsNone(self.me(True))

    def test_silent_when_offline(self):
        with mock.patch.object(release, "RELEASES", "http://127.0.0.1:9/m/releases"), contextlib.redirect_stdout(io.StringIO()) as out:
            release.look()
        self.assertEqual(out.getvalue(), "")
        self.assertIsNone(self.me(True))

    def test_older_sensors(self):
        self.assertIn("install.sh | sudo sh", release.older("3.7"), "it has no 'maltrail update'")
        with mock.patch.object(release, "VERSION", "4.2"):
            self.assertEqual(release.older("4.1"), "sudo maltrail update")
        self.assertFalse(release.older(VERSION) or release.older(NEWER) or release.older("") or release.older(None))


class AutoTest(Base):
    def auto(self, want=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            release.auto(want)
        return out.getvalue()

    def test_cron(self):
        isdir, cron = os.path.isdir, os.path.join(self.tree, "cron.d")
        with mock.patch.object(release, "CRON_DIRS", (cron,)), mock.patch.object(release, "SYSTEMD_DIR", self.tree), \
                mock.patch.object(release.os.path, "isdir", lambda _: _ != "/run/systemd/system" and isdir(_)), \
                mock.patch.object(release.shutil, "which", lambda _: _ == "cron" and "/usr/sbin/cron"):
            self.assertRaisesRegex(ValueError, "crontab of root", self.auto, True)
            os.mkdir(cron)
            self.assertIn("are off", self.auto())
            self.assertIn("are on", self.auto(True))
            self.assertIn("are on", self.auto())
            with open(os.path.join(cron, "maltrail-update")) as f:
                self.assertRegex(f.read(), r"(?m)^\d+ \d+ \* \* \* root /usr/\w+/bin/maltrail update --unattended ")
            self.auto(False)
            self.assertEqual(os.listdir(cron), [])

    def test_systemd(self):
        asked, isdir = [], os.path.isdir
        with mock.patch.object(release, "CRON_DIRS", ()), mock.patch.object(release, "SYSTEMD_DIR", self.tree), mock.patch.object(release.os.path, "isdir", lambda _: _ == "/run/systemd/system" or isdir(_)), \
                mock.patch.object(release.shutil, "which", lambda _: _), mock.patch.object(release.subprocess, "call", lambda _: asked.append(_[1]) or 0):
            self.auto(True)
            self.assertEqual(asked, ["daemon-reload", "enable"])
            with open(os.path.join(self.tree, "maltrail-update.timer")) as f:
                self.assertRegex(f.read(), r"(?m)^OnCalendar=\*-\*-\* \d\d:\d\d:00$")
            self.auto(False)
        self.assertFalse([_ for _ in os.listdir(self.tree) if _.startswith("maltrail-update")])

    def test_macos(self):
        asked, isdir = [], os.path.isdir
        with mock.patch.object(release, "CRON_DIRS", ()), mock.patch.object(release, "SYSTEMD_DIR", self.tree), mock.patch.object(release, "LAUNCHD_DIR", self.tree), mock.patch.object(release.sys, "platform", "darwin"), \
                mock.patch.object(release.os.path, "isdir", lambda _: _ != "/run/systemd/system" and isdir(_)), mock.patch.object(release.subprocess, "call", lambda _, **__: asked.append(_[1]) or 0):
            self.assertIn("are on", self.auto(True))
            self.assertIn("are on", self.auto())
            with open(os.path.join(self.tree, "io.maltrail.update.plist"), "rb") as f:
                job = plistlib.loads(f.read())
            self.assertEqual((job["ProgramArguments"][1:], sorted(job["StartCalendarInterval"])), (["update", "--unattended"], ["Hour", "Minute"]))
            self.assertIn("are off", self.auto(False))
            self.assertEqual(asked, ["bootout", "bootstrap", "bootout"])
            with mock.patch.object(release.subprocess, "call", lambda _, **__: 5):
                self.assertRaisesRegex(ValueError, "NOT on", self.auto, True)
            self.assertIn("are off", self.auto())       # nothing is left that says otherwise

    def test_not_for_a_copy_that_cannot_update_itself(self):
        self.put("record", "/opt/something/else\n")
        self.assertRaisesRegex(ValueError, "cannot update itself", self.auto, True)
        self.put("record", self.tree)
        self.put(".release", "master")
        self.assertRaisesRegex(ValueError, "not from a release", self.auto, True)


if __name__ == "__main__":
    unittest.main()
