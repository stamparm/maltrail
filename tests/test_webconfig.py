# coding: utf-8
"""The Settings page's requests, against a running server: who may do what, first run, users, lists, alerts,
the way back from a wrong address. The rule under test first: nothing is changed without an admin's login."""

import contextlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import channels
from core import cli
from core import httpd
from core import lists
from core import notify
from core import options
from core import password
from core import store
from core import users
from core import webconfig
from core.settings import coerce_option, config, read_config, SESSIONS

PASSWORD = "a good password"  # nosec B105
FIELD = password.make(PASSWORD)     # made once, it costs a moment on purpose


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, None

    def ask(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = dict(headers or {})
        if self.cookie:
            headers["Cookie"] = self.cookie
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        content = response.read()
        cookie = response.getheader("Set-Cookie")
        if cookie:
            self.cookie = cookie.split(";")[0]
        connection.close()
        self.headers = dict(response.getheaders())
        return response.status, content

    def get(self, action):
        status, content = self.ask("GET", "/config/" + action)
        return status, json.loads(content.decode())

    def post(self, action, **body):
        status, content = self.ask("POST", "/config/" + action, json.dumps(body), {"Content-Type": "application/json"})
        return status, json.loads(content.decode())

    def proof(self, name, text):
        parameters = json.loads(self.ask("GET", "/login/params?username=" + name)[1].decode())
        field = "%s$%d$%s$%s" % (password.SCHEME, parameters["iterations"], parameters["salt"], "00" * 32)
        return parameters["nonce"], password.proof_for(text, field, name, parameters["nonce"])

    def login(self, name, text=PASSWORD):
        nonce, proof = self.proof(name, text)
        return self.ask("POST", "/login", "username=%s&nonce=%s&proof=%s" % (name, nonce, proof), {"Content-Type": "application/x-www-form-urlencoded"})[0]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_directory = tempfile.mkdtemp(prefix="mt_web_")
        cls.environment = os.environ.get("MALTRAIL_STATE_DIR")
        os.environ["MALTRAIL_STATE_DIR"] = cls.server_directory
        store.replace_all({"LOG_DIR": cls.server_directory, "HTTP_ADDRESS": "127.0.0.1"}, "test", "start")
        read_config(store.settings_path())
        ready = threading.Event()
        original = httpd._socketserver.TCPServer.server_activate

        def activate(server):
            original(server)
            cls.port = server.server_address[1]
            cls.http = server
            ready.set()

        httpd._socketserver.TCPServer.server_activate = activate
        try:
            httpd.start_httpd(address="127.0.0.1", port=0, join=False)
            assert ready.wait(10)
        finally:
            httpd._socketserver.TCPServer.server_activate = original

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        config.clear()
        SESSIONS.clear()
        if cls.environment is None:
            del os.environ["MALTRAIL_STATE_DIR"]
        else:
            os.environ["MALTRAIL_STATE_DIR"] = cls.environment
        shutil.rmtree(cls.server_directory, True)

    def setUp(self):
        self.tmp = os.path.join(self.server_directory, self.id().split(".")[-1])
        os.mkdir(self.tmp)
        os.environ["MALTRAIL_STATE_DIR"] = self.tmp
        SESSIONS.clear()
        httpd._login_failures.clear()
        self.settings()

    def settings(self, **stored):
        """Start from these settings, as the server would run with them."""
        content = {"LOG_DIR": self.tmp, "HTTP_ADDRESS": "127.0.0.1", "HTTP_PORT": "%d" % self.port}
        content.update(stored)
        store.replace_all(content, "test", "start")
        self.reread()

    def reread(self):
        read_config(store.settings_path())

    def people(self):
        self.settings(USERS=["ana:%s:0:" % FIELD, "eve:%s:1000:" % FIELD, "net:%s:1000:10.0.0.0/8" % FIELD, "old:%s:0:10.0.0.0/8" % FIELD])

    def client(self, name=None):
        client = Client(self.port)
        if name:
            self.assertEqual(client.login(name), 200)
        return client


class RightsTest(Base):
    """Every request in the table, by everybody who is no admin."""

    def _everybody(self):
        self.people()
        yield "nobody", self.client(), 401
        for name in ("eve", "net", "old"):      # 'old': uid 0 but limited to networks, which never meant everything
            yield name, self.client(name), 403
        forged = self.client()
        forged.cookie = "%s=%s" % (httpd.SESSION_COOKIE_NAME, "ab" * 16)
        yield "a forged cookie", forged, 401

    def test_nothing_is_given_or_changed_without_an_admin(self):
        before = None
        for who, client, status in self._everybody():
            before = before or store.load()
            for name, action in sorted(webconfig.ACTIONS.items()):
                if action.who == webconfig.ANYONE or (action.who == webconfig.USER and status == 403):
                    continue
                answer = client.get(name) if action.method == "GET" else client.post(name, changes={"HTTP_PORT": "1"}, name="ana", kind="trails", entries=["x.example"], id="x", content={})
                self.assertEqual(answer[0], status, "%s got %s on %s: %s" % (who, answer[0], name, answer[1]))
                self.assertEqual(list(answer[1]), ["error"])
        self.assertEqual(store.load(), before)
        self.assertGreater(len(webconfig.ACTIONS), 20, "the control: the table is the real one")

    def test_the_same_where_viewing_needs_no_login(self):
        for stored in ({"USE_LOGIN": "false"}, {"USE_LOGIN": "false", "USERS": ["ana:%s:0:" % FIELD]}):
            self.settings(**stored)
            client = self.client()
            self.assertEqual(client.ask("GET", "/whoami")[1], b"?", "the control: viewing is open")
            for name, action in webconfig.ACTIONS.items():
                if action.who != webconfig.ANYONE:
                    self.assertEqual((client.get if action.method == "GET" else client.post)(name)[0], 401, name)

    def test_only_these_are_for_anyone(self):
        self.assertEqual(sorted(name for name, _ in webconfig.ACTIONS.items() if _.who == webconfig.ANYONE), ["accept", "code", "me"])
        self.assertEqual([name for name, _ in webconfig.ACTIONS.items() if _.who == webconfig.USER], ["password"])

    def test_what_changes_something_is_a_post_with_json_from_this_page(self):
        self.people()
        client = self.client("ana")
        changing = [name for name, _ in webconfig.ACTIONS.items() if _.method == "POST"]
        self.assertEqual(sorted(set(webconfig.ACTIONS) - set(changing)), ["all", "backup", "community", "me", "trails"])
        body = json.dumps({"changes": {"SCAN_WINDOW": "60"}})
        for method, headers, status in (("GET", {}, 405), ("POST", {}, 403), ("POST", {"Content-Type": "text/plain"}, 403), ("POST", {"Content-Type": "application/x-www-form-urlencoded"}, 403),
                                        ("POST", {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}, 403), ("POST", {"Content-Type": "application/json", "Sec-Fetch-Site": "same-site"}, 403)):
            self.assertEqual(client.ask(method, "/config/save", body, headers)[0], status, (method, headers))
        self.assertNotIn("SCAN_WINDOW", store.load())
        self.assertEqual(client.ask("POST", "/config/save", body, {"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"})[0], 200, "the control")

    def test_a_right_that_is_taken_away_is_gone_at_once(self):
        self.people()
        ana, eve = self.client("ana"), self.client("eve")
        self.assertEqual(ana.post("user/change", name="eve", admin=True)[0], 200)
        self.assertEqual(eve.get("all")[0], 401, "another role is another login")
        eve = self.client("eve")
        self.assertEqual(eve.get("all")[0], 200)
        # by the command line, before the server has noticed anything
        users.modify("eve", "test", admin=False)
        self.assertEqual(eve.get("all")[0], 401)
        users.remove("eve", "test")
        self.reread()
        self.assertEqual(eve.ask("GET", "/events?date=2026-01-01")[0], 401)

    def test_a_server_with_a_file_of_its_own_is_not_changed_here(self):
        path = os.path.join(self.tmp, "my.conf")
        with open(path, "w") as f:
            f.write("LOG_DIR %s\nHTTP_ADDRESS 127.0.0.1\nHTTP_PORT %d\nMONITOR_INTERFACE any\nUPDATE_PERIOD 86400\nUSERS\n    ana:%s:0:\n" % (self.tmp, self.port, FIELD))
        read_config(path)
        client = self.client("ana")
        self.assertFalse(client.get("me")[1]["managed"])
        self.assertEqual(client.post("save", changes={"SCAN_WINDOW": "60"})[0], 409)

    def test_garbage_is_refused_and_nothing_breaks(self):
        self.people()
        client = self.client("ana")
        for body in ("", "[]", "null", "{", "1", '"x"', '{"changes": 1}', '{"changes": {"HTTP_PORT": 5}}', '{"changes": {"HTTP_PORT": {"a": 1}}}', '{"changes": {"": ""}}', '{"name": [], "channel": 3, "entries": "x", "code": 5, "id": {}}'):
            for name, action in webconfig.ACTIONS.items():
                if action.method == "POST" and name not in ("trails/update", "certificate", "reset", "confirm", "locate"):
                    status = client.ask("POST", "/config/" + name, body, {"Content-Type": "application/json"})[0]
                    self.assertIn(status, (400, 403, 422, 429), (name, body))
            httpd._login_failures.clear()
        self.assertEqual(client.get("nothing/such")[0], 404)
        self.assertEqual(client.get("me")[1]["user"], "ana")

    def test_an_answer_is_no_template_and_is_not_stored(self):
        self.people()
        client = self.client("ana")
        client.post("save", changes={"HEADER_LOGO": "<!version!> </script>"})
        status, content = client.ask("GET", "/config/all")
        self.assertIn(b"<\\u0021version!>", content)
        self.assertEqual(client.headers["Cache-Control"], "no-store")


class FirstRunTest(Base):
    def test_no_admin_shows_the_settings_page_and_nothing_else(self):
        client = self.client()
        self.assertEqual(client.ask("GET", "/")[0], 302)
        self.assertEqual(client.headers["Location"], "/settings")
        self.assertEqual(client.ask("GET", "/settings")[0], 200)
        self.assertEqual(client.ask("GET", "/events?date=2026-01-01")[0], 401)
        self.assertEqual(client.get("me")[1]["has_admin"], False)

    def test_a_broken_settings_file_does_not_stop_a_start_without_an_admin(self):
        store.change({"SCAN_WINDOW": "61"}, "test")
        store.change({"SCAN_WINDOW": "62"}, "test")
        with open(store.settings_path(), "w") as f:
            f.write('{"LOG_DIR": ')
        self.assertEqual(users.stored(), [])
        self.assertRegex(users.setup_code(), r"^[A-Z0-9-]{14}$")

    def test_the_link_makes_one_admin(self):
        code = users.setup_code()
        client = self.client()
        self.assertEqual(client.post("code", code=code)[1]["kind"], "setup")
        self.assertEqual(client.post("accept", code=code.lower().replace("-", " "), name="ana", field=FIELD)[0], 200, "typed by hand it works too")
        self.assertEqual(client.get("me")[1]["admin"], True, "and one is logged in")
        self.assertEqual(client.get("all")[0], 200)
        other = self.client()
        self.assertEqual(other.post("accept", code=code, name="eve", field=FIELD)[0], 400)
        self.assertEqual([_.name for _ in users.stored()], ["ana"])
        self.assertEqual(other.ask("GET", "/")[0], 200)

    def test_a_username_that_will_not_do_is_not_a_guess(self):
        link = users.setup_code()
        somebody = self.client()
        for _ in range(12):
            self.assertEqual(somebody.post("accept", code=link, name="with space", field=FIELD)[0], 400)
        self.assertEqual(somebody.post("accept", code=link, name="john", field=FIELD)[1], {"name": "john"}, "locked out by typos")

    def test_every_open_setup_link_dies_with_the_first_admin(self):
        first, second = users.setup_code(), users.setup_code()
        self.client().post("accept", code=first, name="ana", field=FIELD)
        self.assertEqual(self.client().post("code", code=second)[0], 400)

    def test_a_link_is_used_once_even_at_the_same_time(self):
        code, results = users.setup_code(), []
        threads = [threading.Thread(target=lambda n=n: results.append(self.client().post("accept", code=code, name="a%d" % n, field=FIELD)[0])) for n in range(8)]
        [_.start() for _ in threads]; [_.join() for _ in threads]
        self.assertEqual(results.count(200), 1, results)
        self.assertEqual(len(users.stored()), 1)

    def test_codes_are_not_guessed(self):
        users.setup_code()
        statuses = [self.client().post("code", code="AAAA-AAAA-AAA%d" % n)[0] for n in range(12)]
        self.assertEqual(statuses[0], 400)
        self.assertEqual(statuses[-1], 429)

    def test_an_old_link_is_refused_and_the_file_holds_no_code(self):
        code = users.setup_code()
        with open(users._path()) as f:
            content = f.read()
        self.assertNotIn(code, content)
        self.assertNotIn(code.replace("-", ""), content)
        self.assertEqual(os.stat(users._path()).st_mode & 0o777, 0o600)
        with open(users._path(), "w") as f:
            f.write(re.sub(r'"expires": \d+', '"expires": 1000', content))
        self.assertEqual(self.client().post("code", code=code)[0], 400)

    def test_weak_and_foreign_password_fields_are_refused(self):
        code = users.setup_code()
        for field in ("", "x", "9ab3cd9d67bf49d01f6a2e33d0bd9bc804ddbe6ce1ff5d219c42624851db5dbc", password.make(PASSWORD, iterations=1000), password.make("changeme!"), FIELD + ":0:", FIELD + "\nroot:x:0:", " " + FIELD):
            self.assertEqual(self.client().post("accept", code=code, name="ana", field=field)[0], 400, field)
            httpd._login_failures.clear()
        for name in ("", "a b", "a:b", "a\nb", "x" * 65, "<b>", None):
            self.assertEqual(self.client().post("accept", code=code, name=name, field=FIELD)[0], 400, name)
            httpd._login_failures.clear()
        self.assertEqual(self.client().post("accept", code=code, name="ana", field=FIELD)[0], 200, "the control: the link still works after all that")

    def test_an_import_with_the_published_password_is_not_open(self):
        path = os.path.join(self.tmp, "maltrail.conf")
        with open(path, "w") as f:
            f.write("LOG_DIR %s\nHTTP_ADDRESS 0.0.0.0\nHTTP_PORT 8338\nUSERS\n    admin:9ab3cd9d67bf49d01f6a2e33d0bd9bc804ddbe6ce1ff5d219c42624851db5dbc:0:\n" % self.tmp)
        store.import_conf(path, "test", password.is_published)
        self.reread()
        self.assertFalse(httpd.open_viewing())
        self.assertEqual(self.client().ask("GET", "/events?date=2026-01-01")[0], 401)

    def test_an_import_without_users_stays_open_for_viewing_only(self):
        path = os.path.join(self.tmp, "maltrail.conf")
        with open(path, "w") as f:
            f.write("LOG_DIR %s\nHTTP_ADDRESS 0.0.0.0\nHTTP_PORT 8338\n#USERS\n" % self.tmp)
        store.import_conf(path, "test", password.is_published)
        self.reread()
        client = self.client()
        self.assertEqual(client.ask("GET", "/")[0], 200)
        self.assertEqual(client.ask("GET", "/whoami")[1], b"?")
        self.assertEqual(client.post("save", changes={"USE_LOGIN": "true"})[0], 401)

    def test_the_environment_can_make_the_admin(self):
        os.environ["MALTRAIL_ADMIN_PASSWORD"] = PASSWORD
        try:
            self.assertEqual(users.from_environment(), "admin")
            before = store.load()
            users.from_environment()
            self.assertEqual(store.load(), before, "a restart changes nothing")
            os.environ["MALTRAIL_ADMIN_PASSWORD"] = "short"  # nosec B105
            self.assertRaises(ValueError, users.from_environment)
        finally:
            del os.environ["MALTRAIL_ADMIN_PASSWORD"]
        self.reread()
        self.assertEqual(self.client("admin").get("all")[0], 200)


class UsersTest(Base):
    def setUp(self):
        Base.setUp(self)
        self.people()
        self.ana = self.client("ana")

    def test_invite_accept_and_remove(self):
        status, answer = self.ana.post("user/invite", name="bob", admin=False, networks="10.1.0.0/16, 10.2.0.5")
        self.assertEqual(status, 200)
        self.assertEqual([_["name"] for _ in self.ana.get("all")[1]["users"]["invited"]], ["bob"])
        bob = self.client()
        self.assertEqual(bob.post("accept", code=answer["code"], name="root", field=FIELD)[1], {"name": "bob"}, "the name is the invited one")
        self.assertEqual(bob.get("me")[1]["networks"], "10.1.0.0/16,10.2.0.5")
        self.assertEqual(bob.get("all")[0], 403)
        self.assertEqual(self.ana.post("user/remove", name="bob")[0], 200)
        self.assertEqual(bob.ask("GET", "/events?date=2026-01-01")[0], 401, "removed is logged out")
        self.assertNotEqual(self.client().login("bob"), 200)

    def test_a_newer_invitation_replaces_the_older(self):
        first = self.ana.post("user/invite", name="bob")[1]["code"]
        second = self.ana.post("user/invite", name="bob")[1]["code"]
        self.assertEqual(self.client().post("code", code=first)[0], 400)
        self.assertEqual(self.client().post("code", code=second)[0], 200)
        self.ana.post("user/remove", name="bob")
        self.assertEqual(self.client().post("code", code=second)[0], 400)

    def test_reset(self):
        eve = self.client("eve")
        code = self.ana.post("user/reset", name="eve")[1]["code"]
        self.assertEqual(eve.get("me")[1]["user"], "eve", "nothing happens until it is used")
        new = password.make("another password")
        self.assertEqual(self.client().post("accept", code=code, field=new)[0], 200)
        self.assertIsNone(eve.get("me")[1]["user"])
        self.assertEqual(self.client().login("eve", "another password"), 200)
        self.assertEqual([_.uid for _ in users.stored()], [0, 1000, 1000, 0], "roles are as they were")

    def test_the_last_admin_stays(self):
        for action, body in (("user/remove", {"name": "ana"}), ("user/change", {"name": "ana", "admin": False})):
            status, answer = self.ana.post(action, **body)
            self.assertEqual((status, "last admin" in answer["error"]), (400, True), action)
        self.ana.post("user/change", name="eve", admin=True)
        self.assertEqual(self.ana.post("user/remove", name="ana")[0], 200, "the control: with another admin it goes")

    def test_own_password(self):
        nonce, proof = self.ana.proof("ana", "wrong password")
        new = password.make("another password")
        self.assertEqual(self.ana.post("password", nonce=nonce, proof=proof, field=new)[0], 403)
        elsewhere = self.client("ana")
        nonce, proof = self.ana.proof("ana", PASSWORD)
        self.assertEqual(self.ana.post("password", nonce=nonce, proof=proof, field=new)[0], 200)
        self.assertEqual(self.ana.get("me")[1]["user"], "ana", "this browser stays in")
        self.assertIsNone(elsewhere.get("me")[1]["user"], "others do not")
        nonce, proof = self.client("eve").proof("eve", PASSWORD)
        self.assertEqual(self.client("eve").post("password", nonce=nonce, proof=proof, field=password.make("another password"))[0], 200, "a viewer can too")

    def test_log_out_now(self):
        eve, other = self.client("eve"), self.client("net")
        self.assertEqual(self.ana.post("user/logout", name="eve")[0], 200)
        self.assertIsNone(eve.get("me")[1]["user"])
        self.assertEqual(other.get("me")[1]["user"], "net")
        self.assertEqual(self.client("eve").get("me")[1]["user"], "eve")

    def test_a_broken_file_of_log_outs_does_not_break_every_request(self):
        eve = self.client("eve")
        time.sleep(0.1)         # the clock of a file is coarser
        with open(os.path.join(self.tmp, users.ENDED_NAME), "w") as f:
            f.write("{broken")
        self.assertEqual(eve.ask("GET", "/counts")[0], 401)
        self.assertEqual(self.client("eve").ask("GET", "/counts")[0], 200)

    def test_sessions_survive_a_restart_in_place_but_no_changed_user(self):
        eve = self.client("eve")
        httpd.keep_sessions()
        path = os.path.join(self.tmp, httpd.SESSIONS_NAME)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        SESSIONS.clear()
        self.assertIsNone(self.ana.get("me")[1]["user"], "the control")
        users.modify("eve", "test", networks="10.0.0.0/8")
        self.reread()
        httpd.take_back_sessions()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.ana.get("me")[1]["user"], "ana")
        self.assertIsNone(eve.get("me")[1]["user"])


class SettingsTest(Base):
    def setUp(self):
        Base.setUp(self)
        self.people()
        self.ana = self.client("ana")

    def test_all_or_nothing_and_every_problem_named(self):
        before = store.load()
        status, answer = self.ana.post("save", changes={"SCAN_WINDOW": "60", "HTTP_PORT": "99999", "HOME_LAT": "north"})
        self.assertEqual(status, 422)
        self.assertEqual(sorted(_[0] for _ in answer["problems"]), ["HOME_LAT", "HTTP_PORT"])
        self.assertEqual(store.load(), before)

    def test_a_logo_is_never_html(self):
        def shown(value):
            self.assertEqual(self.ana.post("save", changes={"HEADER_LOGO": value})[0], 200)
            self.reread()
            return self.ana.ask("GET", "/")[1].decode()
        self.assertIn('<img class="own" src="https://example.com/l.png" alt="">Tom &amp; Co</span>',
                      shown('<img src="https://example.com/l.png" onerror="alert(1)"><script>alert(2)</script><form action="//evil"> Tom &amp; <b>Co</b>'))
        self.assertIn('alt="">Tom &lt;b&gt;Co&lt;/b&gt;</span>', shown("https://example.com/l.png Tom <b>Co</b>"))
        self.assertIn("a &lt; b</span>", shown("a < b"))

    def test_the_location_is_found_from_the_public_address(self):
        from core import common
        answers, asked = {"whats-my-ip": {"ip": "203.0.113.9"}, "maxmind": {"located_resources": [{"locations": [{"country": "HR"}, {"latitude": 45.8293, "longitude": 15.9793}]}]}}, []

        def data(url, timeout):
            asked.append(url)
            return answers[[_ for _ in answers if _ in url][0]]
        before = common._ripe_data
        common._ripe_data = data
        try:
            self.assertEqual(self.ana.post("locate"), (200, {"lat": "45.83", "lon": "15.98"}))
            self.assertTrue(asked[1].endswith("resource=203.0.113.9"))
            answers["maxmind"] = {"located_resources": []}
            self.assertEqual(self.ana.post("locate")[0], 400)
            config.DISABLE_RIPE_LOOKUPS, count = True, len(asked)
            self.assertEqual(self.ana.post("locate")[0], 400)
            self.assertEqual(len(asked), count, "nothing leaves a server that must not ask")
        finally:
            common._ripe_data, config.DISABLE_RIPE_LOOKUPS = before, False

    def test_the_command_line_finds_a_city(self):
        cli.locate(["split"])
        self.assertEqual([store.load(store.settings_path()).get(_) for _ in ("HOME_LAT", "HOME_LON")], ["43.52", "16.47"])
        self.assertRaises(cli.Problem, cli.locate, ["Springfield"])
        self.assertRaises(cli.Problem, cli.locate, ["Nowhere at all"])
        cli.locate(["Springfield", "(Illinois),", "United", "States"])

    def test_the_command_line_goes_through_the_proxy(self):
        with socket.socket() as proxy:
            proxy.bind(("127.0.0.1", 0))
            proxy.listen(1)
            state = tempfile.mkdtemp(prefix="mt-cli-")
            self.addCleanup(shutil.rmtree, state, ignore_errors=True)
            with open(os.path.join(state, "settings.json"), "w") as f:
                json.dump({"PROXY_ADDRESS": "http://127.0.0.1:%d" % proxy.getsockname()[1]}, f)
            process = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "maltrail"), "locate"], env=dict(os.environ, MALTRAIL_STATE_DIR=state), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            proxy.settimeout(20)
            connection = proxy.accept()[0]
            self.assertTrue(connection.recv(100).startswith(b"CONNECT stat.ripe.net:443"))
            connection.close()
            self.assertIn(b"RIPEstat cannot be reached", process.communicate()[0])

    def test_the_cities_are_places_on_the_map(self):
        with open(os.path.join(ROOT, "html", "js", "cities.json"), encoding="utf8") as f:
            cities = json.load(f)
        self.assertGreater(len(cities), 200)
        self.assertEqual(cities["Croatia"][0][0], "Zagreb", "the largest city is the first")
        for name, lat, lon in (_ for rows in cities.values() for _ in rows):
            self.assertTrue(name and -90 <= lat <= 90 and -180 <= lon <= 180, name)

    def test_every_setting_is_offered(self):
        shown = [_["name"] for _ in self.ana.get("all")[1]["options"]]
        self.assertEqual(sorted(set(options.BY_NAME) - set(shown)), ["ALERT_CHANNELS"], "which has its own page")

    def test_secrets_are_never_shown(self):
        self.ana.post("save", changes={"LOG_SERVER_SECRET": "s3cretvalue", "ABUSE_CH_AUTH_KEY": "k3yvalue"})  # nosec B105
        self.ana.post("alert/save", channel={"kind": "slack", "settings": {"url": "https://hooks.slack.com/services/T0/B0/t0kenvalue"}})
        status, content = self.ana.ask("GET", "/config/all")
        for secret in (b"s3cretvalue", b"k3yvalue", b"t0kenvalue", FIELD.encode()):
            self.assertNotIn(secret, content)
        self.assertEqual([_["value"] for _ in json.loads(content.decode())["options"] if _["name"] == "LOG_SERVER_SECRET"], [True])

    def test_users_and_channels_are_not_settings_here(self):
        for name in ("USERS", "users", "ALERT_CHANNELS", "LISTS_REVISION"):
            self.assertEqual(self.ana.post("save", changes={name: ["x:y:0:"]})[0], 400, name)

    def test_what_the_environment_decides_cannot_be_changed(self):
        os.environ["MALTRAIL_SCAN_WINDOW"] = "45"
        try:
            item = [_ for _ in self.ana.get("all")[1]["options"] if _["name"] == "SCAN_WINDOW"][0]
            self.assertEqual((item["value"], item["environment"]), ("45", True))
            self.assertEqual(self.ana.post("save", changes={"SCAN_WINDOW": "60"})[0], 422)
        finally:
            del os.environ["MALTRAIL_SCAN_WINDOW"]

    def test_a_new_address_comes_back_unless_confirmed(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            spare = s.getsockname()[1]
        status, answer = self.ana.post("save", changes={"HTTP_PORT": "%d" % spare})
        self.assertEqual((status, answer["moved"], answer["server"]), (200, webconfig.CONFIRM_WITHIN, True))
        self.assertIsNotNone(self.ana.get("me")[1]["unconfirmed"])
        self.assertFalse(webconfig.go_back_if_unconfirmed(), "not yet")
        self.assertTrue(webconfig.go_back_if_unconfirmed(time.time() + 61))
        self.assertEqual(store.load()["HTTP_PORT"], "%d" % self.port)
        # a second change before the first is confirmed goes back to where it all began
        self.ana.post("save", changes={"HTTP_PORT": "%d" % spare})
        self.ana.post("save", changes={"HTTP_ADDRESS": "0.0.0.0"})
        webconfig.go_back_if_unconfirmed(time.time() + 1000)
        self.assertEqual((store.load()["HTTP_PORT"], store.load()["HTTP_ADDRESS"]), ("%d" % self.port, "127.0.0.1"))
        # and confirmed it stays
        self.ana.post("save", changes={"HTTP_PORT": "%d" % spare})
        self.assertEqual(self.ana.post("confirm")[0], 200)
        self.assertFalse(webconfig.go_back_if_unconfirmed(time.time() + 1000))
        self.assertEqual(store.load()["HTTP_PORT"], "%d" % spare)

    def test_the_way_back_is_not_lost_when_it_fails_once(self):
        self.ana.post("save", changes={"HTTP_ADDRESS": "0.0.0.0"})
        original = store.change
        try:
            def full(*args):
                raise OSError(28, "No space left on device")
            store.change = full
            self.assertRaises(OSError, webconfig.go_back_if_unconfirmed, time.time() + 1000)
        finally:
            store.change = original
        self.assertTrue(webconfig.go_back_if_unconfirmed(time.time() + 1000))
        self.assertEqual(store.load()["HTTP_ADDRESS"], "127.0.0.1")
        self.assertIsNone(webconfig.unconfirmed())

    def test_a_refused_change_does_not_confirm_the_one_before(self):
        self.ana.post("save", changes={"HTTP_ADDRESS": "0.0.0.0"})
        self.assertEqual(self.ana.post("save", changes={"HTTP_ADDRESS": "127.0.0.1", "FAIL2BAN_REGEX": "(a+)+$"})[0], 422)
        self.assertIsNotNone(webconfig.unconfirmed())

    @unittest.skipUnless(shutil.which("openssl"), "no openssl")
    def test_a_replaced_certificate_is_a_change_and_one_with_a_password_is_refused(self):
        first, second = self.ana.post("certificate")[1]["path"], self.ana.post("certificate")[1]["path"]
        self.assertNotEqual(first, second, "the same name is no change, so the server kept the old one")
        self.assertIsNone(webconfig.certificate_problem(first), "to go back to")
        locked = subprocess.check_output(["openssl", "pkey", "-in", first, "-aes128", "-passout", "pass:abcd"], stderr=subprocess.DEVNULL).decode()
        with open(first) as f:
            certificate = f.read()
        status, answer = self.ana.post("certificate", pem=certificate[certificate.index("-----BEGIN CERTIFICATE"):] + locked)
        self.assertEqual(status, 400)
        self.assertIn("private key with a password", answer["error"])

    def test_a_running_session_follows_the_settings(self):
        self.settings(ENABLE_MASK_CUSTOM="false", USERS=["eve:%s:1000:" % FIELD])
        eve = self.client("eve")
        eve.ask("GET", "/counts")
        session = [_ for _ in SESSIONS.values() if _.username == "eve"][0]
        self.assertFalse(session.mask_custom)
        config.ENABLE_MASK_CUSTOM = True
        self.assertEqual(eve.ask("GET", "/counts")[0], 200)
        self.assertTrue(session.mask_custom)
        session.started -= 7200
        self.assertEqual(eve.ask("GET", "/counts")[0], 200)
        config.SESSION_EXPIRATION_HOURS = 1
        self.assertEqual(eve.ask("GET", "/counts")[0], 401)

    def test_the_page_is_not_kept_by_the_browser(self):
        self.assertEqual(self.ana.ask("GET", "/settings")[0], 200)
        self.assertEqual(self.ana.headers["Cache-Control"], "no-cache")

    def test_a_taken_port_is_refused_before_it_is_saved(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            status, answer = self.ana.post("save", changes={"HTTP_PORT": "%d" % s.getsockname()[1]})
        self.assertEqual((status, answer["problems"][0][0]), (422, "HTTP_PORT"))
        self.assertIsNone(webconfig.unconfirmed())

    @unittest.skipUnless(shutil.which("openssl"), "no openssl")
    def test_https(self):
        self.assertEqual(self.ana.post("save", changes={"USE_SSL": "true"})[0], 422, "without a certificate")
        status, answer = self.ana.post("certificate")
        self.assertEqual(status, 200)
        self.assertEqual(os.stat(answer["path"]).st_mode & 0o777, 0o600)
        self.assertEqual(self.ana.post("certificate", pem="nonsense")[0], 400)
        self.assertIsNone(webconfig.certificate_problem(answer["path"]), "the good one is still there")
        with open(answer["path"]) as f:
            self.assertEqual(self.ana.post("certificate", pem=f.read())[0], 200)
        status, answer = self.ana.post("save", changes={"USE_SSL": "true", "SSL_PEM": answer["path"]})
        self.assertEqual((status, answer["moved"]), (200, webconfig.CONFIRM_WITHIN_ELSEWHERE))
        self.assertEqual(self.ana.post("save", changes={"SSL_PEM": "/etc/hostname"})[0], 422)

    def test_backup_restore_go_back_and_reset(self):
        self.ana.post("save", changes={"SCAN_WINDOW": "60"})
        self.ana.post("list/save", kind="whitelist", entries=["good.example"])
        saved = self.ana.get("backup")[1]
        self.assertEqual(self.ana.post("reset")[0], 200)
        self.assertNotIn("SCAN_WINDOW", store.load())
        self.assertEqual(store.load()["HTTP_PORT"], "%d" % self.port, "the address one talks to stays")
        self.assertEqual(self.ana.get("me")[1]["user"], "ana", "and so do users")
        users.remove("eve", "test")
        self.assertEqual(self.ana.post("restore", content=saved)[0], 200)
        self.assertEqual(store.load()["SCAN_WINDOW"], "60")
        self.assertEqual(lists.read("whitelist")["lists"]["whitelist"], ["good.example"])
        self.assertNotIn("eve", [_.name for _ in users.stored()], "a backup brings no removed user back")
        self.ana.post("save", changes={"SCAN_WINDOW": "70"})
        version = self.ana.get("all")[1]["history"][0]
        self.assertEqual(version["differs"], ["SCAN_WINDOW"])
        self.assertEqual(self.ana.post("go-back", id=version["id"])[0], 200)
        self.assertEqual(store.load()["SCAN_WINDOW"], "60")
        for wrong in ([], "x", {"settings": {"SCAN_WINDOW": "x"}}, {"settings": {"NOPE": "1"}}, {"settings": {}, "lists": {"whitelist": {"whitelist": "x"}}}):
            self.assertIn(self.ana.post("restore", content=wrong)[0], (400, 422), wrong)
        self.assertEqual(self.ana.post("go-back", id="../../etc/passwd")[0], 400)

    def test_a_user_removed_during_a_restore_stays_removed(self):
        original, removal = options.too_slow, []

        def slow(changes):      # what takes the time in a restore
            if not removal:
                removal.append(threading.Thread(target=users.remove, args=("eve", "test")))
                removal[0].start()
                time.sleep(0.5)
            return original(changes)

        options.too_slow = slow
        try:
            self.assertEqual(self.ana.post("restore", content={"settings": {"SCAN_WINDOW": "60"}})[0], 200)
        finally:
            options.too_slow = original
            removal[0].join()
        self.assertNotIn("eve", [_.name for _ in users.stored()])
        self.assertEqual(store.load()["SCAN_WINDOW"], "60")

    def test_a_wrong_list_in_a_backup_leaves_everything_as_it_was(self):
        before = store.load()
        self.assertEqual(self.ana.post("restore", content={"settings": {"SCAN_WINDOW": "60"}, "lists": {"whitelist": {"whitelist": ["not an entry"]}}})[0], 400)
        self.assertEqual(store.load(), before)

    def test_a_backup_with_a_list_the_environment_decides_changes_nothing(self):
        before = store.load()
        os.environ["MALTRAIL_USER_WHITELIST"] = "/etc/hostname"
        try:
            self.assertEqual(self.ana.post("restore", content={"settings": {"SCAN_WINDOW": "60"}, "lists": {"whitelist": {"whitelist": ["good.example"]}}})[0], 400)
        finally:
            del os.environ["MALTRAIL_USER_WHITELIST"]
        self.assertEqual(store.load(), before)


class ListsTest(Base):
    def setUp(self):
        Base.setUp(self)
        self.people()
        self.ana = self.client("ana")

    def test_lists_are_saved_and_wrong_entries_named(self):
        status, answer = self.ana.post("list/save", kind="whitelist", entries=["good.example", " 10.0.0.0/8 ", "", "good.example"])
        self.assertEqual((status, answer["count"]), (200, 2))
        self.assertEqual(store.load()["USER_WHITELIST"], lists.own_path("whitelist"))
        revision = store.load()["LISTS_REVISION"]
        time.sleep(0.01)
        self.ana.post("list/save", kind="whitelist", entries=["good.example"])
        self.assertNotEqual(store.load()["LISTS_REVISION"], revision, "whoever read the file has to read it again")
        status, answer = self.ana.post("list/save", kind="ignore", entries=["*;*;*;22", "10.0.0.1"])
        self.assertEqual(status, 400)
        self.assertIn("'10.0.0.1'", answer["error"])
        self.assertEqual(self.ana.post("list/save", kind="trails", name="../x", entries=["a.example"])[0], 400)
        self.assertEqual(self.ana.post("list/save", kind="users", entries=["a.example"])[0], 400)

    def test_a_list_out_of_a_report_is_taken(self):
        started, original = [], webconfig.update_trails     # the real one downloads every feed, and outlives this test
        self.addCleanup(setattr, webconfig, "update_trails", original)
        webconfig.update_trails = lambda: started.append(True)
        self.ana.post("list/save", kind="trails", name="own", entries=["evil[.]example", "hxxps://bad[.]example/x.php", "203.0.113[.]9"])
        self.assertEqual(lists.read("trails")["lists"]["own"], ["evil.example", "https://bad.example/x.php", "203.0.113.9"])
        self.assertEqual(started, [True])

    def test_two_admins_with_the_same_list_open(self):
        save = lambda entries, was: self.ana.post("list/save", kind="whitelist", entries=entries, was=was)[1]
        both = ["base.example", "old.example"]
        save(both, [])
        self.assertEqual(save(["base.example", "second.example"], both)["kept"], 0)
        answer = save(both + ["first.example"], both)      # still sees the list as it was
        self.assertEqual((answer["kept"], answer["lists"]["whitelist"]), (1, ["base.example", "first.example", "second.example"]))
        self.assertEqual(self.ana.post("list/save", kind="whitelist", entries=["only.example"])[1]["count"], 1, "a script that sends no 'was' replaces the list")

    def test_two_admins_name_devices(self):
        self.ana.post("save", changes={"IP_ALIASES": ["10.0.0.1:one"]}, was={"IP_ALIASES": []})
        self.ana.post("save", changes={"IP_ALIASES": ["10.0.0.2:two"]}, was={"IP_ALIASES": []})
        self.assertEqual(sorted(store.load()["IP_ALIASES"]), ["10.0.0.1:one", "10.0.0.2:two"])

    def test_a_file_from_elsewhere_is_taken_over_but_never_shown_whole(self):
        path = os.path.join(self.tmp, "mine.txt")
        with open(path, "w") as f:
            f.write("# mine\ngood.example\nroot:x:0:0:root:/root:/bin/bash\n")
        self.ana.post("save", changes={"USER_WHITELIST": path})
        shown = self.ana.get("all")[1]["lists"]["whitelist"]
        self.assertEqual((shown["lists"], shown["own"], shown["odd"]), ({"whitelist": ["good.example"]}, False, 1))
        self.ana.post("list/save", kind="whitelist", entries=["good.example", "other.example"])
        with open(path) as f:
            self.assertIn("root:x", f.read(), "the file itself is not touched")
        self.assertEqual(store.load()["USER_WHITELIST"], lists.own_path("whitelist"))

    def test_own_trails_from_elsewhere_come_along(self):
        folder = os.path.join(self.tmp, "custom")
        os.mkdir(folder)
        with open(os.path.join(folder, "apt.txt"), "w") as f:
            f.write("evil.example # why\n")
        store.change({"CUSTOM_TRAILS_DIR": folder}, "test")
        lists.save("trails", "own", ["other.example"], "test")
        self.assertEqual(dict(lists.read("trails")["lists"]), {"apt": ["evil.example"], "own": ["other.example"]})
        lists.save("trails", "apt", [], "test")
        self.assertEqual(list(lists.read("trails")["lists"]), ["own"], "an empty list is gone")


class AlertsTest(Base):
    def setUp(self):
        Base.setUp(self)
        self.people()
        self.ana = self.client("ana")
        self.sent = []
        self.addCleanup(setattr, notify, "send", notify.send)
        notify.send = lambda kind, settings, message, timeout=10: self.sent.append((kind, settings, message))

    MAIL = {"server": "smtp.example.com", "port": "587", "security": "starttls", "username": "u", "password": "p4ss", "from": "a@example.com", "to": "b@example.com"}  # nosec B105

    def test_a_channel_is_saved_changed_tested_and_removed(self):
        status, answer = self.ana.post("alert/save", channel={"kind": "email", "name": "me", "settings": self.MAIL, "summary": "08:00"})
        channel = answer["channels"][0]
        self.assertEqual((status, channel["settings"]["password"], channel["summary"]), (200, True, "08:00"))
        self.assertEqual(channels.active()[0]["settings"]["password"], "p4ss", "the running server has it at once")
        channel["severity"] = "medium"
        self.assertEqual(self.ana.post("alert/save", channel=channel)[1]["channels"][0]["severity"], "medium")
        self.assertEqual(channels.stored()[0]["settings"]["password"], "p4ss", "a secret that was not typed again stays")
        self.assertEqual(self.ana.post("alert/test", channel=channel)[1], {"delivered": True})
        self.assertEqual((self.sent[0][1]["password"], self.sent[0][2]["kind"]), ("p4ss", "test"))
        self.assertEqual(self.ana.post("alert/remove", id=channel["id"])[1]["channels"], [])

    def test_a_secret_does_not_go_to_another_server(self):
        channel = self.ana.post("alert/save", channel={"kind": "email", "settings": self.MAIL})[1]["channels"][0]
        for key, value in (("server", "evil.example"), ("port", "25"), ("security", "none")):
            moved = dict(channel, settings=dict(channel["settings"], **{key: value}))
            for action in ("alert/test", "alert/save"):
                status, answer = self.ana.post(action, channel=moved)
                self.assertEqual((status, answer.get("problems", [[None]])[0][0]), (422, "password"), key)
        hook = {"kind": "webhook", "settings": {"url": "https://a.example/", "header_name": "Authorization", "header_value": "Bearer x"}}
        hook = [_ for _ in self.ana.post("alert/save", channel=hook)[1]["channels"] if _["kind"] == "webhook"][0]
        hook["settings"]["url"] = "https://evil.example/"
        self.assertEqual(self.ana.post("alert/test", channel=hook)[0], 422)
        self.assertEqual(self.sent, [])

    def test_the_real_answer_is_shown(self):
        def refuse(*args, **kwargs):
            raise notify.Failed("Slack answered 404: no_service", True)
        notify.send = refuse
        answer = self.ana.post("alert/test", channel={"kind": "slack", "settings": {"url": "https://hooks.slack.com/services/T0/B0/x"}})
        self.assertEqual(answer, (200, {"delivered": False, "answer": "Slack answered 404: no_service"}))

    def test_wrong_forms_name_the_field(self):
        for channel, field in (({"kind": "slack", "settings": {"url": "http://x"}}, "url"), ({"kind": "slack", "settings": {}}, "url"), ({"kind": "webhook", "settings": {"url": "file:///etc/passwd"}}, "url"),
                               ({"kind": "webhook", "settings": {"url": "https://x.example"}, "summary": "8"}, "summary"), ({"kind": "webhook", "settings": {"url": "https://x.example"}, "severity": "x"}, "severity")):
            status, answer = self.ana.post("alert/save", channel=channel)
            self.assertEqual((status, answer["problems"][0][0]), (422, field))

    def test_mute(self):
        self.assertEqual(self.ana.post("alert/mute", source="10.0.0.5", trail="evil.example")[1]["entry"], "10.0.0.5;evil.example")
        self.assertEqual(self.ana.post("alert/mute", source="*", trail="*")[0], 400)
        self.assertEqual(store.load()["ALERT_MUTED"], ["10.0.0.5;evil.example"])

    def test_an_imported_webhook_becomes_a_channel(self):
        stored = store.from_conf({"ALERT_WEBHOOK_URL": "https://x.example/hook", "ALERT_SEVERITY": "medium"})[0]
        self.assertNotIn("ALERT_WEBHOOK_URL", stored)
        channel = channels.parse(stored["ALERT_CHANNELS"])[0]
        self.assertEqual((channel["severity"], channel["landed"], channel["settings"]["url"]), ("medium", False, "https://x.example/hook"))
        self.assertIn("%(threat)s", channel["settings"]["format"])
        store.replace_all(stored, "test", "import")


class AttackTest(Base):
    """What a review found, each with the harmless version of the same request as the control."""

    JSON = {"Content-Type": "application/json"}

    def setUp(self):
        Base.setUp(self)
        self.people()
        self.ana = self.client("ana")

    def saved(self, **changes):
        return self.ana.post("save", changes=changes)[0]

    def test_deep_json_does_not_take_the_server_down(self):
        for client, body in ((self.client(), "[" * 9000), (self.client(), '{"code": ' + "[" * 9000), (self.ana, '{"code": ' + "[" * 200000), (self.ana, '{"code": "' + '\\"' * 100000)):
            started = time.time()
            self.assertEqual(client.ask("POST", "/config/code" if len(body) < 10000 else "/config/save", body, self.JSON)[0], 400)
            self.assertLess(time.time() - started, 5)
        self.assertEqual(self.client().get("me")[0], 200)

    def test_files_are_not_chosen_from_a_browser(self):
        key = os.path.join(self.tmp, "..", "private.key")
        inside = os.path.join(self.tmp, "mine.csv")
        for name, path in [(_, key) for _ in webconfig.FILES] + [("TRAILS_FILE", os.path.join(self.tmp, "$HOME", "..", "x.csv")), ("TRAILS_FILE", os.path.join(self.tmp, "settings.json")), ("TRAILS_FILE", os.path.join(self.tmp, "..", "feeds", "x.csv"))]:
            status, answer = self.ana.post("save", changes={name: path})
            self.assertEqual((status, answer["problems"][0][0]), (422, name), path)
            self.assertIn("sudo maltrail set", answer["problems"][0][1])
        self.assertEqual(self.saved(TRAILS_FILE=inside), 200)
        # nor by the ways around it
        content = dict(self.ana.get("backup")[1])
        content["settings"] = dict(content["settings"], TRAILS_FILE=key)
        self.assertEqual(self.ana.post("restore", content=content)[0], 200)
        self.assertEqual(store.load()["TRAILS_FILE"], inside)
        store.change({"TRAILS_FILE": key}, "root")      # the machine's own admin may, and it stays when others change
        self.assertEqual(self.saved(SCAN_WINDOW="60", TRAILS_FILE=key), 200)
        self.assertEqual(store.load()["TRAILS_FILE"], key)

    def test_a_long_request_without_a_login_is_not_read(self):
        def ask(n):
            return self.client().ask("POST", "/config/code", json.dumps({"code": "x" * n}), self.JSON)[0]
        self.assertEqual((ask(20000), ask(100)), (413, 400))
        self.assertEqual(self.saved(HEADER_LOGO="x" * 20000), 200, "an admin's may be long")

    def test_a_pattern_to_mute_cannot_hang_the_server(self):
        started = time.time()
        self.assertFalse(channels.muted(["*;" + "*a" * 20 + "*b"], "10.0.0.5", "a" * 63 + ".example"))
        self.assertTrue(channels.muted(["*;" + "*a" * 20 + "*e"], "10.0.0.5", "a" * 63 + ".example"))
        self.assertLess(time.time() - started, 1)

    def test_names_for_too_many_addresses_are_refused(self):
        self.assertEqual(self.saved(IP_ALIASES=["10.%d.0.0/16:n" % _ for _ in range(2)]), 422)
        self.assertEqual(self.saved(IP_ALIASES=["10.0.0.0/16:n"]), 200)
        with contextlib.redirect_stdout(io.StringIO()):     # in a file, or saved before there was a limit
            self.assertEqual(len(coerce_option("IP_ALIASES", ["10.%d.0.0/16:n" % _ for _ in range(9)] + ["10.9.0.1:x"])), 65537)

    def test_the_environment_is_not_shown(self):
        os.environ["MT_TEST_SECRET"] = "k3y"  # nosec B105
        self.addCleanup(os.environ.pop, "MT_TEST_SECRET")
        self.assertEqual(self.saved(HEADER_LOGO="$MT_TEST_SECRET|$HOME"), 200)
        self.reread()
        self.assertEqual(config.HEADER_LOGO, "$MT_TEST_SECRET|%s" % os.environ.get("HOME", "$HOME"))

    def test_a_valid_login_or_link_does_not_buy_more_guesses(self):
        code = self.ana.post("user/invite", name="kim")[1]["code"]
        client, statuses = self.client(), []
        for _ in range(httpd.LOGIN_FAILURE_THRESHOLD):
            statuses.append(client.login("ana", "wrong"))
            client.post("code", code=code)
            self.client().login("eve")
        self.assertEqual(set(statuses), {401})
        self.assertEqual(client.login("ana"), 401, "the right password came through after too many wrong ones")
        httpd._login_failures.clear()
        self.assertEqual(client.login("ana"), 200, "the control")

    def test_a_channel_that_cannot_work_is_not_restored(self):
        good = {"id": "x", "kind": "webhook", "name": "a", "severity": "high", "settings": {"url": "https://example.com/"}}
        for more in ({"severity": ["high"]}, {"settings": {"url": "file:///etc/passwd"}}, {"summary": 5}, {"id": {}}, {"kind": []}, {}):
            status = self.ana.post("restore", content={"ALERT_CHANNELS": [json.dumps(dict(good, **more))]})[0]
            self.assertEqual(status, 400 if more else 200, more)
        self.assertEqual(channels.parse([json.dumps(dict(good, severity=["high"])), json.dumps(good)])[0]["severity"], "high")

    def test_a_regular_expression_that_never_ends_is_refused(self):
        for name, value in (("FAIL2BAN_REGEX", "(a+)+$"), ("FAIL2BAN_REGEX", "(evil|evil)+$"), ("BLACKLIST_X", ["trail ~ evil and info ~ ([a-z]+)*$"])):
            status, answer = self.ana.post("save", changes={name: value})
            self.assertEqual((status, answer["problems"][0][0]), (422, name))
        self.assertEqual(self.saved(FAIL2BAN_REGEX="attacker|reputation", BLACKLIST_X=["trail ~ evil"]), 200)

    def test_a_format_cannot_fill_the_memory(self):
        for template in ("%(json)700000000s", "%(json)*s", "%(json).99999s"):
            self.assertEqual(self.ana.post("alert/save", channel={"kind": "webhook", "settings": {"url": "https://example.com/", "format": template}})[0], 422, template)
        self.assertEqual(self.ana.post("alert/save", channel={"kind": "webhook", "settings": {"url": "https://example.com/", "format": "%(title)-80s"}})[0], 200)

    def test_a_token_left_out_does_not_go_to_a_new_address(self):
        form = {"kind": "webhook", "settings": {"url": "https://example.com/", "header_name": "X-Token", "header_value": "t0ken"}}
        self.assertEqual(self.ana.post("alert/save", channel=form)[0], 200)
        ident = channels.stored()[0]["id"]
        for value in ({}, {"header_value": True}, {"header_value": None}):
            settings = dict({"url": "http://127.0.0.1:9/", "header_name": "X-Token"}, **value)
            self.assertEqual(self.ana.post("alert/test", channel={"id": ident, "kind": "webhook", "settings": settings})[0], 422, value)

    def test_two_setup_links_make_one_admin(self):
        self.settings()
        codes = [users.setup_code(), users.setup_code()]
        real, both = users.check_code, threading.Barrier(2, timeout=10)

        def slowly(code):
            retval = real(code)
            both.wait()
            return retval

        users.check_code = slowly
        self.addCleanup(setattr, users, "check_code", real)
        got = []
        threads = [threading.Thread(target=lambda each: got.append(self.client().post("accept", code=codes[each], name="u%d" % each, field=FIELD)[0]), args=(_,)) for _ in (0, 1)]
        [_.start() for _ in threads]
        [_.join() for _ in threads]
        self.assertEqual(sorted(got), [200, 400])
        self.assertEqual(len(users.stored()), 1)

    def test_the_links_of_a_former_admin_end_with_them(self):
        for end in (lambda: users.remove("mallory", "test"), lambda: users.modify("mallory", "test", admin=False)):
            users.add("mallory", FIELD, True, "", "test")
            mine = [users.invite("zoe", True, "", "mallory(10.0.0.1)"), users.reset("eve", "mallory(10.0.0.1)")]
            other = users.invite("mal", False, "", "mal(10.0.0.1)"), users.invite("shell", False, "", "mallory(command line)")
            self.assertTrue(all(users.check_code(_) for _ in mine))
            end()
            self.assertEqual([users.check_code(_) for _ in mine], [None, None])
            self.assertTrue(all(users.check_code(_) for _ in other))
            if "mallory" in [_.name for _ in users.stored()]:
                users.remove("mallory", "test")

    def test_a_new_password_ends_an_unused_reset_link(self):
        code = users.reset("eve", "test")
        self.assertTrue(users.check_code(code))
        users.modify("eve", "eve", field=FIELD)
        self.assertIsNone(users.check_code(code))

    def test_only_an_admin_sends_big_files(self):
        # 32 requests of a viewer with 10 MB of '[],' were 1.2 GB
        body = json.dumps({"password": "x" * (200 * 1024)})
        ask = lambda who: who.ask("POST", "/config/user/password", body, {"Content-Type": "application/json"})[0]
        self.assertEqual(ask(self.client("eve")), 413)
        self.assertNotEqual(ask(self.ana), 413, "the control")

    def test_who_gives_up_his_rights_logs_in_again(self):
        self.ana.post("user/change", name="eve", admin=True)
        self.assertEqual(self.ana.post("user/change", name="ana", networks="10.0.0.0/8")[0], 200)
        self.assertEqual(self.ana.ask("GET", "/events?date=2026-01-01")[0], 401)

    @unittest.skipIf(os.name == "nt", "no links there")
    def test_the_error_log_does_not_follow_a_link(self):
        from core import log
        victim, link = os.path.join(self.tmp, "victim"), os.path.join(self.tmp, "error.log")
        if os.path.exists(link):
            os.unlink(link)
        os.symlink(victim, link)
        kept = log._thread_data.__dict__.pop("error_log_handle", None)
        try:
            log.log_error("x")
            self.assertFalse(os.path.exists(victim))
            os.unlink(link)
            log.log_error("y")
            self.assertTrue(os.path.getsize(link), "the control")
            os.rename(link, link + ".1")
            log.log_error("after logrotate")
            with open(link) as f:
                self.assertIn("after logrotate", f.read())
        finally:
            os.close(log._thread_data.__dict__.pop("error_log_handle"))
            if kept is not None:
                log._thread_data.error_log_handle = kept


class HardeningTest(Base):
    """What a visitor without a login can do to the server, or see of it."""

    def raw(self, data, seconds=5):
        import socket
        with socket.create_connection(("127.0.0.1", self.port), timeout=seconds) as s:
            s.sendall(data)
            retval = b""
            while True:
                part = s.recv(65536)
                if not part:
                    return retval
                retval += part

    def test_a_large_form_needs_a_login(self):
        self.people()
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.client().ask("GET", "/ping")[0], 200)
        for path in ("/ping", "/login", "/triage", "/countries"):
            self.assertIn(b" 413 ", self.raw(b"POST %s HTTP/1.0\r\nContent-Length: 1000000\r\n\r\n" % path.encode()), path)
        self.assertEqual(self.client("ana").ask("POST", "/countries", "ips=" + ",".join(["8.8.8.8"] * 20000), form)[0], 200)
        self.assertEqual(self.client("ana").ask("POST", "/countries", "a=1&" * 5000, form)[0], 400)

    def test_a_request_has_to_arrive_in_time_and_not_only_in_pieces(self):
        import socket
        before, httpd.HEADER_TIMEOUT = httpd.HEADER_TIMEOUT, 1
        try:
            for head in (b"GET /ping HTTP/1.0\r\nX: ", b"POST /login HTTP/1.0\r\nContent-Length: 100\r\n\r\n"):
                start = time.time()
                with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
                    s.sendall(head)
                    with self.assertRaises(OSError):        # closed, though a byte comes long before each timeout
                        while time.time() - start < 5:
                            s.sendall(b"a")
                            time.sleep(0.2)
                self.assertLess(time.time() - start, 4)
            self.assertEqual(self.client().ask("GET", "/ping")[0], 200)
        finally:
            httpd.HEADER_TIMEOUT = before

    def test_device_names_are_for_those_who_log_in(self):
        self.people()
        config.IP_ALIASES = ["10.0.0.5:Finance", "192.168.1.9:Printer", "[2001:db8::5]:v6"]
        self.assertEqual(self.client().ask("GET", "/names")[0], 401)
        self.assertNotIn(b"Finance", self.client().ask("GET", "/js/main.js")[1])
        self.assertEqual(len(json.loads(self.client("eve").ask("GET", "/names")[1].decode())), 3)
        self.assertEqual(json.loads(self.client("net").ask("GET", "/names")[1].decode()), {"10.0.0.5": "Finance"})

    def test_own_trails_from_an_address_are_own_trails(self):
        self.people()
        config.ENABLE_MASK_CUSTOM = True
        config.TRAILS_FILE = os.path.join(self.tmp, "trails.csv")
        content = b"evil.example,malware,(static)\nmine.example,x,(custom)\npartner.example,blacklisted,(remote custom)\n"
        with open(config.TRAILS_FILE, "wb") as f:
            f.write(content)
        self.assertEqual(self.client("ana").ask("GET", "/trails")[1], content)
        for headers in ({}, {"Accept-Encoding": "gzip"}):
            import gzip
            answer = self.client().ask("GET", "/trails", headers=headers)[1]
            self.assertEqual(gzip.decompress(answer) if headers else answer, b"evil.example,malware,(static)\n")
        day = time.strftime("%Y-%m-%d")
        with open(os.path.join(self.tmp, day + ".log"), "w") as f:
            f.write('"%s 10:00:00.000000" s 10.0.0.5 1 8.8.8.8 53 UDP DNS partner.example "their secret" "(remote custom)"\n' % day)
        self.assertIn(b"their secret", self.client("ana").ask("GET", "/events?date=" + day)[1])
        seen = self.client("eve").ask("GET", "/events?date=" + day)[1]
        self.assertTrue(b"partner.example" in seen and b"secret" not in seen, seen)

    def test_another_web_site_cannot_whitelist_where_nobody_logs_in(self):
        self.settings(USE_LOGIN="false")
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        for headers, status in (({"Sec-Fetch-Site": "cross-site"}, 403), ({"Origin": "http://evil.example"}, 403),
                                ({"Sec-Fetch-Site": "same-origin"}, 200), ({"Origin": "http://127.0.0.1:%d" % self.port}, 200), ({}, 200)):
            self.assertEqual(self.client().ask("POST", "/triage", "delta={}", dict(form, **headers))[0], status, headers)

    def test_the_visitor_behind_a_trusted_proxy_counts(self):
        self.people()
        config.FAIL2BAN_REGEX, config.FAIL2BAN_ALLOWLIST = "attacker", "127.0.0.1"
        def ask(**headers):
            return self.client().ask("GET", "/fail2ban", headers=dict((_.replace("_", "-"), headers[_]) for _ in headers))[0]
        self.assertEqual((ask(), ask(X_Forwarded_For="203.0.113.9")), (200, 200), "nobody is believed by default")
        config.TRUSTED_PROXIES = ["127.0.0.0/8"]
        self.assertEqual((ask(), ask(X_Forwarded_For="203.0.113.9")), (200, 404))
        self.assertEqual(ask(X_Forwarded_For="127.0.0.1, 203.0.113.9"), 404, "a visitor wrote the first part")
        self.assertEqual(ask(X_Forwarded_For="junk"), 200)
        for _ in range(5):
            self.client().ask("POST", "/login", "username=ana&nonce=x&proof=y", {"X-Forwarded-For": "203.0.113.9"})
        ana = self.client("ana")
        self.assertNotIn("Secure", ana.headers["Set-Cookie"])

    def test_a_bad_expression_is_not_a_list_of_addresses(self):
        self.people()
        config.FAIL2BAN_REGEX, config.FAIL2BAN_ALLOWLIST = "x(y", "127.0.0.1"
        self.assertEqual(self.client().ask("GET", "/fail2ban")[0], 500)
        for name in ("REMOTE_SEVERITY_REGEX", "FAIL2BAN_REGEX", "IGNORE_EVENTS_REGEX"):
            self.assertIn("not a valid", options.check(name, "x(y") or "", name)

    def test_the_live_stream_ends_with_the_session(self):
        import socket
        self.people()
        ana = self.client("ana")
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET /live?date=%s HTTP/1.0\r\nCookie: %s\r\n\r\n" % (time.strftime("%Y-%m-%d").encode(), ana.cookie.encode()))
            self.assertIn(b"200", s.recv(4096))
            time.sleep(0.8)
            s.setblocking(False)
            try:
                self.assertNotEqual(s.recv(4096), b"", "it ended while the session was good")
            except OSError:
                pass
            s.settimeout(5)
            ana.ask("GET", "/logout")
            while s.recv(4096):
                pass

    def test_a_network_may_have_a_netmask(self):
        self.assertEqual(httpd._netfilters("10.0.0.0/255.0.0.0,192.168.1.7/24"), {"10.0.0.0/8", "192.168.1.0/24"})
        self.assertEqual(httpd._netfilters("10.0.0.0/33"), set())

    def test_what_is_saved_during_an_update_gets_one_of_its_own(self):
        before = webconfig.ROOT_DIR
        os.mkdir(os.path.join(self.tmp, "core"))
        with open(os.path.join(self.tmp, "core", "update.py"), "w") as f:
            f.write("import time; print('working'); open(%r, 'a').write('x'); time.sleep(0.7)" % os.path.join(self.tmp, "runs"))
        webconfig.ROOT_DIR = self.tmp
        try:
            self.assertTrue(webconfig.update_trails())
            self.assertFalse(webconfig.update_trails() or webconfig.update_trails())
            # the server starts over: its memory is gone, the update goes on
            webconfig.keep_update()
            pid = webconfig._update["pid"]
            self.assertTrue(webconfig.trails_status()["running"] and pid)
            for _ in range(60):
                if not webconfig.trails_status()["running"] and not webconfig._update["again"]:
                    break
                time.sleep(0.1)
            time.sleep(0.3)
            while webconfig.trails_status()["running"]:
                time.sleep(0.1)
            status = webconfig.trails_status()
            with open(os.path.join(self.tmp, "runs")) as f:
                self.assertEqual(f.read(), "xx", "two were asked for during the first, one follows")
            self.assertEqual((status["output"].strip(), status["failed"], bool(status["ended"])), ("working", False, True))
        finally:
            webconfig.ROOT_DIR = before


class ServerTest(unittest.TestCase):
    """server.py itself, which takes a change over as it runs."""

    def test_what_is_refused_holds_back_nothing_else_and_a_new_log_folder_is_made(self):
        import socket
        state = tempfile.mkdtemp(prefix="mt-server-")
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        with socket.socket() as s, socket.socket() as taken, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            s.bind(("127.0.0.1", 0))
            udp.bind(("127.0.0.1", 0))
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            port = s.getsockname()[1]
            s.close()
            os.mkdir(os.path.join(state, "log"))
            with open(os.path.join(state, "settings.json"), "w") as f:
                json.dump({"HTTP_ADDRESS": "127.0.0.1", "HTTP_PORT": "%d" % port, "LOG_DIR": os.path.join(state, "log"), "DISABLE_TRAIL_UPDATES": "true",
                           "UDP_ADDRESS": "127.0.0.1", "UDP_PORT": "%d" % udp.getsockname()[1],
                           "USERS": ["ana:%s:0:" % FIELD, "eve:%s:1000:" % FIELD]}, f)
            udp.close()
            environment = dict(os.environ, MALTRAIL_STATE_DIR=state)
            with open(os.path.join(state, "out"), "wb") as out:
                process = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "server.py")], env=environment, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)

            def until(function, seconds=60):
                end = time.time() + seconds
                while time.time() < end:
                    try:
                        if function():
                            return True
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.2)
                return False

            def run(*arguments):
                subprocess.check_output([sys.executable, "-B", os.path.join(ROOT, "maltrail")] + list(arguments), env=environment, stderr=subprocess.STDOUT)

            try:
                eve = Client(port)
                self.assertTrue(until(lambda: eve.login("eve") == 200))
                run("set", "HTTP_PORT", "%d" % taken.getsockname()[1])
                self.assertTrue(until(lambda: os.path.isfile(os.path.join(state, "refused.server"))), "the port is taken")
                self.assertEqual(eve.ask("GET", "/counts")[0], 200)
                run("user", "remove", "eve")
                self.assertTrue(until(lambda: eve.ask("GET", "/counts")[0] == 401, 6), "a removed user still sees the events")
                run("set", "HTTP_PORT", "%d" % port)
                # each of these was "saved" and then ended the server for good
                note = os.path.join(state, "refused.server")
                bad = os.path.join(state, "bad.pem")
                with open(bad, "w") as f:
                    f.write("no key")
                for name, value, back in (("UDP_ADDRESS", "192.0.2.77", "127.0.0.1"), ("SSL_PEM", bad, None)):
                    self.assertTrue(until(lambda: not os.path.isfile(note)), name)
                    if name == "SSL_PEM":
                        run("set", name, value)
                        # refused here: as two changes the server started over in between, with both, and ended
                        with self.assertRaises(subprocess.CalledProcessError) as refused:
                            run("set", "USE_SSL", "true")
                        self.assertIn(b"valid certificate", refused.exception.output)
                        run("reset", name)
                        code = "import sys; sys.path.insert(0, sys.argv[1]); from core import store; store.change({'USE_SSL': 'true', 'SSL_PEM': sys.argv[2]}, 'test')"
                        subprocess.check_call([sys.executable, "-B", "-c", code, ROOT, value], env=environment)
                    else:
                        run("set", name, value)
                    self.assertTrue(until(lambda: os.path.isfile(note)), name)
                    self.assertEqual(Client(port).ask("GET", "/ping")[0], 200, name)
                    if back:
                        run("set", name, back)
                    else:
                        run("reset", "USE_SSL")
                        run("reset", name)
                new = os.path.join(state, "events")
                run("set", "LOG_DIR", new)
                self.assertTrue(until(lambda: os.path.isdir(new) and Client(port).ask("GET", "/ping")[0] == 200), "no server any more")
            finally:
                process.terminate()
                process.wait()
            # the certificate went bad while the server was off
            with open(os.path.join(state, "settings.json"), "w") as f:
                json.dump({"HTTP_ADDRESS": "127.0.0.1", "HTTP_PORT": "%d" % port, "LOG_DIR": state, "DISABLE_TRAIL_UPDATES": "true", "USE_SSL": "true", "SSL_PEM": bad}, f)
            ended = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "server.py")], env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertIn(b"sudo maltrail set USE_SSL false", ended.stdout)
            self.assertNotIn(b"Traceback", ended.stdout)

    def test_an_event_port_that_is_taken_leaves_the_dashboard_and_is_tried_again(self):
        import socket
        state = tempfile.mkdtemp(prefix="mt-server-")
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        with socket.socket() as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            s.bind(("127.0.0.1", 0))
            udp.bind(("127.0.0.1", 0))
            port, events = s.getsockname()[1], udp.getsockname()
            s.close()
            with open(os.path.join(state, "settings.json"), "w") as f:
                json.dump({"HTTP_ADDRESS": "127.0.0.1", "HTTP_PORT": "%d" % port, "LOG_DIR": state, "DISABLE_TRAIL_UPDATES": "true",
                           "UDP_ADDRESS": events[0], "UDP_PORT": "%d" % events[1], "USERS": ["ana:%s:0:" % FIELD]}, f)
            with open(os.path.join(state, "out"), "wb") as out:
                process = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "server.py")], env=dict(os.environ, MALTRAIL_STATE_DIR=state, PYTHONUNBUFFERED="1"), stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)

            def said(text, seconds=25):
                end = time.time() + seconds
                while time.time() < end:
                    with open(os.path.join(state, "out")) as f:
                        if text in f.read():
                            return True
                    time.sleep(0.2)
                return False

            try:
                self.assertTrue(said("running..."))
                self.assertEqual(Client(port).ask("GET", "/ping")[0], 200)
                self.assertTrue(said("are NOT received"))
                self.assertFalse(said("[i] receiving events", 0.5))
                udp.close()
                self.assertTrue(said("[i] receiving events"), "never tried again")
            finally:
                process.terminate()
                process.wait()


class CommandLineTest(unittest.TestCase):
    # what each request is called on the command line
    SAME = {"me": "users", "code": None, "accept": "user add", "password": "user password", "all": "settings", "save": "set", "confirm": "confirm", "go-back": "go-back", "reset": "reset", "backup": "backup",  # nosec B105
            "restore": "restore", "certificate": "certificate", "locate": "locate", "user/invite": "user invite", "user/reset": "user reset", "user/change": "user role", "user/remove": "user remove", "user/logout": "user logout",
            "trails": "trails", "trails/update": "trails update", "list/save": "list", "alert/save": "alert add", "alert/remove": "alert remove", "alert/test": "alert test", "alert/mute": "alert mute", "community": "community"}

    def test_the_command_line_can_do_all_of_it(self):
        self.assertEqual(sorted(self.SAME), sorted(webconfig.ACTIONS), "a request nobody gave a command")
        for action, command in self.SAME.items():
            if command:
                self.assertIn("maltrail %s" % command, cli.USAGE, action)
                self.assertIn(command.split()[0], list(cli.COMMANDS) + ["backup"], action)

    def test_it_says_when_these_are_not_the_settings_of_the_service(self):
        home, service = tempfile.mkdtemp(prefix="mt-home-"), tempfile.mkdtemp(prefix="mt-service-")
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        self.addCleanup(shutil.rmtree, service, ignore_errors=True)
        code = "import sys; sys.path.insert(0, sys.argv[1]); from core import cli, store; store.SERVICE_STATE_DIR = sys.argv[2]; store.os.access = lambda *_: False; cli.main(['users'])"
        environment = dict((name, value) for name, value in os.environ.items() if name != "MALTRAIL_STATE_DIR")
        said = subprocess.check_output([sys.executable, "-B", "-c", code, ROOT, service], env=dict(environment, HOME=home), stderr=subprocess.STDOUT).decode("utf8")
        self.assertIn("installed service use sudo", said)

    def test_the_listing_shows_the_values(self):
        state = tempfile.mkdtemp(prefix="mt-cli-")
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        with open(os.path.join(state, "settings.json"), "w") as f:
            json.dump({"LOG_DIR": "/srv/events", "HTTP_PORT": "9999", "USE_HEURISTICS": None}, f)
        command = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "maltrail")
        shown = subprocess.check_output([sys.executable, "-B", command, "settings", "--changed"], env=dict(os.environ, MALTRAIL_STATE_DIR=state)).decode("utf8")
        shown = dict(_.split()[:2] for _ in shown.splitlines() if _.startswith("  "))
        self.assertEqual({"LOG_DIR": "/srv/events", "HTTP_PORT": "9999", "USE_HEURISTICS": "false"}, shown)


if __name__ == "__main__":
    unittest.main()
