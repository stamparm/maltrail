# coding: utf-8
"""Unit tests for core/alert.py -- the outbound webhook for events worth waking someone up for.

Two things it must not do: page on inbound scan noise, and page 2,880 times for one beacon. Both are
asserted against the REMOTE_SEVERITY_REGEX that maltrail.conf actually ships, because that regex is
the whole selector -- if it stops classifying `(malware)` as high, this feature silently stops
mattering, and nothing else in the suite would notice."""

import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import alert
from core import channels
from core import notify
from core.log import severity_of
from core.settings import config, read_config

LINE = ('"2026-08-18 10:00:00.000000" box 10.0.0.5 4421 8.8.8.8 53 UDP DNS %s "%s" (static)')


def event_line(trail, info):
    return LINE % (trail, info)


def hook():
    """What ALERT_WEBHOOK_URL and its two companions describe."""
    return channels.old_webhook(config.ALERT_WEBHOOK_URL or "http://127.0.0.1:9/hook", config.ALERT_SEVERITY, config.ALERT_FORMAT)


def body(event):
    return notify._webhook(alert.message(event), config.ALERT_FORMAT)[0]


class SeverityTest(unittest.TestCase):
    """The shipped REMOTE_SEVERITY_REGEX, not a copy of it."""

    @classmethod
    def setUpClass(cls):
        read_config(os.path.join(ROOT, "maltrail.conf"))

    def test_named_malware_is_high(self):
        for info in ("apt darkhotel (malware)", "interlock (malware)", "asyncrat (malware)",
                     "ransomware (malware)"):
            self.assertEqual(severity_of(info), "high", info)

    def test_a_sensor_guess_is_not_a_page(self):
        # The dashboard has ranked the sensor's own verdicts below anything a feed listed since
        # 307e0e8, and this regex could not express that until it was given the reference: "long
        # domain (suspicious)" showed LOW and alerted MEDIUM. The noisiest heuristic in the
        # product must not page anybody (#19621, #19622).
        for info in ("long domain (suspicious)", "user agent (suspicious)",
                     "excessive no such domain (suspicious)", "potential dns tunneling (suspicious)",
                     "potential sql injection (suspicious)", "parked site (suspicious)"):
            self.assertEqual(severity_of(info, "(heuristic)"), "low", info)
            self.assertEqual(severity_of(info + " (+5 more)", "(heuristic)"), "low", "the count is no part of the verdict")

    def test_the_same_class_from_a_feed_is_not_demoted(self):
        # ... and the reverse: a feed saying "(suspicious)" keeps the legacy MEDIUM. Demoting these
        # too would have been the easy way to make the two agree, and the wrong one. The two that led to
        # nothing in 52 days are in test_severity_parity.
        for info in ("dynamic domain (suspicious)", "pua (suspicious)", "crypto mining (suspicious)"):
            self.assertEqual(severity_of(info, "(static)"), "medium", info)

    def test_inbound_noise_is_low(self):
        # the whole point: this is what FAIL2BAN_REGEX wants and an operator does not
        for info in ("known attacker", "bad reputation", "spammer", "crawler", "mass scanner",
                     "potential port scanning"):
            self.assertEqual(severity_of(info), "low", info)

    def test_web_compromise_is_medium(self):
        # exploit kits, skimmers and browser lockers are a dashboard row, not a page
        for info in ("ek clearfake (malicious)", "browser locker (malicious)", "magentocore (malicious)",
                     "potential malware site", "malware distribution"):
            self.assertEqual(severity_of(info), "medium", info)

    def test_the_iot_dropper_is_medium_not_high(self):
        # It contains "malware", which made it HIGH - level with a proven C2 callback - for a URL
        # that merely looks like an architecture-tagged dropper (#19622).
        for ref in ("(heuristic)", ""):
            self.assertEqual(severity_of("potential iot-malware download (suspicious)", ref),
                             "medium", ref)

    def test_an_infection_sweep_stays_medium(self):
        # One host spraying 445 across the network is not noise, so it must not fall to LOW with
        # the rest of the heuristics.
        self.assertEqual(severity_of("potential infection (suspicious)", "(heuristic)"), "medium")

    def test_the_default_threshold_takes_high_only(self):
        config.ALERT_SEVERITY = "high"
        self.assertTrue(alert.wanted({"severity": "high"}, hook()))
        self.assertFalse(alert.wanted({"severity": "medium"}, hook()))
        self.assertFalse(alert.wanted({"severity": "low"}, hook()))

    def test_a_lower_threshold_includes_everything_above_it(self):
        config.ALERT_SEVERITY = "medium"
        self.assertTrue(alert.wanted({"severity": "high"}, hook()))
        self.assertTrue(alert.wanted({"severity": "medium"}, hook()))
        self.assertFalse(alert.wanted({"severity": "low"}, hook()))

    def test_a_junk_threshold_falls_back_to_high(self):
        config.ALERT_SEVERITY = "URGENT!!"
        self.assertTrue(alert.wanted({"severity": "high"}, hook()))
        self.assertFalse(alert.wanted({"severity": "low"}, hook()))


class ParseTest(unittest.TestCase):
    def test_a_quoted_info_with_spaces_survives(self):
        event = alert.parse_event_line(event_line("evil.biz", "apt darkhotel (malware)"))
        self.assertEqual(event["src_ip"], "10.0.0.5")
        self.assertEqual(event["dst_ip"], "8.8.8.8")
        self.assertEqual(event["proto"], "UDP")
        self.assertEqual(event["type"], "DNS")
        self.assertEqual(event["trail"], "evil.biz")
        self.assertEqual(event["info"], "apt darkhotel (malware)")
        self.assertEqual(event["reference"], "(static)")

    def test_garbage_is_not_an_event(self):
        for line in ("", "\n", "garbage", '"2026-08-18 10:00:00.000000" box 10.0.0.5'):
            self.assertIsNone(alert.parse_event_line(line), line)


class ThrottleTest(unittest.TestCase):
    def setUp(self):
        alert._throttle.clear()
        config.ALERT_THROTTLE = 300

    def test_the_same_source_and_trail_is_suppressed(self):
        event = {"src_ip": "10.0.0.5", "trail": "evil.biz"}
        self.assertFalse(alert.throttled(event, now=1000))
        self.assertTrue(alert.throttled(event, now=1100))
        self.assertFalse(alert.throttled(event, now=1400))   # the window has passed

    def test_a_different_source_or_trail_is_not(self):
        self.assertFalse(alert.throttled({"src_ip": "10.0.0.5", "trail": "evil.biz"}, now=1000))
        self.assertFalse(alert.throttled({"src_ip": "10.0.0.6", "trail": "evil.biz"}, now=1000))
        self.assertFalse(alert.throttled({"src_ip": "10.0.0.5", "trail": "other.biz"}, now=1000))

    def test_zero_disables_it(self):
        config.ALERT_THROTTLE = 0
        event = {"src_ip": "10.0.0.5", "trail": "evil.biz"}
        self.assertFalse(alert.throttled(event, now=1000))
        self.assertFalse(alert.throttled(event, now=1000))

    def test_what_was_told_as_connected_is_not_told_again(self):
        # the next lookup of the same name carries no "(connected ...)" and sent the same words a second time
        def event(second, name, note="", src="10.0.0.5"):
            return {"time": "2026-11-05 10:00:%02d" % second, "src_ip": src, "trail": name + note, "info": "lummac2 (malware)", "reference": "(static)", "type": "DNS"}
        self.assertFalse(alert.throttled(event(0, "evil.biz", " (connected 1.2.3.4:443)"), now=1000))
        self.assertTrue(alert.throttled(event(9, "evil.biz"), now=1009))
        # looked up first, connected later: that is news
        self.assertFalse(alert.throttled(event(10, "evil.biz", src="10.0.0.6"), now=1010))
        self.assertFalse(alert.throttled(event(12, "evil.biz", " (connected 1.2.3.4:443)", "10.0.0.6"), now=1012))

    def test_one_threat_is_one_message_whatever_its_spelling(self):
        # The dashboard folds every "(label).com" long-domain hit from one host into one threat;
        # keyed on the raw trail, each spelling was a message of its own.
        first = {"time": "2026-11-05 10:00:00", "src_ip": "10.0.0.5", "trail": "(a8f3k).com",
                 "info": "long domain (suspicious)", "reference": "(heuristic)"}
        second = dict(first, trail="(b91xq2).com")
        self.assertFalse(alert.throttled(first, now=1000))
        self.assertTrue(alert.throttled(second, now=1001))
        # ...but a different detection on the same name is a different threat
        self.assertFalse(alert.throttled(dict(second, info="potential dga (suspicious)"), now=1002))

    def test_a_scanning_tool_is_one_threat_whatever_test_it_ran(self):
        # same rule as engine.js:normTrail - a user agent's own parentheses are escaped
        nikto = {"src_ip": "10.0.0.5", "info": "user agent (suspicious)", "reference": "(heuristic)",
                 "trail": r"Nikto (Mozilla/5.00 \(Nikto/2.1.5\) \(Evasions:None\) \(Test:map_codes\))"}
        self.assertEqual(alert.threat_key(nikto), alert.threat_key(dict(nikto, trail="Nikto (*)")))
        traversal = {"src_ip": "10.0.0.5", "info": "potential directory traversal (suspicious)", "reference": "(heuristic)"}
        self.assertEqual(alert.threat_key(dict(traversal, trail="198.51.100.7(/x?|dir%20..\\\\..\\\\)")),
                         alert.threat_key(dict(traversal, trail="198.51.100.7(/../etc/passwd)")))

    def test_a_client_behind_a_cdn_is_one_threat_whatever_edge_it_came_through(self):
        # engine.js:fwdClient - the dashboard keys "edge,client" on the client; a different key here
        # gives the alert a threat id that matches no row
        scan = {"src_ip": "172.71.1.1,2a02:8388:1:2::9", "trail": "example.com/.env", "info": "config file access (suspicious)", "reference": "(heuristic)"}
        self.assertEqual(alert.threat_key(scan), alert.threat_key(dict(scan, src_ip="172.70.2.2,2a02:8388:1:2::9")))
        self.assertEqual(alert.threat_key(scan), alert.threat_key(dict(scan, src_ip="2a02:8388:1:2::9")))
        # a client cut short by an old sensor ("2") names nobody: those stay apart, one per edge
        self.assertNotEqual(alert.threat_key(dict(scan, src_ip="172.71.1.1,2")), alert.threat_key(dict(scan, src_ip="172.70.2.2,2")))

    def test_a_new_day_is_a_new_threat(self):
        config.ALERT_THROTTLE = 86400
        event = {"time": "2026-11-05 23:59:00", "src_ip": "10.0.0.5", "trail": "evil.biz", "info": "x (malware)", "reference": "(static)"}
        self.assertFalse(alert.throttled(event, now=1000))
        self.assertTrue(alert.throttled(dict(event, time="2026-11-05 23:59:30"), now=1030))
        self.assertFalse(alert.throttled(dict(event, time="2026-11-06 00:00:30"), now=1090))

    def test_the_table_is_bounded(self):
        from core.settings import MAX_ALERT_THROTTLE_KEYS
        for i in range(MAX_ALERT_THROTTLE_KEYS + 200):
            alert.throttled({"src_ip": "10.0.0.%d" % (i % 256), "trail": "t%d" % i}, now=1000 + i)
        self.assertLessEqual(len(alert._throttle), MAX_ALERT_THROTTLE_KEYS)


class BodyTest(unittest.TestCase):
    def setUp(self):
        self.event = alert.parse_event_line(event_line("evil.biz", "apt darkhotel (malware)"))

    def test_the_shipped_slack_template(self):
        config.ALERT_FORMAT = '{"text": "%(severity)s: %(src_ip)s -> %(trail)s (%(info)s) [%(type)s]"}'
        self.assertIn('10.0.0.5 -> evil.biz (apt darkhotel (malware)) [DNS]', body(self.event))

    def test_json_holds_the_logstash_payload(self):
        import json
        config.ALERT_FORMAT = "%(json)s"
        payload = json.loads(body(self.event))
        for name in ("timestamp", "sensor", "severity", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference"):
            self.assertEqual(payload[name], self.event[name])
        self.assertEqual(payload["trail"], "evil.biz")

    def test_a_json_template_stays_json_whatever_the_event_holds(self):
        import json as _json
        event = {"severity": "high", "src_ip": "10.0.0.5", "trail": r'1.2.3.4(/gate \(POST id="1"\))', "info": "x (malware)", "type": "HTTP", "reference": "", "time": "", "sensor": "box", "src_port": "1", "dst_ip": "1.2.3.4", "dst_port": "80"}
        config.ALERT_FORMAT = '{"text": "%(trail)s"}'
        self.assertEqual(_json.loads(body(event))["text"], event["trail"])
        config.ALERT_FORMAT = "%(trail)s"
        self.assertEqual(body(event), event["trail"], "plain text is not escaped")

    def test_threat_is_the_id_the_dashboard_shows(self):
        # expected values computed by html/js/engine.js:threatUID, not by the code under test
        config.ALERT_FORMAT = "%(threat)s"
        self.assertEqual(body(self.event), "edb466aa")
        heuristic = {"src_ip": "10.0.0.5", "trail": "(a8f3k).com", "info": "long domain (suspicious)", "reference": "(heuristic)"}
        self.assertEqual(alert.threat_uid(heuristic), "6b007af1")

    def test_a_message_is_a_sentence_with_a_link_to_the_threat(self):
        config.DASHBOARD_URL = "https://maltrail.example/"
        self.addCleanup(config.__setitem__, "DASHBOARD_URL", None)
        day = alert.verdict.Day()
        event = alert.parse_event_line(event_line('"evil.biz (connected 1.2.3.4:443)"', "apt darkhotel (malware)").replace(" UDP ", " TCP ").replace(" 53 ", " 443 "))
        message = alert.message(event, day.add(event))
        self.assertEqual(message["title"], "10.0.0.5 contacted evil.biz: apt darkhotel (malware)")
        self.assertEqual(message["link"], "https://maltrail.example/#date=2026-08-18&q=%s" % alert.threat_uid(event))
        self.assertIn("connect", message["text"].split("\n")[0])
        event = alert.parse_event_line(event_line('"(shop).xin (resolved 1.2.3.4, no connection)"', "domain (suspicious)"))
        self.assertEqual(alert.message(event, day.add(event))["title"], "10.0.0.5 looked up shop.xin: domain (suspicious)")
        self.assertIn("https://maltrail.example/settings#mute=10.0.0.5%3Bevil.biz", message["text"])
        # a retro find has no device: "- contacted ..." was the title
        event = alert.parse_event_line(event_line('"(shop).xin"', "domain (suspicious)").replace(" 10.0.0.5 ", " - ", 1))
        self.assertEqual(event["src_ip"], "-")
        self.assertEqual(alert.message(event, day.add(event))["title"], "Seen here before it was listed: shop.xin: domain (suspicious)")


class TailTest(unittest.TestCase):
    """The tailer, against a real file: it must start at the END (a restart is not a replay), pick up
    appended lines, and follow the day rollover."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        config.LOG_DIR = self.tmp
        config.ALERT_FORMAT = "%(json)s"
        config.ALERT_SEVERITY = "high"
        config.ALERT_THROTTLE = 0
        alert._throttle.clear()
        self.sent = []
        self._saved = alert.send, config.ALERT_WEBHOOK_URL
        config.ALERT_WEBHOOK_URL = "http://127.0.0.1:9/hook"
        alert.send = lambda event, channel, threat=None: (self.sent.append(event), True)[1]
        self.path = alert._log_path()

    def tearDown(self):
        import shutil
        alert.send, config.ALERT_WEBHOOK_URL = self._saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _append(self, *lines):
        with open(self.path, "a") as f:
            for line in lines:
                f.write(line + "\n")

    def test_a_restart_does_not_replay_the_day(self):
        self._append(event_line("old.biz", "apt x (malware)"))
        state = {"path": None, "offset": 0}
        alert._tail_once(state)                              # first pass: seek to the end
        self.assertEqual(self.sent, [])
        self._append(event_line("new.biz", "apt y (malware)"))
        alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["new.biz"])

    def test_only_events_above_the_threshold_are_sent(self):
        state = {"path": None, "offset": 0}
        alert._tail_once(state)
        self._append(event_line("noise.biz", "known attacker"),
                     event_line("kit.biz", "ek clearfake (malicious)"),
                     event_line("bad.biz", "interlock (malware)"))
        alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["bad.biz"])

    def test_a_partial_line_waits_for_the_rest(self):
        state = {"path": None, "offset": 0}
        alert._tail_once(state)
        with open(self.path, "a") as f:
            f.write(event_line("half.biz", "apt z (malware)")[:40])
        alert._tail_once(state)
        self.assertEqual(self.sent, [])
        with open(self.path, "a") as f:
            f.write(event_line("half.biz", "apt z (malware)")[40:] + "\n")
        alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["half.biz"])

    def test_a_hole_in_the_log_does_not_end_the_alerts(self):
        # after a crash a file can hold megabytes of zero bytes, more than one read
        original = alert.MAX_TAIL_READ
        self.addCleanup(setattr, alert, "MAX_TAIL_READ", original)
        alert.MAX_TAIL_READ = 4096
        state = {"path": None, "offset": 0}
        alert._tail_once(state)
        self._append("\0" * 9000, event_line("after.biz", "apt z (malware)"))
        for _ in range(5):
            alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["after.biz"])

    def test_truncation_in_place_is_not_an_error(self):
        state = {"path": None, "offset": 0}
        self._append(event_line("a-longer-name.biz", "apt a (malware)"))
        alert._tail_once(state)
        open(self.path, "w").close()                         # truncated in place: inode kept, size shrinks
        self._append(event_line("b.biz", "apt b (malware)"))
        alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["b.biz"])

    def test_rotation_to_a_new_file_is_not_an_error(self):
        # `mv log log.1 && touch log` keeps the size but changes the inode, so a size check alone
        # would sit at the old offset and drop everything written to the new file.
        state = {"path": None, "offset": 0}
        self._append(event_line("a.biz", "apt a (malware)"))
        alert._tail_once(state)
        os.rename(self.path, self.path + ".1")
        self._append(event_line("b.biz", "apt b (malware)"))
        alert._tail_once(state)
        self.assertEqual([_["trail"] for _ in self.sent], ["b.biz"])


class DeliveryTest(unittest.TestCase):
    """A webhook that answers 4xx/5xx or times out must count as a failure, and the alert must be
    retried rather than lost. retrieve_content() returned empty bytes for every error, so each of
    those used to be reported as a delivered alert."""

    def setUp(self):
        import http.server
        import threading as _threading
        self.answers, self.received = [], []
        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                test.received.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                self.send_response(test.answers.pop(0) if test.answers else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        _threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self._saved = (config.ALERT_WEBHOOK_URL, alert.RETRY_MIN, alert.RETRY_MAX)
        config.ALERT_WEBHOOK_URL = "http://127.0.0.1:%d/hook" % self.server.server_address[1]
        alert.RETRY_MIN, alert.RETRY_MAX = 0.05, 0.1

    def tearDown(self):
        self.server.shutdown()
        config.ALERT_WEBHOOK_URL, alert.RETRY_MIN, alert.RETRY_MAX = self._saved

    def _deliver(self, *trails):
        alert._outboxes.clear()
        for trail in trails:
            self.assertTrue(alert.send(alert.parse_event_line(event_line(trail, "apt r (malware)")), hook()))
        deadline = time.time() + 10
        while time.time() < deadline and alert.delivery_status()["queued"]:
            time.sleep(0.02)
        self.assertEqual(alert.delivery_status()["queued"], 0, "the alert was never delivered")

    def test_a_failed_alert_is_retried_until_it_is_delivered(self):
        config.ALERT_FORMAT = "%(json)s"
        self.answers = [503, 503]
        self._deliver("retried.biz")
        self.assertEqual(len(self.received), 3, "two refusals and one delivery, not one silent loss")
        self.assertIn(b"retried.biz", self.received[-1])

    def test_a_refused_alert_does_not_hold_back_the_next(self):
        config.ALERT_FORMAT = "%(json)s"
        self.answers = [400] * alert.REFUSED_TRIES
        self._deliver("refused.biz", "next.biz")
        self.assertEqual([b"next.biz" in _ for _ in self.received], [False] * alert.REFUSED_TRIES + [True])

    def test_refused_settings_lose_nothing(self):
        config.ALERT_FORMAT = "%(json)s"
        self.answers = [401] * (alert.REFUSED_TRIES + 2)
        self._deliver("waits.biz")
        self.assertEqual(alert.delivery_status()["dropped"], 0)
        self.assertEqual(len(self.received), alert.REFUSED_TRIES + 3)

    def test_a_dead_channel_holds_back_no_other(self):
        import json
        dead = json.dumps({"id": "dead", "kind": "webhook", "settings": {"url": "http://127.0.0.1:9/"}})
        self.addCleanup(config.__setitem__, "ALERT_CHANNELS", config.ALERT_CHANNELS)
        config.ALERT_CHANNELS = [dead]
        alert._outboxes.clear()
        for channel in alert.channels.active():
            alert.deliver({"title": "x", "kind": "test"}, channel)
        deadline = time.time() + 10
        while time.time() < deadline and not (self.received and alert.delivery_status()["channels"]["dead"]["failures"]):
            time.sleep(0.02)
        self.assertEqual(len(self.received), 1)
        self.assertEqual(alert.delivery_status()["channels"]["dead"]["queued"], 1)


class SensorSilenceTest(unittest.TestCase):
    """A sensor that stops sending heartbeats is reported once, and once more when it is back -
    never per check, never again after a restart, never for a sensor retired long ago. Time is
    the `now` argument; rows go straight into core/log.py's table with the last_seen wanted."""

    def setUp(self):
        import shutil
        import tempfile
        import core.log as L
        self.L = L
        self.tmp = tempfile.mkdtemp(prefix="mt_silence_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._saved = (config.LOG_DIR, config.ALERT_WEBHOOK_URL, config.ALERT_FORMAT, alert.deliver, alert.log_error)
        self._table = (dict(L._sensor_status), dict(L._receiver_status))
        config.LOG_DIR, config.ALERT_WEBHOOK_URL = self.tmp, "http://127.0.0.1:9/hook"
        self.sent, self.errors = [], []
        for name, value in (("STATIC_TRAILS_URL", "https://example.invalid/trails.csv.gz"), ("UPDATE_PERIOD", 86400), ("DISABLE_TRAIL_UPDATES", False)):
            self.addCleanup(setattr, config, name, getattr(config, name))
            setattr(config, name, value)
        alert.deliver = lambda content, channel: self.sent.append(content["event"])
        alert.log_error = lambda msg, single=False: self.errors.append(msg)
        self._restart()

    def tearDown(self):
        config.LOG_DIR, config.ALERT_WEBHOOK_URL, config.ALERT_FORMAT, alert.deliver, alert.log_error = self._saved
        self.L._sensor_status.clear(); self.L._sensor_status.update(self._table[0])
        self.L._receiver_status.clear(); self.L._receiver_status.update(self._table[1])
        alert._silent.clear()
        alert._drops.clear(); alert._dropping.clear(); alert._problems.clear()

    def _restart(self):
        """What a server restart leaves: an empty table and alert state, then start()'s load."""
        self.L._sensor_status.clear()
        self.L._receiver_status.clear()
        alert._silent.clear()
        alert._drops.clear(); alert._dropping.clear(); alert._problems.clear()
        alert._liveness.update(saved=0, known=set())
        self.L.saved_problems.clear()
        alert._silent.update(self.L.load_sensor_status())
        alert._problems.update(self.L.saved_problems)

    def _seen(self, name, sec):
        self.L._sensor_status[name] = {"sensor": name, "version": "1.0", "uptime": 5, "address": "10.0.0.9", "last_seen": sec}

    def test_silent_is_reported_once_and_back_once(self):
        self._seen("box", 1000)
        self.assertEqual(alert.check_sensors(now=1000), 0, "a fresh sensor is not news")
        self.assertEqual(alert.check_sensors(now=1000 + 900), 0, "exactly at the threshold is not yet silent")
        self.assertEqual(alert.check_sensors(now=1000 + 901), 1, "the control: past the threshold it is")
        self.assertEqual(self.sent[0]["sensor"], "box")
        self.assertEqual(self.sent[0]["severity"], "high")
        self.assertIn("silent since", self.sent[0]["info"])
        for now in (2000, 5000, 50000):
            self.assertEqual(alert.check_sensors(now=now), 0, "still silent must not repeat")
        self._seen("box", 60000)
        self.assertEqual(alert.check_sensors(now=60000), 1)
        self.assertEqual(self.sent[1]["info"], "sensor reporting again")
        self.assertEqual(alert.check_sensors(now=60030), 0)
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(len(self.errors), 2, "both facts also go to error.log")
        self.assertIn("sensor 'box' (10.0.0.9): sensor silent since", self.errors[0])

    def test_a_local_sensor_without_log_server_is_watched_through_its_file(self):
        # The single-host install: no LOG_SERVER, so the sensor writes LOG_DIR/<name>.heartbeat.
        path = os.path.join(self.tmp, "localbox.heartbeat")
        with open(path, "wb") as f:
            f.write(b"1 !HB localbox 3.6 5 0 100 0")
        os.utime(path, (1000, 1000))
        self.assertEqual(alert.check_sensors(now=1000), 0, "a fresh local sensor is not news")
        self.assertEqual([_["sensor"] for _ in self.L.sensor_status()], ["localbox"])
        self.assertEqual(alert.check_sensors(now=1000 + 901), 1, "a file that stopped changing is a silent sensor")
        self.assertIn("silent since", self.sent[-1]["info"])
        os.utime(path, (5000, 5000))
        self.assertEqual(alert.check_sensors(now=5000), 1)
        self.assertEqual(self.sent[-1]["info"], "sensor reporting again")

    def _beat(self, sec, tail, captured=None):
        """One heartbeat, as sensor/src/output.rs:heartbeat_payload() writes it."""
        self.L.heartbeat_event(("%d !HB box 4.0 %d 0 %d 0 %s" % (sec, sec, sec if captured is None else captured, tail)).encode(), "local", seen=sec)
        return alert.check_sensors(now=sec)

    HEALTHY = "unwritten=0 workers=2/2 trails=2100000 trails_age=3600"

    def test_a_sensor_that_reports_but_cannot_do_its_job(self):
        self.assertEqual(self._beat(1000, self.HEALTHY), 0, "the control")
        for tail, said in (("unwritten=38 workers=2/2 trails=2100000 trails_age=3600", "38 events could not be saved or sent"),
                           ("unwritten=0 workers=1/2 trails=2100000 trails_age=3600", "1 of 2 capture workers stopped"),
                           ("unwritten=0 workers=2/2 trails=9933 trails_age=3600", "only 9933 trails"),
                           ("unwritten=0 workers=2/2 trails=0", "no trails are loaded"),
                           ("unwritten=0 workers=2/2 trails=2100000 trails_age=2000000", "trails are 23 days old")):
            self._restart()
            self.assertEqual(self._beat(2000, self.HEALTHY), 0)
            self.assertEqual(self._beat(2300, tail), 1, tail)
            self.assertIn(said, self.sent[-1]["info"])
            self.assertEqual(self.sent[-1]["severity"], "high")
            self.assertEqual(self._beat(2600, tail), 0, "said once")
            self._restart()
            self.assertEqual(self._beat(2700, tail), 0, "said again after a restart of the server")
            self.assertEqual(self._beat(2900, self.HEALTHY), 1)
            self.assertEqual(self.sent[-1]["info"], "sensor works normally again")

    def test_a_sensor_that_sees_no_packet(self):
        for sec in range(1000, 2800, 300):
            self.assertEqual(self._beat(sec, self.HEALTHY, captured=6), 0, sec)
        self.assertEqual(self._beat(2800, self.HEALTHY, captured=6), 1)
        self.assertIn("no network traffic for 30 minutes", self.sent[-1]["info"])
        self.assertEqual(self._beat(3100, self.HEALTHY, captured=7), 1, "one packet and it sees again")

    def test_lost_events_are_history_after_an_hour(self):
        lost = self.HEALTHY.replace("unwritten=0", "unwritten=38")
        self.assertEqual(self._beat(1000, lost), 1)
        self.assertEqual(self._beat(1000 + 3599, lost), 0)
        self.assertEqual(self._beat(1000 + 3600, lost), 1, "nothing was lost since")
        self.assertEqual(self._beat(1000 + 3900, lost.replace("38", "39")), 1, "one more is")

    def test_own_trails_alone_can_be_few(self):
        config.STATIC_TRAILS_URL = None
        self.assertEqual(self._beat(1000, "unwritten=0 workers=1/1 trails=12"), 0)

    def test_a_heartbeat_from_the_future_says_nothing_about_now(self):
        self.assertTrue(self.L.sensor_stale({"last_seen": 90000}, 1000), "the clock was set back a day, the sensor stayed online")
        self.assertFalse(self.L.sensor_stale({"last_seen": 1100}, 1000), "the control")

    def test_nonsense_in_the_named_fields(self):
        for tail in ("workers=9 trails=x unwritten=-1", "workers=1/2/3", "trails=" + "9" * 400, "=" * 60000, "xtrails=1"):
            self.L.heartbeat_event(("1 !HB odd 4.0 1 0 1 0 " + tail).encode(), "local", seen=1000)
            self.assertEqual(set(self.L._sensor_status["odd"]) & {"workers", "trails", "unwritten", "trails_age"}, set(), tail[:40])

    def test_a_dropping_capture_is_reported_once_and_its_end_once(self):
        def beat(sec, captured, dropped):
            self._seen("box", sec)
            self.L._sensor_status["box"].update(captured=captured, dropped=dropped)
            return alert.check_sensors(now=sec)

        self.assertEqual(beat(1000, 0, 0), 0)
        self.assertEqual(beat(1000 + 3600, 100000, 1000), 0, "exactly 1% is not over the threshold")
        self.assertEqual(beat(1000 + 7200, 200000, 3000), 1, "the control: 2% in the hour is")
        self.assertIn("dropped 2.0% of packets (2000 of 100000)", self.sent[-1]["info"])
        self.assertEqual(self.sent[-1]["severity"], "high")
        self.assertEqual(beat(1000 + 10800, 300000, 6000), 0, "still dropping must not repeat")
        self.assertEqual(beat(1000 + 14400, 400000, 6000), 1)
        self.assertEqual(self.sent[-1]["info"], "capture no longer dropping packets")
        self.assertEqual(beat(1000 + 15000, 5, 0), 0, "counters going down are a restart, not a recovery")
        self.assertEqual(len(self.errors), 2)

    def test_a_silent_sensor_is_not_reported_as_no_longer_dropping(self):
        self._seen("box", 1000)
        self.L._sensor_status["box"].update(captured=0, dropped=0)
        alert.check_sensors(now=1000)
        self.L._sensor_status["box"].update(last_seen=4600, captured=100, dropped=50)
        self.assertEqual(alert.check_sensors(now=4600), 1)
        self.assertEqual(alert.check_sensors(now=9000), 1, "only the silence is news")
        self.assertIn("silent since", self.sent[-1]["info"])

    def test_a_restart_while_silent_does_not_report_it_again(self):
        self._seen("box", 1000)
        self.assertEqual(alert.check_sensors(now=2000), 1)
        self._restart()
        self.assertEqual([_["sensor"] for _ in self.L.sensor_status()], ["box"], "the restart forgot the sensor")
        self.assertEqual(alert.check_sensors(now=3000), 0, "re-alerted after a restart")
        self._seen("box", 4000)
        self.assertEqual(alert.check_sensors(now=4000), 1, "and its return is still reported")

    def test_a_sensor_that_died_while_the_server_was_down_is_reported(self):
        self._seen("box", 1000)
        alert.check_sensors(now=1000)       # persisted while it was alive
        self._restart()
        self.assertEqual(alert.check_sensors(now=1000 + 3600), 1)

    def test_nothing_for_a_sensor_never_seen_or_long_retired(self):
        self.assertEqual(alert.check_sensors(now=10 ** 9), 0)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "sensors.json")), "nothing to remember, nothing written")
        self._seen("old", 1000)
        self.assertEqual(alert.check_sensors(now=1000 + 8 * 86400), 0, "a sensor gone for a week is retired")
        self._seen("box", 1000 + 2 * 86400)
        self.assertEqual(alert.check_sensors(now=1000 + 8 * 86400), 1, "the control: six days silent is reported")
        self.assertEqual(self.sent[0]["sensor"], "box")

    def test_without_a_webhook_it_is_still_in_error_log(self):
        config.ALERT_WEBHOOK_URL = ""
        self._seen("box", 1000)
        self.assertEqual(alert.check_sensors(now=5000), 1)
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self.errors), 1)

    def test_the_alert_renders_with_the_shipped_and_a_custom_format(self):
        # Through read_config, not the raw line: the shipped value once held a '#', which the
        # reader takes for a comment, so every alert body was cut short into invalid JSON.
        read_config(os.path.join(ROOT, "maltrail.conf"))
        shipped = config.ALERT_FORMAT
        config.LOG_DIR, config.ALERT_WEBHOOK_URL = self.tmp, "http://127.0.0.1:9/hook"
        self._seen("box", 1000)
        contents = []
        alert.deliver = lambda content, channel: contents.append(content)
        alert.check_sensors(now=5000)
        config.ALERT_FORMAT = shipped

        def body(content):
            return notify._webhook(content, config.ALERT_FORMAT)[0]

        event = contents[0]
        text = body(event)
        self.assertRegex(__import__("json").loads(text)["text"], r'^high: 10\.0\.0\.9 -> box \(sensor silent since [-0-9: ]+ \(no heartbeat for 66 min\)\) \[SENSOR\] threat [0-9a-f]{8}$')
        config.ALERT_FORMAT = "%(sensor)s|%(severity)s|%(dst_ip)s|%(reference)s"
        self.assertEqual(body(event), "box|high|-|(liveness)")
        config.ALERT_FORMAT = "%(json)s"
        self.assertEqual(__import__("json").loads(body(event))["type"], "SENSOR")



class TestCorruptTimestamp(unittest.TestCase):
    """parse_event_line's contract is "-> dict, or None when it is not one" - never raise.

    A time field that does not start with a digit already fell back to timestamp 0. One that
    starts with a digit but does not parse raised ValueError instead, which the tail loop then
    swallowed as a blanket "Exception" and reported as a traceback under SHOW_DEBUG.
    """

    def _line(self, when):
        return ('"%s" box 10.0.0.5 4421 8.8.8.8 53 UDP DNS evil.biz "apt x (malware)" (static)'
                % when)

    def test_impossible_times_parse_to_zero(self):
        for when in ("2026-13-45 10:00:00.000000", "2026-01-01 99:99:99.000000",
                     "2026-02-30 10:00:00.000000", "0000-00-00 00:00:00.000000"):
            event = alert.parse_event_line(self._line(when))
            self.assertIsNotNone(event, "%r is still a well-formed event line" % when)
            self.assertEqual(event["timestamp"], 0, "%r must fall back, not raise" % when)

    def test_a_real_time_still_parses(self):
        event = alert.parse_event_line(self._line("2026-01-01 10:00:00.000000"))
        self.assertGreater(event["timestamp"], 0, "positive control: a real time still converts")



class CustomSeverityRegexTest(unittest.TestCase):
    """A REMOTE_SEVERITY_REGEX an operator wrote with only some of the low/medium/high groups."""

    def setUp(self):
        self._saved = config.REMOTE_SEVERITY_REGEX

    def tearDown(self):
        config.REMOTE_SEVERITY_REGEX = self._saved

    def test_a_regex_without_every_group_does_not_raise(self):
        config.REMOTE_SEVERITY_REGEX = r"(?P<high>malware)"
        self.assertEqual(severity_of("malware", "(static)"), "high")       # match.group("low") raised once
        self.assertEqual(severity_of("harmless info", "(static)"), "medium", "no match falls back to medium")


class CefEscapeTest(unittest.TestCase):
    """core/log.py:_cef_escape(), which the server's SYSLOG_SERVER auth events go through."""

    def test_special_characters_are_escaped(self):
        from core.log import _cef_escape
        self.assertEqual(_cef_escape("host.com/?a=b", extension=True), r"host.com/?a\=b")
        self.assertEqual(_cef_escape("evil|marker"), r"evil\|marker")
        self.assertEqual(_cef_escape("a\nb\rc"), "a b c")

    def test_plain_values_are_unchanged(self):
        from core.log import _cef_escape
        self.assertEqual(_cef_escape("plain.example.com"), "plain.example.com")
        self.assertEqual(_cef_escape("1.2.3.4", extension=True), "1.2.3.4")


class _QueueIsolation(unittest.TestCase):
    """Fresh outboxes without a delivery thread, so nothing races these tests for a queue."""

    def setUp(self):
        import shutil
        import tempfile

        class Parked(alert.Outbox):
            def __init__(self, ident):
                alert_outbox.__init__(self, ident)
                self.thread = True

        alert_outbox = alert.Outbox
        self._saved = (alert.Outbox, alert.MAX_ALERT_QUEUE, alert.log_error, config.ALERT_FORMAT, config.LOG_DIR, config.ALERT_WEBHOOK_URL, dict(alert._tail_saved))
        alert.Outbox = Parked
        alert._outboxes.clear()
        alert._tail_saved.update(at=0, sig=None)
        self.errors = []
        alert.log_error = lambda msg, single=False: self.errors.append(msg)
        config.ALERT_FORMAT, config.ALERT_WEBHOOK_URL = "%(json)s", "http://127.0.0.1:9/hook"
        self.tmp = config.LOG_DIR = tempfile.mkdtemp(prefix="mt_alertq_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def tearDown(self):
        alert.Outbox, alert.MAX_ALERT_QUEUE, alert.log_error, config.ALERT_FORMAT, config.LOG_DIR, config.ALERT_WEBHOOK_URL, tail_saved = self._saved
        alert._outboxes.clear()
        alert._tail_saved.update(tail_saved)


class DropReportTest(_QueueIsolation):
    """With a dead webhook the queue drops its oldest alerts. That was counted, and nowhere said:
    1,100 alerts went in, 1,000 came out, and error.log spoke only of failures and retries."""

    def test_the_drop_count_is_in_the_error_log(self):
        alert.MAX_ALERT_QUEUE = 3
        box = alert.outbox(channels.OLD_ID)
        box.failed("HTTP 503", now=1000)
        self.assertEqual(len(self.errors), 1)
        self.assertIn("0 dropped", self.errors[0], "the control: nothing dropped yet")
        for i in range(5):
            alert.send(alert.parse_event_line(event_line("d%d.biz" % i, "apt d (malware)")), hook())
        self.assertEqual(alert.delivery_status()["dropped"], 2)
        self.assertEqual(alert.delivery_status()["queued"], 3)
        self.assertEqual(box.queue[0]["event"]["trail"], "d2.biz", "the oldest go first")
        box.failed("HTTP 503", now=1010)
        self.assertEqual(len(self.errors), 2, "the first drop is told at the next retry, not an hour later")
        self.assertIn("3 alert(s) waiting, 2 dropped", self.errors[1])
        box.failed("HTTP 503", now=1020)
        self.assertEqual(len(self.errors), 2, "and then paced")
        box.recovered()
        self.assertIn("2 alert(s) were dropped", self.errors[2])

    def test_a_recovery_without_drops_says_nothing_of_them(self):
        box = alert.outbox(channels.OLD_ID)
        box.failed("HTTP 503", now=1000)
        box.recovered()
        self.assertNotIn("dropped", self.errors[1])


class ResumeTest(_QueueIsolation):
    """A restart started the tailer at the end of today's log, so a high event written while the
    server was down (a local sensor writes the log itself) was never alerted, and the in-memory
    queue was lost. alerts.json keeps the position and the queue; a resume needs today's file with
    the same inode, and alerts on at most MAX_ALERT_QUEUE events."""

    @classmethod
    def setUpClass(cls):
        read_config(os.path.join(ROOT, "maltrail.conf"))   # the shipped severity regex: "(malware)" is high

    def setUp(self):
        _QueueIsolation.setUp(self)
        config.ALERT_SEVERITY, config.ALERT_THROTTLE = "high", 0
        alert._throttle.clear()
        self.sent = []
        self._send = alert.send
        alert.send = lambda event, channel, threat=None: (self.sent.append(event["trail"]), True)[1]
        self.path = alert._log_path()

    def tearDown(self):
        alert.send = self._send
        _QueueIsolation.tearDown(self)

    def _append(self, *trails):
        with open(self.path, "a") as f:
            for trail in trails:
                f.write(event_line(trail, "apt r (malware)") + "\n")

    def _run_then_stop(self):
        """A server run: start, see `before.biz` alerted, persist, stop."""
        state = alert._load_tail()
        alert._tail_once(state)
        self._append("before.biz")
        alert._tail_once(state)
        self.assertEqual(self.sent, ["before.biz"], "the control: the live tail alerts")
        self.assertTrue(alert._save_tail(state, now=10 ** 9))
        del self.sent[:]
        return state

    def test_an_event_written_while_down_is_alerted_once(self):
        self._run_then_stop()
        self._append("while-down.biz")
        state = alert._load_tail()
        alert._tail_once(state)
        self.assertEqual(self.sent, ["while-down.biz"], "the event written while the server was down")
        self.assertTrue(any("resuming" in _ for _ in self.errors))

    def test_without_a_saved_position_it_still_starts_at_the_end(self):
        self._append("old.biz")
        state = alert._load_tail()
        alert._tail_once(state)
        self.assertEqual(self.sent, [])

    def test_another_inode_is_not_resumed(self):
        self._run_then_stop()
        os.rename(self.path, self.path + ".1")
        self._append("x.biz", "y.biz")
        state = alert._load_tail()
        alert._tail_once(state)
        self.assertEqual(self.sent, [], "a rotated file was replayed")

    def _stopped_on(self, days):
        """The server stopped `days` ago after before.biz; late.biz went to that day's log after it."""
        state = self._run_then_stop()
        self._append("late.biz")
        path = alert._log_path(time.time() - days * 86400)
        os.rename(self.path, path)
        import json as _json
        with open(os.path.join(self.tmp, alert.TAIL_STATE_FILE), "w") as f:
            _json.dump({"path": path, "inode": state["inode"], "offset": state["offset"], "queues": {}}, f)
        self._append("today.biz")
        state = alert._load_tail()
        alert._tail_once(state)
        return self.sent

    def test_a_restart_across_midnight_loses_nothing(self):
        self.assertEqual(self._stopped_on(1), ["late.biz", "today.biz"])

    def test_an_older_day_is_not_replayed(self):
        self.assertEqual(self._stopped_on(3), ["today.biz"])

    def test_the_end_of_a_day_is_read_after_midnight(self):
        noon = time.localtime()[:3] + (12, 0, 0, 0, 0, -1)          # after 23:00 the last step would be a second midnight
        state, now = alert._load_tail(), time.mktime(noon)
        alert._tail_once(state, now)
        self._append("last-second.biz")
        tomorrow = alert._log_path(now + 86400)
        with open(tomorrow, "w") as f:
            f.write(event_line("new-day.biz", "apt r (malware)") + "\n")
        alert._tail_once(state, now + 86400)
        self._append("late.biz")
        alert._tail_once(state, now + 86401)
        self.assertEqual(self.sent, ["last-second.biz", "new-day.biz", "late.biz"])
        alert._tail_once(state, now + 86400 + alert.PREVIOUS_LOG_PERIOD + 1)
        self.assertNotIn("previous", state, "yesterday's log is let go after an hour")

    def test_a_restart_does_not_send_a_throttled_alert_again(self):
        config.ALERT_THROTTLE = 86400
        self._run_then_stop()
        alert._throttle.clear()
        self._append("before.biz", "spare-name.biz")            # one malware, one threat
        with open(self.path, "a") as f:
            f.write(event_line("other.biz", "apt x (malware)") + "\n")
        alert._tail_once(alert._load_tail())
        self.assertEqual(self.sent, ["other.biz"])

    def test_the_name_that_got_through_is_told_after_the_ones_that_did_not(self):
        config.ALERT_THROTTLE = 86400
        self._append('"one.biz (NXDOMAIN)"')
        state = {"path": None, "offset": 0}
        alert._tail_once(state)
        self._append('"two.biz (NXDOMAIN)"', '"three.biz (refused)"', '"four.biz (connected 203.0.113.9:443)"', '"five.biz (connected 203.0.113.9:443)"')
        alert._tail_once(state)
        self.assertEqual(self.sent, ["two.biz (NXDOMAIN)", "four.biz (connected 203.0.113.9:443)"])

    def test_the_resume_is_capped(self):
        self._run_then_stop()
        alert.MAX_ALERT_QUEUE = 3
        self._append(*("r%d.biz" % i for i in range(10)))
        state = alert._load_tail()
        alert._tail_once(state)
        self.assertEqual(self.sent, ["r0.biz", "r1.biz", "r2.biz"])
        self.assertTrue(any("stopped at 3 alert(s)" in _ for _ in self.errors))
        self._append("live.biz")
        alert._tail_once(state)
        self.assertEqual(self.sent[3:], ["live.biz"], "after the cap the live tail goes on")

    def test_the_pending_queue_survives_a_restart(self):
        alert.send = self._send
        state = alert._load_tail()
        alert._tail_once(state)
        self._append("pending.biz")
        alert._tail_once(state)
        self.assertEqual(len(alert.outbox(channels.OLD_ID).queue), 1)
        alert._save_tail(state, now=10 ** 9)
        alert._outboxes.clear()
        alert._load_tail()
        self.assertEqual(len(alert.outbox(channels.OLD_ID).queue), 1, "the waiting alert was lost with the process")
        self.assertEqual(alert.outbox(channels.OLD_ID).queue[0]["event"]["trail"], "pending.biz")

    def test_saving_is_throttled(self):
        state = alert._load_tail()
        self.assertTrue(alert._save_tail(state, now=1000))
        state["offset"] = 1
        self.assertFalse(alert._save_tail(state, now=1001))
        self.assertTrue(alert._save_tail(state, now=1000 + alert.TAIL_SAVE_PERIOD))
        self.assertFalse(alert._save_tail(state, now=2000), "nothing changed, nothing written")

    def test_a_message_is_saved_at_once(self):
        # a restart within TAIL_SAVE_PERIOD sent it again
        alert.send = self._send
        state = alert._load_tail()
        self.assertTrue(alert._save_tail(state, now=1000))
        alert._tail_once(state)     # starts at the end of the log
        self._append("urgent.biz")
        alert._tail_once(state)
        self.assertTrue(alert._save_tail(state, now=1001))

    def test_the_end_of_the_server_saves_what_was_sent(self):
        alert.send = self._send
        state = alert._load_tail()
        alert._tail_once(state)     # starts at the end of the log
        self._append("once.biz")
        self.assertEqual(alert._tail_once(state), 1)
        alert._save_tail(state)
        box = alert.outbox(channels.OLD_ID)
        box.done(box.queue[0], "sent")
        lock, alert._tail_lock, alert._tail["state"] = alert._tail_lock, alert.threading.Lock(), state
        try:
            alert.keep()
        finally:
            alert._tail_lock, alert._tail["state"] = lock, None
        alert._outboxes.clear()
        alert._throttle.clear()
        self.assertEqual(alert._tail_once(alert._load_tail()), 0)
        self.assertEqual(len(alert.outbox(channels.OLD_ID).queue), 0, "a message that was delivered is sent again")


class LandedTest(_QueueIsolation):
    """What a channel gets beyond its severity: what is new, no noise, and got through - also when the
    proof comes with a later line. Summaries and mutes."""

    setUpClass = ResumeTest.setUpClass

    def setUp(self):
        _QueueIsolation.setUp(self)
        import json
        self._more = dict((_, config.get(_)) for _ in ("ALERT_CHANNELS", "ALERT_MUTED", "ALERT_THROTTLE", "ALERT_WEBHOOK_URL"))
        config.ALERT_CHANNELS = [json.dumps({"id": "one", "kind": "webhook", "name": "one", "severity": "high", "landed": True, "sensors": True, "summary": "08:00", "settings": {"url": "http://127.0.0.1:9/"}}),
                                 json.dumps({"id": "two", "kind": "webhook", "name": "two", "severity": "high", "landed": False, "settings": {"url": "http://127.0.0.1:9/"}})]
        config.ALERT_WEBHOOK_URL, config.ALERT_MUTED, config.ALERT_THROTTLE = None, None, 86400
        for each in (alert._throttle, alert._watched, alert._summaries):
            each.clear()
        alert._day.update(date=None, day=None, previous=None); alert._known.update(date=None, keys=None)
        self.now = time.time()
        self.today = time.strftime("%Y-%m-%d", time.localtime(self.now))

    def tearDown(self):
        config.update(self._more)
        _QueueIsolation.tearDown(self)

    def _line(self, trail, info="ipinfo (suspicious)", src="10.0.0.5", date=None, kind="HTTP", port=80):
        return '"%s 10:00:00.000000" box %s 4421 8.8.8.8 %d TCP %s "%s" "%s" (static)' % (date or self.today, src, port, kind, trail, info)

    def _got(self, ident):
        return [_["event"]["trail"] for _ in alert.outbox(ident).queue]

    def test_a_low_one_that_got_through_and_is_new_is_told(self):
        self.assertFalse(alert.process(self._line("8.8.8.8", kind="IP")))
        self.assertEqual(alert.check_landed(), 0, "how it ended is not known yet")
        alert.process(self._line("8.8.8.8 (connected 8.8.8.8:80)", kind="IP"))
        self.assertEqual(alert.check_landed(), 1)
        self.assertEqual(alert.check_landed(), 0, "once")
        self.assertEqual((len(self._got("one")), self._got("two")), (1, []))

    def test_what_was_seen_before_is_not(self):
        yesterday = time.strftime("%Y-%m-%d", time.localtime(self.now - 86400))
        with open(os.path.join(self.tmp, yesterday + ".log"), "w") as f:
            f.write(self._line("api.example", date=yesterday) + "\n")
        alert.process(self._line("api.example"))
        alert.process(self._line("new.example"))
        self.assertEqual(alert.check_landed(), 1)
        self.assertEqual(self._got("one"), ["new.example"])

    def test_a_refused_one_is_not_and_is_let_go(self):
        alert.process(self._line("8.8.4.4 (refused)", kind="IP"))
        self.assertEqual(alert.check_landed(), 0)
        self.assertEqual(alert.check_landed(self.now + alert.LANDED_WAIT + 5), 0)
        self.assertFalse(alert._watched)

    def test_a_stranger_who_got_nothing_rings_no_phone(self):
        config.ALERT_CHANNELS = [_.replace('"severity": "high"', '"severity": "low"') for _ in config.ALERT_CHANNELS]
        line = '"%s 10:00:0%d.000000" box 198.51.100.7 4421 10.0.0.2 80 TCP URL "a.example(/%d) (HTTP %d)" "web shells (malicious)" (static)'
        self.assertFalse(alert.process(line % (self.today, 1, 1, 404)))
        self.assertTrue(alert.process(line % (self.today, 2, 2, 200)), "the one that got through, and the first must not have used up its message")
        self.assertFalse(alert.process(self._line("(x).cc", "domain (suspicious)", kind="DNS")))
        self.assertTrue(alert.process(self._line("c2.example", "dynamic domain (suspicious)", kind="DNS")))
        self.assertEqual(len(self._got("one")), 2)

    def test_a_high_one_is_told_once_to_each(self):
        for _ in range(3):
            alert.process(self._line("evil.example", "apt x (malware)"))
        alert.check_landed()
        self.assertEqual((self._got("one"), self._got("two")), (["evil.example"], ["evil.example"]))

    def test_a_known_false_alarm_is_not_told(self):
        from core import community
        self.addCleanup(setattr, community, "false_alarms", community.false_alarms)
        community.false_alarms = lambda: {"evil.example": "used by many programs", "10.0.0.9": ""}
        alert.process(self._line("(www).evil.example", "apt x (malware)"))
        self.assertEqual(self._got("two"), [])
        self.assertIn("nothing found", alert.summary(self.today, alert._day["day"])["title"])
        alert.process(self._line("evil.example", "apt x (malware)").replace("(static)", "(custom)"))
        alert.process(self._line("other.example", "apt x (malware)"))
        self.assertEqual(self._got("two"), ["evil.example", "other.example"], "the control: one's own trail, and another one")

    def test_a_muted_one_is_not_told(self):
        config.ALERT_MUTED = ["10.0.0.5;evil.example"]
        alert.process(self._line("evil.example", "apt x (malware)"))
        alert.process(self._line("evil.example", "apt x (malware)", src="10.0.0.6"))
        self.assertEqual(len(self._got("two")), 1, "the control: another device is")

    def test_muting_a_name_under_a_listed_tld_mutes_that_name(self):
        config.ALERT_MUTED = ["10.0.0.5;next-tv.xyz"]
        for trail in ("(next-tv).xyz", "(evil-c2).xyz"):
            alert.process(self._line(trail, "apt x (malware)", kind="DNS"))
        self.assertEqual(self._got("two"), ["(evil-c2).xyz"])
        self.assertIn("mute=10.0.0.5%3Bevil-c2.xyz", alert.outbox("two").queue[0]["text"])

    def test_the_summary_names_every_high_one_and_a_device_once(self):
        # 2026-12-22: it named three low rows, and the lockbit and asyncrat lookups were only counted
        day = alert.verdict.Day()
        for i in range(12):
            day.add(alert.parse_event_line(self._line("low%d.example" % i, "ipinfo (suspicious)", src="10.0.0.%d" % (20 + i))))
        for i in range(7):
            day.add(alert.parse_event_line(self._line("pua%d.example (resolved 0.0.0.0, no connection)" % i, "android pua (suspicious)", src="10.0.0.8", kind="DNS", port=53)))
        day.add(alert.parse_event_line(self._line("lock.example (NXDOMAIN)", "lockbit (malware)", kind="DNS", port=53)))
        lines = alert.summary(self.today, day)["text"].split("\n")
        self.assertEqual("high: 10.0.0.5 asked for lock.example (lockbit (malware)). The name does not exist", lines[0])
        self.assertIn("medium: 10.0.0.8 asked for pua0.example (android pua (suspicious)) and 6 more. Blocked by a DNS filter", lines)

    def test_the_summary_comes_once_a_day_at_its_time(self):
        yesterday = time.strftime("%Y-%m-%d", time.localtime(self.now - 86400))
        with open(os.path.join(self.tmp, yesterday + ".log"), "w") as f:
            f.write(self._line("evil.example", "apt x (malware)", date=yesterday) + "\n" + self._line("seven.example", date=yesterday) + "\n")
        at = lambda clock: time.mktime(time.strptime("%s %s" % (self.today, clock), "%Y-%m-%d %H:%M"))
        self.assertEqual(alert.check_summaries(at("07:00")), 0, "too early")
        self.assertEqual(alert.check_summaries(at("08:01")), 1)
        self.assertEqual(alert.check_summaries(at("08:02")), 0, "once")
        content = alert.outbox("one").queue[0]
        self.assertEqual(content["title"], "%s: 2 threats, 2 of them new and got through" % yesterday)
        self.assertTrue(content["text"].startswith("high: 10.0.0.5 contacted evil.example"), content["text"])

    def test_tor_exits_count_as_one_in_the_summary_and_a_few_not_at_all(self):
        for count, expected in ((4, 0), (5, 1)):
            day = alert.verdict.Day()
            for i in range(count):
                day.add(alert.parse_event_line(self._line("198.51.100.%d" % i, "tor exit node (suspicious)", src="198.51.100.%d" % i, kind="IP")))
            self.assertEqual(alert.summary(self.today, day)["fields"][1], ("Medium", "%d" % expected))

    def test_a_channel_set_up_after_its_time_waits_for_tomorrow(self):
        self.assertEqual(alert.check_summaries(time.mktime(time.strptime(self.today + " 09:00", "%Y-%m-%d %H:%M"))), 0)
        self.assertEqual(alert.check_summaries(time.mktime(time.strptime(self.today + " 09:01", "%Y-%m-%d %H:%M"))), 0)


if __name__ == "__main__":
    unittest.main()
