# coding: utf-8
"""The two severity classifiers must agree.

Severity is computed twice, in two languages, from two different inputs:

  * REMOTE_SEVERITY_REGEX -> core/log.py:severity_of() and sensor/src/output.rs:severity_for(),
    which produce the `severity` field in JSON logs, the CEF/syslog priority, and the alert
    threshold; and
  * severityOf() in html/js/engine.js, which ranks the dashboard.

Nothing compared them, and they drifted twice. 307e0e8 ranked the sensor's own guesses below feed
hits in the dashboard only, so "long domain (suspicious)" read LOW on screen and alerted as
MEDIUM - the noisiest heuristic in the product paging whoever set ALERT_SEVERITY=medium. Then the
#19622 fix capped the IoT dropper at MEDIUM in the dashboard while the regex still called it HIGH,
leaving two green tests asserting opposite severities for one event.

The regex could not express the dashboard's rule at all until it was given the reference:
"(heuristic)" versus "(static)" is what "corroborated" means, and severity_for() only ever saw the
info. It sees both now, and this file is the guard.

The heuristic verdicts are DISCOVERED from the sensor source rather than listed here, so a new one
cannot quietly arrive on one side only.
"""

import io
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import verdict                                                    # noqa: E402
from core.log import severity_of                                            # noqa: E402
from core.settings import config, read_config                              # noqa: E402

MAIN_JS = os.path.join(ROOT, "html", "js", "main.js")
ENGINE_JS = os.path.join(ROOT, "html", "js", "engine.js")   # the policy block moved here with the aggregator
SENSOR_SRC = os.path.join(ROOT, "sensor", "src")

# info, reference - the verdicts whose ranking someone actually argued about
CASES = [
    ("potential iot-malware download (suspicious)", "(heuristic)"),
    ("potential infection (suspicious)", "(heuristic)"),
    ("potential port scanning (suspicious)", "(heuristic)"),
    ("long domain (suspicious)", "(heuristic)"),
    ("long domain (suspicious) (+5 more)", "(heuristic)"),   # a summary: the count is no part of the verdict
    ("sinkhole response (malware)", "(heuristic)"),
    ("malware", "abuse.ch"),
    ("phishing", "openphish"),
    ("known attacker", "blocklist.de"),
    ("bad reputation", "x"),
    ("bad reputation (tor node)", "x"),
    ("spammer", "x"),
    ("crawler", "x"),
    ("cobaltstrike (malware)", "(feed)"),
    ("gophish (malicious)", "(feed)"),
    ("ek clearfake (malicious)", "(static)"),
    ("ipinfo (suspicious)", "(static)"),
    ("domain (suspicious)", "(static)"),
    ("domain (suspicious) (+7 more)", "(static)"),
    ("dynamic domain (suspicious)", "(static)"),
    ("ipinfo (suspicious)", "(remote custom)"),
    ("pua (suspicious)", "(static)"),
    ("crypto mining (suspicious)", "(static)"),
    ("mass scanner", "(static)"),
    ("potential malware site", "x"),
    ("malware distribution", "x"),
    ("c2 cert", "x"),
    ("internal watchlist (custom)", "(custom)"),
]


# a request with the name of a malware in it: type, source, destination, trail, reference -> severity. The same in sensor/src/output.rs
REQUESTS = [
    ("URL", "45.146.55.185", "192.168.0.200", "(a.example)/systembc/password.php (HTTP 404)", "(static)", "medium"),
    ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php", "(static)", "medium"),
    ("URL", "172.71.247.142,2a02:8388::9", "10.0.0.1,10.0.0.2", "/systembc/password.php (HTTP 500)", "(static)", "medium"),
    ("UA", "2a02:8388::9", "fd00::1", "evil agent", "(static)", "medium"),
    ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php (HTTP 200)", "(static)", "high"),       # it is there
    ("URL", "45.146.55.185", "192.168.0.200", "/systembc/password.php (HTTP 404)", "(custom)", "high"),       # the user's own
    ("URL", "192.168.0.7", "45.146.55.185", "/systembc/password.php (HTTP 404)", "(static)", "high"),         # from inside
    ("URL", "192.168.0.7", "192.168.0.200", "/systembc/password.php (HTTP 404)", "(static)", "high"),
    ("URL", "45.146.55.185", "8.8.8.8", "/systembc/password.php (HTTP 404)", "(static)", "high"),             # maybe a server of ours that is infected
    ("DNS", "45.146.55.185", "192.168.0.200", "evil.example", "(static)", "high"),
    ("IP", "45.146.55.185", "192.168.0.200", "45.146.55.185", "(static)", "high"),
    ("URL", "-", "192.168.0.200", "/systembc/password.php", "(static)", "high"),
]


def _node():
    for candidate in ("node", "nodejs"):
        for directory in os.environ.get("PATH", "").split(os.pathsep):
            if directory and os.access(os.path.join(directory, candidate), os.X_OK):
                return candidate
    return None


def _sensor_verdicts():
    """Every literal '... (suspicious)' / '... (malware)' info the sensor can emit."""

    found = set()
    pattern = re.compile(r'"([a-z][^"]*\((?:suspicious|malware)\))"')
    for base, _dirs, names in os.walk(SENSOR_SRC):
        for name in names:
            if not name.endswith(".rs"):
                continue
            with io.open(os.path.join(base, name), encoding="utf8") as handle:
                for hit in pattern.findall(handle.read()):
                    found.add(hit)
    return sorted(found)


class SeverityParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read_config(os.path.join(ROOT, "maltrail.conf"))
        if not config.REMOTE_SEVERITY_REGEX:
            raise unittest.SkipTest("maltrail.conf ships no REMOTE_SEVERITY_REGEX")
        cls.node = _node()
        cls.verdicts = _sensor_verdicts()

    def _ui(self, cases):
        if not self.node:
            self.skipTest("needs node to evaluate severityOf()")
        with io.open(ENGINE_JS, encoding="utf8") as handle:
            js = handle.read()
        found = re.search(r"  // Severity is a POLICY.*?function severityOf\(info, ref\) \{.*?\n  \}\n", js, re.S)
        self.assertTrue(found, "could not find severityOf() and its policy block in engine.js")
        script = found.group(0) + """
var NAMES = ["", "low", "medium", "high"];
var out = [];
%s.forEach(function (c) { out.push(NAMES[severityOf(c[0], c[1])]); });
console.log(JSON.stringify(out));
""" % json.dumps([list(c) for c in cases])
        raw = subprocess.check_output([self.node, "-e", script], stderr=subprocess.STDOUT)
        return json.loads(raw.decode("utf8", "replace").strip().splitlines()[-1])

    def _compare(self, cases):
        ui = self._ui(cases)
        rows = []
        for (info, reference), expected in zip(cases, ui):
            got = severity_of(info, reference)
            if got != expected:
                rows.append("%-46s %-12s dashboard=%-7s alert=%s" % (info, reference, expected, got))
        return rows

    def test_a_request_from_outside_is_no_infection(self):
        rows = [["t", "box", src, "1", dst, "80", "TCP", kind, trail, "systembc (malware)", reference] for kind, src, dst, trail, reference, _ in REQUESTS]
        expected = [_[5] for _ in REQUESTS]
        names = ("src_ip", "dst_ip", "type", "trail", "info", "reference")
        events = [dict(zip(names, (row[2], row[4], row[7], row[8], row[9], row[10]))) for row in rows]
        self.assertEqual([verdict.severity(_) for _ in events], expected)
        self.assertEqual(verdict.severity(dict(events[0], info="ipinfo (suspicious)")), "low")
        with io.open(os.path.join(ROOT, "sensor", "src", "output.rs"), encoding="utf8") as handle:
            sensor = re.sub(r"\( | ?,? \)", lambda _: _.group(0).strip(" ,"), re.sub(r"\s+", " ", handle.read()))
        for kind, src, dst, trail, reference, severity in REQUESTS:
            self.assertIn('("%s", "%s", "%s", "%s", "%s", Severity::%s)' % (kind, src, dst, trail, reference, severity.capitalize()), sensor)
        if not self.node:
            self.skipTest("needs node")
        script = """
global.self = global; require(%s); const E = global.MT_ENGINE; E.setSeverity(%s);
const rows = %s, NAMES = ["", "low", "medium", "high"];
const one = (list) => { const t = E.aggregateRows(list).threats; return t.map((x) => NAMES[x.sev]); };
console.log(JSON.stringify([rows.map((r) => NAMES[E.severityOfRow(r)]), one([rows[1]]), one([rows[1], rows[4]]), one([rows[4], rows[1]]),
  [E.aggregateRows([rows[1], rows[4]]), E.mergeRows(E.aggregateRows([rows[1]]), [rows[4]])].map((a) => [a.sevCount[2], a.sevCount[3], a.sevHours[2][10], a.sevHours[3][10]])]));
""" % (json.dumps(ENGINE_JS), json.dumps(config.REMOTE_SEVERITY_REGEX), json.dumps([[str(_) for _ in row] for row in rows]).replace('"t"', '"2026-12-29 10:00:00.000000"'))
        out = subprocess.run([self.node, "-e", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), [expected, ["medium"], ["high"], ["high"], [[0, 1, 0, 2]] * 2])
        day = verdict.Day()
        self.assertTrue(day.add(dict(events[1], time="2026-12-29 10:00:00", src_port="1", dst_port="80", proto="TCP")).medium)
        threat = day.add(dict(events[4], time="2026-12-29 10:00:01", src_port="1", dst_port="80", proto="TCP"))
        self.assertFalse(threat.medium or threat.low)               # one got through

    def test_the_argued_cases_agree(self):
        rows = self._compare(CASES)
        self.assertEqual(rows, [],
                         "the dashboard and REMOTE_SEVERITY_REGEX disagree on %d verdict(s). An "
                         "event that reads LOW on screen and pages as MEDIUM is the bug this file "
                         "exists to catch:\n  %s" % (len(rows), "\n  ".join(rows)))

    def test_a_lookup_of_the_own_address_or_a_cheap_ending_is_low(self):
        for info, expected in (("ipinfo (suspicious)", "low"), ("domain (suspicious) (+7 more)", "low"), ("dynamic domain (suspicious)", "medium"),
                               ("pua (suspicious)", "medium"), ("c2 domain (malware)", "high")):
            self.assertEqual((info, severity_of(info, "(static)")), (info, expected))

    def test_every_heuristic_the_sensor_emits_agrees(self):
        # Discovered from sensor/src, so a heuristic added on one side shows up here rather than in
        # somebody's pager at 3am.
        self.assertGreater(len(self.verdicts), 10,
                           "found only %d heuristic verdict(s) in %s - the extraction broke, and a "
                           "test that examines nothing passes" % (len(self.verdicts), SENSOR_SRC))
        rows = self._compare([(info, "(heuristic)") for info in self.verdicts])
        self.assertEqual(rows, [],
                         "%d of the sensor's own verdicts are ranked differently by the dashboard "
                         "and by REMOTE_SEVERITY_REGEX:\n  %s" % (len(rows), "\n  ".join(rows)))

    def test_the_fallback_matches_the_shipped_regex(self):
        """engine.js carries the shipped regex for when no server substituted one.

        That is a second copy, which is the thing this whole change is trying to stop existing. It
        is unavoidable - a dashboard opened from disk, or the static demo, has no server to ask -
        so it is guarded instead: if maltrail.conf's regex is tuned and this is not, a file:// or
        demo dashboard ranks by yesterday's policy and nothing says so.
        """
        with io.open(ENGINE_JS, encoding="utf8") as handle:
            js = handle.read()
        found = re.search(r'var SEVERITY_FALLBACK = "(.*?)";\n', js)
        self.assertTrue(found, "SEVERITY_FALLBACK is gone from engine.js")
        fallback = json.loads('"%s"' % found.group(1))
        self.assertEqual(fallback, config.REMOTE_SEVERITY_REGEX,
                         "engine.js's SEVERITY_FALLBACK has drifted from maltrail.conf's "
                         "REMOTE_SEVERITY_REGEX:\n  conf:     %s\n  fallback: %s"
                         % (config.REMOTE_SEVERITY_REGEX, fallback))

    def test_a_guess_never_outranks_a_feed_hit(self):
        # The property underneath both rules: nothing the sensor concluded on its own reaches the
        # rank of something a feed actually listed.
        for info in self.verdicts:
            if info.endswith("(malware)"):
                continue        # a corroborated heuristic (sinkhole response) is not a guess
            if info == "potential malware infection (suspicious)":
                self.assertEqual(severity_of(info, "(heuristic)"), "high")
                continue        # two different signs of one device within a day (sensor/src/heuristics/device.rs)
            self.assertIn(severity_of(info, "(heuristic)"), ("low", "medium"),
                          "%r is ranked as high as a feed hit" % info)


if __name__ == "__main__":
    unittest.main()
