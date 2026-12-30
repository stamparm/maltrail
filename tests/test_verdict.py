# coding: utf-8
"""core/verdict.py must say what the dashboard says.

The dashboard decides in JavaScript whether a threat got through (landed), whether it is background
noise (isNoise) and the sentence for it (verdictOf); core/verdict.py is the server's copy, for alerts.
Two copies drift, so the page's own code - html/js/engine.js, PapaParse and the functions out of
main.js, not a transcript of them - runs here under node on the same log text, and the answers are
compared threat by threat, after every chunk of the log rather than only at its end.
"""

import csv
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import verdict                                                    # noqa: E402
from core.alert import parse_event_line                                     # noqa: E402
from core.settings import config, read_config                               # noqa: E402

NODE = shutil.which("node") or shutil.which("nodejs")
JS_DIR = os.path.join(ROOT, "html", "js")

FUNCTIONS = ("isPubIP", "isPrivIP", "fromOutside", "spoke", "landed", "verdictOf", "hostText", "answerKey", "facts", "httpCodes", "outcomes",
             "isResolver", "dnsResolver", "evSec", "askedBy", "askedFor", "whoAsked", "echoes", "readableTrail", "aliasOf")
VARS = ("HTTP_CODE_RE", "OUTCOME_TRAIL_RE", "ASKED_RE", "OUTCOMES", "ASK_WAIT_SECS", "_answers", "IP_ALIASES")

DRIVER = r"""
var input = %s, E = self.MT_ENGINE, _dataVer = 0;
var setList = E.setList, normTrail = E.normTrail, isNoise = function (t) { return E.isNoise(t) || E.isBackground(t, state._mine); }, state = { aliases: input.names };
E.setSeverity(input.severity);
%s
var agg = E.aggregateRows([]), out = [];
input.chunks.forEach(function (text) {
  agg = E.mergeRows(agg, E.parseEvents(text)); state.all = agg.threats; _dataVer++; whoAsked();
  var now = {};
  agg.threats.forEach(function (t) { var v = verdictOf(t); now[t.key] = [landed(t), isNoise(t), v[1] + ". " + v[2]]; });
  out.push(now);
});
console.log(JSON.stringify(out));
"""


def _read(name):
    with io.open(os.path.join(JS_DIR, name), encoding="utf8") as handle:
        return handle.read()


def _script(data, override):
    main, engine = _read("main.js"), _read("engine.js")
    parts = []
    for name in VARS:
        parts.append(re.search(r"\n  var %s = .*" % name, main).group(0))
    for name in FUNCTIONS:
        parts.append(re.search(r"\n  function %s\(.*?(?=\n  [^ }])" % name, main, re.S).group(0))
    # Grouping a flood into one row needs the whole day, so the server keeps its sources apart (see
    # verdict.py); the page's own code does too once the threshold is out of reach.
    engine, changed = re.subn(r"FLOOD_THRESH = 50\b", "FLOOD_THRESH = 1e9", engine)
    engine, tor = re.subn(r"TOR_THRESH = 5\b", "TOR_THRESH = 1e9", engine)
    engine, bots = re.subn(r"BOTNET_THRESH = 10\b", "BOTNET_THRESH = 1e9", engine)
    assert changed == tor == bots == 1, "FLOOD_THRESH moved, so floods are compared as one row"
    papa = "(function (exports, module, define) { %s\n}).call(globalThis);" % _read("thirdparty.min.js")
    return "\n".join(("var self = globalThis;", papa, engine, DRIVER % (data, "".join(parts) + "\n" + override)))


def javascript(chunks, names=None, override=""):
    """[{threat key: [landed, noise, sentence]}], one per chunk, by the page's code."""

    data = json.dumps({"chunks": chunks, "names": names or {}, "severity": config.REMOTE_SEVERITY_REGEX})
    # the script goes in on stdin: it is over the size one argument may have
    proc = subprocess.Popen([NODE, "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = proc.communicate(_script(data, override).encode("utf8"))
    if proc.returncode:
        raise AssertionError("node failed: %s" % err.decode("utf8", "replace")[-2000:])
    return json.loads(out.decode("utf8"))


def python(chunks, names=None):
    day, out = verdict.Day(), []
    for text in chunks:
        for line in text.split("\n"):
            event = parse_event_line(line) if line else None
            if event:
                day.add(event)
        out.append(dict((key, [verdict.landed(_), verdict.is_noise(_) or verdict.is_background(_), verdict.sentence(_, names)]) for key, _ in day.threats.items()))
    return out


def differences(chunks, names=None, override=""):
    retval = []
    for i, (theirs, ours) in enumerate(zip(javascript(chunks, names, override), python(chunks, names))):
        for key in sorted(set(theirs) | set(ours)):
            if theirs.get(key) != ours.get(key):
                retval.append("chunk %d, %r:\n    js     %s\n    python %s" % (i, key, theirs.get(key), ours.get(key)))
    return retval


def row(src, dst, dport, proto, kind, trail, info="x (malicious)", ref="(static)", sport="40000", at="10:00:00.000000"):
    out = io.StringIO()
    csv.writer(out, delimiter=" ", lineterminator="").writerow(["2026-01-02 " + at, "box", src, sport, dst, dport, proto, kind, trail, info, ref])
    return out.getvalue()


OUT, IN, DNS, WEB = "198.51.100.7", "10.0.0.2", "10.0.0.53", "203.0.113.9"

# One line per threat unless it says otherwise; every threat has a trail of its own
CASES = [
    row("-", "198.51.100.77", "-", "-", "IP", "198.51.100.77", "x (malware) (retro, seen since 2025-12-01 10:00:00)", sport="-"),      # core/listing.py
    # at our server
    row(OUT, IN, "80", "TCP", "URL", "a.example(/1) (HTTP 200)", "a scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "b.example(/1) (HTTP 404)", "b scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "b.example(/2) (HTTP 200)", "b scan (suspicious)", "(heuristic)"),            # the one that worked, later
    row(OUT, IN, "80", "TCP", "URL", "c.example(/1) (HTTP 404)", "c scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "c.example(/2) (HTTP 500)", "c scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "c2.example(/1) (HTTP 403)", "c2 scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "c2.example(/upload/view.php)", "c2 scan (suspicious)", "(heuristic)"),        # the one nobody saw the answer to
    row("10.0.0.5", "10.0.0.1", "445", "TCP", "PORT", "445", "potential infection (suspicious)", "(heuristic)"),    # a SYN, not a connection
    row("10.0.0.6", OUT, "23", "TCP", "IP", "10.0.0.6 (beacon to 203.0.113.9:443, port 23 on many hosts)", "potential malware infection (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "d.example(/1) (HTTP 302)", "d scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "d2.example(/1) (HTTP 404)", "d2 scan (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "URL", "e.example(/1)", "e scan (suspicious)", "(heuristic)"),
    row("198.51.100.30", IN, "80", "TCP", "URL", "h1.example(/a)/shell.php (HTTP 404)", "web shells (malicious)"),
    row("198.51.100.30", IN, "80", "TCP", "URL", "h1.example(/a)/c99.php (HTTP 200)", "web shells (malicious)"),
    # one attacker, one finding, two sites of ours; a host of ours that does the same is asked site by site
    row(OUT, IN, "80", "TCP", "URL", "h1.example(/.git/head) (HTTP 404)", "config file access (suspicious)", "(heuristic)"),
    row("172.71.1.1," + OUT, IN, "80", "TCP", "URL", "h2.example(/.git/head) (HTTP 200)", "config file access (suspicious)", "(heuristic)"),
    row("2001:db8::7", IN, "80", "TCP", "URL", "h1.example(/.git/head) (HTTP 404)", "config file access (suspicious)", "(heuristic)"),
    row("2001:db8::7", IN, "80", "TCP", "URL", "h2.example(/.git/head) (HTTP 404)", "config file access (suspicious)", "(heuristic)"),
    row("10.0.0.5", WEB, "80", "TCP", "URL", "h1.example(/.git/head) (HTTP 404)", "config file access (suspicious)", "(heuristic)"),
    row("10.0.0.5", WEB, "80", "TCP", "URL", "h2.example(/.git/head) (HTTP 404)", "config file access (suspicious)", "(heuristic)"),
    row("2001:db8::1", IN, "80", "TCP", "URL", "f.example(/1) (HTTP 403)"),
    row("172.71.1.1," + OUT, IN, "80", "TCP", "URL", "g.example(/1) (HTTP 200)"),               # through a CDN
    row("10.0.0.9,2", IN, "80", "TCP", "URL", "g2.example(/1)"),
    row(OUT, IN, "22", "TCP", "IP", OUT, "known attacker"),                                     # noise
    row(OUT, IN, "22", "TCP", "IP", OUT, "potential port scanning (suspicious)", "(heuristic)"),
    row("198.51.100.8", IN, "22", "TCP", "IP", "198.51.100.8", "cobaltstrike (malware)"),       # not low
    row("10.0.0.5", OUT, "22", "TCP", "IP", OUT, "known attacker"),                             # we went to it
    row("198.51.100.10", IN, "443", "TCP", "IP", "198.51.100.10", "tor exit node (suspicious)"),    # noise
    row("10.0.0.5", "198.51.100.10", "443", "TCP", "IP", "198.51.100.10", "tor exit node (suspicious)"),
    row("10.0.0.5", "198.51.100.11", "1", "TCP", "IP", "198.51.100.11 (refused)", "tor exit node (suspicious)"),    # the same torrent
    # lookups and connections of a host of ours
    row("10.0.0.5", "9.9.9.9", "53", "UDP", "DNS", "h.example (NXDOMAIN)"),
    row("10.0.0.5", "9.9.9.9", "53", "UDP", "DNS", "h.example (connected %s:443)" % WEB),       # later the name was registered
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "i.example (NXDOMAIN)"),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "j.example (SERVFAIL)"),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "k.example (REFUSED)"),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "l.example (sinkholed 192.0.2.1)"),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "m.example (resolved %s, no connection)" % WEB),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "m2.example (resolved 0.0.0.0, no connection)"),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "m3.example (resolved %s)" % WEB),
    row("10.0.0.7", "9.9.9.9", "53", "UDP", "DNS", "m4.example (resolved 0.0.0.0)"),
    # one app and the names it tries, one threat; a list of things that have nothing in common is not
    row("10.0.0.8", "10.0.0.1", "53", "UDP", "DNS", "int.one.example (resolved 0.0.0.0, no connection)", "android pua (suspicious)"),
    row("10.0.0.8", "10.0.0.1", "53", "UDP", "DNS", "int.two.example (NXDOMAIN)", "android pua (suspicious)"),
    row("10.0.0.8", WEB, "443", "TCP", "DNS", "int.three.example", "android pua (suspicious) (+3 more)"),
    row("10.0.0.8", "10.0.0.1", "53", "UDP", "DNS", "four.example (NXDOMAIN)", "generic (malware)"),
    row("10.0.0.8", "10.0.0.1", "53", "UDP", "DNS", "five.example (NXDOMAIN)", "generic (malware)"),
    row("10.0.0.5", WEB, "443", "TCP", "IP", "203.0.113.10 (connected)"),
    row("10.0.0.5", WEB, "443", "TCP", "IPORT", "203.0.113.10:443 (connected, asked for www.example.com)"),
    row("10.0.0.5", WEB + ",203.0.113.11", "443", "TCP", "IP", "203.0.113.11 (refused)"),
    row("10.0.0.5", WEB, "443", "TCP", "IP", "203.0.113.12 (no answer)"),
    row("10.0.0.5", WEB, "443", "TCP", "IP", "203.0.113.13"),
    row("10.0.0.5", WEB, "443", "TCP", "DNS", "n.example"),                                     # the name in a TLS hello
    row("10.0.0.5", WEB, "443", "UDP", "DNS", "o.example"),                                     # QUIC
    row("10.0.0.5", WEB, "53", "TCP", "DNS", "p.example"),
    row("10.0.0.5", WEB, "8080", "TCP", "URL", "q.example(/gate.php)"),
    row("10.0.0.5", WEB, "8080", "TCP", "URL", "r.example(/gate.php) (HTTP 404)"),
    row("10.0.0.5", WEB, "8080", "TCP", "URL", "r2.example(/a), \\(x\\) y"),
    row("fe80::5", WEB, "443", "TCP", "DNS", "s.example"),
    row("10.0.0.5", WEB, "80", "TCP", "HTTP", "X-Sinkhole: malware-sinkhole", "sinkhole response (malware)", "(heuristic)"),
    # a server of ours with a public address reaches out
    row("198.51.100.20", WEB, "443", "TCP", "IP", "203.0.113.20 (connected)"),
    row("198.51.100.20", WEB, "443", "TCP", "IP", "203.0.113.21 (refused)"),
    row("2001:db8::20", "9.9.9.9", "53", "UDP", "DNS", "u.example (connected %s:443)" % WEB),
    # types: digits belong, a shifted line does not
    row("10.0.0.5", WEB, "443", "TCP", "JA3", "0123456789abcdef"),
    row("10.0.0.5", WEB, "443", "TCP", "nonsense", "t.example"),
    # keys of their own
    row("10.0.0.5", "9.9.9.9", "53", "UDP", "DNS", "abc.example", "potential dga domain (suspicious) (+3 more)", "(heuristic)"),
    row("10.0.0.5", "9.9.9.9", "53", "UDP", "DNS", "(u).example", "potential dns exhaustion (suspicious)", "(heuristic)"),
    row(OUT, IN, "80", "TCP", "PATH", "/admin, /.env, /x", "web scanning (suspicious)", "(heuristic)"),
    "not an event",
    json.dumps({"time": "2026-01-02 10:00:00.000000", "sensor": "box", "severity": "high", "src_ip": "198.51.100.9", "src_port": 1, "dst_ip": IN, "dst_port": 22,
                "proto": "TCP", "type": "IP", "trail": "198.51.100.9", "info": "mass scanner", "reference": "(static)"}),   # the page ignores the line's severity
]

# A resolver makes the lookups here, and is recognised by that. Its lookup is written after the
# connection of the client that asked, because it waits for an outcome
RESOLVER = [row(DNS, "9.9.9.9", "53", "UDP", "DNS", "v%d.example%s" % (i, note)) for i, note in enumerate(
    ["", " (NXDOMAIN)", " (SERVFAIL)", " (sinkholed 192.0.2.1)", " (resolved %s, no connection)" % WEB, " (resolved %s)" % WEB])]
RESOLVER += [
    row("10.0.0.6", WEB, "443", "TCP", "DNS", "(www).w.example", at="10:00:10.125000"),
    row(DNS, "9.9.9.9", "53", "UDP", "DNS", "(www).w.example (resolved %s, no connection)" % WEB, at="10:00:10.000000"),
    row("10.0.0.7", WEB, "443", "TCP", "DNS", "(www).w.example", at="10:00:10.100000"),         # nearer
    row(DNS, "9.9.9.9", "53", "UDP", "DNS", "x.example (resolved %s, no connection)" % WEB, at="10:01:00.000000"),
    row("10.0.0.6", WEB, "443", "TCP", "DNS", "x.example", at="10:01:10.500000"),               # too late
    row("10.0.0.6", WEB, "443", "TCP", "DNS", "x.example", at="10:00:59.000000"),               # before it
    row(DNS, "9.9.9.9", "53", "UDP", "DNS", "(a).y.example (resolved %s, no connection)" % WEB, at="10:02:00.000000"),
    row("10.0.0.6", WEB, "443", "TCP", "DNS", "(b).y.example", at="10:02:01.000000"),           # another name
    row(DNS, "9.9.9.9", "53", "UDP", "DNS", "aa.example (resolved %s, no connection)" % WEB, at="10:03:00.000000"),
    row("10.0.0.6", DNS, "53", "UDP", "DNS", "aa.example", at="10:03:01.000000"),               # asked as well, did not connect
    row(OUT, WEB, "443", "TCP", "DNS", "(a).y.example", at="10:02:01.000000"),                  # not a host of ours
]


def fuzzed(seed, count):
    """Lines out of small pools, so threats repeat, change their facts and pair up."""

    rnd = random.Random(seed)
    notes = ["", "", " (HTTP 200)", " (HTTP 301)", " (HTTP 404)", " (HTTP 503)", " (HTTP 501)", " (connected)", " (connected %s:443)" % WEB, " (refused)", " (no answer)",
             " (NXDOMAIN)", " (SERVFAIL)", " (REFUSED)", " (sinkholed 192.0.2.1)", " (resolved %s, no connection)" % WEB, " (resolved %s)" % WEB, " (resolved 0.0.0.0, no connection)", " (Mozilla/5.0)"]
    infos = [("known attacker", "(static)"), ("x (malicious)", "(static)"), ("x (malware)", "(static)"), ("long domain (suspicious)", "(heuristic)"), ("potential dga domain (suspicious)", "(heuristic)"),
             ("mass scanner (+4 more)", "a.example (+b,c)"), ("potential dns exhaustion (suspicious)", "(heuristic)"),
             ("ipinfo (suspicious)", "(static)"), ("domain (suspicious) (+2 more)", "(static)"), ("bad script (malicious)", "(static)")]
    lines = [row("10.0.0.5", DNS, "53", "UDP", "DNS", "z0.example")]       # what makes it the resolver
    for i in range(count):
        src = rnd.choice([DNS, DNS, DNS, DNS, "10.0.0.5", "192.168.1.6", "172.31.0.7", OUT, "172.32.0.1", "100.64.0.1", "2001:db8::1", "fd00::1", "172.71.1.1," + OUT])
        kind = rnd.choice(["DNS"] * (12 if src == DNS else 1) + ["URL", "IP", "IPORT", "UA", "JA3", "PATH", "HTTP"])
        trail = src if rnd.random() < 0.1 else rnd.choice(["", "(www).", "(WWW)."]) + "z%d.example" % rnd.randrange(25) + rnd.choice(["", "", "(/a\\(b\\))", "."])
        info, ref = rnd.choice(infos)
        lines.append(row(src, rnd.choice([WEB, "9.9.9.9", "9.9.9.9," + WEB, IN, IN + ",10.0.0.3"]), rnd.choice(["53", "53", "53", "443", "80,53", "8080"] if src == DNS else ["53", "443", "443", "8080"]), rnd.choice(["UDP", "TCP"]), kind,
                         trail + rnd.choice(notes), info, ref, rnd.choice(["40000", "40000", "53", "40000,40001"]),
                         "10:%02d:%02d.%03d000" % (i // 600, i // 10 % 60, rnd.randrange(8) * 125)))
        if kind == "DNS" and src == DNS and lines[-1].find("no connection") > -1 and rnd.random() < 0.3:     # the client goes there
            name = parse_event_line(lines[-1])["trail"].split(" (resolved")[0]
            lines.append(row("10.0.0.5", WEB, "443", "TCP", "DNS", name, info, ref, at="10:%02d:%02d.900000" % (i // 600, i // 10 % 60)))
    return lines


class TestLongTrail(unittest.TestCase):
    def test_brackets_that_never_close_take_no_time(self):
        import time
        started = time.time()
        self.assertEqual(verdict._norm_trail("(a)b" + "(" * 60000), "b" + "(" * 60000)
        self.assertLess(time.time() - started, 1)


@unittest.skipUnless(NODE, "node not available")
class VerdictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read_config(os.path.join(ROOT, "maltrail.conf"))

    def test_every_case_after_every_event(self):
        for lines in (CASES, RESOLVER):
            found = differences(lines, {"10.0.0.5": "printer"})
            self.assertEqual([], found, "\n".join(found))

    def test_the_cases_reach_every_sentence(self):
        block = re.search(r"\n  function verdictOf\(.*?\n  \}\n", _read("main.js"), re.S).group(0)
        wanted = set(re.findall(r'\["(?:bad|ok|unk)", (?:res \? )?"([^"]+)"', block)) | set(re.findall(r' : "([^"]+)", res \?', block))
        self.assertGreater(len(wanted), 12, "verdictOf() is not written the way this test reads it")
        said = [_[2] for lines in (CASES, RESOLVER) for _ in python(lines)[-1].values()]
        self.assertEqual([], sorted(_ for _ in wanted if not any(s.startswith(_) for s in said)))
        self.assertTrue(any(" connected to it. " in _ for _ in said))
        self.assertTrue(any(" and asked it for www.example.com." in _ for _ in said))
        ended = dict((repr(key), _[0]) for key, _ in python(CASES)[-1].items())
        self.assertEqual([_ for key, _ in ended.items() if "~>c2 scan" in key or "~>445" in key], [None, None], sorted(ended))
        answers = set(_[0] for _ in python(CASES)[-1].values())
        self.assertEqual(answers, {True, False, None})

    def test_a_busy_workstation_is_not_the_resolver(self):
        # tripice, 2026-12-22: the lockbit lookup of a workstation read "your DNS resolver, see its query log"
        burst = [row("10.0.0.9", "1.1.1.1", "53", "UDP", "DNS", "w%d.example (NXDOMAIN)" % i) for i in range(9)]
        for extra, expected in ([], False), ([row("10.0.0.5", "10.0.0.9", "53", "UDP", "DNS", "w1.example")], True):
            self.assertEqual([], differences(burst + extra))
            self.assertEqual(expected, "Pi-hole" in python(burst + extra)[-1]["10.0.0.9~>w1.example"][2])

    def test_a_resolver_with_one_lookup_beside_a_busy_phone(self):
        # tripice, 2026-12-25: the Pi-hole's only lookup of the day read "no connection"
        lines = [row("10.0.0.8", DNS, "53", "UDP", "DNS", "w%d.example (NXDOMAIN)" % i) for i in range(4)]
        lines.append(row(DNS, "9.9.9.10", "53", "UDP", "DNS", "(s9).us.to (resolved %s, no connection)" % WEB, "dynamic domain (suspicious)"))
        self.assertEqual([], differences(lines))
        self.assertIn("Looked up by your DNS resolver", python(lines)[-1][DNS + "~>us.to"][2])

    def test_a_resolver_that_connected_itself_is_the_one_named(self):
        # tripice, 2026-12-29: the machine that is also the resolver asks for ipify.org all day, and the row named another device
        lines = [row("10.0.0.9", DNS, "53", "UDP", "DNS", "ipify.example"), row(DNS, "9.9.9.10", "53", "UDP", "DNS", "ipify.example (resolved %s, no connection)" % WEB, at="10:00:00.100000"),
                 row(DNS, "9.9.9.10", "53", "UDP", "DNS", "ipify.example (connected %s:443)" % WEB, at="10:05:00.000000"),
                 row("10.0.0.9", WEB, "443", "TCP", "DNS", "ipify.example", at="10:00:00.200000")]
        self.assertEqual([], differences(lines))
        self.assertEqual("The connection was made", python(lines)[-1][DNS + "~>ipify.example"][2].split(".")[0].split(":")[0])

    def test_one_malware_on_one_device_is_one_threat(self):
        names = ["int.vaicore.site", "int.akisinn.info", "int.dewrain.site", "int.akisinn.site"]
        lines = [row("10.0.0.8", DNS, "53", "UDP", "DNS", "%s (resolved 0.0.0.0, no connection)" % _, "android pua (suspicious)") for _ in names]
        self.assertEqual([], differences(lines))
        self.assertEqual(list(python(lines)[-1]), ["10.0.0.8~>android pua (suspicious)"])
        lines.append(row("10.0.0.9", DNS, "53", "UDP", "DNS", names[0], "android pua (suspicious)"))        # another device
        self.assertEqual(len(python(lines)[-1]), 2)
        day = verdict.Day(families=False)
        for line in lines:
            day.add(parse_event_line(line))
        self.assertEqual(len(day.threats), 5)

    def test_rows_that_repeat_another_are_noise(self):
        ua, url = ("evil-agent", "suspicious user agent (suspicious)", "(heuristic)"), ("a.example(/x)", "remote code execution (suspicious)", "(heuristic)")
        lines = [row(DNS, "9.9.9.9", "53", "UDP", "DNS", "(a).one.example (resolved %s)" % WEB, at="10:00:01.000000"),
                 row("10.0.0.6", DNS, "53", "UDP", "DNS", "(a).one.example (connected %s:443)" % WEB, at="10:00:00.990000"),
                 row(DNS, "9.9.9.9", "53", "UDP", "DNS", "(a).two.example (NXDOMAIN)", at="10:00:01.000000"),           # nobody seen asking
                 row("10.0.0.6", DNS, "53", "UDP", "DNS", "(b).two.example (NXDOMAIN)", at="10:00:01.000000"),          # another name
                 row(DNS, "9.9.9.9", "53", "UDP", "DNS", "three.example (NXDOMAIN)", at="10:00:01.000000"),
                 row("10.0.0.6", DNS, "53", "UDP", "DNS", "three.example (NXDOMAIN)", at="10:09:01.000000"),            # later
                 row(OUT, IN, "80", "TCP", "UA", *ua, sport="1111"), row(OUT, IN, "80", "TCP", "URL", *url, sport="1111"),
                 row("198.51.100.8", IN, "80", "TCP", "UA", *ua, sport="1111"),                                         # no flagged URL
                 row("198.51.100.9", IN, "80", "TCP", "UA", *ua, sport="1"), row("198.51.100.9", IN, "80", "TCP", "URL", *url, sport="1"),
                 row("198.51.100.9", IN, "80", "TCP", "UA", *ua, sport="2")]                                            # nor on this one
        found = javascript(lines, override="isNoise = function (t) { return !!state._echo[t.uidc]; };")[-1]
        self.assertEqual(sorted(key for key, _ in found.items() if _[1]), [DNS + "~>one.example", OUT + "~>evil-agentsuspicious user agent (suspicious)"], found)

    def test_background_is_a_stranger_who_got_nothing(self):
        own, own6, evil6, rce = "192.0.2.80", "2a02:db8::5", "2a02:db8:1::9", ("remote code (suspicious)", "(heuristic)")
        hidden = [row(OUT, IN, "80", "TCP", "URL", "a.example(/1) (HTTP 404)", *rce),
                  row("198.51.100.8", own, "80", "TCP", "URL", "a.example(/1) (HTTP 301)", "web shells (malicious)"),       # our public server, visited() knows it
                  row("198.51.100.13", IN, "80", "TCP", "URL", "b.example(/1) (HTTP 404)", "emotet (malware)"),             # looks for what another gang left behind
                  row("198.51.100.9", IN, "80", "TCP", "UA", "evil-agent", "user agent (suspicious)", "(heuristic)"),
                  row("198.51.100.10", IN, "80", "TCP", "PATH", "/a, /b, /c", "potential web scanning (suspicious)", "(heuristic)"),
                  row("198.51.100.11", IN, "80", "TCP", "DNS", "ip.example (HTTP 501)", "dynamic domain (suspicious)"),     # is it an open proxy? no
                  row("198.51.100.12", IN, "22", "TCP", "IP", "198.51.100.12", "potential port scanning (suspicious)", "(heuristic)"),
                  row("10.0.0.5", WEB, "443", "TCP", "DNS", "(api).ipinfo.example (connected)", "ipinfo (suspicious)"),
                  row("10.0.0.5", DNS, "53", "UDP", "DNS", "(x).cc", "domain (suspicious)"),
                  row(own6, evil6, "443", "TCP", "DNS", "(x).cc", "domain (suspicious)")]
        shown = [row("198.51.100.20", IN, "80", "TCP", "URL", "b.example(/1) (HTTP 200)", *rce),
                 row("198.51.100.21", IN, "80", "TCP", "URL", "b.example(/1) (HTTP 500)", *rce),
                 row("198.51.100.22", IN, "80", "TCP", "URL", "b.example(/1)", *rce),                                       # nobody saw the answer
                 row("198.51.100.23", IN, "80", "TCP", "URL", "b.example(/1) (HTTP 200)", "emotet (malware)"),              # it is there
                 row("198.51.100.26", IN, "80", "TCP", "URL", "b.example(/2) (HTTP 404)", "emotet (malware)", "(custom)"),  # the user listed it
                 row("198.51.100.24", IN, "80", "TCP", "DNS", "(api).ipinfo.example (HTTP 200)", "ipinfo (suspicious)"),    # an open proxy
                 row("198.51.100.25", "10.0.0.5", "40001", "UDP", "DNS", "(parked).site", "parked site (suspicious)", "(heuristic)", sport="53"),   # an answer to our question
                 row(own, WEB, "80", "TCP", "URL", "drop.example(/x.sh) (HTTP 404)", "bad script (malicious)"),             # our public server fetches it
                 row(own, WEB, "80", "TCP", "UA", "evil-agent", "user agent (suspicious)", "(heuristic)"),
                 row(own6, evil6, "443", "TCP", "DNS", "c2.example", "dynamic domain (suspicious)"),                        # our laptop on IPv6
                 row("10.0.0.6", WEB, "443", "TCP", "DNS", "(y).example", "android pua (suspicious)"),
                 row("10.0.0.6", WEB, "4444", "TCP", "IP", WEB, "known attacker")]
        visit = [row("198.51.100.99", own, "22", "TCP", "IP", "198.51.100.99", "mass scanner")]
        for found in (javascript(["\n".join(visit + hidden + shown)])[-1], python(["\n".join(visit + hidden + shown)])[-1]):
            noise = sorted(key for key, _ in found.items() if _[1])
            self.assertEqual(len(found), len(visit + hidden + shown))
            for line in shown:
                self.assertNotIn(verdict.threat_key(parse_event_line(line)), noise)
            self.assertEqual(len(noise), len(visit + hidden), noise)

    def test_fuzzed_days(self):
        paired = 0
        for seed in range(6):
            lines = fuzzed(seed, 1200)
            chunks = ["\n".join(lines[i:i + 40]) for i in range(0, len(lines), 40)]
            found = differences(chunks)
            paired += sum(" connected to it. " in _[2] for _ in python(chunks)[-1].values())
            self.assertEqual([], found, "seed %d, %d differences:\n%s" % (seed, len(found), "\n".join(found[:5])))
        self.assertGreater(paired, 10, "no lookup met its client, so that path was not compared")

    def test_a_stubbed_side_is_noticed(self):
        # The control: a comparison that cannot fail proves nothing
        for stub in ("landed = function () { return null; };", "isNoise = function () { return false; };", "verdictOf = function () { return ['', 'a', 'b']; };"):
            self.assertTrue(differences(["\n".join(CASES)], override=stub), stub)
        for name, value in (("landed", None), ("is_noise", False), ("sentence", "a. b")):
            real = getattr(verdict, name)
            setattr(verdict, name, lambda *_: value)
            try:
                self.assertTrue(differences(["\n".join(CASES)]), name)
            finally:
                setattr(verdict, name, real)


class DayTest(unittest.TestCase):
    """What the page has no counterpart for."""

    @classmethod
    def setUpClass(cls):
        read_config(os.path.join(ROOT, "maltrail.conf"))

    def test_who_reached_out(self):
        threats = []
        for lines in (CASES, RESOLVER):
            day = verdict.Day()
            for event in filter(None, map(parse_event_line, lines)):
                day.add(event)
            threats += day.threats.values()
        found = dict((_.norm, (verdict.landed(_), verdict.sentence(_))) for _ in threats)
        self.assertEqual(found["203.0.113.20"], (True, "The connection was made. 198.51.100.20 reached 203.0.113.9."))
        self.assertEqual(found["203.0.113.21"][0], False)
        self.assertEqual(found["u.example"], (True, "The connection was made. 2001:db8::20 reached 203.0.113.9:443."))
        self.assertTrue(found["k.example"][1].startswith("The name could not be resolved."))    # REFUSED by a DNS server
        self.assertIs(found["203.0.113.12"][0], False)
        lookup = [_ for _ in threats if _.norm == "aa.example" and _.src == DNS][0]
        self.assertIsNone(verdict.landed(lookup))

    @unittest.skipUnless(NODE, "node not available")
    def test_the_page_sees_a_connection_after_its_500_rows(self):
        lines = [row("10.0.0.5", WEB, "443", "UDP", "DNS", "n.example")] * 600 + [row("10.0.0.5", WEB, "443", "TCP", "DNS", "n.example")]
        self.assertEqual([[None], [True]], [[_[0] for _ in answer.values()] for answer in javascript(["\n".join(lines[:600]), lines[600]])])

    def test_a_connection_after_many_events_still_counts(self):
        day = verdict.Day()
        for _ in range(600):
            threat = day.add(parse_event_line(row("10.0.0.5", WEB, "443", "UDP", "DNS", "n.example")))
        self.assertIsNone(verdict.landed(threat))
        self.assertIs(day.add(parse_event_line(row("10.0.0.5", WEB, "443", "TCP", "DNS", "n.example"))), threat)
        self.assertTrue(verdict.landed(threat))

    def test_what_is_kept_is_bounded(self):
        kept, verdict.MAX_THREATS, names, verdict.MAX_NAMES = verdict.MAX_THREATS, 10, verdict.MAX_NAMES, 5
        try:
            day = verdict.Day()
            for i in range(100):
                day.add(parse_event_line(row(DNS, "9.9.9.9", "53", "UDP", "DNS", "busy.example")))
                last = day.add(parse_event_line(row(DNS if i % 2 else "10.0.0.%d" % (i % 50), "9.9.9.9", "53", "UDP", "DNS", "v%d.example" % i)))
            self.assertEqual((len(day.threats), len(day._names)), (10, 5))
            self.assertIn(last.key, day.threats)
            self.assertIn(DNS + "~>busy.example", day.threats, "the one in use was forgotten")
            self.assertEqual(sum(day._asking.values()), 10, "a forgotten threat is still counted")
            self.assertEqual(day._asking_total, 10)
            self.assertLessEqual(max(len(_) for pair in day._names.values() for _ in pair), verdict.MAX_PER_NAME)
        finally:
            verdict.MAX_THREATS, verdict.MAX_NAMES = kept, names


if __name__ == "__main__":
    unittest.main()
