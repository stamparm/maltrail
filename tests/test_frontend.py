# coding: utf-8
"""The dashboard's table markup has to agree with the code that fills it.

The grid's columns live in html/index.html, the cells that fill them live in html/js/main.js, and
nothing connects the two but the fact that a person kept them in step. Add a column and forget the
matching cell and every row is silently shifted one column to the left from that point on - a
table that still renders, still sorts, and shows every value under the wrong heading. The
empty-state row is worse, because its colspan is a number that has to be counted by hand.

None of that is caught by a JS syntax check, and it is not worth a browser. The correspondence is
plain text in two files: read both and compare.

Adding the 'proto' column for #19569 needed exactly these three edits (header, cell, colspan), so
this file exists to make the fourth one impossible to forget.
"""

import json
import os
import re
import shutil
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(REPO, "html", "index.html")
MAIN_JS = os.path.join(REPO, "html", "js", "main.js")
ENGINE_JS = os.path.join(REPO, "html", "js", "engine.js")

# Columns whose header is not a sortable field and whose cell carries no data-l label: the
# sparkline canvas and the per-threat tag editor.
UNLABELLED = {"sparkline", "tags"}


def _run_node(node, script):
    """`node -e script`'s output - and when node itself fails, what it said and which node it was.

    check_output() reports a crash as a command line and a signal, nothing else: when ubuntu-latest
    moved to 26.04, CI said only that node "died with SIGABRT", with no output and no version.
    """

    import subprocess
    proc = subprocess.Popen([node, "-e", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.communicate()[0]
    if proc.returncode != 0:
        try:
            version = subprocess.check_output([node, "--version"], stderr=subprocess.STDOUT).decode().strip()
        except Exception as ex:
            version = "unknown (%s)" % ex
        raise AssertionError("%s %s exited with status %s; its output ends:\n%s" % (
            node, version, proc.returncode, out.decode("utf8", "replace")[-2000:]))
    return out

def _read(path):
    with open(path, "rb") as f:
        return f.read().decode("utf8")


def _severity_js(js):
    """The severityOf() implementation, evaluable by node on its own.

    The policy block (SEVERITY_FALLBACK, setSeverity, severityOf) lives in engine.js; the page
    reads the <meta> in main.js and hands the regex over. Both halves are taken verbatim, so the
    tests run exactly what ships. Under node there is no `document`, so the meta read yields
    nothing and the engine falls back to the shipped regex - which is what these tests then
    exercise, and why _the_fallback_matches_the_shipped_regex is worth its own test.
    """

    found = re.search(r"  // Severity is a POLICY.*?function severityOf\(info, ref\) \{.*?\n  \}\n", _read(ENGINE_JS), re.S)
    assert found, "could not find severityOf() and its policy block in engine.js"
    meta = re.search(r"  var SEV_RAW = \(function \(\) \{.*?\n  \}\)\(\);\n", js, re.S)
    assert meta, "could not find the <meta name=\"mt-severity\"> read in main.js"
    return found.group(0) + meta.group(0) + "setSeverity(SEV_RAW);\n"


def _node_or_skip(test):
    node = next((c for c in ("node", "nodejs") if any(os.access(os.path.join(d, c), os.X_OK)
                 for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
    if not node:
        test.skipTest("needs node")
    return node


class TestOneVoice(unittest.TestCase):
    """The dashboard and the Settings page are one product: the same words, written the same way."""

    def test_texts_start_with_a_capital(self):
        for name in ("index.html", "settings.html", "js/main.js", "js/console.js", "js/settings.js"):
            text = _read(os.path.join(REPO, "html", name))
            found = re.findall(r"""(?:title|aria-label|placeholder)(?:=|"?: |", )\\?"([a-z][^"]*)""", text)
            self.assertEqual([_ for _ in found if not _.startswith(("e.g.", "maltrail set "))], [], name)

    def test_the_same_thing_has_one_name(self):
        text = "".join(_read(os.path.join(REPO, "html", _)) for _ in ("index.html", "settings.html", "js/main.js", "js/console.js", "js/settings.js", "js/auth.js", "js/community.js"))
        for word in ("Sign in", "Sign out", "Cannot connect", "Network connection", "Alias for", " silent<", "False-positive"):
            self.assertNotIn(word, text)
        self.assertEqual(text.count('"Log out (" + '), 2)


class TestGridColumns(unittest.TestCase):
    def setUp(self):
        self.html = _read(INDEX)
        self.js = _read(MAIN_JS)
        grid = re.search(r"<table id=\"grid\">.*?</thead>", self.html, re.S)
        self.assertTrue(grid, "html/index.html no longer contains the #grid table header")
        self.headers = [_.lower() for _ in re.findall(r"<th[^>]*>([^<]*)</th>", grid.group(0))]

    def test_every_column_has_a_cell(self):
        # The row template is one long concatenation of '<td ... data-l="name">' fragments.
        cells = re.findall(r"<td[^>]*data-l=\"([^\"]+)\"", self.js)
        expected = [h for h in self.headers if h not in UNLABELLED]
        self.assertEqual(
            expected, [c for c in cells if c in expected],
            "the grid's columns and the cells rendered for them are out of step - "
            "headers: %s, cells: %s" % (expected, cells))

    def test_no_orphan_cells(self):
        cells = [c for c in re.findall(r"<td[^>]*data-l=\"([^\"]+)\"", self.js)]
        for cell in cells:
            self.assertIn(cell, self.headers,
                          "row cell data-l=%r has no column heading in index.html" % cell)

    def test_empty_state_spans_every_column(self):
        spans = [int(n) for n in re.findall(r"colspan=\"(\d+)\" class=\"emptystate\"", self.js)]
        self.assertTrue(spans, "the empty-state row lost its colspan")
        for span in spans:
            self.assertEqual(len(self.headers), span,
                             "empty-state colspan is %d but the table has %d columns"
                             % (span, len(self.headers)))

    def test_sortable_columns_are_sortable(self):
        # data-key is what the sort comparator reads off a threat object: 'sev', 'count' and the
        # ip keys have their own branches, everything else falls through to a[k] and so must be a
        # field the aggregator actually sets.
        keys = re.findall(r"<th[^>]*data-key=\"([a-z]+)\"", self.html)
        built = re.search(r"t = \{ key: ttext,(.*?)\};", _read(ENGINE_JS), re.S)
        self.assertTrue(built, "could not find the threat object literal in engine.js")
        fields = set(re.findall(r"(\w+):", built.group(1))) | {"sev", "count", "first", "uid"}
        for key in keys:
            self.assertIn(key, fields, "column data-key=%r is not a field of a threat" % key)


class TestSeverity(unittest.TestCase):
    """How an event is ranked in the queue.

    The sensor's own '(suspicious)' verdicts (long domain above all, and the HTTP request
    signatures) are guesses nothing corroborated, so they rank LOW - while everything a feed
    listed keeps the legacy Maltrail severity it has always had.

    A guess never reaches HIGH. Two of them are concrete enough for MEDIUM - an
    architecture-tagged dropper URL, and one host spraying 445 across the network - but the rest
    stay at LOW, which is where noisy output belongs.
    """

    # info, ref, expected severity (3 high / 2 medium / 1 low)
    CASES = (
        ("long domain (suspicious)", "(heuristic)", 1),
        ("potential periodic beaconing (suspicious)", "(heuristic)", 1),
        ("potential sql injection (suspicious)", "(heuristic)", 1),
        ("excessive no such domain (suspicious)", "(heuristic)", 1),
        ("sinkhole response (malware)", "(heuristic)", 3),        # a heuristic, but a confirmed one
        # #19622: the "malware" in this made it HIGH, level with a proven C2 callback. It is a
        # guess about a URL shape, so it is capped at MEDIUM - and must not fall to LOW either.
        ("potential iot-malware download (suspicious)", "(heuristic)", 2),
        # #19621 gave the counting heuristics the class marker the others always had. Severity
        # must not move because of that: an infection sweep stays MEDIUM, scanning stays LOW.
        ("potential infection (suspicious)", "(heuristic)", 2),
        ("potential infection", "(heuristic)", 2),                # pre-#19621 logs still rank the same
        ("potential port scanning (suspicious)", "(heuristic)", 1),
        ("potential web scanning (suspicious)", "(heuristic)", 1),
        ("potential udp scanning (suspicious)", "(heuristic)", 1),
        ("potential port scanning", "(heuristic)", 1),
        ("ipinfo (suspicious)", "(static)", 1),                   # 60% of the medium rows with plain "domain", and nothing in them
        ("pua (suspicious)", "(static)", 2),                      # a feed said so: legacy MEDIUM
        ("pua (suspicious)", "(static)", 2),
        ("cobaltstrike (malware)", "(feed)", 3),
        ("gophish (malicious)", "(feed)", 2),
        ("mass scanner", "(static)", 1),
        ("anything at all", "(custom)", 3),
    )

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_severity_of_real_events(self):
        node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        if not node:
            raise unittest.SkipTest("needs node to evaluate severityOf()")
        script = _severity_js(self.js) + """
var cases = %s;
cases.forEach(function (c) {
  var got = severityOf(c[0], c[1]);
  if (got !== c[2]) console.log("FAIL " + JSON.stringify(c) + " -> " + got);
});
console.log("OK");
""" % json.dumps([list(c) for c in self.CASES])
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestTunedSeverityRegex(unittest.TestCase):
    """A tuned REMOTE_SEVERITY_REGEX ranks an event in the dashboard as core/log.py:severity_of() does.

    JS parsed three Python forms differently instead of failing: \\Z and \\A as the letters Z and A,
    "(?i)" as a SyntaxError (so the page fell back to the shipped regex), and a group matching the
    empty string as a match.
    """

    CASES = (
        (r"(?P<high>\(custom\)\Z)|(?P<low>scan)", "x (custom)", ""),
        (r"(?P<high>\Acustom)|(?P<low>.)", "custom thing", ""),
        (r"(?P<high>\Acustom)|(?P<low>.)", "my custom thing", ""),
        (r"(?i)(?P<high>MALWARE)|(?P<low>scan)", "Malware", ""),
        (r"(?P<low>x?)(?P<high>evil)", "evil", ""),
        (r"(?P<low>x?)(?P<high>evil)", "good", ""),
        (r"(?P<high>a\\Z)", "a\\Z", ""),
    )

    def test_the_dashboard_ranks_as_the_server(self):
        node = shutil.which("node") or shutil.which("nodejs")
        if not node:
            self.skipTest("needs node to evaluate severityOf()")
        expected = []
        for regex, info, ref in self.CASES:
            match, rank = re.search(regex, "%s %s" % (info, ref)), 2
            if match:
                for value, name in ((1, "low"), (2, "medium"), (3, "high")):
                    if match.groupdict().get(name):
                        rank = value
                        break
            expected.append(rank)
        script = _severity_js(_read(MAIN_JS)) + """
var cases = %s;
console.log(JSON.stringify(cases.map(function (c) { setSeverity(c[0]); return severityOf(c[1], c[2]); })));
""" % json.dumps([list(c) for c in self.CASES])
        got = json.loads(_run_node(node, script).decode("utf8", "replace").strip().splitlines()[-1])
        self.assertEqual(got, expected)


class TestOpenedFromDisk(unittest.TestCase):
    """html/index.html opened straight in a browser has to keep working.

    No server means no token substitution, so <meta name="mt-severity"> carries the literal
    "<!SEVERITY!>" - a parser only drops "<!...!>" in element CONTENT, not in an attribute value.
    severityOf() has to notice that and fall back to the shipped regex, or every event on a
    from-disk dashboard ranks MEDIUM and the severity column becomes decoration.
    """

    def setUp(self):
        self.js = _read(MAIN_JS)
        self.node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                self.node = candidate
                break
        if not self.node:
            self.skipTest("needs node to evaluate severityOf()")

    def _ranks(self, document_js):
        import subprocess
        script = document_js + "\n" + _severity_js(self.js) + """
var NAMES = ["", "low", "medium", "high"];
console.log(JSON.stringify([
  NAMES[severityOf("long domain (suspicious)", "(heuristic)")],
  NAMES[severityOf("cobaltstrike (malware)", "(feed)")],
  NAMES[severityOf("potential iot-malware download (suspicious)", "(heuristic)")]
]));
"""
        out = subprocess.check_output([self.node, "-e", script], stderr=subprocess.STDOUT)
        return json.loads(out.decode("utf8", "replace").strip().splitlines()[-1])

    def test_an_unsubstituted_token_falls_back(self):
        ranks = self._ranks('var document = { querySelector: function () '
                            '{ return { content: "<!SEVERITY!>" }; } };')
        self.assertEqual(ranks, ["low", "high", "medium"],
                         "opened from disk the severity column stops working: the literal "
                         "<!SEVERITY!> token was compiled as a regex instead of falling back")

    def test_no_meta_tag_at_all_falls_back(self):
        ranks = self._ranks('var document = { querySelector: function () { return null; } };')
        self.assertEqual(ranks, ["low", "high", "medium"],
                         "a page without the meta tag must still rank, on the shipped regex")

    def test_a_broken_custom_regex_falls_back(self):
        # An operator's typo must not take the dashboard down with it.
        ranks = self._ranks('var document = { querySelector: function () '
                            '{ return { content: "(?P<high>unclosed" }; } };')
        self.assertEqual(ranks, ["low", "high", "medium"],
                         "a REMOTE_SEVERITY_REGEX that does not compile must fall back, not break "
                         "every row on the page")


class TestThreatClassIcon(unittest.TestCase):
    """Every event must show its threat class, including the ones whose info never carried it.

    Static trail files get "<filename> (<category>)" from their path and the heuristics all end in
    "(suspicious)", but the feeds never adopted the convention: openphish has read "phishing" since
    2015 and urlhaus "malware" since 2018. Those rows rendered with no class icon at all (#19621).

    The strings are matched by other people's tooling, so classOf() infers the class instead of
    rewriting them - and SEVERITY MUST NOT MOVE as a result, which is what the second half of this
    pins. "known attacker" in particular has to stay LOW.
    """

    # info -> the class icon it must resolve to (None = deliberately none), optionally with the event's reference
    ICON_CASES = (
        ("malware", "malware"),                             # urlhaus, viriback, ...
        ("potential malware site", "malware"),
        ("phishing", "malicious"),                          # openphish
        ("known attacker", "suspicious"),
        ("bad reputation", "suspicious"),
        ("bad reputation (tor node)", "suspicious"),
        ("spammer", "suspicious"),
        ("crawler", "suspicious"),
        ("cobaltstrike (malware)", "malware"),              # already marked: unchanged
        ("gophish (malicious)", "malicious"),
        ("potential port scanning (suspicious)", "suspicious"),
        ("mass scanner", None),                             # not a threat class, so no icon
        ("blacklisted", "custom", "(custom)"),              # a custom trail: info is its file name (#19623)
        ("partner leak", "custom", "(remote custom)"),
        ("phishing", "custom", "(custom)"),                 # the operator's own, whatever the file is called
        ("cobaltstrike (malware)", "malware", "(custom)"),  # an explicit marker still wins
    )

    # info, ref -> severity that must be EXACTLY what it was before the icons existed
    SEVERITY_UNCHANGED = (
        ("malware", "abuse.ch", 3),
        ("known attacker", "x", 1),                         # must stay LOW
        ("bad reputation", "x", 1),
        ("bad reputation (tor node)", "x", 1),
        ("spammer", "x", 1),
        ("crawler", "x", 1),
        ("phishing", "x", 2),                               # unchanged, as before
        ("potential malware site", "x", 2),
    )

    def setUp(self):
        self.js = _read(MAIN_JS)
        self.node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                self.node = candidate
                break
        if not self.node:
            self.skipTest("needs node to evaluate classOf()")

    def _run(self, extra, cases):
        import subprocess
        icons = re.search(r"var CLASS_ICON = \{.*?\n  \};", self.js, re.S)
        table = re.search(r"var UNMARKED_INFO_CLASS = \[.*?\];", self.js, re.S)
        fn = re.search(r"function classOf\(info, ref\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(icons and table and fn,
                        "could not find CLASS_ICON / UNMARKED_INFO_CLASS / classOf() in main.js")
        script = ("var _lucideTag = '';\n" + icons.group(0) + "\n" + table.group(0) + "\n"
                  + fn.group(0) + "\n" + extra % json.dumps([list(c) for c in cases]))
        out = subprocess.check_output([self.node, "-e", script], stderr=subprocess.STDOUT)
        return out.decode("utf8", "replace").strip()

    def test_every_info_resolves_to_its_class(self):
        out = self._run("""
var cases = %s;
cases.forEach(function (c) {
  var got = classOf(c[0], c[2]);
  if (got !== c[1]) console.log("FAIL " + JSON.stringify(c[0]) + " -> " + got);
});
console.log("OK");
""", [(c + (None,))[:3] for c in self.ICON_CASES])
        self.assertEqual("OK", out, out)

    def test_no_severity_moved(self):
        import subprocess
        script = (_severity_js(self.js) + """
var cases = %s;
cases.forEach(function (c) {
  var got = severityOf(c[0], c[1]);
  if (got !== c[2]) console.log("FAIL " + JSON.stringify(c) + " -> " + got);
});
console.log("OK");
""" % json.dumps([list(c) for c in self.SEVERITY_UNCHANGED]))
        out = subprocess.check_output([self.node, "-e", script], stderr=subprocess.STDOUT)
        self.assertEqual("OK", out.decode("utf8", "replace").strip(),
                         out.decode("utf8", "replace").strip())


class TestParseEvents(unittest.TestCase):
    """main.js must read an event log in either format (issue #19130, LOCAL_LOG_FORMAT).

    The browser parses the log itself - /events streams the raw bytes - so the frontend is one of
    the readers that has to know both. A single .log file can hold BOTH: flipping the option and
    restarting mid-day appends JSON after the text already written that morning.
    """

    TEXT = '"2026-01-01 10:00:03.123456" box 10.0.0.8 6666 5.5.5.5 80 TCP IP 5.5.5.5 "malware (test)" (static)'
    JSON = ('{"timestamp": 1767261603, "time": "2026-01-01 10:00:03.123456", "sensor": "box", '
            '"severity": "medium", "src_ip": "10.0.0.8", "src_port": 6666, "dst_ip": "5.5.5.5", '
            '"dst_port": 80, "proto": "TCP", "type": "IP", "trail": "5.5.5.5", "info": "malware (test)", '
            '"reference": "(static)"}')

    def setUp(self):
        self.js = _read(MAIN_JS)

    def _node(self):
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                return candidate
        raise unittest.SkipTest("needs node to evaluate parseEvents()")

    def _run(self, text):
        node = self._node()
        engine = _read(ENGINE_JS)
        fields = re.search(r"var EVENT_FIELDS = \[.*?\];", engine, re.S)
        row_fn = re.search(r"function jsonEventRow\(line\) \{.*?\n  \}", engine, re.S)
        parse_fn = re.search(r"function parseEvents\(text\) \{.*?\n  \}", engine, re.S)
        self.assertTrue(fields and row_fn and parse_fn, "could not find parseEvents() in engine.js")
        # a stand-in for PapaParse: the delimiter is a space and quoting follows safe_value()
        shim = """
var root = { Papa: { parse: function (text, opts) {
  var out = [], lines = text.split("\\n");
  lines.forEach(function (line) {
    if (opts.skipEmptyLines && !line) return;
    var row = [], cur = "", q = false, i;
    for (i = 0; i < line.length; i++) {
      var ch = line[i];
      if (q) {
        if (ch === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; }
        else cur += ch;
      } else if (ch === '"') q = true;
      else if (ch === " ") { row.push(cur); cur = ""; }
      else cur += ch;
    }
    row.push(cur);
    out.push(row);
  });
  return { data: out };
} } };
"""
        script = shim + fields.group(0) + "\n" + row_fn.group(0) + "\n" + parse_fn.group(0) + """
console.log(JSON.stringify(parseEvents(%s)));
""" % json.dumps(text)
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        return json.loads(out.strip())

    def test_both_formats_produce_the_same_row(self):
        from_text = self._run(self.TEXT)
        from_json = self._run(self.JSON)
        self.assertEqual(len(from_text), 1)
        self.assertEqual(from_text, from_json, "a JSON line must aggregate exactly like a text one")
        # the indices aggregateRows() uses
        self.assertEqual(from_text[0][2], "10.0.0.8")
        self.assertEqual(from_text[0][7], "IP")
        self.assertEqual(from_text[0][8], "5.5.5.5")
        self.assertEqual(from_text[0][9], "malware (test)")

    def test_a_file_holding_both_formats_reads_completely(self):
        # the option changed and the sensor restarted mid-day
        rows = self._run("\n".join([self.TEXT, self.JSON, self.TEXT, self.JSON, self.JSON]))
        self.assertEqual(len(rows), 5, "a mixed file must not lose lines from either format")
        self.assertTrue(all(r[2] == "10.0.0.8" for r in rows))

    def test_ports_arrive_as_strings(self):
        # JSON writes a port as a number; the aggregator indexes rows as text throughout
        self.assertEqual(self._run(self.JSON)[0][3], "6666")

    def test_junk_lines_are_dropped_not_half_parsed(self):
        rows = self._run("\n".join(["{not json", self.JSON, '{"timestamp": 1}']))
        self.assertEqual(len(rows), 1, "only the complete event survives")

    def test_empty_input(self):
        self.assertEqual(self._run(""), [])


class TestDateRange(unittest.TestCase):
    """Multi-day selection (issue #4, open since 2015).

    /events has always understood "START_END"; only the UI was single-day. The date arithmetic is
    what actually breaks here - month ends, leap days, year boundaries and DST - so it is tested
    rather than eyeballed.
    """

    def setUp(self):
        self.js = _read(MAIN_JS)

    def _eval(self, expr):
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        else:
            raise unittest.SkipTest("needs node")
        pieces = []
        for pattern in (r"var RANGE_RE = /.*?/;",
                        r"function rangeParts\(s\) \{.*?\}",
                        r"function isRange\(s\) \{.*?\}",
                        r"function daySpan\(a, b\) \{.*?\}",
                        r"function addDays\(ds, n\) \{.*?\n  \}"):
            m = re.search(pattern, self.js, re.S)
            self.assertTrue(m, "could not find %s in main.js" % pattern)
            pieces.append(m.group(0))
        script = "function pad2(n){return (n<10?'0':'')+n;}\n" + "\n".join(pieces) + "\nconsole.log(JSON.stringify(%s));" % expr
        import subprocess
        return json.loads(_run_node(node, script).decode())

    def test_a_range_is_told_apart_from_a_day(self):
        self.assertEqual(self._eval('rangeParts("2026-01-01_2026-01-07")'), ["2026-01-01", "2026-01-07"])
        self.assertIsNone(self._eval('rangeParts("2026-01-01")'))
        self.assertFalse(self._eval('isRange("2026-01-01")'))
        self.assertFalse(self._eval('isRange("")'))

    def test_day_spans_are_inclusive(self):
        self.assertEqual(self._eval('daySpan("2026-01-01", "2026-01-01")'), 1)
        self.assertEqual(self._eval('daySpan("2026-01-01", "2026-01-07")'), 7)
        # across a month end, a year end and a leap day
        self.assertEqual(self._eval('daySpan("2026-01-30", "2026-02-02")'), 4)
        self.assertEqual(self._eval('daySpan("2025-12-30", "2026-01-02")'), 4)
        self.assertEqual(self._eval('daySpan("2024-02-28", "2024-03-01")'), 3)

    def test_stepping_days_crosses_boundaries(self):
        self.assertEqual(self._eval('addDays("2026-01-31", 1)'), "2026-02-01")
        self.assertEqual(self._eval('addDays("2026-01-01", -1)'), "2025-12-31")
        self.assertEqual(self._eval('addDays("2024-02-28", 1)'), "2024-02-29", "2024 is a leap year")
        self.assertEqual(self._eval('addDays("2023-02-28", 1)'), "2023-03-01")
        self.assertEqual(self._eval('addDays("2026-01-01", 0)'), "2026-01-01")

    def test_a_window_steps_by_its_own_length(self):
        # what prev/next must do with a 7-day range on screen: show the PREVIOUS seven days
        span = self._eval('daySpan("2026-01-08", "2026-01-14")')
        self.assertEqual(span, 7)
        self.assertEqual(self._eval('addDays("2026-01-08", -1 * 7)'), "2026-01-01")
        self.assertEqual(self._eval('addDays("2026-01-14", -1 * 7)'), "2026-01-07")

    def test_dst_does_not_shift_a_day(self):
        # local-midnight arithmetic must not lose or gain a day across a DST transition
        self.assertEqual(self._eval('addDays("2026-03-28", 1)'), "2026-03-29")
        self.assertEqual(self._eval('addDays("2026-03-29", 1)'), "2026-03-30")
        self.assertEqual(self._eval('daySpan("2026-03-27", "2026-03-31")'), 5)


class TestFamily(unittest.TestCase):
    """family: pulls a campaign back together.

    Feeds ship a big dump split into interlock / interlock-1 / interlock-2 - one incident under
    three names, 13% of the trail set on a normal box. The shard suffix is 1-2 digits, so a name
    that ends in a longer number (a CVE) has to survive intact.
    """

    CASES = (
        ("interlock-1 (malware)", "interlock"),
        ("interlock-2 (malware)", "interlock"),
        ("interlock (malware)", "interlock"),
        ("ek clearfake-1 (malicious)", "ek clearfake"),
        ("apt gamaredon-1 (malware)", "apt gamaredon"),
        ("cobaltstrike-2 (malware)", "cobaltstrike"),
        ("apt unc6691-1 (malware)", "apt unc6691"),      # digits in the name itself stay
        ("lummac2 (malware)", "lummac2"),
        ("cve-2021-44228 (malware)", "cve-2021-44228"),  # not a shard suffix
        ("long domain (suspicious)", "long domain"),
        ("mass scanner", "mass scanner"),                # no class marker at all
    )

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_family_of_real_info_fields(self):
        node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        if not node:
            raise unittest.SkipTest("needs node to evaluate familyOf()")
        fn = re.search(r"var _famCache = .*?function familyOf\(info\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(fn, "could not find familyOf() in main.js")
        script = fn.group(0) + """
var cases = %s;
cases.forEach(function (c) {
  var got = familyOf(c[0]);
  if (got !== c[1]) console.log("FAIL " + JSON.stringify(c[0]) + " -> " + JSON.stringify(got));
});
console.log("OK");
""" % json.dumps([list(c) for c in self.CASES])
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())

    def test_family_token_filters_rows(self):
        # the wiring, not just the helper: run the real query matcher over threat objects
        node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        if not node:
            raise unittest.SkipTest("needs node to evaluate matchPos()")
        # _lc ... matchPos is one contiguous block in main.js; take it whole rather than stitching
        start, end = self.js.find("function _lc(x)"), self.js.find("function matchToken(")
        self.assertTrue(0 < start < end, "the query-matching block moved in main.js")
        script = """
var state = { triage: {} };
function setList() { return []; } function displayPortSet() { return []; }
function tagsOf() { return []; } function getNote() { return ""; }
function portDir() { return null; } function hay(t) { return (t.info + " " + t.trail).toLowerCase(); }
""" + self.js[start:end] + """
var shard1 = { info: "interlock-1 (malware)", trail: "a.example" },
    shard2 = { info: "interlock-2 (malware)", trail: "b.example" },
    other  = { info: "cobaltstrike-1 (malware)", trail: "c.example" };
function want(ok, why) { if (!ok) console.log("FAIL " + why); }
want(matchPos(shard1, "family:interlock"), "family:interlock misses interlock-1");
want(matchPos(shard2, "family:interlock"), "family:interlock misses interlock-2");
want(!matchPos(other, "family:interlock"), "family:interlock matches an unrelated family");
want(!matchPos(shard2, "info:interlock-1"), "info: should still be the exact-ish field");
console.log("OK");
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestChartLayout(unittest.TestCase):
    """The drill-down chart has to use the panel it is given.

    `main` lost its centered 1500px column, so the canvas's old hard 980px cap left the chart in the
    left third of a wide screen with dead space beside it - and the donut, positioned off the canvas
    HEIGHT (cx = h/2 + 6), sat against the left edge on top of that.
    """

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_canvas_is_sized_from_the_panel(self):
        fn = re.search(r"function showChart\(type\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(fn, "could not find showChart() in main.js")
        self.assertIn("area.clientWidth", fn.group(0), "showChart no longer measures the panel")
        self.assertNotIn("Math.min(980", fn.group(0), "the fixed 980px canvas cap is back")

    def test_open_chart_follows_a_window_resize(self):
        self.assertIn('window.addEventListener("resize"', self.js,
                      "nothing re-sizes the open chart when the window changes")

    def test_donut_and_legend_are_centred(self):
        node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        if not node:
            raise unittest.SkipTest("needs node to evaluate donutPlacement()")
        fn = re.search(r"function donutPlacement\(ctx, cv, slices, R, fs\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(fn, "could not find donutPlacement() in main.js")
        script = fn.group(0) + """
var ctx = { font: "", measureText: function (s) { return { width: s.length * 7 }; } };
var slices = [];
for (var i = 0; i < 10; i++) slices.push({ k: "threat" + i, v: 100 - i });
[[1900, 184], [980, 109], [420, 90]].forEach(function (c) {
  var cv = { _w: c[0], _h: 400 }, R = c[1], p = donutPlacement(ctx, cv, slices, R);
  var lw = p.cols * p.colw - 26, block = R * 2 + 26 + lw;
  var left = p.cx - R, right = cv._w - (p.lx + lw);
  if (block + 12 <= cv._w) {                      // room to centre it
    if (Math.abs(left - right) > 1.5) console.log("FAIL w=" + c[0] + " not centred: " + left + " vs " + right);
  } else if (Math.abs(left - 6) > 0.5) {          // too wide: pinned to the left margin, not off-canvas
    console.log("FAIL w=" + c[0] + " not clamped to the margin (" + left + ")");
  }
  if (p.lx <= p.cx + R) console.log("FAIL w=" + c[0] + " legend overlaps the disc");
  if (p.cols * p.rows < Math.min(slices.length, 11)) console.log("FAIL w=" + c[0] + " legend drops rows");
});
// a wide panel splits ten entries into two columns; a narrow one keeps a single column
if (donutPlacement(ctx, { _w: 1900, _h: 400 }, slices, 184).cols !== 2) console.log("FAIL wide panel kept one legend column");
if (donutPlacement(ctx, { _w: 900, _h: 300 }, slices, 134).cols !== 1) console.log("FAIL narrow panel split the legend");
console.log("OK");
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestChartAxis(unittest.TestCase):
    """The y axis of a count chart: integer steps, no repeated label, and it must be drawn at all.

    The line chart labelled five fixed gridlines with round(max * g / 4), so a peak of 2 came out as
    "0 1 1 2 2" (#19570), and both bar charts drew the gridlines with no labels whatsoever (#19571).
    """

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_every_count_chart_labels_its_gridlines(self):
        for fn in ("drawLines", "drawInteractiveBars"):
            body = re.search(r"function %s\(.*?\n  \}\n" % fn, self.js, re.S)
            self.assertTrue(body, "could not find %s() in main.js" % fn)
            self.assertIn("axisTicks(", body.group(0),
                          "%s() no longer derives its y axis from axisTicks()" % fn)
            self.assertIn("fillText(fmtN(v)", body.group(0),
                          "%s() draws gridlines without labelling them" % fn)
            # the rounded-quarters axis, which labelled different gridlines with the same number
            self.assertNotIn("Math.round(max", body.group(0),
                             "%s() is rounding a fraction of the peak into a label again" % fn)

    def test_axis_ticks_are_whole_and_distinct(self):
        # Run the real function, not a paraphrase of it: pull its source out of main.js and evaluate.
        node = None
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                node = candidate
                break
        if not node:
            raise unittest.SkipTest("needs node to evaluate axisTicks()")
        fn = re.search(r"function axisTicks\(max\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(fn, "could not find axisTicks() in main.js")
        script = fn.group(0) + """
var peaks = [0,1,2,3,4,5,6,7,8,9,10,11,13,17,23,43,99,100,101,250,999,1000,4321,99999,1234567];
peaks.forEach(function (p) {
  var t = axisTicks(p), labels = t.map(String);
  function die(why) { console.log("FAIL peak=" + p + " ticks=" + t.join(",") + " " + why); }
  if (t.length < 2) die("fewer than two gridlines");
  if (t[0] !== 0) die("does not start at zero");
  if (labels.length !== labels.filter(function (v, i) { return labels.indexOf(v) === i; }).length) die("repeated label");
  t.forEach(function (v, i) {
    if (v !== Math.round(v)) die("fractional tick");
    if (i && v <= t[i - 1]) die("not ascending");
  });
  if (t[t.length - 1] < p) die("top of scale below the peak");
  if (t.length > 7) die("too many gridlines");
});
console.log("OK");
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestDrawerFields(unittest.TestCase):
    """Every field of an event line should be reachable in the detail panel (#19569)."""

    def setUp(self):
        self.js = _read(MAIN_JS)
        drawer = re.search(r"function openDrawer\([^)]*\) \{.*?\n  \}\n", self.js, re.S)
        self.assertTrue(drawer, "could not find openDrawer() in main.js")
        self.drawer = drawer.group(0)

    def test_the_whole_tag_set_is_editable_here(self):
        # The row shows two tags and hides the rest behind "+N", so this is the only place a third
        # tag can be removed (#19568).
        self.assertIn('id="dwr_tags"', self.drawer, "the detail panel lost its tag section")
        self.assertIn('id="dwr_tagadd"', self.drawer, "the detail panel lost its tag input")
        self.assertIn("data-rm=", self.js, "drawer tags are no longer removable")

    def test_sections_cover_the_event_tuple(self):
        for section in ("Sources", "Destinations", "Destination ports", "Source ports", "Protocols", "Raw events"):
            self.assertIn(section + " \\u00b7 ", self.drawer,
                          "the detail panel no longer has a %r section" % section)



class TestServedAssets(unittest.TestCase):
    """Every asset the frontend asks for exists, and every file in html/ is asked for.

    Both halves have already been wrong. A jQuery UI theme and nine pre-v3 icons - 27 files - sat
    in html/images/ for seven weeks after the rewrite stopped referencing them, and the only reason
    anyone noticed is that someone read the directory. The mirror failure is worse: a renamed or
    deleted asset makes the live dashboard 404, and nothing in the suite would have said so
    because no test ever compared the references against the directory.

    Verifying it by hand meant serving html/ and reading an access log, which is why it happened
    once and never again. It is plain text on both sides: read the references, read the directory.
    """

    HTML_DIR = os.path.join(REPO, "html")

    # Files in html/ that nothing references, on purpose. Each entry needs a reason, and an entry
    # without one is an orphan wearing a disguise.
    UNREFERENCED_BY_DESIGN = {
        "index.html": "the entry point itself; the server serves it for /",
        "settings.html": "the Settings page; the server serves it for /settings",
        "favicon.ico": "browsers request /favicon.ico whether or not the markup mentions it",
        "robots.txt": "fetched by crawlers, and named in CONTENT_EXTENSIONS_EXCLUSIONS for exactly that",
        "README.txt": "documents the directory; .txt is in DISABLED_CONTENT_EXTENSIONS, so it is not servable",
    }

    # Where a reference to a file under html/ can legitimately come from.
    SOURCES = (
        "html/index.html",
        "html/css/main.css",
        "html/settings.html",
        "html/js/main.js",
        "html/js/settings.js",
        "html/js/demo.js",
        "html/js/worldmap.js",
        "html/js/thirdparty.min.js",
        "core/httpd.py",   # _assetver() stats js/main.js and css/main.css (the default logo is injected by main.js)
    )

    # Only directory-prefixed paths count as references. Everything the frontend and the server
    # actually ask for is written that way ("css/main.css", "images/mlogo.png"), and a bare
    # "main.js" would otherwise match the several comments that name the legacy files by filename.
    ASSET_RE = re.compile(r"""["'(]\s*/?((?:images|js|css)/[A-Za-z0-9._/-]+)""")

    def _referenced(self):
        found = {}
        for source in self.SOURCES:
            body = _read(os.path.join(REPO, source))
            for ref in self.ASSET_RE.findall(body):
                ref = ref.split("?")[0].split("#")[0].strip()
                if not ref or ref.startswith(("http:", "https:", "//", "data:")):
                    continue
                found.setdefault(ref.lstrip("/"), source)
        return found

    def _shipped(self):
        out = set()
        for root, _, names in os.walk(self.HTML_DIR):
            for name in names:
                out.add(os.path.relpath(os.path.join(root, name), self.HTML_DIR).replace(os.sep, "/"))
        return out

    def test_every_referenced_asset_exists(self):
        # The zero-404 check: a reference the dashboard makes must resolve to a file on disk.
        missing = []
        for ref, source in sorted(self._referenced().items()):
            if not os.path.isfile(os.path.join(self.HTML_DIR, ref)):
                missing.append("%s references html/%s, which does not exist" % (source, ref))
        self.assertEqual(missing, [], "the dashboard would 404: %s" % "; ".join(missing))

    def test_no_orphan_assets(self):
        # And the mirror: a file in html/ that nothing references is dead weight being served.
        referenced = self._referenced()
        orphans = sorted(f for f in self._shipped()
                         if f not in referenced and f not in self.UNREFERENCED_BY_DESIGN)
        self.assertEqual(orphans, [],
                         "nothing references these files under html/ - delete them, or add them to "
                         "UNREFERENCED_BY_DESIGN with the reason they stay: %s" % ", ".join(orphans))

    def test_the_allowlist_has_no_stale_entries(self):
        # An allowlist that outlives its files is how the next 27 orphans get in unnoticed.
        shipped = self._shipped()
        stale = sorted(f for f in self.UNREFERENCED_BY_DESIGN if f not in shipped)
        self.assertEqual(stale, [], "UNREFERENCED_BY_DESIGN names files that are gone: %s" % ", ".join(stale))


class TestNoEvalInServedScripts(unittest.TestCase):
    """The CSP's script-src does not allow 'unsafe-eval', so nothing served may need it.

    Dropping that keyword only holds while the frontend stays free of dynamic code evaluation.
    If someone adds an eval() the page breaks under the shipped policy, and the tempting fix is to
    widen the policy again - quietly giving back the injection protection it exists for. This
    fails first, and names the file.
    """

    PATTERNS = (
        r"\beval\s*\(",
        r"\bnew\s+Function\s*\(",
        r"\bset(?:Timeout|Interval)\s*\(\s*[\'\"]",
    )

    def test_no_dynamic_code_evaluation(self):
        offenders = []
        js_dir = os.path.join(REPO, "html", "js")
        for name in sorted(os.listdir(js_dir)):
            if not name.endswith(".js"):
                continue
            with open(os.path.join(js_dir, name), encoding="utf-8", errors="replace") as f:
                body = f.read()
            for pattern in self.PATTERNS:
                if re.search(pattern, body):
                    offenders.append("%s matches %s" % (name, pattern))
        self.assertEqual(offenders, [], "a served script uses dynamic code evaluation, which the "
                                        "shipped CSP forbids: %s" % "; ".join(offenders))

class TestRiskScoreMemo(unittest.TestCase):
    """riskOf() is memoized; the memo must not change a single score or the order they produce.

    It is called from inside the grid's sort comparator, twice per comparison, so it is cached on
    the threat - keyed on `count`, the only input that can still move after a threat is built. If
    that key were ever wrong the grid would silently rank threats by a stale score: still sorted,
    still plausible, quietly putting the wrong thing at the top. So this compares the memoized
    function against the original formula, including across a count change.
    """

    def _node(self):
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                return candidate
        raise unittest.SkipTest("needs node to evaluate riskOf()")

    def test_memo_matches_the_plain_formula(self):
        node = self._node()
        js = _read(MAIN_JS)
        hot = re.search(r"var RISK_HOT = /.*?/;", js, re.S)
        noise = re.search(r"var RISK_NOISE = /.*?/;", js, re.S)
        fn = re.search(r"function riskOf\(t\) \{.*?\n  \}", js, re.S)
        self.assertTrue(hot and noise and fn, "could not find riskOf() in main.js")
        script = hot.group(0) + "\n" + noise.group(0) + "\n" + fn.group(0) + """
// the pre-memo implementation, verbatim, as the reference
function reference(t) {
  var s = (t.sev || 1) * 1000;
  var hay = (("" + (t.type || "")) + " " + (t.info || "") + " " + (t.trail || "")).toLowerCase();
  if (RISK_HOT.test(hay)) s += 400;
  if (RISK_NOISE.test(hay)) s -= 250;
  s += Math.min(90, Math.log(1 + (t.count || 1)) * 15);
  return s;
}
var TYPES = ["DNS", "IP", "URL", "UA", "HTTP", "JA3"];
var INFOS = ["asyncrat (malware)", "mass scanner (suspicious)", "ipinfo (suspicious)",
             "cobalt strike beacon", "crawler reputation", "phish kit", "", "unknown thing"];
var TRAILS = ["evil.ru", "1.2.3.4", "ransomware.example/gate.php", "sinkhole.test", "x"];
var bad = [];
var all = [];
for (var s = 1; s <= 3; s++)
  for (var ti = 0; ti < TYPES.length; ti++)
    for (var ii = 0; ii < INFOS.length; ii++)
      for (var tr = 0; tr < TRAILS.length; tr++)
        for (var c = 0; c < 4; c++) {
          var count = [0, 1, 37, 900000][c];
          all.push({ sev: s, type: TYPES[ti], info: INFOS[ii], trail: TRAILS[tr], count: count });
        }
all.forEach(function (t) {
  var want = reference(t);
  if (riskOf(t) !== want) bad.push("first call " + JSON.stringify(t) + " " + riskOf(t) + " != " + want);
  if (riskOf(t) !== want) bad.push("memo hit differs " + JSON.stringify(t));
  // the memo is keyed on count: moving it must re-derive, not serve the stale score
  t.count = t.count + 11;
  var want2 = reference(t);
  if (riskOf(t) !== want2) bad.push("after count change " + JSON.stringify(t) + " " + riskOf(t) + " != " + want2);
});
// and the ORDER the comparator produces must be identical either way
var a = all.slice(), b = all.slice();
a.sort(function (x, y) { var c = riskOf(x) - riskOf(y); if (c === 0) c = y.count - x.count; return c; });
b.sort(function (x, y) { var c = reference(x) - reference(y); if (c === 0) c = y.count - x.count; return c; });
for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) { bad.push("order diverges at " + i); break; }
console.log(bad.length ? bad.slice(0, 5).join(" | ") : "OK");
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestViewCacheInvalidation(unittest.TestCase):
    """The grid's filtered/sorted list is cached; the exclusion list is what makes that safe.

    Every persisted preference bumps a counter that drops the cache, EXCEPT the keys named in
    LS_NOT_A_FILTER. That list is a promise: "writing this can never change which rows are
    shown". Adding a key that CAN change it would leave the grid showing rows that no longer
    match - not an error, just wrong data on screen - so the list is pinned here and a new
    entry has to be argued for in this test rather than slipped in.
    """

    ALLOWED = {"mt_ripe", "mt_prefs", "mt_live", "mt_sync"}   # mt_live: whether to follow new events; mt_sync: the last state the server confirmed. Never which rows match

    def test_only_non_filtering_keys_skip_invalidation(self):
        js = _read(MAIN_JS)
        m = re.search(r"var LS_NOT_A_FILTER = \{([^}]*)\};", js)
        self.assertTrue(m, "LS_NOT_A_FILTER is gone from main.js - is the grid view still cached?")
        keys = set(re.findall(r'"([^"]+)"', m.group(1)))
        self.assertEqual(self.ALLOWED, keys,
                         "LS_NOT_A_FILTER changed. A key listed here is exempt from invalidating "
                         "the cached grid view, so it must be one that cannot affect which rows "
                         "match. Update ALLOWED here only after checking that.")

    def test_the_grid_view_is_actually_invalidated_somewhere(self):
        js = _read(MAIN_JS)
        self.assertIn("_viewVer++", js, "nothing bumps the grid-view cache counter any more")
        self.assertRegex(js, r"state\.all = d\.threats;[^\n]*_viewVer\+\+",
                         "a new aggregate must drop the cached grid view, or live updates would "
                         "keep rendering the previous load's rows")

class TestZoomSafeFullHeightOverlays(unittest.TestCase):
    """The text-size control zooms the root element, so `vh` is not the viewport.

    applyScale() sets document.documentElement.style.zoom. A `vh` length does NOT account for that
    zoom, so a full-height fixed panel sized with 100vh comes out wrong at every step except 1.0:
    the detail drawer rendered 86px short of the screen at the smallest text size, and 1200px tall
    in an 857px viewport at the largest - putting its own action buttons off the bottom of the
    screen with no way to reach them. A fixed element pinned top AND bottom resolves against the
    viewport at any zoom, which is what it uses now.
    """

    def setUp(self):
        with open(os.path.join(REPO, "html", "css", "main.css"), encoding="utf-8") as f:
            self.css = f.read()
        self.js = _read(MAIN_JS)

    def test_the_scale_control_still_zooms_the_root(self):
        # If this ever stops being true, the rule below can be relaxed - but not before.
        self.assertRegex(self.js, r"root\.style\.zoom = z",
                         "applyScale no longer zooms the root; re-check whether full-height "
                         "overlays still need to avoid vh units")

    def test_drawer_is_not_sized_in_viewport_units(self):
        m = re.search(r"^\.drawer\{([^}]*)\}", self.css, re.M | re.S)
        self.assertTrue(m, "could not find the .drawer rule in main.css")
        rule = m.group(1)
        self.assertNotRegex(
            rule, r"height:\s*\d+(?:\.\d+)?d?vh",
            "the detail drawer is sized with a viewport-height unit again. The text-size control "
            "zooms the root element, and vh ignores zoom - so the panel renders short when text is "
            "made smaller and runs off the bottom of the screen when it is made larger. Pin it "
            "with top:0;bottom:0 instead.")
        self.assertIn("bottom:0", rule,
                      "the drawer must be pinned to the bottom of the viewport, not given a height")

    def test_drawer_body_does_not_chain_its_scroll(self):
        m = re.search(r"^\.dwr-body\{([^}]*)\}", self.css, re.M | re.S)
        self.assertTrue(m, "could not find the .dwr-body rule in main.css")
        self.assertIn(
            "overscroll-behavior:contain", m.group(1).replace(" ", ""),
            "the drawer's scrolling body must contain its overscroll. Without it, wheeling past "
            "the end of the panel scrolls the grid BEHIND the modal - measured at 600px - so "
            "closing the drawer drops the analyst somewhere else in the table.")

class TestIpSortKeyMemo(unittest.TestCase):
    """ipKey() is memoized, and the memo must not reorder anything.

    It is called from inside the grid's sort comparator, so sorting by source or destination ran
    it millions of times - a regex match, two array allocations and a per-octet concat apiece. That
    one column took 780ms while every other took under 100. A wrong cache here would not error; it
    would put addresses in the wrong order, which is the kind of thing nobody notices.
    """

    def _node(self):
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                return candidate
        raise unittest.SkipTest("needs node to evaluate ipKey()")

    def test_memo_matches_the_plain_implementation(self):
        node = self._node()
        js = _read(MAIN_JS)
        fn = re.search(r"var _ipkCache = new Map\(\);\s*function ipKey\(s\) \{.*?\n  \}", js, re.S)
        self.assertTrue(fn, "could not find the memoized ipKey() in main.js")
        script = fn.group(0) + """
function reference(s) {
  return ((s || "").match(/\\d+/g) || []).map(function (n) { return ("00" + n).slice(-3); }).join(".");
}
var CASES = ["10.0.0.1", "10.0.0.2", "9.9.9.9", "192.168.1.1", "8.8.8.8", "255.255.255.255",
             "0.0.0.0", "1.2.3.4", "", null, undefined, "not-an-ip",
             "1.2.3.4/24", "10.0.0.1 (rdns)", "  ", "999.999.999.999"];
var bad = [];
CASES.forEach(function (c) {
  var want = reference(c);
  if (ipKey(c) !== want) bad.push("miss " + JSON.stringify(c) + " " + ipKey(c) + " != " + want);
  if (ipKey(c) !== want) bad.push("hit  " + JSON.stringify(c) + " differs on the cached call");
});
// ordering must be identical to the unmemoized version over a shuffled address space
var ips = [];
for (var a = 0; a < 12; a++) for (var b = 0; b < 12; b++) ips.push(a + "." + b + "." + (b * 7 % 256) + "." + (a * 13 % 256));
ips.push("8.8.8.8", "10.0.0.1", "", "x");
var m = ips.slice().sort(function (x, y) { var p = ipKey(x), q = ipKey(y); return p < q ? -1 : p > q ? 1 : 0; });
var r = ips.slice().sort(function (x, y) { var p = reference(x), q = reference(y); return p < q ? -1 : p > q ? 1 : 0; });
for (var i = 0; i < m.length; i++) if (m[i] !== r[i]) { bad.push("order diverges at " + i); break; }
// IPv6: by value, after every IPv4 (read by its decimal digits alone, ::a and ::b were one address)
var v6 = ["2001:db8::1:0", "2001:db8::b", "9.9.9.9", "2001:db8::a", "2001:db8:0:0:0:0:0:9", "250.0.0.1", "2001:db7::ffff"];
v6 = v6.sort(function (x, y) { var p = ipKey(x), q = ipKey(y); return p < q ? -1 : p > q ? 1 : 0; }).join(" ");
if (v6 !== "9.9.9.9 250.0.0.1 2001:db7::ffff 2001:db8:0:0:0:0:0:9 2001:db8::a 2001:db8::b 2001:db8::1:0") bad.push("IPv6 order: " + v6);
console.log(bad.length ? bad.slice(0, 4).join(" | ") : "OK");
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestLanded(unittest.TestCase):
    """The 'landed' switch and the drawer's verdict say whether a threat got through. A wrong "no" hides
    the one row that matters, so what the sensor did not see is null, never false."""

    @unittest.skipUnless(shutil.which("node") or shutil.which("nodejs"), "node not available")
    def test_what_counts_as_through(self):
        js = _read(MAIN_JS)
        fns = "\n".join(re.search(r"\n  function %s\(.*?(?:\}\n(?=\n|  function|  //|  var)|\n  \}\n)" % _, js, re.S).group(0)
                        for _ in ("isPubIP", "isPrivIP", "fromOutside", "spoke", "landed", "facts", "httpCodes", "outcomes", "isResolver"))
        fns += re.search(r"\n  function spokeOf\(.*", _read(ENGINE_JS)).group(0) + re.search(r"\n  var OUTCOMES = .*", js).group(0)
        script = fns + """
          var state = { _resolver: { ip: "10.0.0.53" }, _askedBy: { asked: 1 } };
          function T(src, type, facts, proto, dport, uid) { var t = { src: src, type: type, uidc: uid || "" }; t.facts = [facts, spokeOf(t, proto || "UDP", "40000", dport || "53")].filter(Boolean).join(","); return t; }
          console.log(JSON.stringify([
            T("198.51.100.7", "URL", "404,302", "TCP", "80"), T("198.51.100.7", "URL", "404,200", "TCP", "80"),
            T("198.51.100.7", "URL", "404,500", "TCP", "80"), T("198.51.100.7", "URL", "", "TCP", "80"), T("2a06:98c0::1", "URL", "302", "TCP", "80"),
            T("10.0.0.5", "DNS", "nxdomain"), T("10.0.0.5", "DNS", "nxdomain,connected"), T("10.0.0.5", "DNS", "no-connection"),
            T("10.0.0.53", "DNS", "no-connection"), T("10.0.0.53", "DNS", "no-connection", "UDP", "53", "asked"),
            T("10.0.0.5", "DNS", "", "TCP", "443"), T("10.0.0.5", "DNS", "", "TCP", "53"), T("10.0.0.5", "DNS", "", "UDP", "443"),
            T("10.0.0.5", "IP", "", "TCP", "443"), T("10.0.0.5", "URL", "404", "TCP", "80"),
            T("198.51.100.20", "IP", "connected", "TCP", "443"), T("198.51.100.20", "IP", "refused", "TCP", "443"), T("10.0.0.5", "DNS", "dns-refused")].map(landed)));"""
        got = json.loads(_run_node(shutil.which("node") or shutil.which("nodejs"), script).decode("utf8"))
        self.assertEqual(got, [False, True, None, None, False,      # at our server: 2xx through, 5xx broke something, no answer seen
                               False, True, False, None, True,      # lookups; the resolver never connects itself, its client does
                               True, None, None, None, True,        # TLS SNI over TCP is a connection; DNS over TCP, QUIC and a bare SYN are not
                               True, False, False])                 # a server of ours with a public address reaches out


    @unittest.skipUnless(shutil.which("node") or shutil.which("nodejs"), "node not available")
    def test_how_the_same_request_was_answered(self):
        # Our bare address changes, so a request to it matches under any other; a named site is its own case,
        # and so is another server. A hit without a status says nothing.
        js = _read(MAIN_JS)
        fns = "\n".join(re.search(r"\n  function %s\(.*?\n  \}\n" % _, js, re.S).group(0) for _ in ("answerKey", "answersText"))
        script = 'function setList(x) { return x; }' + re.search(r"\n  var HTTP_CODE_RE = .*\n", js).group(0) + fns + """
          function L(day, dst, trail) { return { date: day, line: '"' + day + ' 01:02:03.000001" s1 198.51.100.7 4000 ' + dst + ' 80 TCP URL ' + trail + ' "x (suspicious)" (heuristic)' }; }
          var A = "10.0.0.2", s = [L("2026-12-07", A, '"203.0.113.9(/a.php) (HTTP 404)"'), L("2026-12-03", A, '"203.0.113.8(/a.php) (HTTP 404)"'),
            L("2026-12-02", "10.0.0.3", '"203.0.113.8(/a.php) (HTTP 200)"'), L("2026-12-02", A, '"shop.example.com(/a.php) (HTTP 200)"'), L("2026-12-01", A, "203.0.113.8(/a.php)")];
          var t = { trail: "192.0.2.1(/a.php)", dstS: [A] }, r = function (l, more) { return answersText(t, { samples: l, capped_samples: more }); };
          console.log(JSON.stringify([answerKey(t), answerKey({ trail: "shop.example.com(/a.php) (HTTP 404)" }), r(s), r(s.slice(0, 1)), r(s.slice(0, 2), true), r(s.slice(2))]));"""
        got = json.loads(_run_node(shutil.which("node") or shutil.which("nodejs"), script).decode("utf8"))
        self.assertEqual(got, ["(/a.php)", "shop.example.com(/a.php)",
                               "The same request was answered 404 each of the 2 times its answer was seen, 2026-12-03 to 2026-12-07.",
                               "The same request was answered 404 the one time its answer was seen, on 2026-12-07.",
                               "The same request was answered 404 at least 2 times its answer was seen, 2026-12-03 to 2026-12-07.", ""])


class TestDrawerOpensPromptly(unittest.TestCase):
    """What makes the detail panel feel slow is the gap before it starts moving, not its frame rate.

    Two things closed that gap and both are easy to undo by accident. The panel's sections skip
    layout until scrolled into view - two of them ("sources", "raw events") were 1,485 of its 1,699
    nodes, and laying them out before the first animated frame cost 56ms. And the slide is started
    BEFORE the sparkline/focus/enrichment tail, which used to run first and delay it further.
    """

    def setUp(self):
        with open(os.path.join(REPO, "html", "css", "main.css"), encoding="utf-8") as f:
            self.css = f.read()
        self.js = _read(MAIN_JS)

    def test_drawer_sections_skip_offscreen_layout(self):
        m = re.search(r"^\.dwr-sec\{([^}]*)\}", self.css, re.M)
        self.assertTrue(m, "could not find the .dwr-sec rule in main.css")
        rule = m.group(1).replace(" ", "")
        self.assertIn("content-visibility:auto", rule,
                      "the drawer's sections no longer skip layout while off-screen; opening the "
                      "panel goes back to laying out ~1700 nodes before it can start moving")
        self.assertIn("contain-intrinsic-size", rule,
                      "content-visibility:auto without contain-intrinsic-size gives the drawer a "
                      "meaningless scrollbar length until each section has been seen once")

    def test_the_slide_starts_before_the_tail_work(self):
        body = re.search(r"function openDrawer\([^)]*\) \{.*?\n  \}", self.js, re.S)
        self.assertTrue(body, "could not find openDrawer() in main.js")
        body = body.group(0)
        start = body.index('classList.add("open")')
        # Only calls that actually run on open - a .focus() inside a click handler defined earlier
        # in the same function is a closure, not work done while the panel is opening.
        for name in ("enrichDrawerIPs()", "drawerHistory(", "_cl.focus("):   # focus takes { focusVisible } now
            self.assertGreater(
                body.index(name), start,
                "%s runs before the drawer is told to slide. That work does not affect the first "
                "frame of the animation, and doing it first is what put ~45ms between the click "
                "and any movement." % name)

    def test_a_closed_drawer_leaves_the_tab_order(self):
        self.assertRegex(self.js, r"inert = true",
                         "a closed drawer is only translated off-screen, so without inert the "
                         "next Tab walks through a panel the user cannot see")

class TestProgressiveLoadIsRateLimited(unittest.TestCase):
    """Streaming a day repainted the grid ~12 times, each one re-filtering and re-sorting every
    threat, sometimes tens of milliseconds apart - quicker than anyone can read a table, so the
    work bought nothing. A floor on how OFTEN a repaint may happen took a busy day from ~1360ms to
    ~940ms to fully load.

    The first repaint is deliberately exempt: it is the one the user is waiting on, and an earlier
    version that made it wait too traded away time-to-first-rows to buy the rest.
    """

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_there_is_a_floor_on_repaint_frequency(self):
        self.assertRegex(self.js, r"var RENDER_MIN_MS = \d+",
                         "the progressive-load repaint rate floor is gone; a busy day goes back to "
                         "re-filtering and re-sorting every threat a dozen times while loading")

    def test_the_first_repaint_is_not_delayed_by_it(self):
        m = re.search(r"if \(agg && seen - lastRender >= RENDER_EVERY[^{]*\{", self.js, re.S)
        self.assertTrue(m, "could not find the progressive-render gate in main.js")
        self.assertIn("lastRenderT === 0", m.group(0),
                      "the first progressive repaint must be exempt from the rate floor - it is the "
                      "one the user is waiting on, and delaying it regressed time-to-first-rows")

class TestGridSortEquivalence(unittest.TestCase):
    """The grid sorts by computing each row's key once and sorting a permutation, instead of
    deriving keys inside the comparator (about two million times per sort).

    The failure mode is silent: a decorate/undecorate that gets ties or direction wrong still
    returns a sorted-looking table, just with rows in the wrong places. So the SHIPPED block is
    extracted and run against the direct comparator it replaced, over a population built to be
    full of ties.

    Deterministic on purpose. The equivalent check driven through a browser cannot be: the
    aggregate itself depends on how the event stream happens to be chunked, so the same build
    disagrees with itself run to run.
    """

    def _node(self):
        for candidate in ("node", "nodejs"):
            if any(os.access(os.path.join(d, candidate), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep) if d):
                return candidate
        raise unittest.SkipTest("needs node to evaluate the sort")

    def test_it_orders_exactly_as_the_direct_comparator_did(self):
        node = self._node()
        js = _read(MAIN_JS)
        block = re.search(r"var n = filtered\.length, i;.*?for \(i = 0; i < n; i\+\+\) list\[i\] = filtered\[idx\[i\]\];",
                          js, re.S)
        self.assertTrue(block, "could not find the grid's sort block in main.js")
        risk = re.search(r"var RISK_HOT = /.*?/;\n\s*var RISK_NOISE = /.*?/;\n.*?function riskOf\(t\) \{.*?\n  \}", js, re.S)
        ipk = re.search(r"var _ipkCache = new Map\(\);\s*function ipKey\(s\) \{.*?\n  \}", js, re.S)
        self.assertTrue(risk and ipk, "could not find riskOf()/ipKey() in main.js")

        script = risk.group(0) + "\n" + ipk.group(0) + """
function shipped(filtered, k, dir) {
""" + block.group(0) + """
  return list;
}
function reference(filtered, k, dir) {
  var list = filtered.slice();
  list.sort(function (a, b) {
    var c;
    if (k === "sev") c = riskOf(a) - riskOf(b);
    else if (k === "count") c = a.count - b.count;
    else if (k === "dport") c = (parseInt(a.dport, 10) || 0) - (parseInt(b.dport, 10) || 0);
    else if (k === "src" || k === "dst") { var ak = ipKey(a[k]), bk = ipKey(b[k]); c = ak < bk ? -1 : ak > bk ? 1 : 0; }
    else { var av = (a[k] || "") + "", bv = (b[k] || "") + ""; c = av < bv ? -1 : av > bv ? 1 : 0; }
    if (c === 0) c = b.count - a.count;
    return c * dir;
  });
  return list;
}
var TYPES = ['DNS','IP','URL','UA','','HTTP'], rows = [];
for (var i = 0; i < 4000; i++) rows.push({
  uid: 'u' + (i % 7 === 0 ? 1 : i), uidc: 'c' + i,
  sensor: ['a','b','','c'][i % 4],
  src: ['10.0.0.1','9.9.9.9','192.168.1.254','','8.8.8.8','10.0.0.10'][i % 6],
  dst: ['1.2.3.4','255.255.255.255','','10.0.0.2'][i % 4],
  dport: ['53','443','','80','1'][i % 5],
  proto: ['TCP','UDP',''][i % 3], type: TYPES[i % TYPES.length],
  trail: ['a.com','b.ru','','zz.top','a.com'][i % 5],
  info: ['x (malware)','scanner (suspicious)','','cobalt beacon'][i % 4],
  first: ['2026-01-01 00:00:00','2026-01-01 00:00:00','2026-06-06 12:00:00',''][i % 4],
  ref: '(static)', sev: 1 + (i % 3), count: [1,1,1,2,37,900000][i % 6]
});
var COLS = ['uid','sensor','count','sev','src','dst','dport','proto','type','trail','info','first'];
var bad = [];
COLS.forEach(function (k) { [1, -1].forEach(function (dir) {
  var a = shipped(rows, k, dir).map(function (r) { return r.uidc; }).join(',');
  var b = reference(rows, k, dir).map(function (r) { return r.uidc; }).join(',');
  if (a !== b) bad.push(k + ' dir=' + dir);
}); });
console.log(bad.length ? 'DIVERGES: ' + bad.join(', ') : 'OK');
"""
        import subprocess
        out = _run_node(node, script).decode("utf8", "replace")
        self.assertEqual("OK", out.strip(), out.strip())


class TestSeverityFilterIsSeparate(unittest.TestCase):
    """The severity buttons are the most-clicked filter on the page, and severity is a single
    integer compare on a field that never changes after a threat is built. It is applied to a
    cached result of the expensive chain (whitelist probe, chip tokens, compiled query) rather
    than re-running that chain over every threat.
    """

    def test_the_expensive_chain_is_cached_without_severity(self):
        js = _read(MAIN_JS)
        m = re.search(r"var bsig = _viewVer.*?state\._vbSig = bsig", js, re.S)
        self.assertTrue(m, "the base filter cache (everything except severity) is gone")
        self.assertNotIn("state.sev", m.group(0),
                         "severity is back inside the cached filter key, so clicking a severity "
                         "button re-runs the whole filter chain over every threat again")


class TestTrailTypesReachTheTable(unittest.TestCase):
    """Every trail type the sensors emit must satisfy main.js's type test.

    aggregateRows() drops a row whose field 7 is not a trail type - that is what keeps a shifted
    or truncated line out of the aggregate. The test was `/^[A-Z]+$/`, letters only, while the
    sensor emits TRAIL::JA3 and TRAIL::JA4. Those carry a digit, so every TLS-fingerprint
    detection was discarded in silence: no error, no count, simply missing from the table, the
    type breakdown and the charts. Found by building the public demo and searching it for "ja3".

    Text comparison, like the rest of this file: the emitted names are in the sources and the
    test is in main.js, and nothing but this keeps them in step.
    """

    def _emitted_types(self):
        names = set()
        for root, _dirs, files in os.walk(os.path.join(REPO, "sensor", "src")):
            for name in files:
                if name.endswith(".rs"):
                    with open(os.path.join(root, name), encoding="utf8", errors="replace") as f:
                        names.update(re.findall(r"TRAIL::([A-Z0-9]+)", f.read()))
        for name in ("log.py", "httpd.py", "testing.py", "enums.py"):
            path = os.path.join(REPO, "core", name)
            if os.path.isfile(path):
                with open(path, encoding="utf8", errors="replace") as f:
                    names.update(re.findall(r"TRAIL\.([A-Z0-9]+)", f.read()))
        return names

    def _type_tests(self):
        with open(ENGINE_JS, encoding="utf8") as f:
            return re.findall(r"/\^\[([A-Z0-9-]+)\]\+\$/\.test\((?:row\[7\]|type)\)", f.read())

    def test_the_type_test_accepts_every_emitted_type(self):
        emitted = self._emitted_types()
        self.assertTrue(emitted, "no TRAIL:: / TRAIL. names found - has the enum been renamed?")

        patterns = self._type_tests()
        self.assertTrue(patterns, "main.js no longer tests field 7 against a character class; "
                                  "if the guard moved, move this test with it")

        for cls in patterns:
            rx = re.compile(r"^[%s]+$" % cls)
            rejected = sorted(t for t in emitted if not rx.match(t))
            self.assertEqual(rejected, [],
                             "main.js drops trail type(s) %s with /^[%s]+$/ - the sensor emits "
                             "them, so those detections never appear in the dashboard"
                             % (rejected, cls))

    def test_the_guard_still_rejects_a_non_type(self):
        # It must keep doing its job: a shifted line whose field 7 is an address or a lowercase
        # word has to stay out of the aggregate.
        for cls in self._type_tests():
            rx = re.compile(r"^[%s]+$" % cls)
            for junk in ("10.0.0.5", "dns", "", "UDP DNS", "evil.com", '"quoted"'):
                self.assertIsNone(rx.match(junk),
                                  "/^[%s]+$/ accepts %r, which is not a trail type" % (cls, junk))


class TestDemoAddressesAreNotRealPeoples(unittest.TestCase):
    """html/js/demo.js is published on the public web, so its addresses must name nobody.

    The demo shipped `2a03:2880:f12d:83:face:b00c::1` - Meta Platforms Ireland - labelled
    "cobalt strike beacon (malware)" 22 times, and a live Tor exit node labelled "wannacry".
    Separately, the capture it was built from was taken ISP-side, so the "monitored" hosts were
    public 2.200.x.x subscribers: 64% of events showed a public SOURCE, and Google's own addresses
    appeared as hosts inside the network being monitored.

    Both are checkable without a geo database, because every address here should be one of three
    things: RFC 1918 for our own hosts, RFC 5737 / RFC 3849 documentation space for the external
    party, or a well-known public resolver.
    """

    RESOLVERS = ("8.8.8.8", "8.8.4.4", "9.9.9.9", "1.1.1.1", "1.0.0.1")

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, REPO)
        from core import logfmt
        cls.FI = dict((name, i) for i, name in enumerate(logfmt.FIELDS))
        path = os.path.join(REPO, "html", "js", "demo.js")
        if not os.path.isfile(path):
            raise unittest.SkipTest("demo.js is not present")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        cls.rows = []
        for chunk in re.findall(r"'((?:[^'\\]|\\.)*)\\n'", text):
            line = chunk.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
            fields = logfmt.fields(line)
            if fields:
                cls.rows.append(fields)
        # A skipped or empty-corpus assertion proves nothing, so insist the fixture really parsed.
        assert len(cls.rows) > 500, "only %d event(s) parsed out of demo.js" % len(cls.rows)

    @staticmethod
    def _is_private(a):
        return bool(re.match(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|169\.254\.)", a)
                    or re.match(r"^(?:fe80:|f[cd]|::1$)", a, re.I)
                    or re.match(r"^2001:db8:", a, re.I))

    @staticmethod
    def _is_doc(a):
        return bool(re.match(r"^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)", a)
                    or re.match(r"^2001:db8:", a, re.I))

    @staticmethod
    def _addresses(value):
        for part in value.split(","):
            part = part.strip()
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", part):
                yield part
            elif ":" in part and re.match(r"^[0-9a-f:]+$", part, re.I):
                yield part

    def _our_side(self, row):
        """Field holding the MONITORED host - core/geo.py:event_country owns this decision."""
        FI = self.FI
        if row[FI["src_port"]] == "53":                                 # a resolver answering us
            return FI["dst_ip"]
        if row[FI["type"]] in ("PATH", "PORT"):                         # inbound heuristics
            return FI["dst_ip"]
        if row[FI["type"]] == "IP" and row[FI["trail"]] == row[FI["src_ip"]]:   # a scan, trail IS the source
            return FI["dst_ip"]
        return FI["src_ip"]                                             # outbound: our host is the source

    def _demo_geo(self):
        """The getDemoGeo() table, read out of demo.js without a JS engine."""
        with open(os.path.join(REPO, "html", "js", "demo.js"), encoding="utf-8") as f:
            text = f.read()
        if "function getDemoGeo()" not in text:
            self.fail("demo.js has no getDemoGeo() table - re-run sensor/tools/gen_demo_js.py")
        block = text[text.index("function getDemoGeo()"):]
        return dict(re.findall(r'"([^"]+)":\s*"([A-Z]{2})"', block))

    def test_our_own_hosts_are_never_public(self):
        offenders = []
        for row in self.rows:
            for address in self._addresses(row[self._our_side(row)]):
                if not self._is_private(address):
                    offenders.append((address, row[self.FI["info"]]))
        self.assertEqual(offenders[:6], [],
                         "%d event(s) in demo.js put a public address in the MONITORED host's "
                         "position, so the demo reads as though we monitored somebody else's "
                         "network rather than a LAN: %s" % (len(offenders), offenders[:6]))

    def test_every_country_code_is_the_real_one(self):
        """getDemoGeo() must agree with core.geo, entry for entry.

        The dashboard used to fabricate a country by hashing the address into a 20-entry list,
        which published 8.8.8.8 as Sweden and 8.8.4.4 as IRAN. A demo may invent hosts; it may not
        invent facts about hosts that exist.
        """
        from core import geo
        # the bundled tables: a refreshed copy in ~/.maltrail follows the registries, which move
        for name in ("GEO_IP2CC_FILE", "GEO_IP2CC6_FILE"):
            self.addCleanup(setattr, geo, name, getattr(geo, name))
            setattr(geo, name, os.path.join(os.path.dirname(MAIN_JS), "none"))
        ip_to_country = geo.ip_to_country
        table = self._demo_geo()
        self.assertGreater(len(table), 50, "getDemoGeo() is missing or nearly empty")
        wrong = [(ip, cc, ip_to_country(ip)) for ip, cc in sorted(table.items())
                 if ip_to_country(ip) != cc]
        self.assertEqual(wrong[:6], [],
                         "%d address(es) in getDemoGeo() disagree with core.geo, so the demo "
                         "states a country the RIR tables do not: %s" % (len(wrong), wrong[:6]))

    def test_an_address_with_a_real_country_is_never_left_out(self):
        # The other half: a real address missing from the table shows no flag, which is a silent
        # hole rather than a lie, but it also means the map under-reports. Regenerate the table.
        from core.geo import ip_to_country
        table = self._demo_geo()
        missing = {}
        for row in self.rows:
            for field in ("src_ip", "dst_ip", "trail"):
                for address in self._addresses(row[self.FI[field]]):
                    if ip_to_country(address) and address not in table:
                        missing[address] = ip_to_country(address)
        self.assertEqual(missing, {},
                         "%d address(es) have a real country but are absent from getDemoGeo(): "
                         "%s. Re-run sensor/tools/gen_demo_js.py."
                         % (len(missing), sorted(missing.items())[:6]))

    def test_the_dashboard_does_not_invent_a_country_or_an_asn(self):
        with open(MAIN_JS, encoding="utf-8") as f:
            js = f.read()
        self.assertNotIn("DEMO_CC", js,
                         "main.js still carries the hashed country list. Hashing an address into "
                         "a country list is what put Google in Iran; read getDemoGeo() instead.")
        self.assertNotIn("Example Networks", js,
                         "main.js still fabricates an ASN holder. No ASN table ships with the "
                         "demo, so a real address would be given a made-up network.")
        body = js[js.index("function demoCC("):]
        self.assertIn("DEMO_GEO", body[:200],
                      "demoCC() no longer reads the generated table, so the map and the table "
                      "flags can disagree - or be invented again.")

    def test_the_map_does_not_geolocate_only_the_source(self):
        # demoGeo() used to take the first public SOURCE, which is right only for an inbound
        # attack. With the monitored hosts correctly private it maps nothing at all, so the world
        # map in the published demo renders blank. plottedIP() is what the demo map and the country:
        # filter use, so it must pick the address core/geo.py:event_country places.
        import shutil, subprocess
        from core import geo
        js = _read(MAIN_JS)
        self.assertIn("plottedIPs(", js[js.index("function demoGeo()"):][:900])
        node = shutil.which("node") or shutil.which("nodejs")
        if not node:
            self.skipTest("no node")
        def fn(name):
            i = js.index("\n  function %s(" % name)
            line = js[i:js.index("\n", i + 1)]
            return line if line.rstrip().endswith("}") else js[i:js.index("\n  }\n", i) + 5]
        events = [(kind, src, dst, trail) for kind in ("IP", "IPORT", "DNS", "URL", "UA", "PATH", "PORT", "HTTP")
                  for src, dst in (("10.0.0.5", "8.8.8.8"), ("203.0.113.9", "10.0.0.5"), ("10.0.0.5", "10.0.0.6"), ("fd00::5", "2001:db8::9"))
                  for trail in ("evil.example", "8.8.4.4", "8.8.4.4:443", "2001:db8::7", "8.8.4.4.evil.example", "10.0.0.5")]
        script = ("function normTrail(t) { return t.replace(/\\([^)]*\\)/g, ''); } function setList(s) { return s; }" + "".join(fn(_) for _ in ("isPubIP", "_pub", "_firstPub", "plottedIP")) +
                  "\nconsole.log(JSON.stringify(%s.map(function (e) { return plottedIP(e[0], e[3], [e[1]], [e[2]]); })));" % json.dumps(events))
        got = json.loads(subprocess.check_output([node, "-e", script]).decode("utf8"))
        saved = geo.ip_to_country
        import ipaddress
        def public(ip):     # stands for "has a country": the address itself, for a public one
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                return None
            return None if address in ipaddress.ip_network("10.0.0.0/8" if address.version == 4 else "fc00::/7") else ip
        geo.ip_to_country = public
        try:
            want = [geo.event_country(*_) or "" for _ in events]
        finally:
            geo.ip_to_country = saved
        self.assertTrue(any(want) and not all(want), "the control: some are placed, some are not")
        self.assertEqual([(e, g, w) for e, g, w in zip(events, got, want) if g != w], [])


class TestDemoOffersNothingItCannotDo(unittest.TestCase):
    """A demo build has no server, so it must not present server-only controls.

    Offering them is worse than hiding them: the login button opened a password prompt that posted
    to nowhere, and the day picker's heat grid comes from /counts, so the demo was fabricating a
    density per day from a hash of the date - decorative numbers for days holding no events, on a
    build that cannot navigate to them anyway.
    """

    @classmethod
    def setUpClass(cls):
        with open(MAIN_JS, encoding="utf-8") as f:
            cls.js = f.read()

    def test_the_login_button_is_hidden(self):
        # It has to happen on the DEMO branch of boot(): checkAuth() is only called on the server
        # path, so a guard inside checkAuth() would never run.
        demo_branch = self.js[self.js.index('document.title = "Maltrail (demo)";'):]
        demo_branch = demo_branch[:demo_branch.index("} else {")]
        self.assertIn("login_link", demo_branch,
                      "the demo build no longer hides #login_link, so it shows a Log in button "
                      "that opens a password prompt posting to a server that does not exist")

    def test_no_day_densities_are_invented(self):
        body = self.js[self.js.index("function fetchCounts("):]
        body = body[:body.index("\n  function ")]
        self.assertIn("if (DEMO) return;", body,
                      "fetchCounts() fabricates per-day event counts again. /counts is a server "
                      "capability; a demo holding one day must not invent densities for the rest.")
        self.assertNotIn("murmur3", body,
                         "fetchCounts() is hashing the date into an event count again")

    def test_the_day_picker_does_not_open(self):
        for name in ("function openDatePicker(", "function pickDay("):
            body = self.js[self.js.index(name):]
            body = body[:body.index("\n  function ")]
            self.assertIn("if (DEMO) return;", body,
                          "%s no longer refuses to run in a demo build, so the day picker opens "
                          "onto an empty heat grid" % name.replace("function ", "").rstrip("("))
            self.assertNotIn("&& !DEMO", body,
                             "%s bypasses the disabled-control check for demo builds again"
                             % name.replace("function ", "").rstrip("("))

    def test_the_demo_day_is_derived_not_hardcoded(self):
        """demoCSV() must find the demo's day in the data, not carry a copy of it.

        It used to replace a literal "2024-01-11" with today. Nothing tied that literal to what
        demo.js actually held, so regenerating the demo on any other day made the replace match
        nothing - silently freezing every timestamp at a date years in the past.
        """
        body = self.js[self.js.index("  function demoCSV() {"):]
        body = body[:body.index("\n  }") + 4]
        self.assertNotRegex(body, r"\d{4}-\d{2}-\d{2}",
                            "demoCSV() hardcodes a date again. Derive the day from the events so "
                            "a regenerated demo.js cannot silently keep stale timestamps.")
        self.assertIn("todayStr()", body, "demoCSV() no longer rebases the demo onto today")

    def test_the_shipped_robots_txt_still_blocks_indexing(self):
        # Deliberately the opposite of the public demo's, which ships none. A real deployment's
        # dashboard is private and must not be indexed; maltraildemo's build.sh skips this file.
        path = os.path.join(REPO, "html", "robots.txt")
        if not os.path.isfile(path):
            self.skipTest("html/robots.txt is not present")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("Disallow: /", text,
                      "html/robots.txt no longer blocks crawlers. A deployment's dashboard is "
                      "private; it is the public demo that wants indexing, and that build drops "
                      "this file rather than shipping a permissive one.")


class TestThreatGrouping(unittest.TestCase):
    """aggregateRows() run for real under node, on lines shaped like what the sensor writes.

    Two ways the grouping disagreed with the sensor. A heuristic's normalized trail is often just a
    TLD - "(label).com" -> "com" - and the flood key was that alone, so once 50+ hosts had any
    heuristic event on .com every one of them, of every kind, became ONE threat: a DGA bot vanished
    inside 60 hosts' long-domain events. And the throttle's summary line ends its info with
    " (+N more)" when it held more than it could carry, which opened a second threat for the same
    detection.
    """

    NAMES = ("charTrim", "unescParen", "normTrail", "infoKey", "rowWeight", "floodKey", "isFull", "torVisit", "padz", "murmur3", "threatUID", "hourOf", "severityOfRow",
             "newSet", "accum", "fwdClient", "factOf", "spokeOf", "addFact", "addFacts", "isFamily", "isSweep", "aggregateRows")

    def setUp(self):
        self.js = _read(ENGINE_JS)
        self.node = next((c for c in ("node", "nodejs") if any(
            os.access(os.path.join(d, c), os.X_OK) for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not self.node:
            raise unittest.SkipTest("needs node to run aggregateRows()")

    def _function(self, name):
        found = re.search(r"\n  function %s\(" % re.escape(name), self.js)
        self.assertTrue(found, "engine.js no longer defines %s()" % name)
        line_end = self.js.index("\n", found.start() + 1)
        if self.js[found.start():line_end].rstrip().endswith("}"):
            return self.js[found.start():line_end]
        return self.js[found.start():self.js.index("\n  }\n", found.start()) + 5]

    def _threats(self, rows):
        consts = "\n".join(l for l in self.js.split("\n")
                           if re.match(r"\s+var (DGA_INFIX|MAX_THREATS|MAX_STORED_EVENTS|MAX_CONDENSED|_ntCache|PATH_LIST_RE|MORE_RE|OUTCOME_RE|FAMILY_RE|TOR_RE|LOCAL_RE|REQUEST_RE|_famCache)\b", l))
        script = (consts + "\n" + _severity_js(_read(MAIN_JS)) + "\n".join(self._function(_) for _ in self.NAMES) +
                  "\nconsole.log(JSON.stringify(aggregateRows(%s).threats.map(function (t) { return [t.kind, t.count, t.srcS.n]; })));"
                  % json.dumps(rows))
        import subprocess
        return json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))

    @staticmethod
    def _row(src, trail, info, ref="(heuristic)", kind="DNS"):
        return ['"2026-10-15 10:00:00.000000"', "s", src, "1", "10.0.0.1", "53", "UDP", kind, trail, info, ref]

    def test_a_different_heuristic_is_not_folded_into_a_flood_on_the_same_tld(self):
        rows = [self._row("10.1.0.%d" % i, "(h%dxxxxxxxxxxxxxxxxxxxxxxxxxxxx).com" % i, "long domain (suspicious)")
                for i in range(60)]
        rows.append(self._row("10.9.9.9", "(qzxkjvbn).com", "consonant threshold no such domain (suspicious)"))
        threats = sorted(self._threats(rows), key=lambda _: -_[1])
        self.assertEqual(threats, [["flood", 60, 60], [None, 1, 1]],
                         "the DGA verdict must stay a threat of its own, not join the long-domain flood")

    def test_readable_trail(self):
        # The drawer shows a trail as what it names: glued grouping brackets go, spaced annotations
        # stay, escaped brackets become literal ones. Shapes taken from tripice's own logs.
        main = _read(MAIN_JS)
        i = main.index("\n  function readableTrail("); j = main.index("\n  }\n", i) + 5
        cases = [
            ("1.2.3.4(/foo.bar) (HTTP 404)", "1.2.3.4/foo.bar (HTTP 404)"),
            ("88.207.32.105(/cgi-bin/.%2e/.%2e/bin/sh)", "88.207.32.105/cgi-bin/.%2e/.%2e/bin/sh"),
            ("(api).ipify.org", "api.ipify.org"),
            ("(sekuripy.hr)/wp-admin/maint(/wp-login.php)", "sekuripy.hr/wp-admin/maint/wp-login.php"),
            ("(ip.ifconfig).dpdns.org (HTTP 302)", "ip.ifconfig.dpdns.org (HTTP 302)"),
            ("checkip.check-ip.aws.a2z.com (checkip.amazonaws.com)", "checkip.check-ip.aws.a2z.com (checkip.amazonaws.com)"),
            ("(tracker.renfei).eu.org (tracker.renfei.net)", "tracker.renfei.eu.org (tracker.renfei.net)"),
            ("217.197.84.140:443 (cdn40.giants-software.com)", "217.197.84.140:443 (cdn40.giants-software.com)"),
            ("Nikto (Mozilla/5.00 \\(Nikto/2.1.5\\) \\(Test:000123\\))", "Nikto (Mozilla/5.00 (Nikto/2.1.5) (Test:000123))"),
            ("/admin, /.env, /wp-login.php", "/admin, /.env, /wp-login.php"),
            ("94.183.174.99", "94.183.174.99"),
        ]
        script = main[i:j] + "\nconsole.log(JSON.stringify(%s.map(function (c) { return readableTrail(c[0]); })));" % json.dumps(cases)
        import subprocess
        got = json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))
        for (trail, want), have in zip(cases, got):
            self.assertEqual(have, want, trail)

    def test_http_status_annotations_stay_one_threat(self):
        # The sensor appends the server's answer to a flagged request's trail - '... (HTTP 404)'. The
        # same probe answered differently (or not seen answered) is still one threat, and its chip
        # lists every code it got.
        main = _read(MAIN_JS)
        i = main.index("\n  var HTTP_CODE_RE = "); j = main.index("\n  function httpChip(", i)
        trail = "192.168.0.200(/dd.php)"
        rows = [self._row("203.0.113.9", trail + suffix, "web shells (suspicious)", kind="URL") for suffix in ("", " (HTTP 404)", " (HTTP 200)", " (HTTP 404)")]
        consts = "\n".join(l for l in self.js.split("\n")
                           if re.match(r"\s+var (DGA_INFIX|MAX_THREATS|MAX_STORED_EVENTS|MAX_CONDENSED|_ntCache|PATH_LIST_RE|MORE_RE|OUTCOME_RE|FAMILY_RE|TOR_RE|LOCAL_RE|REQUEST_RE|_famCache)\b", l))
        script = (consts + "\n" + _severity_js(main) + "\n".join(self._function(_) for _ in self.NAMES) + main[i:j] +
                  "\nvar ts = aggregateRows(%s).threats; console.log(JSON.stringify([ts.length, httpCodes(ts[0]), ts[0].count]));" % json.dumps(rows))
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), [1, ["200", "404"], 4])

    def test_http_codes_count_every_event_not_only_the_stored_ones(self):
        # A threat keeps 500 raw rows for the drawer; the codes come from all of them. A scan's one 200 after
        # 600 404s is the code that matters, and the chip and http:200 missed it when they read the stored rows.
        main = _read(MAIN_JS)
        i = main.index("\n  var HTTP_CODE_RE = "); j = main.index("\n  function httpChip(", i)
        trail = "10.0.0.5(/.env)"
        rows = [self._row("203.0.113.9", trail + " (HTTP 404)", "web scan (suspicious)", kind="URL") for _ in range(600)]
        last = [self._row("203.0.113.9", trail + " (HTTP 200)", "web scan (suspicious)", kind="URL")]
        consts = "\n".join(l for l in self.js.split("\n")
                           if re.match(r"\s+var (DGA_INFIX|MAX_THREATS|MAX_STORED_EVENTS|MAX_CONDENSED|_ntCache|PATH_LIST_RE|MORE_RE|OUTCOME_RE|FAMILY_RE|TOR_RE|LOCAL_RE|REQUEST_RE|_famCache)\b", l))
        script = (consts + "\n" + _severity_js(main) + "\n".join(self._function(_) for _ in self.NAMES + ("mergeRows",)) + main[i:j] +
                  "\nvar rows = %s, last = %s, full = aggregateRows(rows.concat(last)).threats, merged = mergeRows(aggregateRows(rows), last).threats;"
                  "\nconsole.log(JSON.stringify([full.length, full[0].events.length, httpCodes(full[0]), merged.length, httpCodes(merged[0])]));" % (json.dumps(rows), json.dumps(last)))
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), [1, 500, ["200", "404"], 1, ["200", "404"]])

    def test_outcomes_are_one_threat_and_the_one_that_connected_leads(self):
        # sensor process.rs:write_annotated - a lookup of a listed name that failed 600 times and connected once is
        # ONE threat, and the chip and outcome:connected must say it connected
        main = _read(MAIN_JS)
        i = main.index("\n  var HTTP_CODE_RE = "); j = main.index("\n  function httpChip(", i)
        rows = [self._row("10.0.0.5", "evil-c2.com (NXDOMAIN)", "c2 (malware)", kind="DNS") for _ in range(600)]
        rows += [self._row("10.0.0.5", "evil-c2.com (connected 93.184.216.34:443)", "c2 (malware)", kind="DNS"),
                 self._row("10.0.0.5", "evil-c2.com (resolved 93.184.216.34 +1, no connection)", "c2 (malware)", kind="DNS"),
                 self._row("10.0.0.5", "evil-c2.com", "c2 (malware)", kind="DNS")]
        consts = "\n".join(l for l in self.js.split("\n")
                           if re.match(r"\s+var (DGA_INFIX|MAX_THREATS|MAX_STORED_EVENTS|MAX_CONDENSED|_ntCache|PATH_LIST_RE|MORE_RE|OUTCOME_RE|FAMILY_RE|TOR_RE|LOCAL_RE|REQUEST_RE|_famCache)\b", l))
        script = (consts + "\n" + _severity_js(main) + "\n".join(self._function(_) for _ in self.NAMES) + main[i:j] +
                  "\nvar ts = aggregateRows(%s).threats;"
                  "\nconsole.log(JSON.stringify([ts.length, outcomes(ts[0]), httpCodes(ts[0])]));" % json.dumps(rows))
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")),
                         [1, ["connected", "no-connection", "nxdomain"], []])

    def test_a_trail_is_searched_as_logged_bare_and_readable(self):
        # trail: globs and substrings see an annotated trail without its annotations, each annotation, and the
        # readable form the drawer shows; free-text search sees the readable form too.
        main = _read(MAIN_JS)
        def fn(name):
            i = main.index("\n  function %s(" % name)
            return main[i:main.index("\n  }\n", i) + 5] if not main[i:main.index("\n", i + 1)].rstrip().endswith("}") else main[i:main.index("\n", i + 1)]
        script = (re.search(r"\n  var TRAIL_NOTES_RE = .*\n", main).group(0) + "var _globCache = {}, _globN = 0;\n" +
                  "".join(fn(_) for _ in ("_lc", "readableTrail", "_glob", "_fieldVals", "_matchText", "otherTrails", "lineWords", "threatHay")) +
                  "\nfunction infoKey(x) { return x; }" +
                  "\nfunction setList(s) { return Array.from(s.vals); } function akaOf(info) { return info === 'x' ? ['Hidden Cobra', 'zinc'] : []; } function sevName() { return 'low'; } function partIds() { return ''; } function S(v) { return {vals: new Set(v)}; }" +
                  "\nfunction t(trail) { return {trail: trail, uidc: 'u', srcS: S(['10.0.0.5']), dstS: S([]), sportS: S([]), dportS: S([]), protoS: S([]), sensorS: S([]), type: 'URL', info: 'x', ref: 'y', sev: 1}; }"
                  "\nfunction m(trail, part) { return _matchText('trail', part, _fieldVals('trail', t(trail))); }"
                  "\nconsole.log(JSON.stringify(["
                  "m('198.51.100.77:443 (planted-beacon.example.com)', '*:443'),"
                  "m('198.51.100.77:443 (planted-beacon.example.com)', '*.example.com'),"
                  "m('planted-http.example(/download) (HTTP 404)', 'planted-http.example/download'),"
                  "m('(abc).evil.example', 'abc.evil.example'),"
                  "m('198.51.100.77:443', '*.example.com'),"
                  "threatHay(t('(abc).evil.example')).indexOf('abc.evil.example') > -1,"
                  "threatHay(t('a')).indexOf('hidden cobra') > -1, _matchText('alias', 'zinc', _fieldVals('alias', t('a')))].concat("
                  # one visitor who asked for two names: the row is named after the first, the second is found as well
                  "[['(a1).onion', '(b2).onion', '(b2).onion']].map(function (l) { var x = t(l[0]); x.events = l.map(function (n) { return [0, 0, 0, 0, 0, 0, 0, 'DNS', n]; });"
                  " return threatHay(x).indexOf('b2.onion') > -1 && _matchText('trail', 'b2.onion', _fieldVals('trail', x)) && threatHay(x).indexOf('c3.onion') < 0; }))));")
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), [True, True, True, True, False, True, True, True, True])

    def test_late_search_data_repaints_the_cards_too(self):
        # aliases and countries arrive after the first pass matched nothing; the cards are cached per filter
        main = _read(MAIN_JS)
        self.assertRegex(main, r"function searchAgain\(\) \{[^}]*_statsSig = null;[^}]*refresh\(\);")
        for name in ("loadAka", "loadCC"):
            i = main.index("function %s(" % name)
            self.assertIn("searchAgain()", main[i:main.index("\n  }\n", i)], name)

    def test_an_emptied_day_says_what_emptied_it(self):
        # The switches and the hidden/whitelisted lists are filters too: a day they empty is not "No threats
        # recorded"; and a failed /seen says so instead of passing for "everything is novel".
        main = _read(MAIN_JS)
        def fn(name):
            i = main.index("\n  function %s(" % name)
            return main[i:main.index("\n  }\n", i) + 5]
        stub = ("var DEMO = false, out = {innerHTML: '', querySelector: function () { return null; }, style: {}};"
                "var document = {getElementById: function () { return out; }, createDocumentFragment: function () { return {}; }};"
                "var state = {filters: [], input: '', sev: null, denoise: true, _noiseN: 3, newOnly: false, _oldN: 0, _hidN: 0, _wlN: 0, hidden: {}};"
                "function wlCount() { return 0; } function currentDate() { return '2026-11-30'; }")
        script = (stub + fn("renderRows") + fn("renderHiddenInfo") + fn("loadSeen") +
                  "\nrenderRows([]); var emptied = out.innerHTML; state._noiseN = 0; renderRows([]); var empty = out.innerHTML;"
                  "\nvar refreshed = 0; function refresh() { refreshed++; }"
                  "\nfunction fetch() { return Promise.resolve({ok: false, status: 500}); }"
                  "\nstate.newOnly = true; loadSeen(); setTimeout(function () { renderHiddenInfo(out);"
                  "\n  console.log(JSON.stringify([emptied.indexOf('3 noise (denoise)') > -1, empty.indexOf('No threats recorded') > -1,"
                  "\n    state._seen, state._seenErr, refreshed, out.innerHTML.indexOf('history not available') > -1])); }, 10);")
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), [True, True, None, True, 1, True])

    def test_a_maltrail_that_detects_nothing_is_not_a_clean_day(self):
        # A fresh install without a sensor said "No threats recorded for this day", as if all were well
        main = _read(MAIN_JS)
        def fn(name):
            i = main.index("\n  function %s(" % name)
            return main[i:main.index("\n  }\n", i) + 5]
        script = ("var DEMO = false, state = {}, out, _staleSensors, document = {getElementById: function () { return null; }}; function refresh() {}"
                  + fn("_isStale") + fn("markSensors") +
                  "\nfunction say(l) { markSensors({now: 1000, stale_after: 300, sensors: l}); return state._blind; }"
                  "\nconsole.log(JSON.stringify([say([]), say([{last_seen: 1}]), say([{last_seen: 990, problem: 'no trails are loaded'}]), say([{last_seen: 990, problem: ''}]), say([{last_seen: 990, problem: 'full disk'}, {last_seen: 990, problem: 'no trails'}]), say([{last_seen: 990, problem: 'full disk'}, {last_seen: 990}])]));")
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")),
                         ["No sensor has reported yet, so nothing is detected.", "No sensor is running, so nothing is detected.", "The sensor has a problem: no trails are loaded.", "", "All sensors have a problem: full disk.", ""])
        self.assertIn("state._blind && currentDate() === todayStr()", fn("renderRows"))

    def test_a_false_positive_leaves_the_list(self):
        main = _read(MAIN_JS)
        i = main.index("\n  function viewList(")
        view = main[i:main.index("\n  }\n", i) + 5]
        script = ("var _viewVer = 0, E = {}; function compileQuery() { return function () { return true; }; } function matchToken() { return true; } function whoAsked() {}"
                  "function isWL() { return false; } function isNoise() { return false; } function riskOf(t) { return t.sev; }"
                  "var state = {all: [{uidc: 'a', sev: 3, count: 1}, {uidc: 'b', sev: 3, count: 1}], filters: [], input: '', hidden: {}, triage: {a: 'fp', b: 'resolved'}, sortKey: 'sev', sortDir: -1};" + view +
                  "\nfunction ids() { return viewList().map(function (t) { return t.uidc; }).join(); }"
                  "\nvar r = [ids(), state._fpN, state._vbSev[3]]; state.input = 'status:fp'; r.push(ids()); state.input = 'a'; r.push(ids()); state.input = ''; state.showFp = true; r.push(ids());"
                  "\nconsole.log(JSON.stringify(r));")
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), ["b", 1, 1, "a,b", "a,b", "a,b"])

    def test_a_day_change_is_one_repaint(self):
        # With 'novel' on, a day change painted the wiped table, the day unfiltered, then the day filtered.
        # held() keeps the old day until the events, the history and the names are in, HOLD_MS at most for
        # the events and the names, and as long as it takes for the history.
        main = _read(MAIN_JS)
        def fn(name):
            i = main.index("\n  function %s(" % name)
            return main[i:main.index("\n  }\n", i) + 5]
        script = ("var document = {body: {classList: {add: function () {}, remove: function () {}}}}, said = [], names = false;"
                  "function setStatus(m) { said.push(m); } function namesPending() { return names; }"
                  "var state = {}; function h(hold, more) { state = Object.assign({newOnly: true, _seen: null, _seenErr: false, _partial: false, _hold: hold}, more); return held(); }"
                  + fn("held") +
                  "\nvar S = {_seen: {}}, D = {data: true, slow: false}, L = {data: true, slow: true};"
                  "\nvar out = [h(null), h({data: false, slow: true}, S), h(D), h(D, S), h(D, {_seenErr: true}), h(D, {newOnly: false}),"
                  "\n  h(D, {_seen: {}, _partial: true}), h(L, {_seen: {}, _partial: true}), h(L)]; names = true;"
                  "\nout.push(h(D, S), h(L, S)); console.log(JSON.stringify([out, said.length]));")
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")),
                         [[False, True, True, False, False, False, True, False, True, True, False], 1])

    def test_who_is_the_server(self):
        # main.js:portInfo decides which address gets the service port and whether a row is a reply (the
        # cyan curl). Every case below was shown wrong at some point, on real tripice traffic.
        main = _read(MAIN_JS)
        def fn(name):
            i = main.index("\n  function %s(" % name)
            return main[i:main.index("\n  }\n", i) + 5]
        consts = re.search(r"\n  var WELLKNOWN = .*\n", main).group(0) + re.search(r"\n  var EPHEMERAL_MIN = .*\n", main).group(0)
        cases = [
            # (src, sport, dst, dport, trail, expected dir, expected port)
            ("9.9.9.9", "53", "10.66.66.66", "40001", "(planted-sinkhole-demo).com", "out", "53"),   # sinkhole DNS answer
            ("64.110.80.170", "55012", "192.168.0.200", "80", "(ip.ifconfig).dpdns.org", "in", "80"),  # request to our web server
            ("223.123.72.75", "3128", "192.168.0.200", "80", "Hello, World", "in", "80"),            # both ports look like services
            ("45.83.64.1", "800", "192.168.0.240", "13081", "45.83.64.1", "in", "13081"),             # listed scanner from :800
            ("174.138.21.30", "2911", "192.168.0.240", "13081", "174.138.21.30", "in", "13081"),      # torrent peer, listed
            ("139.202.229.204", "5353", "192.168.0.240", "13081", "x.example", "in", "13081"),        # nothing to go on: a request
            ("2.18.79.136", "443", "192.168.0.49", "41164", "2.18.79.136", "out", "443"),             # listed QUIC server answering
            ("192.168.0.200", "22", "203.0.113.9", "50000", "203.0.113.9", "out", "22"),              # our server answering a listed host
            ("192.168.0.200", "60344", "217.197.84.140", "443", "217.197.84.140:443", "in", "443"),   # beacon (IP:port trail)
            ("203.0.113.5", "9999", "10.0.0.8", "20000", "203.0.113.5:9999 (c2.example)", "out", "9999"),   # the server's reply, trail annotated
        ]
        table = main[main.index("\n  var PORT_RULES = ["):main.index("\n  function displayPortSet(")]
        script = (self._function("newSet") + self._function("accum") + self._function("setList") +
                  "var MAX_CONDENSED = 20;\n" + consts + table +
                  "\nconsole.log(JSON.stringify(%s.map(function (c) { var s = newSet(), d = newSet(); accum(s, c[1]); accum(d, c[3]);"
                  " var r = portInfo({src: c[0], sport: c[1], dst: c[2], dport: c[3], trail: c[4], sportS: s, dportS: d});"
                  " return [r.dir, setList(r.set).join(',')]; })));" % json.dumps(cases))
        import subprocess
        got = json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))
        for case, (direction, port) in zip(cases, got):
            self.assertEqual((direction, port), (case[5], case[6]), "%s:%s -> %s:%s (trail %s)" % case[:5])

    def test_the_server_rules_are_consistent(self):
        # main.js:PORT_RULES as a whole, over every combination of port kinds and trail positions:
        # every rule fires somewhere, every packet gets an answer, and a STRONG rule's answer flips when
        # the packet is mirrored (endpoints swapped) - a request's reverse is a reply. The two default
        # rules cannot tell a packet from its reverse and are exempt by design.
        main = _read(MAIN_JS)
        consts = re.search(r"\n  var WELLKNOWN = .*\n", main).group(0) + re.search(r"\n  var EPHEMERAL_MIN = .*\n", main).group(0)
        table = main[main.index("\n  var PORT_RULES = ["):main.index("\n  function displayPortSet(")]
        script = consts + table + r"""
var A = "198.51.100.7", B = "192.168.0.200", ports = ["22", "53", "80", "443", "800", "1500", "3128", "5353", "8000", "13081", "40001", "51413", "60344"];
var trails = function (src, sp, dst, dp) { return [["none", "x.example"], ["listed src", src], ["listed dst", dst], ["ip:port src", src + ":" + sp], ["ip:port dst", dst + ":" + dp]]; };
var out = {cases: 0, unanswered: [], broken: [], fired: {}};
ports.forEach(function (sp) { ports.forEach(function (dp) { trails(A, sp, B, dp).forEach(function (tr) {
  var r = portRule(A, sp, B, dp, tr[1]); out.cases++;
  if (!r || (r.dir !== "in" && r.dir !== "out")) { out.unanswered.push([sp, dp, tr[0]]); return; }
  out.fired[r.rule.name] = (out.fired[r.rule.name] || 0) + 1;
  var mt = tr[1] === A ? B : tr[1] === B ? A : tr[1] === A + ":" + sp ? A + ":" + sp : tr[1] === B + ":" + dp ? B + ":" + dp : tr[1];
  var m = portRule(B, dp, A, sp, mt);
  if (r.rule.strong && (!m || !m.rule.strong || m.dir === r.dir)) out.broken.push([A + ":" + sp + " -> " + B + ":" + dp, tr[0], r.rule.name, r.dir, m && m.rule.name, m && m.dir]);
}); }); });
out.rules = PORT_RULES.map(function (r) { return r.name; });
console.log(JSON.stringify(out));
"""
        import subprocess
        got = json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))
        self.assertGreater(got["cases"], 500, "positive control: the grid was walked")
        self.assertEqual(got["unanswered"], [], "every packet with two ports gets an answer")
        self.assertEqual(got["broken"], [], "a strong rule and its mirror image must disagree")
        self.assertEqual(sorted(got["fired"]), sorted(got["rules"]), "every rule decides some packet: %s" % got["fired"])

    def test_seen_key_is_the_dashboards_threat_identity(self):
        # 'novel' asks the server (core/httpd.py:seen_key) which threats were logged before; the
        # answer is only right if it names a threat exactly as engine.js does
        from core.httpd import seen_key
        cases = [("(api).ipify.org", "ipinfo (suspicious)"), ("93.184.216.34:443 (cdn40.giants-software.com)", "potential periodic beaconing (suspicious)"),
                 ("88.207.32.105(/cgi-bin/.%2e/.%2e/bin/sh)", "potential directory traversal (suspicious)"),
                 ("Nikto (Mozilla/5.00 \\(Nikto/2.1.5\\) \\(Test:000123\\))", "user agent (suspicious)"),
                 ("/admin, /.env, /wp-login.php", "potential web scanning"), ("evil.example.", "malware (+12 more)"),
                 ("a\\\\(b)c", "x (+3 more)"), (" 1.2.3.4 ", "known attacker")]
        script = (self._function("charTrim") + self._function("unescParen") + "var _ntCache = Object.create(null), _ntCacheN = 0;\n" +
                  re.search(r"\n  var PATH_LIST_RE = .*", self.js).group(0) + self._function("normTrail") + self._function("infoKey") +
                  "\nconsole.log(JSON.stringify(%s.map(function (c) { return normTrail(c[0]) + '\\u0001' + infoKey(c[1]); })));" % json.dumps(cases))
        import subprocess
        js = json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))
        self.assertEqual([seen_key(t, i) for t, i in cases], js)

    def test_denoise_hides_only_list_hits_on_the_address_that_came_in(self):
        # The dashboard's denoise toggle (on by default) hides a LOW threat whose only verdict is a
        # bad-IP list hit on the address the traffic came FROM - on tripice 119 of a day's 167.
        consts = "\n".join(l for l in self.js.split("\n")
                           if re.match(r"\s+var (DGA_INFIX|MAX_THREATS|MAX_STORED_EVENTS|MAX_CONDENSED|_ntCache|PATH_LIST_RE|MORE_RE|OUTCOME_RE|FAMILY_RE|TOR_RE|LOCAL_RE|REQUEST_RE|_famCache)\b", l))
        rows = [
            self._row("45.148.10.7", "45.148.10.7", "known attacker", "(static)", kind="IP"),          # noise
            self._row("45.148.10.8", "45.148.10.8", "mass scanner", "(static)", kind="IP"),            # noise
            self._row("192.168.0.9", "45.148.10.7", "known attacker", "(static)", kind="IP"),          # a host here reached OUT to it
            self._row("45.148.10.9", "45.148.10.9", "potential port scanning (suspicious)", kind="IP"),  # the sensor saw it: heuristic
            self._row("45.148.10.10", "45.148.10.10", "cobaltstrike (malware)", "(static)", kind="IP"),  # not low
        ]
        script = (consts + "\n" + _severity_js(_read(MAIN_JS)) + "\n".join(self._function(_) for _ in self.NAMES + ("isNoise",)) +
                  "\nconsole.log(JSON.stringify(aggregateRows(%s).threats.map(function (t) { return [t.src, t.info, isNoise(t)]; })));"
                  % json.dumps(rows))
        import subprocess
        got = {(src, info): noise for src, info, noise in json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8"))}
        self.assertEqual(got, {("45.148.10.7", "known attacker"): True, ("45.148.10.8", "mass scanner"): True,
                               ("192.168.0.9", "known attacker"): False, ("45.148.10.9", "potential port scanning (suspicious)"): False,
                               ("45.148.10.10", "cobaltstrike (malware)"): False})

    def test_a_detection_test_is_noise_only_after_its_day(self):
        script = 'var E = {infoKey: String}; ' + re.search(r"function oldTest.*", _read(MAIN_JS)).group(0) + """
            var t = {info: "detection test", last: "2026-12-27 10:20:30"}, bad = {info: "emotet (malware)", last: t.last};
            console.log(JSON.stringify([oldTest(t, "2026-12-27"), oldTest(t, "2026-12-28"), oldTest(bad, "2026-12-28")]));"""
        import subprocess
        self.assertEqual(json.loads(subprocess.check_output([self.node, "-e", script]).decode("utf8")), [False, True, False])
        self.assertRegex(_read(MAIN_JS), r"function isNoise\(t\) \{[^\n]*oldTest\(t, todayStr\(\)\)")

    def test_a_named_beacon_is_the_same_threat(self):
        # #19667: the sensor writes the name a client resolved into the beacon's trail as context,
        # '93.184.216.34:443 (name)' - the same timer with and without it must stay one threat
        rows = [self._row("10.0.0.5", trail, "potential periodic beaconing (suspicious)", kind="IPORT")
                for trail in ("93.184.216.34:443 (cdn40.giants-software.com)", "93.184.216.34:443")]
        self.assertEqual(self._threats(rows), [[None, 2, 1]])

    def test_a_trail_flood_still_groups(self):
        # the positive control: one listed indicator from many hosts IS one threat
        rows = [self._row("10.8.%d.8" % i, "(www%d).evil.example" % i, "malware (test)", "(static)") for i in range(55)]
        self.assertEqual(self._threats(rows), [["flood", 55, 55]])

    def test_web_scans_naming_different_paths_still_fold_into_a_flood(self):
        # the sensor logs the paths a scan tried (#18247); 60 scanners are still one flood, as with "*"
        rows = [self._row("198.51.%d.1" % i, ", ".join("/p%d_%d" % (i, j) for j in range(11)),
                          "potential web scanning (suspicious)", kind="PATH") for i in range(60)]
        self.assertEqual(self._threats(rows), [["flood", 60, 60]])

    def test_a_summary_line_belongs_to_its_threat(self):
        # and counts as the events it stands for: itself, plus the 5 it says it could not carry
        rows = [self._row("10.2.0.1", "(*).exfil.example", "long domain (suspicious)"),
                self._row("10.2.0.1", "(*).exfil.example", "long domain (suspicious) (+5 more)")]
        self.assertEqual(self._threats(rows), [[None, 7, 1]])

    def test_a_condensed_line_counts_the_events_it_holds(self):
        # one source port per connection: 5 ports are 5 events, as the sensor itself counted them
        row = self._row("203.0.113.9", "203.0.113.9", "known attacker", "(static)", kind="IP")
        row[3] = "32788,32814,53170,53176,53190"
        self.assertEqual(self._threats([row]), [[None, 5, 1]])

    def test_a_client_behind_a_cdn_is_one_threat(self):
        # one scanner through a dozen Cloudflare edges was a dozen threats keyed on the edge
        rows = [self._row("172.71.1.1,203.0.113.9", "example.com/.env", "config file access (suspicious)", kind="URL"),
                self._row("172.70.2.2,203.0.113.9", "example.com/.env", "config file access (suspicious)", kind="URL")]
        self.assertEqual(self._threats(rows), [["sweep", 2, 1]])
        # positive control: two clients are two threats, and a client an old sensor cut to "2" stays per edge
        rows[1][2] = "172.70.2.2,203.0.113.10"
        self.assertEqual(len(self._threats(rows)), 2)
        rows[0][2], rows[1][2] = "172.71.1.1,2", "172.70.2.2,2"
        self.assertEqual(len(self._threats(rows)), 2)

    def test_a_plain_line_is_one_event(self):
        # the positive control: nothing in a single event's fields can make it count twice
        self.assertEqual(self._threats([self._row("10.5.0.1", "evil.example", "malware (test)", "(static)")]), [[None, 1, 1]])

    def test_one_scanning_tool_is_one_user_agent_threat(self):
        # The sensor escapes a user agent's own parentheses; the first "\)" used to end the strip,
        # so every Nikto test string and the "Nikto (*)" summary of the same scan were rows apart.
        rows = [self._row("10.3.0.1", r"Nikto (Mozilla/5.00 \(Nikto/2.1.5\) \(Evasions:None\) \(Test:%s\))" % t,
                          "user agent (suspicious)", kind="UA") for t in ("map_codes", "headers", "getinfo")]
        rows.append(self._row("10.3.0.1", "Nikto (*)", "user agent (suspicious) (+209 more)", kind="UA"))
        self.assertEqual(self._threats(rows), [[None, 3 + 1 + 209, 1]])

    def test_a_literal_backslash_before_a_real_paren_is_not_an_escape(self):
        # "..\\)" is a backslash from the request followed by the trail's own closing paren
        rows = [self._row("10.4.0.1", "198.51.100.7(/ssi/envout.bat?|dir%20..\\\\..\\\\)", "potential directory traversal (suspicious)", kind="URL"),
                self._row("10.4.0.1", "198.51.100.7(/../../etc/passwd)", "potential directory traversal (suspicious)", kind="URL")]
        self.assertEqual(self._threats(rows), [[None, 2, 1]])


class TestDayArrowsSkipEmptyDays(unittest.TestCase):
    """Prev/next day step to the nearest day with events, and stop at today (#19614)."""

    def _step(self, cur, delta, counts, ok=True):
        import subprocess
        js = _read(MAIN_JS)
        fn = re.search(r"function shiftDay\(delta\) \{.*?\n  \}", js, re.S)
        add = re.search(r"function addDays\(ds, n\) \{.*?\n  \}", js, re.S)
        self.assertTrue(fn and add, "could not find shiftDay() / addDays() in main.js")
        script = """
function pad2(n) { return (n < 10 ? "0" : "") + n; }
var DEMO = false, _counts = %s, landed = null;
function todayStr() { return "2026-11-02"; }
function currentDate() { return %s; }
function rangeParts() { return null; }
function fetchCounts() { return Promise.resolve(%s); }
function setDate(d) { landed = d; }
function navigate() {}
%s
%s
shiftDay(%d);
setTimeout(function () { console.log(landed); }, 0);
""" % (json.dumps(counts), json.dumps(cur), "true" if ok else "false", add.group(0), fn.group(0), delta)
        node = next((c for c in ("node", "nodejs") if any(os.access(os.path.join(d, c), os.X_OK)
                     for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not node:
            self.skipTest("needs node to evaluate shiftDay()")
        return subprocess.check_output([node, "-e", script]).decode().strip()

    def test_empty_days_are_skipped(self):
        counts = {"2026-10-20": 40, "2026-10-25": 7, "2026-10-26": 0}
        self.assertEqual(self._step("2026-10-28", -1, counts), "2026-10-25")    # 27, 26 (zero) skipped
        self.assertEqual(self._step("2026-10-25", -1, counts), "2026-10-20")
        self.assertEqual(self._step("2026-10-20", 1, counts), "2026-10-25")

    def test_today_is_always_a_stop(self):
        self.assertEqual(self._step("2026-10-25", 1, {"2026-10-25": 7}), "2026-11-02")

    def test_there_is_no_step_past_today(self):
        self.assertEqual(self._step("2026-11-02", 1, {}), "null")

    def test_two_quick_clicks_are_two_days(self):
        # the second came while the counts were being fetched, and started from the same day again
        js = _read(MAIN_JS)
        parts = [re.search(r"function %s \{.*?\n  \}" % re.escape(_), js, re.S).group(0) for _ in ("shiftDay(delta)", "addDays(ds, n)")]
        out = _run_node(_node_or_skip(self), """
function pad2(n) { return (n < 10 ? "0" : "") + n; }
var DEMO = false, _counts = {}, cur = "2026-10-28";
function todayStr() { return "2026-11-02"; }
function currentDate() { return cur; }
function rangeParts() { return null; }
function fetchCounts() { return new Promise(function (r) { setTimeout(function () { r(false); }, 5); }); }
function setDate(d) { cur = d; }
function navigate() {}
%s
shiftDay(-1); shiftDay(-1);
setTimeout(function () { console.log(cur); }, 60);
""" % "\n".join(parts))
        self.assertEqual("2026-10-26", out.decode().strip())

    def test_without_counts_it_is_a_plain_step(self):
        self.assertEqual(self._step("2026-10-28", -1, {}), "2026-10-27")        # nothing known in a year
        self.assertEqual(self._step("2026-10-28", -1, {"2026-10-20": 40}, ok=False), "2026-10-27")

class TestTodayIsTheSensorsDay(unittest.TestCase):
    """The dashboard opens on the server's "today", not the viewer's (#67)."""

    def _today(self, srv_tz):
        import subprocess
        js = _read(MAIN_JS)
        fn = re.search(r"function todayStr\(\) \{.*?\n  \}", js, re.S)
        self.assertTrue(fn, "could not find todayStr() in main.js")
        node = next((c for c in ("node", "nodejs") if any(os.access(os.path.join(d, c), os.X_OK)
                     for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not node:
            raise unittest.SkipTest("needs node")
        # 20:00 UTC on 3 Nov: 15:00 on the 3rd for a UTC-5 server, already the 4th for a UTC+14 viewer
        script = """
function pad2(n) { return (n < 10 ? "0" : "") + n; }
function srvTz() { return %s; }
Date.now = function () { return Date.UTC(2026, 10, 3, 20, 0, 0); };
var _D = Date; Date = function (x) { return arguments.length ? new _D(x) : new _D(_D.now()); }; Date.now = _D.now; Date.UTC = _D.UTC;
%s
console.log(todayStr());
""" % (json.dumps(srv_tz), fn.group(0))
        env = dict(os.environ, TZ="Pacific/Kiritimati")
        return subprocess.check_output([node, "-e", script], env=env).decode().strip()

    def test_a_viewer_a_day_ahead_opens_on_the_servers_day(self):
        self.assertEqual(self._today(-300), "2026-11-03")

    def test_without_the_servers_offset_it_is_the_viewers_day(self):
        # the positive control: the viewer's clock really is on the 4th
        self.assertEqual(self._today(None), "2026-11-04")


class TestNewThreatsAreNewToTheDay(unittest.TestCase):
    """The 'N new' pill counts threats that appeared on the viewed day since it was first loaded.

    The seen-set lived for the whole session, so stepping to yesterday reported all of yesterday as
    new ('44717 new' after one click), and the count kept growing with every day visited.
    """

    def _run(self, calls):
        node = TestParseEvents._node(self)
        js = _read(MAIN_JS)
        fn = re.search(r"  function markNew\(threats, date\) \{.*?\n  \}", js, re.S)
        self.assertTrue(fn, "markNew() is gone from main.js")
        script = "var state = { knownUids: {}, newUids: {}, newCount: 0, _seenInit: false };\n" + fn.group(0) + """
var out = [];
%s.forEach(function (c) { var got = markNew(c[1].map(function (u) { return { uidc: u }; }), c[0]); out.push([got.length, state.newCount]); });
console.log(JSON.stringify(out));
""" % json.dumps(calls)
        return json.loads(_run_node(node, script).decode("utf8", "replace").strip())

    def test_stepping_to_another_day_reports_nothing_new(self):
        out = self._run([["2026-11-04", ["a", "b"]], ["2026-11-03", ["c", "d", "e"]], ["2026-11-04", ["a", "b"]]])
        self.assertEqual(out, [[0, 0], [0, 0], [0, 0]])

    def test_a_threat_arriving_on_the_viewed_day_is_new(self):
        out = self._run([["2026-11-04", ["a", "b"]], ["2026-11-04", ["a", "b", "c"]], ["2026-11-04", ["a", "b", "c", "d"]]])
        self.assertEqual(out, [[0, 0], [1, 1], [1, 2]], "new threats on the same day accumulate until cleared")

    def test_the_count_does_not_survive_a_day_change(self):
        out = self._run([["2026-11-04", ["a"]], ["2026-11-04", ["a", "b"]], ["2026-11-03", ["x"]]])
        self.assertEqual(out[-1], [0, 0])


class TestLiveIsTheRememberedDefault(unittest.TestCase):
    """A monitor follows new events unless told not to; the choice is the click, not a lost connection."""

    def setUp(self):
        self.js = _read(MAIN_JS)

    def test_live_starts_on_unless_switched_off_before(self):
        self.assertIn('state._autoLive = lsGet("mt_live", true) === true;', self.js)
        self.assertEqual(self.js.count("autoLive();"), 3, "every load path (one-shot, through the worker, in-thread) arms it once the first load completes")

    def test_only_the_click_writes_the_preference(self):
        self.assertEqual(self.js.count('lsSet("mt_live"'), 1)
        self.assertIn('var on = !liveNow(); lsSet("mt_live", on);', self.js)
        self.assertIn('"mt_live": 1', self.js, "a preference is not a filter; it must not invalidate the view cache")


class TestLiveFollowsTheLog(unittest.TestCase):
    """A page left open kept 'following' yesterday's finished log after midnight, button lit, and one
    failed request wiped the table or switched live off for good."""

    def _run(self, body):
        js = _read(MAIN_JS)
        names = ("liveNow", "paintLive", "setLive", "follow", "followToday", "retryLoad", "autoLive", "navigate", "setConnected", "applyConn", "stopLive")
        fns = []
        for name in names:
            fn = re.search(r"  function %s\([^)]*\) \{(?:[^\n]*\}[^\n]*\n|.*?\n  \})" % name, js, re.S)
            self.assertTrue(fn, "%s() is gone from main.js" % name)
            fns.append(fn.group(0))
        script = """
var TODAY = "2026-12-21", DAY = TODAY, DEMO = false, log = [], timers = [], lit = null;
var state = { live: true, _today: TODAY, _loadSeq: 1 };
var btn = { classList: { toggle: function (c, on) { lit = on; } }, setAttribute: function () {} };
var document = { getElementById: function (id) { return id === "live_btn" ? btn : null; }, body: { classList: { toggle: function () {} } } };
var window = {}, navigator = { onLine: true }, EventSource = function () {}, setTimeout = function (f, ms) { timers.push([f, ms]); };
function clearTimeout() {} function clearInterval() {}
function todayStr() { return TODAY; } function currentDate() { return DAY; } function setDate(d) { DAY = d; }
function getView() { return "dash"; } function getCollapsed() { return true; }
function openSSE(d) { state._es = { close: function () {} }; log.push("stream " + d); } function startPoll() {} function liveTick() {} function syncHash() {}
function loadEvents(d, again) { log.push("load " + d + (again ? " again" : "")); }
%s
%s
""" % ("\n".join(fns), body)
        return json.loads(_run_node(TestParseEvents._node(self), script).decode("utf8", "replace").strip())

    def test_midnight_moves_a_live_page_to_the_new_day(self):
        self.assertEqual(self._run('TODAY = "2026-12-22"; followToday(); autoLive(); console.log(JSON.stringify([DAY, lit, log]));'),
                         ["2026-12-22", True, ["load 2026-12-22", "stream 2026-12-22"]])

    def test_midnight_leaves_a_reader_of_a_past_day_alone(self):
        self.assertEqual(self._run('DAY = "2026-12-10"; TODAY = "2026-12-22"; followToday(); console.log(JSON.stringify([DAY, lit, log]));'), ["2026-12-10", False, []])
        self.assertEqual(self._run('state.live = false; TODAY = "2026-12-22"; followToday(); console.log(JSON.stringify([DAY, lit, log]));'), ["2026-12-21", False, []])

    def test_a_past_day_is_not_streamed_nor_lit(self):
        self.assertEqual(self._run('DAY = "2026-12-10"; setLive(true); console.log(JSON.stringify([lit, log]));'), [False, []])

    def test_an_outage_unlights_the_button_and_ends_by_itself(self):
        self.assertEqual(self._run('setLive(true); var a = lit; setConnected(false); var b = lit; setConnected(true); console.log(JSON.stringify([a, b, lit, state.live]));'), [True, False, True, True])
        self.assertEqual(self._run('for (var i = 0; i < 4; i++) retryLoad(DAY, 1); timers[0][0](); state._loadSeq = 2; timers[1][0](); '
                                   'console.log(JSON.stringify([log, timers.map(function (t) { return t[1]; })]));'),
                         [["load 2026-12-21 again"], [5000, 10000, 20000, 30000]], "a superseded load must not come back")

    def test_the_next_tick_waits_for_the_worker(self):
        # asked again before the worker had merged, its answer was thrown away, and those events never showed
        main = _read(MAIN_JS)
        tick, said = (re.search(r"  function %s\(\w+\) \{.*?\n  \}" % name, main, re.S).group(0) for name in ("liveTick", "onWorkerMessage"))
        script = """var state = {_liveBytes: 5, _liveDate: "d", _loadSeq: 1}, asked = 0, painted = 0, LIVE_MAX_END = 9, DEMO = false, log = [];
function mergeable() { return true; } function setConnected() {} function loadEvents() { log.push("reload"); } function render() { painted++; } function _now() { return 0; } function applyDelta() {}
function mergeText() { return worker; }
function fetch() { asked++; return Promise.resolve({status: 206, arrayBuffer: function () { return Promise.resolve(new TextEncoder().encode("line\\n").buffer); }}); }
""" + tick + "\n" + said + """
var worker = true;
liveTick("d");
setTimeout(function () { liveTick("d"); log.push(asked); onWorkerMessage({data: {op: "merged", seq: 2}}); liveTick("d"); log.push(asked, painted);
  setTimeout(function () { onWorkerMessage({data: {op: "merged", seq: 3}}); worker = undefined; liveTick("d"); setTimeout(function () { liveTick("d"); log.push(asked); console.log(JSON.stringify(log)); }, 20); }, 20); }, 20);"""
        import shutil, subprocess
        node = shutil.which("node") or shutil.which("nodejs")
        if not node:
            self.skipTest("no node")
        self.assertEqual(json.loads(subprocess.check_output([node, "-e", script]).decode("utf8")), [1, 2, 1, 4])

    def test_an_error_answer_never_replaces_the_table(self):
        tick = re.search(r"  function liveTick\(date\) \{.*?\n  \}", _read(MAIN_JS), re.S).group(0)
        self.assertEqual(re.findall(r'setStatus\("([^"]*)', tick), ["Log in to see the events"])

    def test_the_day_is_in_the_url(self):
        js = _read(MAIN_JS)
        self.assertIn("if (currentDate() !== todayStr()) p.push('date=' + currentDate());", js)
        self.assertIn("setDate(state._startDate || todayStr());", js)
        self.assertIn("loadEvents(currentDate());", js)


class TestNarrowScreens(unittest.TestCase):
    """At phone width the header wraps; a wrapped header must grow, not spill over the cards.

    The desktop bar is a fixed 56px. Wrapped to three rows it kept that box and the rows below
    the first were painted over the THREATS and EVENTS cards at 390px.
    """

    def _block(self, width):
        css = _read(os.path.join(REPO, "html", "css", "main.css"))
        m = re.findall(r"@media \(max-width:%dpx\)\{(.*?)\n  \}" % width, css, re.S)
        self.assertTrue(m, "no %dpx breakpoint in main.css" % width)
        return "\n".join(m)

    def test_a_wrapped_header_grows_instead_of_overflowing(self):
        rule = re.search(r"\n\s*header\{([^}]*)\}", self._block(999))
        self.assertTrue(rule and "flex-wrap:wrap" in rule.group(1))
        self.assertIn("height:auto", rule.group(1), "a wrapping header with a fixed height spills over the content below it")

    def test_a_phone_header_does_not_stay_pinned(self):
        rule = re.search(r"\n\s*header\{([^}]*)\}", self._block(999))
        self.assertTrue(rule and "position:static" in rule.group(1), "three header rows pinned to the top is a third of a phone screen")


# ---- the worker path and the in-thread path must build the same day ----

WORKER_JS = os.path.join(REPO, "html", "js", "worker.js")

# A stand-in for PapaParse under node: the delimiter is a space and quoting follows safe_value().
# Both paths below parse through it, so it does not have to BE Papa, only be the same for both.
PAPA_SHIM = """
var Papa = { parse: function (text, opts) {
  var out = [], lines = text.split("\\n");
  lines.forEach(function (line) {
    if (opts.skipEmptyLines && !line) return;
    var row = [], cur = "", q = false, i;
    for (i = 0; i < line.length; i++) {
      var ch = line[i];
      if (q) {
        if (ch === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; }
        else cur += ch;
      } else if (ch === '"') q = true;
      else if (ch === " ") { row.push(cur); cur = ""; }
      else cur += ch;
    }
    row.push(cur);
    out.push(row);
  });
  return { data: out };
} };
"""


class TestWorkerPump(unittest.TestCase):
    def test_the_chunk_length_is_read_before_the_buffer_is_transferred(self):
        # postMessage(..., [v.buffer]) detaches the buffer, after which v.byteLength reads 0. The
        # in-flight window was accounted from it AFTER the post: it never filled, the pump never
        # stalled, and a whole day was queued at the worker as fast as the network delivered it.
        src = _read(MAIN_JS); i = src.index("function wpump()"); block = src[i:src.index("return wpump();", i)]
        post = block.index('op: "chunk"')
        self.assertIn("len = v.byteLength", block[:post])
        self.assertNotIn("v.byteLength", block[post:])
        self.assertIn("inflight += len", block[post:])

    def test_a_prerendered_page_loads_the_day_only_once_shown(self):
        # Chrome renders a predicted page invisibly (unless "Preload pages" is off). Measured: that copy
        # fetched the whole day's /events (a full file scan on the server) and could not parse it, since
        # its worker starts only on activation. The first load therefore waits for prerenderingchange.
        src = _read(MAIN_JS); block = src[src.index("function boot()"):]
        guard = block.index("if (document.prerendering)")
        self.assertNotIn("loadEvents(", block[block.index("checkAuth();"):guard].split("var start = function")[0])
        self.assertIn('addEventListener("prerenderingchange", start', block[guard:guard + 120])

class TestWorkerParity(unittest.TestCase):
    """js/worker.js plus the page's applyDelta() rebuild, under node, exactly what the in-thread
    path builds from the same bytes cut at the same places.

    The worker never posts the aggregate: it posts deltas - whole records for threats the page has
    not seen, and for the rest only what moved, with the collected sets growing by the values
    added since. The page keeps its own copy and patches it. Every field the grid, the drawer, the
    stat tiles and the exports read is therefore reconstructed from a wire format, and a slip in
    it (an index off by one, a set that stops growing at its cap, a `first` that moves backwards
    and is not resent) would not throw: the table would simply show a different day. So the two
    paths are run on one fixture, in chunks of a few bytes and of whole files, and compared field
    by field - including the live merge after the stream, and a reset for the next day.

    The fixture has what the wire format has to carry: a flood (one trail from 60 hosts), a
    heuristic flood and a DGA verdict on the same TLD, a dns-exhaustion threat, a threat past the
    500 stored rows and past the 100 distinct source ports (the caps), a timestamp arriving out of
    order (first moves back), condensed "a,b,c" ports, a second sensor, JSON lines among the text
    ones, junk lines, and a multi-byte character that small chunks cut in half.
    """

    @staticmethod
    def _fixture(seed, days):
        import random
        rnd = random.Random(seed)
        rows = []

        def text(t, sensor, src, sport, dst, dport, proto, typ, trail, info, ref):
            def q(v):
                v = str(v)
                return '"%s"' % v.replace('"', '""') if (" " in v or '"' in v or not v) else v
            return " ".join(q(x) for x in (t, sensor, src, sport, dst, dport, proto, typ, trail, info, ref))

        def ts(i):
            return "%s %02d:%02d:%02d.%06d" % (days, (i // 3600) % 24, (i // 60) % 60, i % 60, rnd.randrange(1000000))

        i = 0
        # a flood: one static trail from 60 hosts, three events each, scattered
        for k in range(180):
            rows.append(text(ts(i), "s1", "10.1.0.%d" % (k % 60), rnd.randrange(1024, 65535), "5.5.5.5", 80, "TCP", "IP", "5.5.5.5", "known attacker (static)", "(static)")); i += 7
        # a heuristic flood on .com, and a DGA verdict on the same TLD that must stay its own threat
        for k in range(60):
            rows.append(text(ts(i), "s1", "10.2.0.%d" % k, rnd.randrange(1024, 65535), "10.0.0.1", 53, "UDP", "DNS", "(h%dxxxxxxxxxxxxxxxxxxxxxxxxxxxx).com" % k, "long domain (suspicious)", "(heuristic)")); i += 5
        rows.append(text(ts(i), "s1", "10.9.9.9", 5353, "10.0.0.1", 53, "UDP", "DNS", "(qzxkjvbn).com", "consonant threshold no such domain (suspicious)", "(heuristic)")); i += 5
        for k in range(30):
            rows.append(text(ts(i), "s2", "10.9.9.9", 5353, "10.0.0.1", 53, "UDP", "DNS", "(abc%dxyz).net" % k, "potential dga (suspicious)", "(heuristic)")); i += 3
        # dns exhaustion
        for k in range(20):
            rows.append(text(ts(i), "s2", "10.3.0.%d" % k, 40000 + k, "10.0.0.1", 53, "UDP", "DNS", "x%d.example.org" % k, "potential dns exhaustion (suspicious)", "(heuristic)")); i += 2
        # one source past both caps: 700 events, every one a new source port and a new destination
        for k in range(700):
            rows.append(text(ts(i), "s1" if k % 3 else "s2", "192.168.7.7", 20000 + k, "203.0.113.%d" % (k % 250), 443 if k % 2 else 8443, "TCP", "IP", "198.51.100.9", "bad reputation (tor node)", "(static)")); i += 1
        # condensed ports, a space in a trail, a doubled quote, a multi-byte character
        for k in range(40):
            rows.append(text(ts(i), "s1", "10.4.0.%d" % (k % 5), "1000,1001,1002", "10.0.0.2", "80,443", "TCP", "URL", 'example.com/with space/"q"', "phishing (malicious)", "(static)")); i += 11
            rows.append(text(ts(i), "s1", "10.4.1.%d" % (k % 5), 4444, "10.0.0.2", 80, "TCP", "UA", "Mozilla/5.0 ünicode ☃ agent", "sqlmap (suspicious)", "(heuristic)")); i += 11
        # an earlier timestamp arriving late: `first` must move back on a threat already sent
        rows.append(text(ts(0), "s1", "10.1.0.3", 1111, "5.5.5.5", 80, "TCP", "IP", "5.5.5.5", "known attacker (static)", "(static)"))
        # paths of a web scan, as the sensor logs them
        for k in range(12):
            rows.append(text(ts(i), "s1", "10.5.0.%d" % k, 50000 + k, "10.0.0.3", 80, "TCP", "PATH", "/admin, /.env, /wp-login.php", "potential web scan (suspicious)", "(heuristic)")); i += 9
        # JSON lines of the same shape, junk, and a lowercase type the aggregator rejects
        for k in range(25):
            rows.append(json.dumps({"time": ts(i), "sensor": "s2", "src_ip": "10.6.0.%d" % k, "src_port": 3333, "dst_ip": "10.0.0.4", "dst_port": 6666, "proto": "TCP", "type": "IP", "trail": "6.6.6.%d" % k, "info": "malware (test)", "reference": "(static)"})); i += 13
        rows.append("not a log line at all")
        rows.append(text(ts(i), "s1", "10.7.0.1", 1, "10.0.0.5", 2, "TCP", "ip", "7.7.7.7", "lowercase type", "(static)")); i += 1
        rnd.shuffle(rows)
        return "\n".join(rows) + "\n"

    def setUp(self):
        self.node = next((c for c in ("node", "nodejs") if any(
            os.access(os.path.join(d, c), os.X_OK) for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not self.node:
            raise unittest.SkipTest("needs node to run the worker")
        self.main_js = _read(MAIN_JS)

    def _page_function(self, name):
        found = re.search(r"\n  (?:function %s\(|var %s = )" % (re.escape(name), re.escape(name)), self.main_js)
        self.assertTrue(found, "main.js no longer defines %s" % name)
        start = found.start() + 1
        line_end = self.main_js.index("\n", start)
        line = self.main_js[start:line_end].rstrip()
        if line.endswith("}") or line.endswith(";"):
            return self.main_js[start:line_end]
        return self.main_js[start:self.main_js.index("\n  }\n", start) + 5]

    def _run(self, chunk_size, day_a, day_b, live):
        page = "\n".join(self._page_function(_) for _ in ("workerAgg", "SET_FIELDS", "setSets", "growSets", "applyDelta", "topN"))
        script = PAPA_SHIM + """
var self = globalThis; self.Papa = Papa; self.location = { search: "" };
self.importScripts = function () {};
var OUT = []; self.postMessage = function (m) { OUT.push(structuredClone(m)); };
""" + _read(ENGINE_JS) + "\nfunction WORKER() {\n" + _read(WORKER_JS) + "\n}\n" + """
var E = self.MT_ENGINE, MAX_CONDENSED = E.MAX_CONDENSED, mergeRows = E.mergeRows, parseEvents = E.parseEvents;
var state = {}, _W = {};
""" + page + """
var enc = new TextEncoder();
function chunks(text, size) {   // the bytes of `text`, cut every `size` bytes (multi-byte characters included)
  var bytes = enc.encode(text), out = [];
  for (var i = 0; i < bytes.length; i += size) out.push(bytes.subarray(i, Math.min(bytes.length, i + size)));
  return out;
}
// the in-thread path, as loadEvents() runs it: decode as a stream, parse whole lines, merge each chunk
function reference(parts) {
  var dec = new TextDecoder(), buf = "", agg = null;
  parts.forEach(function (u8) {
    buf += dec.decode(u8, { stream: true });
    var nl = buf.lastIndexOf("\\n");
    if (nl >= 0) { var rows = parseEvents(buf.slice(0, nl)); buf = buf.slice(nl + 1); if (rows.length) agg = mergeRows(agg, rows); }
  });
  return agg || E.aggregateRows([]);
}
function viaWorker(parts, seq) {
  WORKER();   // a fresh worker for every day, as the page makes one
  self.onmessage({ data: { op: "init", seq: seq, sev: "", pace: { every: 40, minMs: 0, duty: 0 } } });
  parts.forEach(function (u8) {
    var copy = new Uint8Array(u8);   // transferred in the browser; a copy here
    self.onmessage({ data: { op: "chunk", seq: seq, buf: copy.buffer, off: copy.byteOffset, len: copy.byteLength } });
  });
  self.onmessage({ data: { op: "end", seq: seq } });
  state._wagg = null;
  var deltas = 0, done = null;
  OUT.forEach(function (m) { if (m.seq !== seq) return; if (m.op === "delta") { applyDelta(m); deltas++; } if (m.op === "done") done = m; });
  OUT = [];
  if (!done) throw new Error("no done");
  return { agg: state._wagg, deltas: deltas, tail: done.tail };
}
function sets(s) { return { n: s.n, capped: s.capped, vals: Array.from(s.vals) }; }
function canon(a) {
  return JSON.stringify({
    events: a.events, sources: a.sources, trailsN: a.trailsN, dropped: a._dropped || 0,
    hours: a.hours, sevHours: a.sevHours, sevCount: a.sevCount, typeCounts: a.typeCounts, typeHours: a.typeHours,
    srcTop: topN(a.srcCounts, 18, a.events), trailTop: topN(a.trailCounts, 18, a.events),
    threats: a.threats.map(function (t) {
      return [t.key, t.kind, t.sensor, t.src, t.sport, t.dst, t.dport, t.proto, t.type, t.trail, t.info, t.ref,
              t.count, t.first, t.last, t.hours, t.sev, t.uidc,
              sets(t.srcS), sets(t.sportS), sets(t.dstS), sets(t.dportS), sets(t.protoS), sets(t.sensorS), t.events];
    }) });
}
var A = %s, B = %s, LIVE = %s, SIZE = %d, out = {};
var pa = chunks(A, SIZE), ref = reference(pa), got = viaWorker(pa, 1);
out.a = [canon(ref), canon(got.agg), got.deltas, got.tail];
if (LIVE) {   // lines after the stream, as a live tick merges them
  self.onmessage({ data: { op: "text", seq: 1, text: LIVE } });
  OUT.forEach(function (m) { if (m.op === "delta") applyDelta(m); }); OUT = [];
  ref = mergeRows(ref, parseEvents(LIVE));
  out.live = [canon(ref), canon(state._wagg)];
}
var pb = chunks(B, SIZE); ref = reference(pb); got = viaWorker(pb, 2);
out.b = [canon(ref), canon(got.agg), got.deltas];   // the next day, in a fresh worker: nothing of the first may remain
console.log(JSON.stringify(out));
""" % (json.dumps(day_a), json.dumps(day_b), json.dumps(live), chunk_size)
        # The engine, the worker and the fixtures together are far past what a command line holds.
        # tests/run.sh caps each test's address space, and node reserves 1.5 GB of it
        # before running a line (the JIT code range, the compiler and GC thread pools, their
        # stacks): with no JIT and no helper threads it reserves 0.8 GB and this script fits.
        import subprocess
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".js")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(script.encode("utf8"))
            proc = subprocess.Popen([self.node, "--v8-pool-size=0", "--single-threaded", "--jitless", path],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out = proc.communicate()[0].decode("utf8", "replace")
            self.assertEqual(proc.returncode, 0, "node failed:\n%s" % out[-3000:])
        finally:
            os.unlink(path)
        return json.loads(out.strip().splitlines()[-1])

    def _assert_same(self, ref, got, what):
        if ref == got:
            return
        r, g = json.loads(ref), json.loads(got)
        for key in r:
            if key != "threats" and r[key] != g[key]:
                self.fail("%s: %s differs: in-thread %r, worker %r" % (what, key, r[key], g[key]))
        self.assertEqual(len(r["threats"]), len(g["threats"]), "%s: threat count" % what)
        for i, (x, y) in enumerate(zip(r["threats"], g["threats"])):
            if x != y:
                self.fail("%s: threat %d (%s) differs:\n in-thread %r\n worker    %r" % (what, i, x[0], x, y))
        self.fail("%s: differs" % what)

    def _check(self, size):
        a = self._fixture(1, "2026-10-15")
        b = self._fixture(2, "2026-10-16")
        live = self._fixture(3, "2026-10-15")[:4000].rsplit("\n", 1)[0] + "\n"
        out = self._run(size, a, b, live)
        self._assert_same(out["a"][0], out["a"][1], "day A in %d-byte chunks" % size)
        self.assertEqual(out["a"][3], 0, "the fixture ends with a newline: nothing is left pending")
        self._assert_same(out["live"][0], out["live"][1], "day A after a live merge")
        self._assert_same(out["b"][0], out["b"][1], "day B after a reset")
        return out

    def test_the_whole_file_in_one_chunk(self):
        out = self._check(1 << 24)
        self.assertEqual(out["a"][2], 2, "one chunk: the delta it triggers, and the one the end of the stream sends")

    def test_small_chunks_cut_lines_and_characters(self):
        out = self._check(37)
        self.assertGreater(out["a"][2], 10, "with 40 rows per delta the fixture takes many deltas: %d" % out["a"][2])

    def test_sixty_four_kilobyte_chunks(self):
        self._check(65536)

    def test_an_incomplete_final_line_is_held_back(self):
        a = self._fixture(1, "2026-10-15")
        cut = a[:-20]   # EOF in the middle of the last line
        out = self._run(1000, cut, self._fixture(2, "2026-10-16"), "")
        self._assert_same(out["a"][0], out["a"][1], "day A cut mid-line")
        self.assertEqual(out["a"][3], len(cut.encode("utf8")) - cut.encode("utf8").rfind(b"\n") - 1,
                         "the tail reported is the byte length of the unfinished line")

    def test_the_fixture_exercises_the_caps_and_kinds(self):
        # the fixture is only worth its weight if it reaches the paths it claims to
        out = self._run(1 << 24, self._fixture(1, "2026-10-15"), "x\n", "")
        threats = json.loads(out["a"][1])["threats"]
        kinds = set(t[1] for t in threats)
        self.assertEqual(kinds, {None, "flood", "dga", "dnsx", "family"}, "every threat kind is grouped: %r" % kinds)
        big = [t for t in threats if t[3] == "192.168.7.7"]
        self.assertEqual(len(big), 1)
        self.assertEqual(len(big[0][24]), 500, "the stored-rows cap")
        self.assertTrue(big[0][19]["capped"] and big[0][19]["n"] == 100, "the source-port set hits its cap")
        self.assertTrue(any(t[9].startswith("Mozilla/5.0 ünicode") for t in threats), "the multi-byte trail survives")
        self.assertTrue(any(t[9] == "/admin, /.env, /wp-login.php" for t in threats), "a path list is a trail")
        self.assertTrue(any(t[8] == "IP" and t[9].startswith("6.6.6.") for t in threats), "JSON lines aggregate")
        self.assertFalse(any(t[9] == "7.7.7.7" for t in threats), "a lowercase type is rejected")



class TestTrailCell(unittest.TestCase):
    """The TRAIL cell shows the whole value, the finding in full colour and the rest dimmed.

    The sensor brackets the part that varies and leaves the common denominator bare. For a list hit
    the bare part is the listed entry; for a heuristic it is the host, and the finding is in the
    brackets ("203.0.113.9(/.env)" is a request for /.env), except a user agent's matched word.
    Coloured by brackets alone, the IP was bright and /.env grey. Shapes from a week of tripice logs.
    """

    S, H = "(static)", "(heuristic)"
    CASES = [   # trail, reference, type, the finding (what is shown bright)
        ("goaimb.com", S, "DNS", "goaimb.com"),
        ("(api).ipify.org", S, "DNS", ".ipify.org"),
        ("(org.repo.release.build.10gen).cc (repo.mongodb.org)", S, "DNS", ".cc"),
        ("(misc.sekuripy.hr/admin.php)/ass.php", S, "URL", "/ass.php"),
        ("(192.168.0.200)/boaform/admin/formlogin?username=(admin&psd=admin)", S, "URL", "/boaform/admin/formlogin?username="),
        ("82.192.89.2:443 (secure.leaseweb.com)", S, "IPORT", "82.192.89.2:443"),
        ("203.0.113.9(/.env)", H, "URL", "/.env"),
        ("www.sekuripy.hr(/labs/sekumart/?id=123+and+1%3d1)", H, "URL", "/labs/sekumart/?id=123+and+1%3d1"),
        (r"188.129.22.164(/server-status \(GET GET%20/.env\))", H, "HTTP", "/server-status (GET GET%20/.env)"),
        ("(a8f3kq).com", H, "DNS", "a8f3kq"),
        ("r00ts3c(-owned-you)", H, "UA", "r00ts3c"),
        (r"virus (Mozilla/5.0 \(X11; Linux x86_64\) AppleWebKit/537.36)", H, "UA", "virus"),
        ("/site.zip, /, /.env", H, "PATH", "/site.zip, /, /.env"),
    ]

    def test_the_finding_is_the_bright_part_and_nothing_is_lost(self):
        import subprocess
        node = next((c for c in ("node", "nodejs") if any(
            os.access(os.path.join(d, c), os.X_OK) for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not node:
            self.skipTest("needs node")
        js = _read(MAIN_JS)
        fns = [re.search(r"\n  function %s\(.*?\n  \}\n" % n, js, re.S) for n in ("readableTrail", "trailSegs")]
        self.assertTrue(all(fns), "main.js no longer defines readableTrail() / trailSegs()")
        script = "".join(f.group(0) for f in fns) + """
console.log(JSON.stringify(%s.map(function (c) { var g = trailSegs(c[0], c[1], c[2]);
  return [g.filter(function (x) { return !x[1]; }).map(function (x) { return x[0]; }).join("").trim(),
          g.map(function (x) { return x[0]; }).join("") === readableTrail(c[0])]; })));""" % json.dumps([c[:3] for c in self.CASES])
        got = json.loads(subprocess.check_output([node, "-e", script]).decode("utf8"))
        for (trail, ref, kind, finding), (bright, whole) in zip(self.CASES, got):
            self.assertEqual(finding, bright, "the bright part of %r %s %s" % (trail, ref, kind))
            self.assertTrue(whole, "the pieces of %r do not add up to the readable trail" % trail)


class TestAskedThroughTheResolver(unittest.TestCase):
    """A lookup by the network's resolver names the client that then connected under the same name.

    The Pi-hole (.100) looked up evil.su, the trail said "no connection" (the
    sensor waits for the RESOLVER to connect), and 192.168.1.105 opened TLS to the answer 0.14 s later.
    """

    LOOKUP = ["2026-12-19 10:44:43.772102", "office", "192.168.1.100", "44958", "9.9.9.10", "53", "UDP", "DNS",
              "(evil).su (resolved 104.21.46.107 +1, no connection)", "domain (suspicious)", "(static)"]
    CLIENT = ["2026-12-19 10:44:43.911172", "office", "192.168.1.105", "45172", "104.21.46.107", "443", "TCP", "DNS",
              "(evil).su", "domain (suspicious)", "(static)"]

    def _asked(self, client):
        import subprocess
        node = next((c for c in ("node", "nodejs") if any(
            os.access(os.path.join(d, c), os.X_OK) for d in os.environ.get("PATH", "").split(os.pathsep) if d)), None)
        if not node:
            self.skipTest("needs node")
        js, eng = _read(MAIN_JS), _read(ENGINE_JS)
        fns = [re.search(r"\n  function %s\(.*?\n  \}\n" % n, js, re.S) for n in ("readableTrail", "evSec", "askedBy")]
        fns.append(re.search(r"\n  function isPrivIP\(.*?\n", js))
        fns.append(re.search(r"\n  function isPubIP\(.*?\n  \}\n", js, re.S))
        self.assertTrue(all(fns), "main.js no longer defines what askedBy() needs")
        consts = [re.search(r"\n  var %s = .*?\n" % n, js).group(0) for n in ("ASK_WAIT_SECS", "HTTP_CODE_RE", "OUTCOME_TRAIL_RE")]
        script = ("var self = globalThis;" + eng + "\nvar E = self.MT_ENGINE, normTrail = E.normTrail;" + "".join(consts) + "".join(f.group(0) for f in fns) +
                  "var state = {_resolver: {ip: '192.168.1.100'}, all: [" +
                  "{uidc: 'a', src: '192.168.1.100', type: 'DNS', trail: %s, events: [%s]}," % (json.dumps(self.LOOKUP[8]), json.dumps(self.LOOKUP)) +
                  "{uidc: 'b', src: %s, type: 'DNS', trail: %s, events: [%s]}]};" % (json.dumps(client[2]), json.dumps(client[8]), json.dumps(client)) +
                  "console.log(JSON.stringify(askedBy()));")
        return json.loads(subprocess.check_output([node, "-e", script]).decode("utf8"))

    def test_the_client_that_connected_is_named(self):
        hit = self._asked(self.CLIENT)["a"]
        self.assertEqual(("192.168.1.105", "104.21.46.107", "443"), (hit["src"], hit["dst"], hit["dport"]))
        self.assertLess(hit["dt"], 0.2)

    def test_not_another_name_nor_a_later_connection(self):
        # positive controls: a different name, or the same name 11 s later, names nobody
        self.assertEqual({}, self._asked(self.CLIENT[:8] + ["(other).su"] + self.CLIENT[9:]))
        self.assertEqual({}, self._asked(["2026-12-19 10:44:54.900000"] + self.CLIENT[1:]))


class TestRetro(unittest.TestCase):
    """Retro detection is the selling point, so it must be findable: a labelled button in the bar, not
    a glyph inside the search box, and a RETRO chip on the row. The chip parses the info string
    core/listing.py writes, so the two are checked together: change one and this fails."""

    def test_hunt_is_a_labelled_button_beside_the_search(self):
        html = _read(INDEX)
        search = html[html.index('<div class="search"'):]
        search = search[:search.index("</div>")]
        self.assertNotIn('id="hunt_btn"', search, "the retro-hunt button must not hide inside the search box")
        btn = html[html.index('id="hunt_btn"'):]
        self.assertIn("Retro-hunt</span>", btn[:btn.index("</button>") + 9], "the button carries a visible label")

    def test_retro_chip_parses_what_the_server_writes(self):
        import re
        sys.path.insert(0, REPO)
        from core import listing
        js = _read(MAIN_JS)
        m = re.search(r"var RETRO_RX = /(.+?)/;", js)
        self.assertTrue(m, "main.js declares RETRO_RX")
        rx = re.compile(m.group(1))
        hit = {"observable": "evil.com", "trail": "evil.com", "kind": "dns", "info": "x (malware)",
               "first_seen": 1797637304, "reference": "(static)", "peer": "10.0.0.7"}
        info = listing._event(hit, 1797700000)[9]
        found = rx.search(info)
        self.assertTrue(found, "RETRO_RX must match %r" % info)
        self.assertRegex(found.group(1), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", "the date carries the time of day")
        several = rx.search(listing._event(dict(hit, names=600), 1797700000)[9])
        self.assertEqual((several.group(1), several.group(2)), (found.group(1), "600"))
        self.assertIsNone(rx.search("x (malware)"), "positive control: a live detection is not retro")
        self.assertIn("RETRO_RX.exec(t.info)", js, "the row and drawer use it")

    def test_a_new_certificate_alone_reloads_the_settings_page(self):
        js = _read(os.path.join(REPO, "html", "js", "settings.js"))
        move = js[js.index("function moveTo("):js.index("function stillThere(")]
        self.assertIn("location.href = url; if (same) location.reload();", move, "the same address with another # part loads nothing, so the change could never be confirmed")


class TestAnalystWorkflow(unittest.TestCase):
    """Defects an analyst's day ran into, each found in a browser against a real server."""

    _page_function = TestWorkerParity._page_function

    def setUp(self):
        self.main_js = _read(MAIN_JS)

    def _eval(self, names, body, engine=False):
        node = _node_or_skip(self)
        script = ("var self = globalThis;\n" + PAPA_SHIM + "self.Papa = Papa;\n" + _read(ENGINE_JS) + "\nObject.assign(globalThis, self.MT_ENGINE);\nvar E = self.MT_ENGINE;\n" if engine else "") + \
            "\n".join(self._page_function(_) for _ in names) + "\n" + body
        return _run_node(node, script).decode("utf8", "replace").strip()

    def test_a_flood_is_one_threat_wherever_the_stream_was_cut(self):
        # 120,000 events showed 5,592 threats in one load and 1,092 in the next
        out = self._eval((), """
var rows = [], n = MT_ENGINE.FLOOD_THRESH || 25;
for (var i = 0; i < 180; i++) rows.push('"2026-10-15 01:' + pad(i % 60) + ':00.000000" s1 10.1.0.' + (i % 60) + ' ' + (2000 + i) + ' 5.5.5.5 80 TCP IP 5.5.5.5 "known attacker" (static)');
rows.push('"2026-10-15 02:00:00.000000" s1 10.1.0.1 1 6.6.6.6 80 TCP IP 6.6.6.6 "asyncrat (malware)" (static)');
function pad(x) { return ("0" + x).slice(-2); }
function sum(a) { return [a.threats.length, a.events, JSON.stringify(a.sevCount), a.threats.map(function (t) { return (t.kind || "-") + ":" + t.count + ":" + t.srcS.n + ":" + t.events.length + ":" + t.first + ":" + t.last; }).sort().join(";")].join(" "); }
var whole = aggregateRows(parseEvents(rows.join("\\n"))), cut = null;
for (i = 0; i < rows.length; i += 7) cut = mergeRows(cut, parseEvents(rows.slice(i, i + 7).join("\\n")));
console.log(whole.threats.length === 2 && sum(whole) === sum(cut) ? "OK" : sum(whole) + " | " + sum(cut));
""", engine=True)
        self.assertEqual("OK", out)

    def test_an_attack_from_many_sources_is_one_threat_wherever_the_stream_was_cut(self):
        # the first ones are threats of their own kind (engine.js:isSweep) until there are too many
        out = self._eval((), """
var rows = [], cut = null;
for (var i = 0; i < 24; i++) rows.push('"2026-10-15 01:00:00.000000" s1 5.5.5.' + (i % 12) + ' ' + (2000 + i) + ' 10.0.0.2 80 TCP URL "10.0.0.2(/.env)" "config file access (suspicious)" (heuristic)');
function sum(a) { return JSON.stringify(a.threats.map(function (t) { return [t.kind, t.uidc, t.count, t.srcS.n]; })); }
var whole = aggregateRows(parseEvents(rows.join("\\n")));
for (i = 0; i < rows.length; i += 7) cut = mergeRows(cut, parseEvents(rows.slice(i, i + 7).join("\\n")));
// controls: 9 of them, or 12 devices of our own, are not a botnet
var few = aggregateRows(parseEvents(rows.slice(0, 9).join("\\n"))).threats.length, own = aggregateRows(parseEvents(rows.join("\\n").replace(/5\\.5\\.5\\./g, "10.5.5."))).threats.length;
console.log(few !== 9 || own !== 12 ? few + " " + own : whole.threats.length === 1 && sum(whole) === sum(cut) ? "OK" : sum(whole) + " | " + sum(cut));
""", engine=True)
        self.assertEqual("OK", out)

    def test_many_tor_exits_are_one_threat_and_a_few_are_noise(self):
        # tripice, 2026-11-18: 47 exits and 1,428 connections to one server in an evening were 47 rows
        out = self._eval((), """
function row(src, dst, trail) { return '"2026-11-18 14:' + ("0" + (n++ % 60)).slice(-2) + ':00.000000" s1 ' + src + ' 4000,4001 ' + dst + ' 443 TCP IP ' + trail + ' "tor exit node (suspicious)" (feed)'; }
function show(a) { return JSON.stringify([a.events, a.sevCount, a.threats.map(function (t) { return [t.uidc, t.src, t.trail, t.count, t.srcS.n, t.first, t.last, t.events.length, t.hours, MT_ENGINE.isNoise(t)]; }).sort()]); }
var n = 0, bad = [];
[4, 5, 9].forEach(function (exits) {
  var rows = [row("10.0.0.5", "5.5.5.1", "5.5.5.1")], i, step;
  for (i = 0; i < 30; i++) rows.push(row("5.5.5." + (1 + i % exits), i % 7 ? "10.0.0.2" : "10.0.0.2,10.0.0.3", "5.5.5." + (1 + i % exits)));
  var whole = aggregateRows(parseEvents(rows.join("\\n"))), noise = whole.threats.filter(MT_ENGINE.isNoise).length;
  if (whole.threats.length !== (exits < 5 ? exits + 1 : 2) || noise !== (exits < 5 ? exits : 0)) bad.push(exits + ": " + show(whole));
  for (step = 1; step < 9; step++) {
    var cut = null;
    for (i = 0; i < rows.length; i += step) cut = mergeRows(cut, parseEvents(rows.slice(i, i + step).join("\\n")));
    if (show(cut) !== show(whole)) bad.push(exits + "/" + step + ": " + show(cut) + " | " + show(whole));
  }
});
console.log(bad.join("; ") || "OK");
""", engine=True)
        self.assertEqual("OK", out)

    def test_every_source_of_a_flood_can_be_found(self):
        # 150 attackers: the last 50 were not in the threat, not in the export, and the link of their alert led nowhere
        out = self._eval(("partIds",), """
var setList = MT_ENGINE.setList, normTrail = MT_ENGINE.normTrail, infoKey = MT_ENGINE.infoKey, threatUID = MT_ENGINE.threatUID, E = MT_ENGINE, bad = [];
[["5.5.5.5", "emotet (malware)", "(static)"], ["(abc).com", "long domain (suspicious)", "(heuristic)"], ["", "tor exit node (suspicious)", "(feed)"]].forEach(function (k) {
  var rows = [], alone = [], i, ip;
  for (i = 0; i < 150; i++) { ip = "45.83." + (i >> 6) + "." + (i & 63); rows.push('"2026-03-11 10:00:00.000000" s1 ' + ip + ' 1 10.0.0.2 80 TCP IP ' + (k[0] || ip) + ' "' + k[1] + '" ' + k[2]); }
  rows.forEach(function (r) { alone.push(aggregateRows(parseEvents(r)).threats[0].uidc); });
  var one = aggregateRows(parseEvents(rows.join("\\n"))).threats, ids = partIds(one[0]).split(" ");
  if (one.length !== 1 || one[0].srcS.n !== 150 || !alone.every(function (u) { return ids.indexOf(u) > -1; })) bad.push(k[1] + " " + one.length + " " + one[0].srcS.n);
});
console.log(bad.join() || "OK");
""", engine=True)
        self.assertEqual("OK", out)

    def test_five_tor_exits_in_a_week_are_not_five_in_a_day(self):
        out = self._eval((), """
function rows(day) { var r = []; for (var i = 1; i < 6; i++) r.push('"2026-12-' + (day || 13 + i) + ' 10:00:00.000000" s1 5.5.5.' + i + ' 1 10.0.0.2 443 TCP IP 5.5.5.' + i + ' "tor exit node (suspicious)" (feed)'); return r; }
console.log([rows(), rows(14)].map(function (r) { var cut = null; r.forEach(function (x) { cut = mergeRows(cut, parseEvents(x)); }); return aggregateRows(parseEvents(r.join("\\n"))).threats.length + "/" + cut.threats.length; }).join(" "));
""", engine=True)
        self.assertEqual("5/5 1/1", out)

    def test_whitelisting_one_host_does_not_hide_a_flood(self):
        out = self._eval(("wlNames", "isWL"), """
var state = { wl: { src: { "10.0.0.1": 1 }, trail: {} } };
function wlAny() { return true; }
function t(ips) { return { trail: "x", src: ips[0], srcS: { vals: new Set(ips) } }; }
console.log([isWL(t(["10.0.0.1"])), isWL(t(["10.0.0.1", "10.0.0.2"])), isWL(t(["10.0.0.3"]))].join());
""", engine=True)
        self.assertEqual("true,false,false", out)

    def test_exported_indicators_are_the_attackers(self):
        # the export listed the DNS resolvers and the attacked server, and "com" for "(btmaq).com"
        out = self._eval(("HTTP_CODE_RE", "CDN_RE", "_pub", "fromOutside", "iocsOf"), """
var ripe = { "172.69.48.142": { holder: "CLOUDFLARENET - Cloudflare, Inc." } };
function isPrivIP(ip) { return /^(10|192\\.168)\\./.test(ip); } function isPubIP(ip) { return /^\\d+\\./.test(ip) && !isPrivIP(ip); }
function outcomes() { return []; }
function t(type, src, dst, trail, ref) { return { type: type, src: src, trail: trail, ref: ref, srcS: { vals: new Set([src]) }, dstS: { vals: new Set([dst]) } }; }
console.log([iocsOf(t("DNS", "10.0.0.2", "8.8.8.8", "(btmaq).com", "(heuristic)")), iocsOf(t("URL", "91.92.4.1", "10.0.0.5", "10.0.0.5(/.env) (HTTP 404)", "(heuristic)")),
  iocsOf(t("IP", "10.0.0.2", "2a02:6b8::1", "2a02:6b8::1", "(static)")), iocsOf(t("IPORT", "10.0.0.2", "45.9.148.99", "45.9.148.99:4444", "(static)")),
  iocsOf(t("PORT", "10.0.0.2", "10.0.0.1", "445", "(heuristic)")), iocsOf(t("IPORT", "10.0.0.2", "45.9.148.99", "45.9.148.99:443 (cdn.evil.example)", "(heuristic)")),
  iocsOf(t("URL", "91.92.4.1", "10.0.0.5", "(our.site)/shell.php (HTTP 301)", "(static)"))].map(function (x) { return x.join("+"); }).join(" "));
""", engine=True)
        self.assertEqual("btmaq.com 91.92.4.1 2a02:6b8::1 45.9.148.99:4444+45.9.148.99  cdn.evil.example 91.92.4.1", out, "or a site of ours is on the list to block")

    def test_an_export_has_the_analysts_work(self):
        out = self._eval(("csvCell", "buildCSV", "buildJSON"), """
var t = { sev: 3, uidc: "xyz", count: 2, first: "f", last: "l", type: "DNS", trail: "evil.example", info: "x (malware)", ref: "(static)" };
var state = { tags: {}, triage: { xyz: "resolved" }, notes: {} };
function zoned(s) { return s; } function viewList() { return [t, { sev: 1, uidc: "b" }]; } function setList(s) { return s || []; } function sevName(s) { return s === 3 ? "high" : "low"; } function tagsOf() { return []; }
function namesOf(t) { return [t.trail].concat(t.sev === 3 ? ["second.example"] : []); } function verdictOf() { return ["bad", "The connection was made", ""]; } function getNote(u) { return u === "b" ? "" : "wiped, =new disk"; }
var rows = buildCSV().split("\\n"), json = JSON.parse(buildJSON());
console.log([rows[0].split(",").length, rows[2].split(",").length, rows[0].slice(-23).replace(/^,/, ""), rows[1].slice(rows[1].indexOf(",resolved")), json[0].status, json[0].note, json[1].status, rows[1].indexOf("evil.example|second.example") > -1, json[0].other_trails].join(" | "));
""")
        self.assertEqual('18 | 18 | tags,status,result,note | ,resolved,The connection was made,"wiped, =new disk" | resolved | wiped, =new disk | new | true | second.example', out)

    def test_the_charts_give_each_name_and_source_its_own_events(self):
        out = self._eval(("buildViewAgg",), """
var rows = [["1.1.1.1", "a.example"], ["2.2.2.2", "b.example"], ["2.2.2.2", "b.example"]].map(function (x) { return ["2026-12-26 10:00:00", "s", x[0], "1", "10.0.0.2", "80", "TCP", "DNS", x[1], "i", "r"]; });
var normTrail = E.normTrail, a = buildViewAgg([{ kind: "sweep", type: "DNS", src: "1.1.1.1", trail: "a.example", count: 3, sev: 1, hours: new Array(24).fill(0), events: rows, srcS: { vals: new Set(["1.1.1.1", "2.2.2.2"]) } }]);
console.log(JSON.stringify([Array.from(a.srcCounts), Array.from(a.trailCounts)]));
""", engine=True)
        self.assertEqual('[[["1.1.1.1",1],["2.2.2.2",2]],[["a.example",1],["b.example",2]]]', out)

    def test_times_carry_the_offset_of_their_day(self):
        # summer time ended on 25 October: a September event is +02:00, also when it is exported in December
        out = self._eval(("srvTz", "tzAt", "zoned", "parseTs", "srvDateTime"), """
var _srvTz, _tzs, a = { "data-tz": "60", "data-tzs": "1734048000:60,1774746000:120,1792890000:60" }, document = { body: { getAttribute: function (n) { return a[n]; } } };
function pad2(n) { return (n < 10 ? "0" : "") + n; }
var s = parseTs("2026-09-01 12:00:00") / 1000;
console.log([zoned("2026-09-01 12:00:00.5"), zoned("2026-12-21 09:12:41"), new Date(s * 1000).toISOString().slice(0, 16), srvDateTime(s)].join(" | "));
_tzs = []; _srvTz = -210; console.log(zoned("2026-12-21 09:12:41")); _srvTz = null; console.log(zoned("2026-12-21 09:12:41"));
""")
        self.assertEqual("2026-09-01 12:00:00.5+02:00 | 2026-12-21 09:12:41+01:00 | 2026-09-01T10:00 | 2026-09-01 12:00:00\n2026-12-21 09:12:41-03:30\n2026-12-21 09:12:41", out)

    def test_only_this_trail_on_a_list_of_paths(self):
        # it made "trail:*", which every threat matches
        out = self._eval(("HTTP_CODE_RE", "OUTCOME_TRAIL_RE", "readableTrail", "trailTok", "obsOf", "matchToken"), """
var asked; function matchPos(t, raw, quoted) { return asked = raw + "|" + quoted; }
var p = { type: "PATH", trail: "/admin, /.env, /wp-login.php" };
matchToken(p, trailTok(p));
console.log([asked, trailTok({ type: "DNS", trail: "evil.com" }), obsOf({ type: "DNS", trail: "(encode).su" })].join(" ; "));
""", engine=True)
        self.assertEqual("trail:/admin, /.env, /wp-login.php|true ; trail:evil.com ; encode.su", out)

    def test_info_in_the_table_is_what_was_logged(self):
        # only the class goes, the icon stands for it. Reworded ("sql injection attempt") it could not be searched for,
        # and without any bracket "bad reputation (tor node)" lost which kind of node it was
        cases = [("potential remote code execution (suspicious)", "potential remote code execution"), ("potential sql injection (suspicious)", "potential sql injection"),
                 ("bad reputation (tor node)", "bad reputation (tor node)"), ("emotet (malware)", "emotet"), ("known attacker", "known attacker"),
                 ("ipinfo (suspicious) (+2 more)", "ipinfo")]
        out = self._eval(("infoShown",), "console.log(JSON.stringify(%s.map(infoShown)));" % json.dumps([_[0] for _ in cases]), engine=True)
        self.assertEqual([_[1] for _ in cases], json.loads(out))

    def test_first_seen_is_asked_for_the_name_on_the_wire(self):
        # "(api).ipify.org" asked about ipify.org: "first seen yesterday, 2 contacts" of a name with 596,306 in two months
        out = self._eval(("HTTP_CODE_RE", "OUTCOME_TRAIL_RE", "readableTrail", "obsOf", "seenAs"), """
console.log([["DNS", "(api).ipify.org"], ["DNS", "evil.com"], ["DNS", "(*).evil.com"], ["IP", "1.2.3.4"], ["URL", "evil.com(/a.php)"]]
  .map(function (x) { return seenAs({ type: x[0], trail: x[1] }); }).join(" "));
""", engine=True)
        self.assertEqual("api.ipify.org evil.com evil.com 1.2.3.4 evil.com", out)

    def test_the_port_belongs_to_the_address(self):
        # "8.8.8.8 +1:53" read as a port of the "+1"
        out = self._eval(("ellSpan", "ipCellSet"), """
function setList(s) { return s; } function esc(s) { return s; } function ipSpan(ip) { return ip; }
console.log([ipCellSet(["8.8.8.8", "9.9.9.9"], ":53"), ipCellSet(["8.8.8.8"], ":53"), ipCellSet([], "")].map(function (s) { return s.replace(/<[^>]*>/g, "").replace(/\\n/g, " "); }).join(" ; "));
""")
        self.assertEqual("8.8.8.8:53+1 ; 8.8.8.8:53 ;", out)

    def test_a_whitelist_rule_names_one_trail(self):
        # on "(btmaq).com" the menu offered "Whitelist trail com", which hid every such detection under .com
        out = self._eval(("wlTrailable",), """
console.log([["(btmaq).com", "(heuristic)"], ["/admin, /.env, /wp-login.php", "(heuristic)"], ["evil.com", "(static)"], ["(encode).su", "(static)"], ["1.2.3.4", "(heuristic)"]]
  .map(function (x) { return wlTrailable({ type: x[0][0] === "/" ? "PATH" : "DNS", trail: x[0], ref: x[1] }); }).join(" "));
""", engine=True)
        self.assertEqual("false false true true true", out)

    def test_whitelisting_a_name_under_a_listed_tld_hides_that_name(self):
        # the button on next-tv.xyz wrote "xyz", and evil-c2-other.xyz of any device was gone with it
        out = self._eval(("HTTP_CODE_RE", "OUTCOME_TRAIL_RE", "readableTrail", "obsOf", "wlNames", "isWL"), """
var state = { wl: { src: {}, trail: { "next-tv.xyz": 1 } } };
function wlAny() { return true; }
function t(names) { return { type: "DNS", trail: names[0], src: "10.0.0.1", srcS: { vals: new Set(["10.0.0.1"]) }, events: names.map(function (n) { return [0, 0, 0, 0, 0, 0, 0, "DNS", n]; }) }; }
console.log([["(next-tv).xyz"], ["(next-tv).xyz (NXDOMAIN)", "(next-tv).xyz"], ["(next-tv).xyz", "(evil).xyz"], ["(evil).xyz"]].map(function (x) { return isWL(t(x)); }).join(" "));
""", engine=True)
        self.assertEqual("true true false false", out)

    def test_a_question_about_a_path_does_not_show_on_the_wire(self):
        for name in ("main.js", "console.js"):
            js = _read(os.path.join(os.path.dirname(MAIN_JS), name))
            self.assertEqual([], re.findall(r'"/(?:hunt|tail|reference)\?[^"]*"|"/meta\?observable[^"]*"', js), name)

    def test_a_chip_with_a_comma_survives_the_url(self):
        out = self._eval(("syncHash", "parseHash", "isRange", "normSev"), """
var state = { filters: ["port:443,4444", "trail:100%25a", "sev:high"], input: "", sev: null, sortKey: "sev", sortDir: -1, limit: 25, page: 0 }, location = { hash: "" };
function currentDate() { return "x"; } function todayStr() { return "x"; }
var history = { replaceState: function (a, b, h) { location.hash = h; } };
syncHash(); state.filters = []; parseHash(); console.log(state.filters.join(" ; "));
""")
        self.assertEqual("port:443,4444 ; trail:100%25a ; sev:high", out)

    def test_a_counted_view_is_the_same_after_a_reload(self):
        # a hunt and the map show noise too: after F5 the only row they had led to was gone
        out = self._eval(("syncHash", "parseHash", "isRange", "normSev"), """
var state = { filters: ["country:gr"], _asked: "country:gr", input: "evil.com", _hunted: "evil.com", sev: null, sortKey: "sev", sortDir: -1, limit: 25, page: 0 }, location = { hash: "" };
function currentDate() { return "x"; } function todayStr() { return "x"; }
var history = { replaceState: function (a, b, h) { location.hash = h; } };
syncHash(); state = { filters: [] }; parseHash(); console.log([state._asked, state._hunted, state.input].join(" "));
""")
        self.assertEqual("country:gr evil.com evil.com", out)

    def test_every_country_of_the_map_leads_to_its_threats(self):
        # 88 of 348 clicks on the map ended in "No threats match"
        out = self._eval(("isPubIP", "_pub", "_firstPub", "plottedIP", "plottedIPs"), """
var setList = E.setList, normTrail = E.normTrail;
function ips(l) { return aggregateRows(parseEvents(l.map(function (x, i) { return '"2026-12-20 10:00:0' + (i % 10) + '.000000" s1 ' + x; }).join("\\n"))).threats.map(plottedIPs).join("|"); }
var flood = []; for (var i = 1; i < 41; i++) flood.push("45.83.1." + i + " 1 10.0.0.2 80 TCP URL \\"a.example(/.git)\\" \\"config file access (suspicious)\\" (heuristic)");
console.log([ips(["85.73.55.57 1 10.0.0.2 80 TCP URL \\"88.207.32.89(/index.php)\\" \\"potential remote code execution (suspicious)\\" (heuristic)"]),
  ips(["10.0.0.5 13081 209.29.170.129 15256 UDP IP 10.0.0.5 \\"potential udp scanning (suspicious)\\" (heuristic)", "10.0.0.5 13081 187.13.192.109 2692 UDP IP 10.0.0.5 \\"potential udp scanning (suspicious)\\" (heuristic)"]),
  ips(flood).split(",").length].join(" "));
""", engine=True)
        self.assertEqual("85.73.55.57 209.29.170.129,187.13.192.109 40", out)

    def test_a_sweep_is_split_when_one_of_its_names_becomes_a_flood(self):
        # the same range gave 443 or 444 threats, depending on where the download was cut
        out = self._eval((), """
var rows = [], i; function row(s, ip, tr) { rows.push('"2026-12-20 10:' + ("0" + s).slice(-2) + ':00.000000" s1 ' + ip + ' 1 10.0.0.2 80 TCP URL "' + tr + '" "potential web scanning (suspicious)" (heuristic)'); }
for (i = 0; i < 6; i++) row(i, "45.83.0.1", ["a.example(/.git)", "b.example(/.git)", "c.example(/.git)"][i % 3]);
for (i = 0; i < 40; i++) row(10 + i, "45.83.1." + i, "a.example(/.git)");
function sig(a) { return a.events + " " + JSON.stringify(a.sevCount) + " " + JSON.stringify(a.typeCounts) + " " + a.threats.map(function (t) { return [t.uidc, t.src, t.trail, t.kind, t.count, t.srcS.n, t.first, t.last].join(); }).sort().join(";"); }
var one = sig(aggregateRows(parseEvents(rows.join("\\n")))), bad = [];
for (var n = 1; n < 46; n++) { var a = null; for (i = 0; i < rows.length; i += n) a = mergeRows(a, parseEvents(rows.slice(i, i + n).join("\\n"))); if (sig(a) !== one) bad.push(n); }
console.log(bad.join() || "OK", /flood/.test(one));
""", engine=True)
        self.assertEqual("OK true", out)

    def test_a_source_is_whole_or_it_is_another(self):
        # src:10.0.0.1 also found 10.0.0.10 to 10.0.0.199, so "All 31 of this device" were those of others as well
        out = self._eval(("_lc", "_ip2int", "_cidr", "_matchText"), """
console.log(["10.0.0.1", "10.0.0.17", "10.0.0", "10.0.0.0/24"].map(function (q) { return _matchText("src", q, ["10.0.0.17"]); }).join());
""")
        self.assertEqual("false,true,true,true", out)

    def test_a_rule_names_everything_its_row_holds(self):
        out = self._eval(("wlNames", "oneSource"), """
var normTrail = E.normTrail; function namesOf(t) { return [t.trail]; } function obsOf(t) { return t.trail.replace(/[()]/g, ""); }
function ev(l) { return l.map(function (x) { return [0, 0, 0, 0, 0, 0, 0, "DNS", x]; }); }
console.log(wlNames({ type: "DNS", trail: "(missav).ws", events: ev(["(missav).ws", "(tilda).ws"]) }).join(),
  oneSource({ src: "10.0.0.1", srcS: { vals: new Set(["10.0.0.1"]) } }), oneSource({ src: "10.0.0.1", srcS: { vals: new Set([1, 2]) } }), oneSource({ src: "-", srcS: { vals: new Set(["-"]) } }));
""", engine=True)
        self.assertEqual("missav.ws,tilda.ws true false false", out)

    def test_a_trail_clicked_in_the_raw_view_finds_its_own_line(self):
        js = _read(os.path.join(os.path.dirname(MAIN_JS), "console.js"))
        asked = re.search(r"dataset\.q = (row\[8\][^;]*);", js).group(1)
        out = self._eval((), """
var row = []; row[8] = 'a.example(/ (POST ------r2sd name="0" x-y))'; console.log(%s);
""" % asked)
        self.assertEqual('a.example(/ (POST r2sd name=""0"" x-y))', out)

    def test_an_answer_belongs_to_its_question(self):
        # late answers were painted into the next threat's drawer and under the next hunt
        js = self.main_js
        self.assertIn("state._drawerT !== t) return;", js)
        self.assertEqual([2, 2, 2], [self._page_function(_).count("o._ask !== ask") for _ in ("runHunt", "runBatch", "newDomains")])
        self.assertIn("!state._hold && !state.chart) showChart(state._openChart)", js, "a live event closes the open chart")
        self.assertIn("dropDay()", self._page_function("holdView"), "the numbers of the old day stay under the new date")

    def test_cards_follow_status_and_tags(self):
        self.assertIn("_viewVer", self._page_function("statsFilterSig"), "marking a threat changes no filter, but it changes what status: and tag: match")

    def test_live_events_leave_the_reader_alone(self):
        js = self.main_js
        self.assertRegex(self._page_function("rowsBusy"), r"taginput[\s\S]*isCollapsed")
        body = self._page_function("refresh")
        self.assertIn("state._late = !!live && state._rowsDay === currentDate() && rowsBusy();", body, "a live event took away the tag being typed and the text selected, "
                      "or a name selected on the 29th kept its rows under the date of the 30th")
        self.assertRegex(body, r"renderRows\(pageRows\);.*state\._rowsDay = currentDate\(\);")
        self.assertIn("highlightSel();", body)
        self.assertRegex(self._page_function("highlightSel"), r"if \(scroll && ", "a live event scrolled the page back to the selected row")
        self.assertIn('if (String(window.getSelection ? getSelection() : "")) return;', js, "selecting text in a row opened the drawer")

    def test_a_row_stays_between_press_and_release(self):
        out = self._eval(("rowsBusy",), """
var _rowsUse = 0, _rowsPress = -5000, now = 100000, tb = {};
var document = { getElementById: function () { return tb; }, activeElement: null }, window = {};
function _now() { return now; }
var free = rowsBusy(); _rowsPress = now; var pressed = rowsBusy(); now += 6000; console.log(free, pressed, rowsBusy());
""")
        self.assertEqual("false true false", out, "a live event replaced the row under the finger, and the click was gone")

    def test_a_saved_view_keeps_the_switches(self):
        self.assertRegex(self._page_function("openSaveView"), r"denoise: state\.denoise, novel: state\.newOnly, landed: state\.landedOnly")
        self.assertIn("if (v.denoise !== undefined)", self._page_function("applySavedView"), "a view saved by an older version has none")

    def test_a_day_that_failed_to_load_shows_nothing_of_another(self):
        self.assertIn("render(aggregateRows([]))", self._page_function("loadFailed"))
        self.assertIn("if (state._hold)", self._page_function("openExportMenu"), "the export was the day before under the new date")

    def test_an_ended_session_offers_the_login(self):
        self.assertEqual(3, self.main_js.count("sessionOver()"), "drawer history and retro-hunt")

    def test_the_width_rules_follow_the_text_size(self):
        out = self._eval(("applyScale",), """
var FZ_STEPS = [0.9, 1, 1.1, 1.25, 1.4], _media = null, rule = { media: { mediaText: "(max-width: 1000px)" } }, print = { media: { mediaText: "print" } };
var document = { documentElement: { style: { setProperty: function () {} } }, styleSheets: [{ cssRules: [rule, print, {}] }] };
applyScale(4); var big = rule.media.mediaText; applyScale(1); console.log(big, rule.media.mediaText, print.media.mediaText);
""")
        self.assertEqual("(max-width: 1400px) (max-width: 1000px) print", out)

    def test_a_deep_page_waits_for_the_rest_of_the_day(self):
        self.assertIn("state.page >= pages && !state._partial", self._page_function("refresh"), "page 144 of a big day became whatever the first chunk had")

    def test_keys_belong_to_what_has_the_focus(self):
        body = self.main_js[self.main_js.index('document.addEventListener("keydown"'):]
        guard = body.index('ae.closest("button, a, summary, th")')
        self.assertLess(body.index('document.querySelector(".modal-overlay")'), body.index('"PageUp"'))
        self.assertLess(guard, body.index('"PageUp"'), "Enter on a focused button opened the selected row instead")

    def test_the_calendar_ends_on_the_servers_day(self):
        for name in ("buildHeatmap", "openDatePicker", "shiftMonths"):
            body = self._page_function(name)
            self.assertIn("todayStr()", body, "%s() takes today from the viewer's clock" % name)
            self.assertNotIn("new Date()", body)
        self.assertIn("_countsSpans = {}", self._page_function("openDatePicker"), "counts fetched once stayed for as long as the page was open")

    def test_a_link_opens_what_it_points_at(self):
        self.assertIn("location.reload(); else location.href", self.main_js, "signing in dropped the #date and filter of an alert's link")
        self.assertRegex(self.main_js, r'addEventListener\("hashchange".{0,80}location\.reload', "a link pasted into the open tab changed the address and nothing else")

    def test_the_sign_in_prompt_stays_closed(self):
        self.assertRegex(self._page_function("liveTick"), r"401\) \{ stopLive\(\);", "the live poll reopened it every few seconds")

    def test_no_network_memory_is_not_an_answer(self):
        body = self._page_function("runBatch")
        self.assertRegex(body, r"if \(!d\.available\) \{[^\n]*return; \}", "indicators that are in the logs were listed as 'not seen'")

    def test_the_whitelist_says_this_browser_only_when_it_is(self):
        self.assertRegex(self.main_js, r"_sync\.on \? '' : '<b>This browser only")


class TestPhoneWidth(unittest.TestCase):
    """At 360px the calendar and the threat panel were wider than the screen, and the donut's legend lay outside it."""

    def test_what_overlays_the_page_fits(self):
        css = _read(os.path.join(REPO, "html", "css", "main.css"))
        self.assertRegex(css, r"max-width:420px\)\{ \.ch-months\{gap:8px\}")
        self.assertNotRegex(css, r"@keyframes dpIn[^\n]*scale", "it is measured while it grows, and placed too far right")
        self.assertRegex(css, r"max-width:680px\)\{ \.drawer\{width:100%;max-width:none\}")

    def test_a_calendar_wider_than_the_screen_can_be_scrolled(self):
        self.assertIn("e.target.closest('#datepop,#ctxmenu')) return;", _read(MAIN_JS), "its own scrolling closed it")

    def test_the_donut_legend_is_under_the_disc(self):
        js = _read(MAIN_JS)
        fn = re.search(r"function donutPlacement\(.*?\n  \}", js, re.S).group(0)
        out = _run_node(_node_or_skip(self), fn + """
var ctx = { measureText: function (s) { return { width: s.length * 7.2 }; } }, cv = { _w: 294, _disc: 240, _h: 400 }, sl = [];
for (var i = 0; i < 10; i++) sl.push({ k: "a-long-domain-name.example.com", v: 12345 });
var p = donutPlacement(ctx, cv, sl, 104, 12); console.log(p.lx >= 0 && p.lx + p.colw - 26 <= cv._w);
""")
        self.assertEqual("true", out.decode().strip())
        self.assertIn("cv._disc = 240;", js)


if __name__ == "__main__":
    unittest.main()
