# coding: utf-8
"""Config robustness tests: an operator's maltrail.conf can be old, half-migrated, or contain typos.
read_config() must either accept it or fail with a CLEAN message (SystemExit) -- never a raw
traceback -- and new-code accessors must tolerate keys an ancient config lacks (graceful defaults).

Runs read_config() in-process (it clear()s config each call) and asserts the outcome class."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.settings import read_config, config

# a minimal VALID server-mode config; individual tests override/remove lines
_BASE = {
    "HTTP_ADDRESS": "127.0.0.1",
    "HTTP_PORT": "8338",
    "MONITOR_INTERFACE": "any",
    "CAPTURE_BUFFER": "10MB",
    "LOG_DIR": "/tmp/mt_cfgtest_logs",  # nosec B108
    "UPDATE_PERIOD": "86400",
    "SENSOR_NAME": "test",
}
_USERS = "USERS\n    admin:9ab3cd9d67bf49d01f6a2e33d0bd9bc804ddbe6ce1ff5d219c42624851db5dbc:0:\n"


def _write(d, extra="", drop=()):
    lines = ["%s %s" % (k, v) for k, v in d.items() if k not in drop]
    fd, path = tempfile.mkstemp(suffix=".conf")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n" + _USERS + extra + "\n")
    return path


def _outcome(path):
    """'ok' if read_config accepts, 'exit' if it exits cleanly. Any OTHER exception propagates ->
    that IS the finding (a config value crashed the parser instead of a clean message)."""
    _so, _se = sys.stdout, sys.stderr
    devnull = open(os.devnull, "w")
    sys.stdout = sys.stderr = devnull
    try:
        read_config(path)
        return "ok"
    except SystemExit:
        return "exit"
    finally:
        sys.stdout, sys.stderr = _so, _se
        devnull.close()
        os.unlink(path)


def _exit_message(path):
    """The message read_config() exits with (what the operator is left looking at), or None if it
    accepted the file. Same shape as _outcome(), which only keeps the outcome class."""
    _so, _se = sys.stdout, sys.stderr
    devnull = open(os.devnull, "w")
    sys.stdout = sys.stderr = devnull
    try:
        read_config(path)
        return None
    except SystemExit as ex:
        return str(ex.code) if ex.code is not None else ""
    finally:
        sys.stdout, sys.stderr = _so, _se
        devnull.close()
        os.unlink(path)


class TestValidConfigs(unittest.TestCase):
    def test_minimal_valid(self):
        self.assertEqual(_outcome(_write(_BASE)), "ok")

    def test_ancient_config_loads(self):
        # old switches / no new keys -> must still load (deprecation warnings are fine, not fatal)
        d = dict(_BASE);
        self.assertEqual(_outcome(_write(d, extra="USE_MULTIPROCESSING true\nUSE_HEURISTICS true\n")), "ok")

    def test_capture_buffer_forms(self):
        for v in ("512MB", "1GB", "10%", "1048576"):
            d = dict(_BASE); d["CAPTURE_BUFFER"] = v
            self.assertEqual(_outcome(_write(d)), "ok", "CAPTURE_BUFFER=%s" % v)

    def test_valid_remote_severity_regex_loads(self):
        d = dict(_BASE); d["REMOTE_SEVERITY_REGEX"] = r"(?P<high>malware)|(?P<low>scanner)"
        self.assertEqual(_outcome(_write(d)), "ok")


class TestBadConfigsExitCleanly(unittest.TestCase):
    """Each bad value must yield SystemExit (clean message), not a raw traceback."""

    def test_missing_mandatory(self):
        for key in ("MONITOR_INTERFACE", "LOG_DIR"):
            self.assertEqual(_outcome(_write(_BASE, drop=(key,))), "exit", "missing %s" % key)
        # CAPTURE_BUFFER is deprecated and unused; a config without it must load.
        self.assertEqual(_outcome(_write(_BASE, drop=("CAPTURE_BUFFER",))), "ok")

    def test_garbage_numeric_values(self):
        for key, val in [("HTTP_PORT", "notaport"), ("UPDATE_PERIOD", "soon"), ("CAPTURE_BUFFER", "lots")]:
            d = dict(_BASE); d[key] = val
            self.assertEqual(_outcome(_write(d)), "exit", "%s=%s should exit cleanly" % (key, val))

    def test_unicode_digits_that_int_rejects(self):
        # str.isdigit() is true for 128 characters int() REFUSES. Every numeric guard in
        # core/settings.py used it, so these tracebacked straight out of read_config() - the exact
        # failure this whole file exists to rule out. U+00B2/B3/B9 are the reachable ones: single
        # bytes in latin-1, so they survive any byte-oriented transport.
        for key, val in [("HTTP_PORT", u"\xb2"), ("UPDATE_PERIOD", u"\xb3"),
                         ("HTTP_PORT", u"80\xb9"), ("CAPTURE_BUFFER", u"\xb2")]:
            d = dict(_BASE); d[key] = val
            self.assertEqual(_outcome(_write(d)), "exit",
                             "%s=%r must exit cleanly, not raise out of the parser" % (key, val))

    def test_udp_port_unicode_digit(self):
        d = dict(_BASE); d["UDP_ADDRESS"] = "0.0.0.0"; d["UDP_PORT"] = u"514\xb2"
        self.assertEqual(_outcome(_write(d)), "exit")

    def test_udp_port_without_address(self):
        d = dict(_BASE); d["UDP_PORT"] = "8337"
        self.assertEqual(_outcome(_write(d)), "exit")   # UDP_PORT requires UDP_ADDRESS

    def test_udp_port_nonnumeric(self):
        d = dict(_BASE); d["UDP_ADDRESS"] = "0.0.0.0"; d["UDP_PORT"] = "514x"
        self.assertEqual(_outcome(_write(d)), "exit")

    def test_process_count_nonnumeric(self):
        # PROCESS_COUNT was the one numeric option in read_config() still coerced with a bare int():
        # 'PROCESS_COUNT 16x' raised a raw ValueError out of the parser, where HTTP_PORT, UDP_PORT,
        # UPDATE_PERIOD and CAPTURE_BUFFER (the checks above) exit with a single line naming the
        # option. Same failure class as the UPDATE_PERIOD/U+00B2 entry, same sweep, missed here.
        for val in ("16x", u"\xb2", "1.5", "-4"):
            d = dict(_BASE); d["PROCESS_COUNT"] = val
            self.assertEqual(_outcome(_write(d)), "exit",
                             "PROCESS_COUNT=%r must exit cleanly, not raise out of the parser" % val)

    def test_process_count_error_names_the_option(self):
        # the sibling messages all read "[!] invalid configuration value for '<OPTION>' ('<value>')"
        d = dict(_BASE); d["PROCESS_COUNT"] = "16x"
        self.assertEqual(_exit_message(_write(d)),
                         "[!] invalid configuration value for 'PROCESS_COUNT' ('16x')")

    def test_invalid_remote_severity_regex(self):
        # The sensor refuses this at startup (sensor/src/config.rs bails on the same option); the
        # server used to load it and then raise re.error out of severity_of() for every event.
        d = dict(_BASE); d["REMOTE_SEVERITY_REGEX"] = "["
        self.assertEqual(_outcome(_write(d)), "exit")

    def test_invalid_remote_severity_regex_error_names_the_option(self):
        d = dict(_BASE); d["REMOTE_SEVERITY_REGEX"] = "["
        self.assertEqual(_exit_message(_write(d)),
                         "[!] invalid configuration value for 'REMOTE_SEVERITY_REGEX' ('[')")

    def test_invalid_disabled_trails_info_regex(self):
        # it reached re.search() inside update_trails(): every trail update died with re.error, on
        # the server and on the sensor alike, so trails stopped refreshing behind a clean startup
        d = dict(_BASE); d["DISABLED_TRAILS_INFO_REGEX"] = "["
        self.assertEqual(_exit_message(_write(d)),
                         "[!] invalid configuration value for 'DISABLED_TRAILS_INFO_REGEX' ('[')")
        d["DISABLED_TRAILS_INFO_REGEX"] = "(?i)ransom|phish|"
        self.assertEqual(_exit_message(_write(d)),
                         "[!] invalid configuration value for 'DISABLED_TRAILS_INFO_REGEX' ('(?i)ransom|phish|'): it matches every trail")
        d["DISABLED_TRAILS_INFO_REGEX"] = "(?i)ransom|phish"
        self.assertEqual(_outcome(_write(d)), "ok", "positive control: a valid pattern loads")

    def test_malformed_users(self):
        d = dict(_BASE)
        path = _write(d, extra="")
        # rewrite with a broken USERS entry (3 fields instead of 4)
        with open(path, "a") as f:
            pass
        # build a fresh file with bad USERS
        fd, p2 = tempfile.mkstemp(suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join("%s %s" % (k, v) for k, v in d.items()))
            f.write("\nUSERS\n    admin:hashonly:0\n")   # only 3 colon-fields
        os.unlink(path)
        self.assertEqual(_outcome(p2), "exit")


class TestNewKeysTolerateGarbage(unittest.TestCase):
    """New heuristic/fast-path accessors must never crash on absent or junk values."""

    def _load(self, extra=""):
        import importlib
        import sensor
        path = _write(_BASE, extra=extra)
        _so = sys.stdout; sys.stdout = open(os.devnull, "w")
        try:
            read_config(path)
        finally:
            sys.stdout.close(); sys.stdout = _so; os.unlink(path)
        return sensor


class TestValueCoercion(unittest.TestCase):
    """read_config value coercion: boolean switches (USE_/CHECK_/ENABLE_/...) -> real bool, digits -> int,
    absent keys -> None. Non-boolean switch values coerce to False (the silent-misconfig class the warning
    at settings.py guards)."""

    def _load(self, extra):
        path = _write(_BASE, extra=extra)
        _so, _se = sys.stdout, sys.stderr
        dn = open(os.devnull, "w"); sys.stdout = sys.stderr = dn
        try:
            read_config(path)
        finally:
            sys.stdout, sys.stderr = _so, _se; dn.close(); os.unlink(path)

    def test_boolean_true(self):
        self._load("USE_HEURISTICS true\n")
        self.assertIs(config.USE_HEURISTICS, True)

    def test_boolean_false(self):
        self._load("USE_HEURISTICS false\n")
        self.assertIs(config.USE_HEURISTICS, False)

    def test_nonboolean_switch_coerced_false(self):
        self._load("USE_HEURISTICS yes\n")               # not 0/1/true/false -> treated as False (+ warning)
        self.assertIs(config.USE_HEURISTICS, False)

    def test_numeric_is_int(self):
        self._load("")                                    # UPDATE_PERIOD comes from _BASE ("86400")
        self.assertEqual(config.UPDATE_PERIOD, 86400)
        self.assertIsInstance(config.UPDATE_PERIOD, int)

    def test_absent_key_is_none(self):
        self._load("")
        self.assertIsNone(config.SOME_KEY_THAT_DOES_NOT_EXIST)


class TestProcessCountValuesThatAlreadyWorked(unittest.TestCase):
    """The guard added for a typo'd PROCESS_COUNT must not move any value int() already accepted:
    a decimal run is still the process count, 0 (and an absent option) still means 'the CPU count',
    and int()'s own tolerance of non-ASCII decimal digits is unchanged."""

    def _load(self, extra):
        path = _write(_BASE, extra=extra)
        _so, _se = sys.stdout, sys.stderr
        dn = open(os.devnull, "w"); sys.stdout = sys.stderr = dn
        try:
            read_config(path)
        finally:
            sys.stdout, sys.stderr = _so, _se; dn.close(); os.unlink(path)

    def test_decimal_run_is_the_count(self):
        from core.settings import CPU_CORES
        for extra, expected in (("PROCESS_COUNT 1\n", 1), ("PROCESS_COUNT 4\n", 4),
                                ("PROCESS_COUNT 16\n", 16), ("PROCESS_COUNT 00\n", CPU_CORES),
                                ("PROCESS_COUNT 0\n", CPU_CORES), ("", CPU_CORES),
                                # a bare key is an ARRAY header in this parser, and a trailing-space
                                # key yields "": both meant "the CPU count" before the guard and still do
                                ("PROCESS_COUNT\n", CPU_CORES), ("PROCESS_COUNT   \n", CPU_CORES),
                                (u"PROCESS_COUNT \u0661\u0662\u0663\n", 123)):
            self._load(extra)
            self.assertEqual(config.PROCESS_COUNT, expected, repr(extra))


class TestLogFormatParseContract(unittest.TestCase):
    """The sensor writes events with core.log.safe_value (CSV-style quoting), and the dashboard parses
    them with Papa.parse(delimiter=' '). Python's csv reader has the SAME quote semantics as Papa, so
    this guards the producer<->consumer contract: spaced/quoted fields must round-trip to the exact
    columns the UI indexes (row[0]=time, row[1]=sensor, ... row[9]=info) -- catches format drift."""

    def _roundtrip(self, fields):
        import csv
        from core.log import safe_value
        line = " ".join(safe_value(f) for f in fields)
        return next(csv.reader([line], delimiter=" ", quotechar='"'))

    def test_real_event_line_aligns(self):
        fields = ["2026-07-04 10:00:00.000000", "sensor-a", "10.0.0.5", "4421", "8.8.8.8", "53",
                  "UDP", "DNS", "evil.com", "malware (dummy)", "(static)"]
        parsed = self._roundtrip(fields)
        self.assertEqual(parsed, fields)                 # timestamp(space) + info(space) land in ONE column each
        self.assertEqual(parsed[1], "sensor-a")          # sensor column not shifted by the timestamp space
        self.assertEqual(parsed[9], "malware (dummy)")   # info not split on its internal space

    def test_embedded_quote_and_spaces(self):
        fields = ["a b", 'sen"sor', "info with spaces", "-"]
        self.assertEqual(self._roundtrip(fields), fields)



class TestDecimalPredicate(unittest.TestCase):
    """core.compat.is_decimal is the replacement for str.isdigit() as an int() guard."""

    def test_it_agrees_with_int_on_every_character_isdigit_accepts(self):
        from core.compat import is_decimal
        disagreements = []
        for cp in range(0x110000):
            ch = chr(cp)
            if not ch.isdigit():
                continue
            try:
                int(ch)
                int_ok = True
            except ValueError:
                int_ok = False
            if is_decimal(ch) != int_ok:
                disagreements.append("U+%04X" % cp)
        self.assertEqual(disagreements, [],
                         "is_decimal must accept exactly what int() accepts; disagreed on %d "
                         "characters, first few: %s"
                         % (len(disagreements), " ".join(disagreements[:8])))

    def test_it_is_stricter_than_isdigit(self):
        from core.compat import is_decimal
        # the reachable-over-the-wire cases, and the plain ones
        self.assertTrue(all(is_decimal(v) for v in ("0", "7", "8338", "00")))
        for v in (u"\xb2", u"\xb3", u"\xb9", u"80\xb9", u"\u2087", u"\u1369"):
            self.assertTrue(v.isdigit(), "%r should be isdigit() - test premise" % v)
            self.assertFalse(is_decimal(v), "%r passes isdigit() but int() rejects it" % v)
        for v in ("", None, "-1", " 1", "1 ", "1.0", "0x10", "notaport"):
            self.assertFalse(is_decimal(v), "%r is not a decimal run" % v)

    def test_it_accepts_non_string_input(self):
        from core.compat import is_decimal
        self.assertTrue(is_decimal(8338))
        self.assertFalse(is_decimal(None))
        self.assertFalse(is_decimal(-1))



class TestUnknownOptionWarning(unittest.TestCase):
    def _warnings(self, extra):
        import io
        path = _write(_BASE, extra=extra)
        _so, out = sys.stdout, io.StringIO()
        sys.stdout = out
        try:
            read_config(path)
        finally:
            sys.stdout = _so; os.unlink(path)
        return [_ for _ in out.getvalue().splitlines() if "unknown configuration option" in _]

    def test_named_blacklists_are_not_typos(self):
        # BLACKLIST_<NAME> is served at /blacklist/<name>, so any name is legitimate (#19610)
        extra = "BLACKLIST\n    filter ~ malware\nBLACKLIST_OUT\n    filter ~ known attacker\n"
        self.assertEqual(self._warnings(extra), [])

    def test_a_typo_still_warns(self):
        self.assertEqual(len(self._warnings("BLACKLSIT_OUT\n    filter ~ malware\nUSE_HEURISTCS true\n")), 2)

if __name__ == "__main__":
    unittest.main()
