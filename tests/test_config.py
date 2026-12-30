# coding: utf-8
"""Config robustness tests: an operator's maltrail.conf can be old, half-migrated, or contain typos.
read_config() must either accept it or fail with a CLEAN message (SystemExit) -- never a raw
traceback -- and new-code accessors must tolerate keys an ancient config lacks (graceful defaults).

Runs read_config() in-process (it clear()s config each call) and asserts the outcome class."""
import contextlib
import io
import os
import re
import subprocess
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

    def test_numbers_a_consumer_would_quietly_replace(self):
        # each of these used to fall back to a default where it was used ('ALERT_THROTTLE 1d' turned
        # throttling off) or crash a trail update later ('IP_MINIMUM_FEEDS 3a')
        bad = [("IP_MINIMUM_FEEDS", "3a"), ("IP_MINIMUM_FEEDS", "0"), ("ALERT_THROTTLE", "1d"), ("ALERT_THROTTLE", "-1"),
               ("LOG_SERVER_SKEW", "-1"), ("LOG_SERVER_SKEW", "15m"), ("MAX_CONNECTIONS_PER_IP", "0"),
               ("MAX_LIVE_STREAMS", "many"), ("MAX_REQUEST_THREADS", "2.5"), ("SESSION_EXPIRATION_HOURS", "8h"),
               ("SESSION_EXPIRATION_HOURS", "0"), ("HUNT_TIME_BUDGET", "30s"), ("HUNT_TIME_BUDGET", "nan"),
               ("TRAIL_RELOAD_MIN_RATIO", "50%"), ("TRAIL_RELOAD_MIN_RATIO", "2"), ("HOME_LAT", "45,8"),
               ("HOME_LAT", "91"), ("HOME_LON", "-181"), ("HTTP_PORT", "70000"), ("HTTP_PORT", "0"),
               ("UPDATE_PERIOD", "0"), ("ALERT_SEVERITY", "critical")]
        for key, val in bad:
            d = dict(_BASE); d[key] = val
            self.assertIn("wrong value for '%s'" % key, str(_exit_message(_write(d))), "%s=%s" % (key, val))
        # the control: the edges of every range, and the documented 'off' values
        good = [("IP_MINIMUM_FEEDS", "1"), ("ALERT_THROTTLE", "0"), ("LOG_SERVER_SKEW", "0"), ("MAX_LIVE_STREAMS", "1"),
                ("SESSION_EXPIRATION_HOURS", "0.5"), ("HUNT_TIME_BUDGET", "0.02"), ("TRAIL_RELOAD_MIN_RATIO", "0"),
                ("TRAIL_RELOAD_MIN_RATIO", "1"), ("HOME_LAT", "-90"), ("HOME_LON", "180"), ("HTTP_PORT", "65535"),
                ("ALERT_SEVERITY", "Medium"), ("HOME_LAT", "")]
        for key, val in good:
            d = dict(_BASE); d[key] = val
            self.assertEqual(_outcome(_write(d)), "ok", "%s=%s" % (key, val))

    def test_no_value_of_any_option_tracebacks(self):
        # every option maltrail.conf names, with values a typo or a template produces: the parser
        # may accept or refuse each one, but never raise out of read_config()
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "maltrail.conf")) as f:
            options = sorted(set(re.findall(r"(?m)^#?\s*([A-Z][A-Z0-9_]{2,})\s", f.read())) - {"USERS"})
        self.assertGreater(len(options), 50)
        for key in options:
            for val in ("-1", "0", "1e309", "nan", u"\xb2", "abc", "50%", "$NOPE", "(", "x" * 5000, "0x10", " 8 "):
                d = dict(_BASE); d[key] = val
                self.assertIn(_outcome(_write(d)), ("ok", "exit"), "%s=%r" % (key, val))

    def test_a_secret_name_or_path_of_digits_stays_text(self):
        # 'LOG_SERVER_SECRET 123456' became an int, and the receiver's MAC then raised on every
        # signed datagram; 'SENSOR_NAME 01' became 1
        d = dict(_BASE); d["LOG_SERVER_SECRET"] = "123456"; d["SENSOR_NAME"] = "01"  # nosec B105 - test data, not a credential
        _write_and_read = _write(d)
        _so = sys.stdout; sys.stdout = open(os.devnull, "w")
        try:
            read_config(_write_and_read)
        finally:
            sys.stdout.close(); sys.stdout = _so; os.unlink(_write_and_read)
        self.assertEqual((config.LOG_SERVER_SECRET, config.SENSOR_NAME), ("123456", "01"))
        self.assertEqual(config.UPDATE_PERIOD, 86400)   # the control: a number is still a number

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
        # the sibling messages all read "[!] wrong value for '<OPTION>' ('<value>')"
        d = dict(_BASE); d["PROCESS_COUNT"] = "16x"
        self.assertEqual(_exit_message(_write(d)),
                         "[!] wrong value for 'PROCESS_COUNT' ('16x')")

    def test_a_short_file_has_the_usual_severity_rules(self):
        # without them every event was medium, and ALERT_SEVERITY high never sent anything
        d = dict(_BASE); d.pop("REMOTE_SEVERITY_REGEX", None)
        out = subprocess.check_output([sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv[2]); from core import settings, log; settings.read_config(sys.argv[1]); print(log.severity_of('mirai (malware)', '(static)'))", _write(d), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))])
        self.assertEqual(out.decode().split()[-1], "high")

    def test_invalid_remote_severity_regex(self):
        # The sensor refuses this at startup (sensor/src/config.rs bails on the same option); the
        # server used to load it and then raise re.error out of severity_of() for every event.
        d = dict(_BASE); d["REMOTE_SEVERITY_REGEX"] = "["
        self.assertEqual(_outcome(_write(d)), "exit")

    def test_invalid_remote_severity_regex_error_names_the_option(self):
        d = dict(_BASE); d["REMOTE_SEVERITY_REGEX"] = "["
        self.assertEqual(_exit_message(_write(d)),
                         "[!] wrong value for 'REMOTE_SEVERITY_REGEX' ('[')")

    def test_invalid_disabled_trails_info_regex(self):
        # it reached re.search() inside update_trails(): every trail update died with re.error, on
        # the server and on the sensor alike, so trails stopped refreshing behind a clean startup
        d = dict(_BASE); d["DISABLED_TRAILS_INFO_REGEX"] = "["
        self.assertEqual(_exit_message(_write(d)),
                         "[!] wrong value for 'DISABLED_TRAILS_INFO_REGEX' ('[')")
        d["DISABLED_TRAILS_INFO_REGEX"] = "(?i)ransom|phish|"
        self.assertEqual(_exit_message(_write(d)),
                         "[!] wrong value for 'DISABLED_TRAILS_INFO_REGEX' ('(?i)ransom|phish|'): it matches every trail")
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

    def test_every_number_is_one(self):
        # IP_MINIMUM_FEEDS stayed text because of how its name ends, and every trail update failed
        from core import options
        from core.settings import coerce_option
        numbers = [_ for _ in options.OPTIONS if _.kind in ("int", "float")]
        self.assertGreater(len(numbers), 20)
        for option in numbers:
            self.assertIsInstance(coerce_option(option.name, "3"), int, option.name)
        self.assertEqual(coerce_option("DISABLED_FEEDS", "3"), "3")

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
        return [_ for _ in out.getvalue().splitlines() if "there is no setting" in _]

    def test_named_blacklists_are_not_typos(self):
        # BLACKLIST_<NAME> is served at /blacklist/<name>, so any name is legitimate (#19610)
        extra = "BLACKLIST\n    filter ~ malware\nBLACKLIST_OUT\n    filter ~ known attacker\n"
        self.assertEqual(self._warnings(extra), [])

    def test_a_typo_still_warns(self):
        self.assertEqual(len(self._warnings("BLACKLSIT_OUT\n    filter ~ malware\nUSE_HEURISTCS true\n")), 2)


class TestNetworksOfAUser(unittest.TestCase):
    def test_what_is_not_understood_is_said(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            read_config(_write(_BASE))
        self.assertNotIn("That part is ignored", out.getvalue())
        path = _write(_BASE)
        with open(path) as f:
            content = f.read().replace(":0:\n", ":1000:192.0.2.0/24,2001:db8::/48\n")
        with open(path, "w") as f:
            f.write(content)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            read_config(path)
        self.assertIn("'2001:db8::/48' is not an IPv4 address", out.getvalue())


class TestAMissingList(unittest.TestCase):
    def test_a_list_that_is_gone_does_not_stop_the_start(self):
        # its disk not mounted yet, or a wrong name: the server and the sensor ended at every start
        for name in ("USER_WHITELIST", "USER_IGNORELIST"):
            self.assertEqual(_outcome(_write(_BASE, "%s /nonexistent/list.txt" % name)), "ok", name)


if __name__ == "__main__":
    unittest.main()
