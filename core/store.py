#!/usr/bin/env python3
# coding: utf-8
"""
Where the settings live: settings.json in the state directory, holding only what differs from the
defaults in core/options.py.

Values are kept as the text one would type - what maltrail.conf held after a name - because both
readers (core/settings.py and sensor/src/config.rs) turn that same text into values. So an imported
maltrail.conf means exactly what it meant before. A list is an option with several lines, and null is
"leave it out": an old maltrail.conf without USE_HEURISTICS had the heuristics off, and must keep that
although the default is on.

    default  <  settings.json  <  environment (MALTRAIL_<NAME>)

Stdlib only, no import of core/settings.py: `maltrail` has to work when the settings do not load.
"""

import collections
import contextlib
import glob
import hashlib
import json
import os
import re
import socket
import tempfile
import time

from core import options

SETTINGS_NAME = "settings.json"
HISTORY_NAME = "settings.history"
CHANGES_NAME = "settings.log"
IMPORTED_NAME = "settings.imported"
HISTORY_KEEP = 10
SERVICE_STATE_DIR = "/var/lib/maltrail"

# The place the installer put it. Services started by an older installer still say '-c' with this path,
# so it counts as "the usual configuration" and not as a file somebody chose.
RETIRED_CONFIG = "/etc/maltrail.conf"


class Refused(ValueError):
    """A change that is not saved. `problems`: [(option, what is wrong)]"""

    def __init__(self, problems):
        ValueError.__init__(self, "; ".join("%s %s" % _ for _ in problems))
        self.problems = problems


def state_dir():
    """
    The service's state directory if this process may use it, the user's own otherwise - so that
    `sudo maltrail` finds what the service runs on, and a checkout run by hand stays separate.
    """

    retval = os.environ.get("MALTRAIL_STATE_DIR")
    if retval:
        return os.path.abspath(retval)
    if os.path.isdir(SERVICE_STATE_DIR) and os.access(SERVICE_STATE_DIR, os.R_OK | os.W_OK | os.X_OK):
        return SERVICE_STATE_DIR
    return os.path.join(os.path.expanduser("~"), ".maltrail")


def settings_path():
    return os.path.join(state_dir(), SETTINGS_NAME)


def is_settings(path):
    return path.endswith(".json")


def parse_conf(content):
    """
    maltrail.conf as {name: text or list of lines}. A later assignment wins.

    >>> dict(parse_conf("HTTP_PORT 8338   # why\\nUSERS\\n    a:b:0:\\nLOG_DIR '/tmp'"))
    {'HTTP_PORT': '8338', 'USERS': ['a:b:0:'], 'LOG_DIR': '/tmp'}
    """

    retval = collections.OrderedDict()
    array = None

    for line in content.lstrip(u"\ufeff").split("\n"):
        line = re.sub(r"\s*#.*", "", line.strip("\r"))
        if not line.strip():
            continue

        if line.count(' ') == 0:
            if re.search(r"[^\w]", line):
                if array == "USERS":
                    raise ValueError("invalid USERS entry '%s'\n[?] (hint: add whitespace at start of line)" % line)
                raise ValueError("invalid configuration (line: '%s')" % line)
            array = line.upper()
            retval[array] = []
        elif array and line.startswith(' '):
            retval[array].append(line.strip())
        else:
            array = None
            name, _, value = line.strip().partition(' ')
            retval[name.strip().upper()] = value.strip("'\"").strip()

    return retval


def _environment(name):
    value = os.environ.get("MALTRAIL_%s" % name)
    if value and options.is_array(name):
        # an alert's channel and 'source;trail' have a ; of their own
        return [_.strip() for _ in re.split(r"\n" if name.startswith("ALERT_") else r"[;\n]", value) if _.strip()]
    return options.clean(name, value) if value else value       # USE_LOGIN=yes counted as false: open to everybody


def locked():
    """Names of the options the environment decides. They cannot be changed anywhere else."""

    return sorted(_[len("MALTRAIL_"):] for _ in os.environ if _.startswith("MALTRAIL_") and os.environ[_] and options.known(_[len("MALTRAIL_"):]))


def effective(stored):
    """{name: text or lines} of everything in force, given the content of settings.json."""

    retval = collections.OrderedDict((_.name, _.default) for _ in options.OPTIONS if _.default is not None)
    retval.update(stored)
    for name in locked():
        retval[name] = _environment(name)
    return collections.OrderedDict((name, value) for name, value in retval.items() if value is not None)


def load(path=None):
    """The content of settings.json. ValueError when it is not one, IOError when it cannot be read."""

    path = path or settings_path()
    with open(path, "rb") as f:
        content = f.read()
    try:
        stored = json.loads(content.decode("utf8"), object_pairs_hook=collections.OrderedDict)
    except ValueError as ex:
        raise ValueError("'%s' is broken (%s). 'maltrail undo' takes the last good version" % (path, ex))
    if not isinstance(stored, dict):
        raise ValueError("'%s' does not hold settings" % path)
    return collections.OrderedDict((name.upper(), None if value is None else options.clean(name.upper(), value)) for name, value in stored.items())


def load_or_empty():
    # not isfile(): that is also False for one this user may not see, and the defaults are the wrong answer then
    try:
        return load()
    except FileNotFoundError:
        return collections.OrderedDict()


def read(path):
    """
    What core/settings.py starts from, for either kind of file. One wrong value in settings.json falls
    back to its default instead of keeping the server down, and a broken file to the newest good copy.
    """

    if not is_settings(path):
        with open(path, "rb") as f:
            raw = parse_conf(f.read().decode("utf8", "surrogateescape"))
        for name in raw:
            if not isinstance(raw[name], list):
                raw[name] = os.environ.get("MALTRAIL_%s" % name) or raw[name]
        return raw

    try:
        stored = load_or_empty() if os.path.abspath(path) == settings_path() else load(path)
    except ValueError as ex:
        print("[!] %s" % ex)
        copy, stored = last_good(path)
        if copy:
            print("[!] using the last good copy instead: '%s'" % copy)
        else:
            raise ValueError("there is no good copy of '%s' either\n[?] (hint: 'maltrail reset --all' starts over with the defaults)" % path)

    raw = effective(stored)
    for name in list(raw):
        problem = options.check(name, raw[name])
        if problem and name == "USERS":
            print("[!] setting 'USERS': %s, left out" % problem)
            raw[name] = [_ for _ in raw[name] if not options.check(name, [_])]
        elif problem:
            option = options.get(name)
            print("[!] setting '%s' is ignored: %s. Using the default (%s)" % (name, problem, option.default if option.default is not None else option.unset))
            if option.default is None:
                del raw[name]
            else:
                raw[name] = option.default
    for name, problem in options.check_together(raw):
        if name in options.REQUIRED:
            raw[name] = options.BY_NAME[name].default
    if raw.get("UDP_ADDRESS"):
        raw.setdefault("UDP_PORT", "8337")
    else:
        raw.pop("UDP_PORT", None)       # one without the other means nothing
    return raw


def history(path=None):
    """Earlier versions of settings.json, oldest first."""

    directory = os.path.join(os.path.dirname(path or settings_path()), HISTORY_NAME)
    if not os.path.isdir(directory):
        return []
    return [os.path.join(directory, _) for _ in sorted(os.listdir(directory)) if re.match(r"\A\d{8}-\d{6}-\d{3}\.json\Z", _)]


def last_good(path=None):
    """(path, content) of the newest earlier version that can be read, (None, {}) without one."""

    for copy in reversed(history(path)):
        try:
            return copy, load(copy)
        except (IOError, OSError, ValueError):
            pass
    return None, collections.OrderedDict()


@contextlib.contextmanager
def lock():
    """One writer at a time: the server and `maltrail` change the same file."""

    try:
        import fcntl
    except ImportError:     # Windows, where only the sensor runs
        yield
        return
    with open(os.path.join(state_dir(), ".settings.lock"), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def write_private(path, content):
    """Whole or not at all, readable by nobody else (it holds password fields and keys)."""

    handle, temporary = tempfile.mkstemp(prefix=".%s." % os.path.basename(path), dir=os.path.dirname(path))     # 0600
    try:
        with os.fdopen(handle, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def note(who, text):
    line = "%s %s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), re.sub(r"\s", "_", who), re.sub(r"[\r\n]+", " ", text))
    handle = os.open(os.path.join(state_dir(), CHANGES_NAME), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(handle, "a", encoding="utf8", errors="replace") as f:
        f.write(line + "\n")


def problems(stored):
    """[(name, what is wrong)] in the content of a settings.json."""

    raw = effective(stored)
    retval = [(name, options.check(name, value)) for name, value in stored.items() if value]
    retval = [_ for _ in retval if _[1]] + [(name, "is not a setting") for name in stored if not options.known(name)]
    return retval + [_ for _ in options.check_together(raw) if _[0] not in dict(retval)]


def _trim(stored):
    """Without the values that say what the default says anyway."""

    retval = collections.OrderedDict()
    for name in sorted(stored):
        option = options.get(name)
        value = stored[name]
        if value is None and (option is None or option.default is None):
            continue
        if value is not None and option is not None and option.default is not None and value == options.clean(name, option.default):
            continue
        if value in ("", []):
            if option is None or option.default is None:
                continue
            value = None
        retval[name] = value
    return retval


def _replace(stored, who, text):
    """Keep the present version, write the new one, note it. The caller holds the lock."""

    path = settings_path()
    if os.path.isfile(path):
        directory = os.path.join(state_dir(), HISTORY_NAME)
        if not os.path.isdir(directory):
            os.mkdir(directory, 0o700)
        now = time.time()
        name = "%s%03d" % (time.strftime("%Y%m%d%H%M%S", time.localtime(now)), now % 1 * 1000)
        newest = re.sub(r"\D", "", os.path.basename((history() or [""])[-1]))
        if newest >= name:      # the clock went back, as every October: 'maltrail undo' takes the last name
            name = "%d" % (int(newest) + 1)
        with open(path, "rb") as f:
            write_private(os.path.join(directory, "%s-%s-%s.json" % (name[:8], name[8:14], name[14:])), f.read())
        for old in history()[:-HISTORY_KEEP]:
            os.unlink(old)
    write_private(path, (json.dumps(stored, indent=2, ensure_ascii=False) + "\n").encode("utf8"))
    note(who, text)


def differs(version):
    """Names of the settings that going back to this version would change."""

    try:
        current = load_or_empty()
    except ValueError:
        return ["everything"]       # the present file is broken
    return [_ for _ in sorted(set(version) | set(current)) if _ not in options.INTERNAL and _ != "USERS" and version.get(_, "") != current.get(_, "")]


def _describe(before, after):
    names = [_ for _ in sorted(set(before) | set(after)) if before.get(_, "") != after.get(_, "")]
    parts = []
    for name in names:
        option = options.get(name)
        if name == "USERS" or (option and option.secret):
            parts.append("%s changed" % name)
        else:
            parts.append("%s = %s" % (name, json.dumps(after[name], ensure_ascii=False) if name in after else "default"))
    return ", ".join(parts)


def change(changes, who, text=None):
    """
    Save {name: value}, where None is "back to the default" and an empty value is "none at all".
    Everything or nothing: Refused says what is wrong. Returns the names that really changed.
    `changes` may be a function of the present settings, for a change that depends on them.
    """

    ensure_state_dir()
    with lock():
        before = load_or_empty()
        if callable(changes):
            changes = changes(before)
        fixed = locked()
        wrong = [(name, "is set by the environment (MALTRAIL_%s)" % name) for name in changes if name in fixed]
        if wrong:
            raise Refused(wrong)
        after = collections.OrderedDict(before)
        for name, value in changes.items():
            after.pop(name, None)
            if value is not None:
                after[name] = options.clean(name, value)
        after = _trim(after)
        # a problem that was there before is not a reason to refuse an unrelated change
        known = problems(before)
        wrong = [_ for _ in problems(after) if _ not in known or _[0] in changes]
        wrong = wrong or options.too_slow(dict((_, after.get(_)) for _ in changes if after.get(_) != before.get(_)))
        if wrong:
            raise Refused(wrong)
        names = [_ for _ in sorted(set(before) | set(after)) if before.get(_, "") != after.get(_, "")]
        if names:
            _replace(after, who, text or _describe(before, after))
        return names


def replace_all(stored, who, text):
    """
    Put a whole set of settings in place (a backup, an earlier version, the defaults).
    `stored` may be a function without arguments, for one that depends on the present settings.
    """

    ensure_state_dir()
    with lock():
        stored = _trim(stored() if callable(stored) else stored)
        wrong = problems(stored) or options.too_slow(stored)
        if wrong:
            raise Refused(wrong)
        _replace(stored, who, text)


def running():
    """The present settings, or the last good ones when the file is broken: the server runs with these, too."""

    try:
        return load_or_empty()
    except ValueError:
        return last_good()[1]


def replace_keeping_users(stored, who, text):
    """
    replace_all() for an earlier version, a backup or a reset. Users are not settings to go back with: a
    removed one would be able to log in again. So the present ones stay, unless there is no admin among them.
    """

    from core import users

    def kept():
        present, retval = running(), collections.OrderedDict(stored)
        if any(_.admin for _ in users.everyone(present.get("USERS"))) or not any(_.admin for _ in users.everyone(stored.get("USERS"))):
            retval.pop("USERS", None)
            if present.get("USERS"):
                retval["USERS"] = present["USERS"]
        return retval

    replace_all(kept, who, text)


def backup():
    """The whole setup as one thing to save: the settings and the lists kept beside them."""

    from core import lists
    return collections.OrderedDict((("maltrail", "setup"), ("settings", load_or_empty()), ("lists", lists.everything())))


def from_backup(content):
    """(settings, lists) out of backup(), or out of a plain settings.json."""

    if not isinstance(content, dict):
        raise ValueError("this is not a Maltrail backup")
    stored, saved = (content.get("settings"), content.get("lists") or {}) if isinstance(content.get("settings"), dict) else (content, {})
    if not isinstance(saved, dict) or any(not isinstance(_, dict) or not all(isinstance(entries, list) for entries in _.values()) for _ in saved.values()):
        raise ValueError("this is not a Maltrail backup")
    from core import lists
    from core import channels
    lists.check_saved(saved)
    channels.check_saved(dict((name.upper(), value) for name, value in stored.items()).get("ALERT_CHANNELS") or [])
    stored = collections.OrderedDict((name.upper(), None if value is None else options.clean(name.upper(), value)) for name, value in stored.items())
    for name in ("USER_WHITELIST", "USER_IGNORELIST", "CUSTOM_TRAILS_DIR") if saved else ():
        path = stored.get(name)
        if path and not os.path.exists(path):
            del stored[name]            # from another machine, the lists that come with it set it again
    return stored, saved


def ensure_state_dir():
    if not os.path.isdir(state_dir()):
        os.makedirs(state_dir(), 0o700)


def _with_environment(name, value, notes):
    """$NAME was any variable in a maltrail.conf. In the settings only options.VARIABLES are, so it is filled in now."""

    for variable in re.findall(r"\$([A-Z0-9_]+)", value):
        if variable in options.VARIABLES or variable == "SYSTEM_LOG_DIR":
            continue
        if variable in os.environ:
            value = value.replace("$" + variable, os.environ[variable])
        elif not name.endswith("_REGEX"):
            notes.append("'%s' uses $%s, which is not set here. Enter the value itself" % (name, variable))
    return value


OLD_CUSTOM_TRAILS = "./trails/custom"


def old_custom_trails():
    """The lists in the folder that own trails used to be in."""

    return sorted(glob.glob(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), OLD_CUSTOM_TRAILS, "*.txt")))


def _as_3_7_took_it(name, value, notes):
    """What 3.7 understood in its own way. "The default is used" opened a dashboard to the network that only the machine itself could reach."""

    if name in ("HTTP_ADDRESS", "UDP_ADDRESS") and value and "$" not in value and options.check(name, value):
        try:
            address = socket.getaddrinfo(value, None, socket.AF_INET)[0][4][0]
        except (OSError, UnicodeError):
            address = "127.0.0.1"
        notes.append("'%s %s' has to be an address now, it is %s" % (name, value, address))
        return address
    if name in ("PROXY_ADDRESS", "CUSTOM_TRAILS_URL"):
        return ",".join(_ if "://" in _ else "http://%s" % _ for _ in re.split(r"[;,\s]+", value) if _)
    return value


def from_conf(raw, published=lambda field: False, default_trails_file=None):
    """
    (settings, notes) for a parsed maltrail.conf: what has to be stored so that it means the same.
    `published` recognises the password every maltrail.conf used to ship with; such a user is left out.
    """

    stored, notes = collections.OrderedDict(), []

    for name, value in raw.items():
        if not options.known(name):
            notes.append("'%s' is not a setting and was left out" % name)
            continue
        if name.endswith("_ALLOWLIST"):       # lines and ';' were fine too
            value = ", ".join(_ for _ in (value if isinstance(value, list) else re.split(r"[;,\s]+", value)) if _)
        if options.is_array(name) != isinstance(value, list):
            if value in ("", []):       # a name without a value reads as an empty list
                value = [] if options.is_array(name) else ""
            else:
                notes.append("'%s' has the wrong form and was left out" % name)
                continue
        written, value = value, options.clean(name, value)
        if isinstance(value, str):
            value = _as_3_7_took_it(name, value, notes)
        if name == "USERS":
            kept = [_ for _ in value if not published((re.sub(r"\s", "", _).split(":", 3) + [""])[1])]
            if len(kept) != len(value):
                notes.append("the user with the published password 'changeme!' was left out")
            value = [_ for _ in kept if not options.check(name, [_])]
            for entry in [_ for _ in kept if _ not in value]:
                notes.append("the user '%s' has no usable password and was left out" % entry.partition(":")[0].strip())
        elif value and options.is_former_default(name, value):
            notes.append("'%s' still had the default of an older version and gets the new one" % name)
            continue
        elif value and name.startswith(options.BOOL_PREFIXES):
            value = "true" if written.lower() in ("1", "true") else "false"     # what both readers made of it, also of 'yes'
            if value != written.lower() and written not in ("0", "1"):
                notes.append("'%s %s' always meant false, and still does" % (name, written))
        elif options.check(name, value):
            notes.append("'%s' %s, the default is used" % (name, options.check(name, value)))
            continue
        if isinstance(value, str):
            value = _with_environment(name, value, notes)
        stored[name] = value

    for name, problem in options.too_slow(stored):
        notes.append("'%s' %s, the default is used" % (name, problem))
        del stored[name]

    if stored.get("ALERT_WEBHOOK_URL"):
        from core import channels       # the webhook becomes the first of the alert channels
        old = channels.old_webhook(stored.pop("ALERT_WEBHOOK_URL"), stored.pop("ALERT_SEVERITY", None), stored.pop("ALERT_FORMAT", None) or options.BY_NAME["ALERT_FORMAT"].default)
        stored["ALERT_CHANNELS"] = [json.dumps(dict(old, id="imported"), sort_keys=True, ensure_ascii=False)]
        notes.append("the alert webhook is an alert channel now. Its certificate is checked from now on, so a self-signed one has to be trusted by this machine")

    if not raw.get("USERS"):
        stored["USE_LOGIN"] = "false"       # no users meant no login, and that was somebody's choice

    # Up to 3.1 the trails came with the program. "No address" would leave such an upgrade without nearly all of them.
    older = not any(_ in raw for _ in options.SINCE_3_2)
    for option in options.OPTIONS:
        if older and option.name in options.SINCE_3_2:
            continue
        if option.name != "USE_LOGIN" and option.default is not None and option.name not in raw and option.name not in options.REQUIRED:
            stored[option.name] = None

    # the default up to 3.1; whoever kept files there since then had them ignored without a word
    if not stored.get("CUSTOM_TRAILS_DIR") and not raw.get("CUSTOM_TRAILS_DIR") and old_custom_trails():
        stored["CUSTOM_TRAILS_DIR"] = OLD_CUSTOM_TRAILS
        notes.append("your own trails in '%s' were not read, as CUSTOM_TRAILS_DIR was not set. It is now" % OLD_CUSTOM_TRAILS)

    if stored.get("LOG_DIR") and "$" not in stored["LOG_DIR"] and os.path.normpath(stored["LOG_DIR"]) == "/var/log/maltrail":
        del stored["LOG_DIR"]           # what the default comes to
    if stored.get("TRAILS_FILE") and os.path.abspath(stored["TRAILS_FILE"]) == os.path.join(state_dir(), "trails.csv"):
        del stored["TRAILS_FILE"]
    elif not stored.get("TRAILS_FILE") and default_trails_file and os.path.abspath(default_trails_file) != os.path.join(state_dir(), "trails.csv"):
        stored["TRAILS_FILE"] = os.path.abspath(default_trails_file)

    return _trim(stored), notes


def import_conf(path, who, published=lambda field: False, default_trails_file=None):
    """Take over a maltrail.conf. Returns (settings, notes)."""

    with open(path, "rb") as f:
        content = f.read()
    stored, notes = from_conf(parse_conf(content.decode("utf8", "replace")), published, default_trails_file)
    replace_all(stored, who, "imported '%s'" % path)
    remember_import(path, content)
    return stored, notes


def remember_import(path, content):
    text = "%s %s\n" % (hashlib.sha256(content).hexdigest(), os.path.abspath(path))
    write_private(os.path.join(state_dir(), IMPORTED_NAME), text.encode("utf8"))


def edited_after_import():
    """The retired maltrail.conf, when somebody changed it since: those edits do nothing, and they have to be told."""

    try:
        with open(os.path.join(state_dir(), IMPORTED_NAME)) as f:
            digest, path = f.read().strip().split(" ", 1)
        with open(path, "rb") as f:
            return path if hashlib.sha256(f.read()).hexdigest() != digest else None
    except (IOError, OSError, ValueError):
        return None


def choose(given, usual, published=lambda field: False, default_trails_file=None, readonly=False):
    """
    The file to run with. `given`: what '-c' says, or None. `usual`: the maltrail.conf in the
    installation. A file somebody chose is used as it is, one of the two usual places is taken over once.
    """

    if given and os.path.abspath(given) != RETIRED_CONFIG:
        return given
    if os.path.isfile(settings_path()):
        path = edited_after_import()
        if path:
            print("[!] '%s' was changed, but it is no longer used. The settings are in the dashboard and in 'maltrail settings'. To take the file over again: maltrail import %s" % (path, path))
        return settings_path()

    source = given or usual
    if readonly:
        return source
    if not os.path.isfile(source):
        if given:
            return source           # reported as missing, like any other file that was asked for
        replace_all({}, "maltrail", "first start")
        return settings_path()
    try:
        stored, notes = import_conf(source, "maltrail", published, default_trails_file)
    except (IOError, OSError) as ex:
        print("[!] cannot keep settings in '%s' (%s), so '%s' is used as it is" % (state_dir(), ex, source))
        return source
    except ValueError as ex:
        raise SystemExit("[!] cannot take over '%s': %s" % (source, ex))
    if not given and not stored:
        return settings_path()          # the file every copy of Maltrail comes with, as it came
    print("[i] took over %d setting(s) from '%s' into '%s'. The old file stays where it is and is no longer used" % (len(stored), source, settings_path()))
    for note in notes:
        print("[!] %s" % note)
    return settings_path()


WAS_ROOT = "_MALTRAIL_WAS_ROOT"         # set by drop_privileges(), for the program that `maltrail` turns into as well


def drop_privileges():
    """
    Root becomes the owner of the state directory before it touches anything there. A file left behind
    by root is one the service cannot read, and root following a link the service user planted there
    could be made to overwrite any file on the machine. True when that is what happened.
    """

    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not os.path.isdir(state_dir()):
        return False
    owner = os.stat(state_dir())
    if owner.st_uid:
        os.environ[WAS_ROOT] = "1"
        # root's own home cannot be written any more, and what the service keeps "at home" is in its state directory
        where = state_dir()
        os.environ["HOME"] = os.path.dirname(where) if os.path.basename(where) == ".maltrail" else where
        os.setgroups([])
        os.setgid(owner.st_gid)
        os.setuid(owner.st_uid)
        for name in ("SUDO_UID", "SUDO_GID"):       # files are the owner's now, there is nobody to hand them to
            os.environ.pop(name, None)
    return bool(owner.st_uid)
