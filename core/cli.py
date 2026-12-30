#!/usr/bin/env python3
# coding: utf-8
"""
`maltrail`: whatever the dashboard's Settings can do, for scripts and for whoever locked himself out.

It works on settings.json directly (core/store.py), through the same checks as the dashboard. A running
server and sensor notice the change by themselves, and nothing has to run for it to work.
"""

import contextlib
import getpass
import io
import json
import os
import stat
import sys
import textwrap
import time

from core import channels
from core import lists
from core import notify
from core import options
from core import password
from core import store
from core import users

USAGE = """\
maltrail: everything the dashboard's Settings can do, from the command line

Users
  maltrail users                         who may log in
  maltrail user invite NAME [ROLE]       print a link where NAME chooses a password
  maltrail user add NAME [ROLE]          the same without a link, asks for the password here
  maltrail user password NAME            set a new password here
  maltrail user reset NAME               print a link where NAME chooses a new password
  maltrail user role NAME ROLE           make NAME an admin or a viewer
  maltrail user logout NAME              end every session of NAME
  maltrail user remove NAME
  maltrail setup                         print the link for creating the first admin
      ROLE is --admin or --viewer (the default), or --networks 10.0.0.0/8,192.168.1.5
      for a viewer who sees only those. No password for logging in at all: maltrail set USE_LOGIN false

Settings
  maltrail settings [--changed] [TEXT]   every setting, or the changed ones, or those with TEXT
  maltrail get NAME                      one setting
  maltrail set NAME VALUE                change it. A list takes one VALUE per line of it
  maltrail reset NAME                    back to the default
  maltrail reset --all                   everything back to the defaults, users stay
  maltrail certificate [FILE]            make a certificate for HTTPS, or use the one in FILE
  maltrail confirm                       keep a new address of the dashboard
  maltrail locate [CITY]                 where your network is on the attack map. Without CITY it is found from
                                         your public IP address, by asking the service RIPEstat

Alerts
  maltrail alerts                        the channels alerts are sent to
  maltrail alert add KIND FIELD=VALUE... KIND is email, slack, teams, telegram, discord or webhook.
                                         'maltrail alert add KIND' lists its fields
  maltrail alert change ID FIELD=VALUE...
  maltrail alert test ID                 send a test message, shows what the other side answers
  maltrail alert remove ID
  maltrail alert mute SOURCE TRAIL       never alert on this again, * stands for anything

Trails and lists
  maltrail trails                        how old the trails are
  maltrail trails update                 update them now
  maltrail list                          your lists: whitelist, ignore, trails
  maltrail list NAME                     print one. 'trails/NAME' is one of several lists of own trails
  maltrail list NAME add ENTRY...
  maltrail list NAME remove ENTRY...
  maltrail list NAME load FILE           replace it with the lines of FILE

Earlier versions and backup
  maltrail history                       earlier versions of the settings
  maltrail undo                          back to the previous version
  maltrail go-back N                     back to version N of the history
  maltrail backup FILE                   save the whole setup ('-' prints it)
  maltrail restore FILE                  load a saved setup
  maltrail import FILE                   take over a maltrail.conf

New versions of Maltrail
  maltrail update                        update to the newest release. Settings, users and events stay
  maltrail update check                  only look
  maltrail update auto on|off            do it by itself, once a day

Looking back
  maltrail who NAME                      which devices contacted this domain or address, and when

The Maltrail community
  maltrail community                     is this server in it, and exactly what it sends
  maltrail community on|off              join or leave
  maltrail report false NAME [NOTE]      tell the people behind Maltrail that a trail is a false alarm. 'look' instead of
                                         'false' asks them to have a look, also at what is on no list
  maltrail report                        what was reported, and what came of it

  maltrail test                          is anything detected? Asks for a harmless name and waits for the event
  maltrail doctor                        check the installation
  maltrail url                           where the dashboard is
  maltrail ping                          does it answer? For a health check
"""


class Problem(Exception):
    pass


def _who():
    from core.common import user_name
    return "%s(command line)" % (os.environ.get("SUDO_USER") or user_name())


def _name(text):
    name = text.upper()
    if options.known(name):
        return name
    close = options.suggest(name)
    raise Problem("'%s' is not a setting%s" % (text, ". Did you mean %s?" % " or ".join(close) if close else ". 'maltrail settings' lists them"))


def _shown(name, value):
    option = options.get(name)
    if value and option and option.secret:
        return "(set)"
    if isinstance(value, list):
        return "\n".join(value)
    return value


def _sure(question, arguments):
    if "--yes" in arguments:
        return True
    if not sys.stdin.isatty():
        raise Problem("%s Add --yes to confirm" % question)
    return input("%s [y/N] " % question).strip().lower() in ("y", "yes")


def _saved(names):
    print("saved: %s" % ", ".join(names) if names else "nothing to change, it is already so")
    if names:
        print("A running server and sensor take it over within a few seconds")
    if set(names) & {"CAPTURE_FILTER", "MONITOR_INTERFACE", "REMOTE_SEVERITY_REGEX"}:
        print("Only the sensor can tell whether it can work with that: 'maltrail-sensor -T' checks it")


def settings(arguments):
    changed = "--changed" in arguments
    words = [_.lower() for _ in arguments if not _.startswith("--")]
    stored = store.load_or_empty()
    raw, fixed = store.effective(stored), store.locked()
    names = [_.name for _ in options.OPTIONS] + sorted(_ for _ in set(stored) | set(fixed) if _ not in options.BY_NAME and _ != "USERS" and _ not in options.INTERNAL)
    group = None
    for name in names:
        option = options.get(name)
        if changed and name not in stored and name not in fixed:
            continue
        if words and not all(_ in ("%s %s %s" % (name, option.label if option else "", option.help if option else "")).lower() for _ in words):
            continue
        title = dict(options.GROUPS)[option.group] if option else "Old names"
        if title != group:
            print("%s%s" % ("\n" if group else "", title))
            group = title
        value = _shown(name, raw.get(name))
        note = "environment" if name in fixed else "changed" if name in stored else ""
        nothing = option.unset or "false" if option and option.kind == "bool" else "- (%s)" % option.unset if option and option.default is None else "-"
        text = (value or nothing).replace("\n", " | ")
        print("  %-27s %s%s" % (name, text if len(text) <= 90 else text[:87] + "...", "   [%s]" % note if note else ""))


def get(arguments):
    if len(arguments) != 1:
        raise Problem("usage: maltrail get NAME")
    name = _name(arguments[0])
    value = store.effective(store.load_or_empty()).get(name)
    if sys.stdout.isatty():
        option = options.get(name)
        if option:
            print(textwrap.fill("%s. %s" % (option.label, option.help), 100))
            if option.choices:
                print("values: %s" % ", ".join("%s (%s)" % _ for _ in zip(option.choices, option.words)))
            if option.example:
                print("example: %s" % option.example)
            print("default: %s\n" % (option.default if option.default is not None else option.unset))
    print("\n".join(value) if isinstance(value, list) else value or "")


def set_(arguments):
    if len(arguments) < 2:
        raise Problem("usage: maltrail set NAME VALUE")
    name = _name(arguments[0])
    if name == "USERS":
        raise Problem("users have their own commands: maltrail user")
    if name == "ALERT_CHANNELS":
        raise Problem("alerts have their own commands: maltrail alert")
    if len(arguments) > 2 and not options.is_array(name):
        raise Problem("one value expected. Put quotes around a value with spaces in it")
    value = arguments[1:] if options.is_array(name) else arguments[1]
    if name in ("USE_SSL", "SSL_PEM"):      # the server does not start with a bad one
        from core import webconfig
        raw = store.effective(dict(store.load_or_empty(), **{name: options.clean(name, value)}))
        wrong = options.truth(raw.get("USE_SSL") or "") and raw.get("SSL_PEM") and webconfig.certificate_problem(raw["SSL_PEM"])
        if wrong:
            raise Problem("SSL_PEM (%s) %s. Make one with: maltrail certificate" % (raw["SSL_PEM"], wrong))
    _saved(store.change({name: value}, _who()))


def reset(arguments):
    if "--all" in arguments:
        if _sure("Every setting goes back to its default. Users, events and trails stay.", arguments):
            store.replace_keeping_users({}, _who(), "reset everything")
            print("done. 'maltrail undo' brings the old settings back")
        return
    if len(arguments) != 1:
        raise Problem("usage: maltrail reset NAME")
    if arguments[0].upper() == "USERS":
        raise Problem("users have their own commands: maltrail user")
    _saved(store.change({_name(arguments[0]): None}, _who()))


def _version_name(path):
    name = os.path.basename(path)
    return "%s-%s-%s %s:%s:%s" % (name[:4], name[4:6], name[6:8], name[9:11], name[11:13], name[13:15])


def history(arguments):
    versions = store.history()[::-1]
    if not versions:
        print("no earlier versions yet")
    for number, path in enumerate(versions, 1):
        try:
            names = store.differs(store.load(path))
            text = "differs in %s" % ", ".join(names) if names else "the same as now"
        except (IOError, OSError, ValueError) as ex:
            text = "not readable (%s)" % ex
        print("%2d  %s  %s" % (number, _version_name(path), text))


def go_back(arguments):
    versions = store.history()[::-1]
    if len(arguments) != 1 or not arguments[0].isdigit() or not 1 <= int(arguments[0]) <= len(versions):
        raise Problem("usage: maltrail go-back N, with N from 'maltrail history'" if versions else "there is no earlier version")
    path = versions[int(arguments[0]) - 1]
    store.replace_keeping_users(store.load(path), _who(), "back to the version of %s" % _version_name(path))
    print("back to the settings of %s" % _version_name(path))


def undo(arguments):
    """The newest version with other settings. A change of users makes a version too, and is not undone."""

    for number, path in enumerate(store.history()[::-1], 1):
        try:
            if store.differs(store.load(path)):
                return go_back([str(number)])
        except (IOError, OSError, ValueError):
            pass
    raise Problem("there is no earlier version with other settings")


def restore(arguments, content):
    try:
        stored, saved = store.from_backup(json.loads(content.decode("utf8")))
    except ValueError as ex:
        raise Problem("'%s' is not a Maltrail backup (%s)" % (arguments[0], ex))
    store.replace_keeping_users(stored, _who(), "restored from a file")
    lists.put_back(saved, _who())
    print("restored %d setting(s)%s" % (len(stored), " and %d list(s)" % sum(len(_) for _ in saved.values()) if saved else ""))


def import_(arguments, content):
    try:
        raw = store.parse_conf(content.decode("utf8", "replace"))
    except ValueError as ex:
        raise Problem("%s" % ex)
    if not any(options.known(_) for _ in raw):
        raise Problem("'%s' is not a maltrail.conf" % arguments[0])
    stored, notes = store.from_conf(raw, password.is_published)
    present = store.running()
    if any(_.admin for _ in users.everyone(present.get("USERS"))) and not any(_.admin for _ in users.everyone(stored.get("USERS"))):
        notes.append("the file has no admin, so the present users stay and so does whether a login is needed")
        for name in ("USERS", "USE_LOGIN"):
            stored.pop(name, None)
            if name in present:
                stored[name] = present[name]
    store.replace_all(stored, _who(), "imported '%s'" % arguments[0])
    store.remember_import(arguments[0], content)
    print("took over %d setting(s) that differ from the defaults" % len(stored))
    for note in notes:
        print("note: %s" % note)


def _password():
    if sys.stdin.isatty():
        text = getpass.getpass("Password: ")
        if text != getpass.getpass("Again: "):
            raise Problem("the passwords differ")
    else:
        text = sys.stdin.readline().rstrip("\r\n")
    problem = users.password_problem(text)
    if problem:
        raise Problem(problem)
    return password.make(text)


def _role(arguments):
    """(admin, networks, the other arguments)"""

    admin, networks, rest, given = False, "", [], 0
    arguments = list(arguments)
    while arguments:
        word = arguments.pop(0)
        if word in ("--admin", "--viewer", "admin", "viewer") and (word.startswith("--") or rest):
            admin, given = word.endswith("admin"), given + 1
        elif word == "--networks" and arguments:
            networks, given = arguments.pop(0), given + 1
        elif word.startswith("--"):
            raise Problem("'%s' is not understood" % word)
        else:
            rest.append(word)
    if admin and networks:
        raise Problem("an admin sees every network")
    return admin, networks, rest, given


def users_(arguments):
    present, invited = users.stored(), users.invited()
    for user in present:
        weak = "   old password format, set a new one" if not password.parse(user.field) else "   the published password, set a new one" if password.is_published(user.field) else ""
        print("  %-20s %-7s %s%s" % (user.name, "admin" if user.admin else "viewer", user.networks or "", weak))
    for each in invited:
        print("  %-20s %-7s %s   invited, no password yet" % (each["name"], "admin" if each["admin"] else "viewer", each["networks"]))
    if not any(_.admin for _ in present):
        print("no admin yet. 'maltrail setup' prints a link for creating one, 'maltrail user add NAME --admin' does it here")


def _link(code, days):
    print("%s\n\nIt works once, for %s" % (users.link(code), "%d days" % days if days > 1 else "a day"))


def setup(arguments):
    _link(users.setup_code(), 7)


def user(arguments):
    commands = ("invite", "add", "password", "reset", "role", "logout", "remove")
    if len(arguments) < 2 or arguments[0] not in commands:
        raise Problem("usage: maltrail user %s NAME" % "|".join(commands))
    command = arguments[0]
    admin, networks, rest, given = _role(arguments[1:])
    if len(rest) != 1 or (given and command not in ("invite", "add", "role")):
        raise Problem("usage: maltrail user %s NAME%s" % (command, " [--admin|--viewer|--networks LIST]" if command in ("invite", "add", "role") else ""))
    name = rest[0]
    if command == "invite":
        _link(users.invite(name, admin, networks, _who()), 7)
    elif command == "reset":
        _link(users.reset(name, _who()), 1)
    elif command == "add":
        if name in [_.name for _ in users.stored()]:
            raise Problem("the user '%s' already exists" % name)
        users.add(name, _password(), admin, networks, _who())
        print("%s can log in, as %s" % (name, "an admin" if admin else "a viewer"))
    elif command == "password":
        if name not in [_.name for _ in users.stored()]:
            raise Problem("the user '%s' does not exist" % name)
        users.modify(name, _who(), field=_password())
        print("%s has a new password" % name)
    elif command == "role":
        if not given:
            raise Problem("usage: maltrail user role NAME --admin|--viewer|--networks LIST")
        users.modify(name, _who(), admin=admin, networks=networks)
        print("%s is %s now" % (name, "an admin" if admin else "a viewer"))
    elif command == "logout":
        users.log_out(name, _who())
        print("%s is logged out everywhere" % name)
    else:
        users.remove(name, _who())
        print("%s is removed" % name)


def alerts(arguments):
    present = channels.stored()
    for each in present:
        rules = ["%s severity%s" % (each["severity"], "" if each["severity"] == "high" else " and up") if each["severity"] != "none" else "", "new and got through" if each["landed"] else "",
                 "sensor trouble" if each["sensors"] else "", "summary at %s" % each["summary"] if each["summary"] else ""]
        print("  %-10s %-9s %-16s %s%s" % (each["id"], each["kind"], each["name"], ", ".join(_ for _ in rules if _), "" if each["on"] else "   [off]"))
    if store.effective(store.load_or_empty()).get("ALERT_WEBHOOK_URL"):
        print("  and the webhook set in ALERT_WEBHOOK_URL")
    elif not present:
        print("no alerts are sent. 'maltrail alert add KIND' adds a channel")


def alert(arguments):
    command, rest = (arguments or [""])[0], arguments[1:]
    if command == "mute" and len(rest) == 2:
        print("no more alerts on '%s'" % channels.mute(rest[0], rest[1], _who()))
        return
    if command == "add" and rest:
        kind = next((_ for _ in notify.KINDS if _["key"] == rest[0]), None)
        if kind is None:
            raise Problem("there are %s" % ", ".join(_["key"] for _ in notify.KINDS))
        if len(rest) == 1:
            print("%s\n" % kind["help"])
            for field in kind["fields"]:
                print("  %-14s %s %s%s" % (field["key"], field["label"] + ".", field["help"], " Needed" if field["required"] else " Usually %s" % field["default"] if field["default"] else ""))
            print("\nfor every kind:\n  name           What to call it\n  severity       high, medium, low or none, the lowest one that is sent\n  landed         true or false, also what is new and got through\n"
                  "  sensors        true or false, sensors that go offline or drop packets\n  summary        time of a daily summary, e.g. 08:00\n  on             true or false")
            return
        given = {"kind": rest[0], "settings": {}}
    elif command in ("change", "test", "remove") and rest:
        given = next((_ for _ in channels.stored() if _["id"] == rest[0]), None)
        if given is None:
            raise Problem("there is no channel '%s', 'maltrail alerts' lists them" % rest[0])
    else:
        raise Problem("usage: maltrail alert add|change|test|remove|mute, see 'maltrail help'")
    if command == "remove":
        channels.remove(rest[0], _who())
        print("removed")
    elif command == "test":
        from core import alert as alerting
        _online()
        try:
            notify.send(given["kind"], given["settings"], dict(alerting.test_message(), link=users.dashboard() + "/"))
        except notify.Failed as ex:
            raise Problem(ex.text)
        print("delivered")
    else:
        for word in rest[1:]:
            key, equals, value = word.partition("=")
            if not equals:
                raise Problem("'%s' has to look like FIELD=VALUE" % word)
            if key in ("on", "landed", "sensors"):
                if options.truth(value) is None:
                    raise Problem("'%s' must be true or false" % key)
                given[key] = options.truth(value)
            elif key in ("name", "severity", "summary"):
                given[key] = value
            elif key in [_["key"] for kind in notify.KINDS if kind["key"] == given["kind"] for _ in kind["fields"]]:
                given["settings"][key] = value
            else:
                raise Problem("there is no '%s' here, 'maltrail alert add %s' lists the fields" % (key, given["kind"]))
        saved = channels.save(given, _who())
        print("saved as %s. 'maltrail alert test %s' tries it" % (saved["id"], saved["id"]))


def trails(arguments):
    raw = store.effective(store.load_or_empty())
    path = raw.get("TRAILS_FILE") or os.path.join(store.state_dir(), "trails.csv")
    if arguments == ["update"]:
        update = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "core", "update.py")
        if not os.path.isfile(store.settings_path()):
            store.replace_all({}, _who(), "first start")
        sys.stdout.flush()
        os.execv(sys.executable, [sys.executable, "-B", update, "-c", store.settings_path()])
    if arguments:
        raise Problem("usage: maltrail trails [update]")
    if not os.path.isfile(path):
        print("no trails yet in '%s'. 'maltrail trails update' gets them" % path)
        return
    hours = (time.time() - os.stat(path).st_mtime) / 3600
    print("'%s', updated %s ago" % (path, "%d days" % (hours / 24) if hours >= 48 else "%d hours" % hours if hours >= 2 else "%d minutes" % (hours * 60)))


def list_(arguments, content=None):
    if not arguments:
        for kind, details in lists.KINDS.items():
            present = lists.read(kind)
            for name, entries in present["lists"].items() or [(lists.DEFAULT_NAME, [])]:
                print("  %-20s %6d   %s" % (kind if kind != "trails" else "trails/%s" % name, len(entries), "%s: %s" % (details.title, details.hint)))
        return
    kind, _, name = arguments[0].partition("/")
    if kind not in lists.KINDS or (name and kind != "trails"):
        raise Problem("the lists are %s" % ", ".join(lists.KINDS))
    name = name or (lists.DEFAULT_NAME if kind == "trails" else kind)
    present = lists.read(kind)
    entries = present["lists"].get(name, [])
    if len(arguments) == 1:
        print("\n".join(entries))
        return
    command, given = arguments[1], arguments[2:]
    if command not in ("add", "remove", "load") or not given:
        raise Problem("usage: maltrail list %s [add ENTRY... | remove ENTRY... | load FILE]" % arguments[0])
    if command == "remove":
        missing = [_ for _ in given if _ not in entries]
        if missing:
            raise Problem("not in the list: %s" % ", ".join(missing))
        entries = [_ for _ in entries if _ not in given]
    elif command == "add":
        entries = entries + given
    else:
        entries = content.decode("utf8", "replace").split("\n")
    count = lists.save(kind, name, entries, _who())
    print("%d %s now" % (count, "entry" if count == 1 else "entries"))
    if kind == "trails":
        unused = lists.never_match(given if command == "add" else entries if command == "load" else [])
        if unused:
            print("On the whitelist, so never detected: %s" % ", ".join(unused[:5]))
        print("They count from the next update on, 'maltrail trails update' does it now")


def certificate(arguments, content=None):
    from core import webconfig
    if content is not None and not content.strip():
        raise Problem("'%s' is empty" % arguments[0])
    path = webconfig.store_certificate(content.decode("utf8", "replace") if content else None, _who())
    _saved(store.change({"SSL_PEM": path}, _who()))
    on = options.truth(store.effective(store.load_or_empty()).get("USE_SSL") or "")
    print("'%s' is ready%s" % (path, "" if on else ". HTTPS is switched on with: maltrail set USE_SSL true"))


def _online():
    """The settings about reaching the internet, for what runs in this process and not in the server."""

    from core import settings as running
    raw = store.effective(store.load_or_empty())
    running.config.DISABLE_RIPE_LOOKUPS = options.truth(raw.get("DISABLE_RIPE_LOOKUPS") or "")
    running.use_proxy(raw.get("PROXY_ADDRESS"))


def locate(arguments):
    words = [_.strip().lower() for _ in " ".join(arguments).split(",")]
    if words[0]:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "html", "js", "cities.json"), encoding="utf8") as f:
            cities = json.load(f)
        found = [(city, country, lat, lon) for country in cities for city, lat, lon in cities[country]
                 if words[0] in (city.lower(), city.split(" (")[0].lower()) and (len(words) < 2 or words[1] == country.lower())]
        if len(found) != 1:
            raise Problem("which one? " + ", ".join("'%s, %s'" % _[:2] for _ in found) if found else "'%s' is not on the list of cities. Try a larger one nearby, or set HOME_LAT and HOME_LON" % " ".join(arguments))
        city, country, lat, lon = found[0]
        print("%s, %s" % (city, country))
    else:
        from core.common import own_location
        _online()
        lat, lon = own_location()
    _saved(store.change({"HOME_LAT": "%.2f" % lat, "HOME_LON": "%.2f" % lon}, _who()))


def confirm(arguments):
    from core import webconfig
    if webconfig.unconfirmed():
        webconfig.confirm(None, None)
        print("the new address stays")
    else:
        print("nothing waits to be confirmed")


def url(arguments):
    print(users.dashboard())


def ping(arguments):
    """For a health check, which has to know a port or HTTPS that was changed since."""

    from core.common import dashboard_answers
    raw = store.effective(store.load_or_empty())
    found = dashboard_answers(options.truth(raw.get("USE_SSL") or ""), raw.get("HTTP_ADDRESS"), raw["HTTP_PORT"])
    if not found:
        raise Problem("something else answers on port %s" % raw["HTTP_PORT"])
    print("the dashboard answers at %s, version %s" % found)


def who(arguments):
    """The same as "Devices" of a threat in the dashboard, without its time limit."""

    from core import httpd, meta
    observable = meta.normalize(arguments[0]) if len(arguments) == 1 else None
    if not observable:
        raise Problem("usage: maltrail who NAME, where NAME is a domain or an IP address")
    _configured()
    found = httpd.devices(observable, lambda lines: (_.decode("utf8", "ignore") for _ in lines), budget=float("inf"))
    if not found["hosts"]:
        print("no device is known to have contacted %s" % observable)
        return
    shown = lambda seconds: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds)).replace(" 00:00:00", "") if seconds else "not known"
    print("%-39s  %-19s  %-19s" % ("DEVICE", "FIRST", "LAST"))
    for row in found["hosts"]:
        print("%-39s  %-19s  %-19s%s" % (row["host"], shown(row["first"]), shown(row["last"]), "  contacted by it" if row["inbound"] else ""))
    if found["total"] > len(found["hosts"]):
        print("and %d more" % (found["total"] - len(found["hosts"])))


def _configured():
    """The settings as the server has them, for what is not only about settings.json."""

    from core import settings as running
    with contextlib.redirect_stdout(io.StringIO()):
        running.read_config(store.settings_path())


def test(arguments):
    from core import detection, log
    if arguments:
        raise Problem("usage: maltrail test")
    _configured()
    log.load_sensor_status()
    log.read_local_heartbeats()
    detection.start()
    state, told = detection.state(), False
    print("asked for %s, waiting for the event..." % state["name"])
    while not state["found"] and not state["over"]:
        if state["late"] and not told:
            told = True
            print("nothing was detected" if state["why"] else "no sensor sees the traffic of this computer. That is normal when they watch another part of the network, for example a mirror port")
            for reason in state["why"]:
                print("  %s" % reason)
            print("For a test from somewhere else, run this on a device a sensor watches:\n  nslookup %s" % state["name"])
            if not sys.stdout.isatty():
                raise SystemExit(1)
            print("Still listening for five minutes, Ctrl+C ends it")
        time.sleep(1)
        state = detection.state()
    if not state["found"]:
        raise SystemExit(1)
    print("detected after %d seconds, by sensor '%s' (asked by %s)" % (state["found"]["seconds"], state["found"]["sensor"], state["found"]["source"]))


def community(arguments):
    from core import community as shared
    if arguments not in ([], ["on"], ["off"]):
        raise Problem("usage: maltrail community [on|off]")
    if arguments:
        return set_(["ENABLE_COMMUNITY", "true" if arguments == ["on"] else "false"])
    _configured()
    state = shared.status()
    print("this server is in the community: it reports once a day to %s" % state["url"] if state["on"] else "this server is not in the community, nothing is sent. Join with: sudo maltrail community on")
    if state["at"]:
        print("last report: %s, sent %s%s" % (state["date"], time.strftime("%Y-%m-%d %H:%M", time.localtime(state["at"])), "" if state["networks"] is None else ". %d %s part" % (state["networks"], "network takes" if state["networks"] == 1 else "networks take")))
    if state["on"] and state["false_alarms"]:
        print("known false alarms, not alerted on: %d" % state["false_alarms"])
    corrected, added = state["helped"].get("false", 0), state["helped"].get("add", 0)
    if state["on"] and (corrected or added):
        print("your reports helped to %s. Thank you" % " and to ".join(_ for _ in ("correct %d false alarm%s" % (corrected, "" if corrected == 1 else "s") if corrected else "", "add %d new trail%s" % (added, "" if added == 1 else "s") if added else "") if _))
    from core import log
    log.load_sensor_status()        # this is not the process they report to
    log.read_local_heartbeats()
    report = shared.report(shared.yesterday())
    print("\nWhat it %s for %s, %d trails%s:" % ("sends" if state["on"] else "would send", report["date"], len(report["trails"]), ", with a random id that only tells networks apart" if state["on"] else ""))
    print(json.dumps(report, indent=1, ensure_ascii=False))


ANSWERS = {"open": "thank you. Somebody looks at it. 'maltrail report' says later what came of it", "gone": "already fixed: it is off the list and goes with the next update of the trails", "false": "known: it is a false alarm",
           "real": "looked at before: it stays on the list", "add": "known: it is going on the list", "fine": "looked at before: it is harmless", "skip": "looked at before, and nobody could tell. It is looked at again when more networks see it"}


def report(arguments):
    from core import community as shared
    _configured()
    if not arguments:
        told = sorted(shared._told().items(), key=lambda _: _[1]["at"])
        for trail, _ in told:
            print("%s  %-40s %s%s" % (time.strftime("%Y-%m-%d", time.localtime(_["at"])), trail, "nobody has looked at it yet" if _["answer"] == "open" else ANSWERS.get(_["answer"], _["answer"]), " (%s)" % _["reason"] if _["reason"] else ""))
        if not told:
            print("nothing was reported yet. 'maltrail report false NAME' says that a trail is a false alarm")
        return
    if arguments[0] not in ("false", "look") or len(arguments) < 2:
        raise Problem("usage: maltrail report [false|look NAME [NOTE]]")
    if shared.config.ENABLE_REPORTS is False:
        raise Problem("reports by hand are turned off here (ENABLE_REPORTS)")
    try:
        content = shared.tip(arguments[0], shared.about(arguments[1].strip().lower()), " ".join(arguments[2:]))
        print("sending: %s" % json.dumps(content, ensure_ascii=False))
        _ = shared.tell(content)
    except ValueError as ex:
        raise Problem("%s" % ex)
    print(ANSWERS.get(_["answer"], _["answer"]) + (" (%s)" % _["reason"] if _["reason"] else ""))


def update(arguments):
    from core import release
    if arguments[:1] == ["auto"] and arguments[1:] in ([], ["on"], ["off"]):
        return release.auto(arguments[1] == "on" if arguments[1:] else None)
    if arguments not in ([], ["check"], ["--unattended"]):
        raise Problem("usage: maltrail update [check | auto [on|off]]")
    release.update(check=arguments == ["check"], unattended=arguments == ["--unattended"])


def doctor(arguments):
    server = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "server.py")
    os.execv(sys.executable, [sys.executable, "-B", server, "--doctor"])


COMMANDS = {
    "settings": settings, "get": get, "set": set_, "reset": reset, "history": history, "undo": undo, "go-back": go_back,
    "restore": restore, "import": import_, "doctor": doctor, "users": users_, "user": user, "setup": setup, "trails": trails,
    "list": list_, "certificate": certificate, "confirm": confirm, "locate": locate, "alerts": alerts, "alert": alert,
    "url": url, "ping": ping, "who": who, "test": test, "community": community, "report": report, "update": update,
}


def _utf8():
    """Python 3.6 with LC_ALL=C (cron, a minimal ssh) reads and writes ASCII, and names have accents."""

    if (getattr(sys.stdout, "encoding", None) or "").lower() in ("ascii", "us-ascii", "ansi_x3.4-1968") and hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, "utf8", errors="replace", line_buffering=True)


def main(arguments):
    _utf8()
    arguments = [os.fsencode(_).decode("utf8", "replace") for _ in arguments]
    if not arguments or arguments[0] in ("help", "-h", "--help"):
        print(USAGE)
        return 0

    command, arguments = arguments[0], arguments[1:]
    try:
        if command != "backup" and command not in COMMANDS:
            import difflib
            close = difflib.get_close_matches(command, list(COMMANDS) + ["backup"], 1)
            raise Problem("there is no '%s'. %s" % (command, "Did you mean '%s'?" % close[0] if close else "'maltrail help' lists the commands"))

        # files of whoever runs this are opened as that user, everything after it is done as the service's
        content = output = None
        if command in ("restore", "import", "backup") and len(arguments) != 1:
            raise Problem("usage: maltrail %s FILE" % command)
        given = arguments[0] if command in ("restore", "import") or (command == "certificate" and arguments) else arguments[2] if command == "list" and len(arguments) == 3 and arguments[1] == "load" else None
        if given:
            with open(given, "rb") as f:
                content = f.read()
        elif command == "backup" and arguments[0] != "-":
            # an older backup stays until there is something to put in its place
            handle = os.open(arguments[0], os.O_WRONLY | os.O_CREAT, 0o600)
            if hasattr(os, "fchmod") and stat.S_ISREG(os.fstat(handle).st_mode):      # not on Windows
                os.fchmod(handle, 0o600)
            output = os.fdopen(handle, "w", encoding="utf8")

        if command == "update":         # the one command that needs root to the end
            update(arguments)
            return 0

        store.drop_privileges()
        if os.path.isdir(store.SERVICE_STATE_DIR) and not os.environ.get("MALTRAIL_STATE_DIR") and store.state_dir() != store.SERVICE_STATE_DIR:
            print("note: these are your own settings in '%s'. For those of the installed service use sudo" % store.state_dir(), file=sys.stderr)

        if command == "backup":
            text = json.dumps(store.backup(), indent=2, ensure_ascii=False) + "\n"
            if output and output.seekable():
                output.truncate(0)
            (output or sys.stdout).write(text)
            if output:
                output.close()
                print("saved to '%s'. It holds password fields and keys, keep it private" % arguments[0])
        elif content is not None:
            COMMANDS[command](arguments, content)
        else:
            COMMANDS[command](arguments)
        return 0
    except channels.Wrong as ex:
        for name, problem in ex.problems:
            print("%s: %s" % (name, problem), file=sys.stderr)
    except store.Refused as ex:
        for name, problem in ex.problems:
            print("not saved: %s %s" % (name, problem), file=sys.stderr)
    except (Problem, ValueError) as ex:
        print("%s" % ex, file=sys.stderr)
    except (IOError, OSError) as ex:
        print("%s%s" % (ex, "\nTry it with sudo" if getattr(ex, "errno", None) in (1, 13) else ""), file=sys.stderr)
    return 1
