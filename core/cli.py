#!/usr/bin/env python3
# coding: utf-8
"""
`maltrail`: whatever the dashboard's Settings can do, for scripts and for whoever locked himself out.

It works on settings.json directly (core/store.py), through the same checks as the dashboard. A running
server and sensor notice the change by themselves, and nothing has to run for it to work.
"""

import getpass
import json
import os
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

  maltrail doctor                        check the installation
  maltrail url                           where the dashboard is
  maltrail ping                          does it answer? For a health check
"""


class Problem(Exception):
    pass


def _who():
    return "%s(command line)" % (os.environ.get("SUDO_USER") or getpass.getuser())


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
        text = (value if value else "- (%s)" % option.unset if option and option.default is None else "-").replace("\n", " | ")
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
    _saved(store.change({name: arguments[1:] if options.is_array(name) else arguments[1]}, _who()))


def reset(arguments):
    if "--all" in arguments:
        if _sure("Every setting goes back to its default. Users, events and trails stay.", arguments):
            store.replace_keeping_users({}, _who(), "reset everything")
            print("done. 'maltrail undo' brings the old settings back")
        return
    if len(arguments) != 1:
        raise Problem("usage: maltrail reset NAME")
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
        raise Problem("'%s' is not a saved setup (%s)" % (arguments[0], ex))
    store.replace_keeping_users(stored, _who(), "restored from a file")
    lists.put_back(saved, _who())
    print("restored %d setting(s)%s" % (len(stored), " and %d list(s)" % sum(len(_) for _ in saved.values()) if saved else ""))


def import_(arguments, content):
    try:
        raw = store.parse_conf(content.decode("utf8", "replace"))
    except ValueError as ex:
        raise Problem("%s" % ex)
    stored, notes = store.from_conf(raw, password.is_published)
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
            raise Problem("there is already a user '%s'" % name)
        users.add(name, _password(), admin, networks, _who())
        print("%s can log in, as %s" % (name, "an admin" if admin else "a viewer"))
    elif command == "password":
        if name not in [_.name for _ in users.stored()]:
            raise Problem("there is no user '%s'" % name)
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
                  "  sensors        true or false, sensors that are silent or drop packets\n  summary        time of a daily summary, e.g. 08:00\n  on             true or false")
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
        try:
            notify.send(given["kind"], given["settings"], alerting.test_message())
        except notify.Failed as ex:
            raise Problem(ex.text)
        print("delivered")
    else:
        for word in rest[1:]:
            key, equals, value = word.partition("=")
            if not equals:
                raise Problem("'%s' has to look like FIELD=VALUE" % word)
            if key in ("on", "landed", "sensors"):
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
        print("They count from the next update on, 'maltrail trails update' does it now")


def certificate(arguments, content=None):
    from core import webconfig
    path = webconfig.store_certificate(content.decode("utf8", "replace") if content else None, _who())
    _saved(store.change({"SSL_PEM": path}, _who()))
    print("'%s' is ready. HTTPS is switched on with: maltrail set USE_SSL true" % path)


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

    import ssl
    import urllib.request
    raw = store.effective(store.load_or_empty())
    secure = options.truth(raw.get("USE_SSL") or "")
    host = raw.get("HTTP_ADDRESS") or "127.0.0.1"
    host = {"0.0.0.0": "127.0.0.1", "::": "[::1]"}.get(host, "[%s]" % host if ":" in host else host)
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE      # its own certificate, asked on this machine
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    address = "%s://%s:%s" % ("https" if secure else "http", host, raw["HTTP_PORT"])
    if opener.open(address + "/ping", timeout=10).read().strip() != b"pong":
        raise Problem("something else answers at %s" % address)
    print("the dashboard answers at %s" % address)


def doctor(arguments):
    server = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "server.py")
    os.execv(sys.executable, [sys.executable, "-B", server, "--doctor"])


COMMANDS = {
    "settings": settings, "get": get, "set": set_, "reset": reset, "history": history, "undo": undo, "go-back": go_back,
    "restore": restore, "import": import_, "doctor": doctor, "users": users_, "user": user, "setup": setup, "trails": trails,
    "list": list_, "certificate": certificate, "confirm": confirm, "alerts": alerts, "alert": alert,
    "url": url, "ping": ping,
}


def main(arguments):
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
            handle = os.open(arguments[0], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            output = os.fdopen(handle, "w")

        store.drop_privileges()

        if command == "backup":
            json.dump(store.backup(), output or sys.stdout, indent=2, ensure_ascii=False)
            (output or sys.stdout).write("\n")
            if output:
                output.close()
                print("saved to '%s'. It holds password fields and keys, keep it private" % arguments[0])
        elif content is not None:
            COMMANDS[command](arguments, content)
        else:
            COMMANDS[command](arguments)
        return 0
    except store.Refused as ex:
        for name, problem in ex.problems:
            print("not saved: %s %s" % (name, problem), file=sys.stderr)
    except (Problem, ValueError) as ex:
        print("%s" % ex, file=sys.stderr)
    except (IOError, OSError) as ex:
        print("%s%s" % (ex, "\nTry it with sudo" if getattr(ex, "errno", None) in (1, 13) else ""), file=sys.stderr)
    return 1
