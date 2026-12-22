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

from core import options
from core import store

USAGE = """\
maltrail: settings from the command line

  maltrail settings [--changed] [TEXT]   every setting, or the changed ones, or those with TEXT
  maltrail get NAME                      one setting
  maltrail set NAME VALUE                change it. A list takes one VALUE per line of it
  maltrail reset NAME                    back to the default
  maltrail reset --all                   everything back to the defaults, users included

  maltrail history                       earlier versions
  maltrail undo                          back to the previous version
  maltrail go-back N                     back to version N of the history

  maltrail backup FILE                   save the whole setup ('-' prints it)
  maltrail restore FILE                  load a saved setup
  maltrail import FILE                   take over a maltrail.conf

  maltrail doctor                        check the installation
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
    names = [_.name for _ in options.OPTIONS] + sorted(_ for _ in set(stored) | set(fixed) if _ not in options.BY_NAME and _ != "USERS")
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
        raise Problem("users have their own commands, see 'maltrail help'")
    if len(arguments) > 2 and not options.is_array(name):
        raise Problem("one value expected. Put quotes around a value with spaces in it")
    _saved(store.change({name: arguments[1:] if options.is_array(name) else arguments[1]}, _who()))


def reset(arguments):
    if "--all" in arguments:
        if _sure("Every setting goes back to its default and all users are removed. Events and trails stay.", arguments):
            store.replace_all({}, _who(), "reset everything")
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
    current = store.load_or_empty()
    if not versions:
        print("no earlier versions yet")
    for number, path in enumerate(versions, 1):
        try:
            stored = store.load(path)
            names = [_ for _ in sorted(set(stored) | set(current)) if stored.get(_, "") != current.get(_, "")]
            text = "differs in %s" % ", ".join(names) if names else "the same as now"
        except (IOError, OSError, ValueError) as ex:
            text = "not readable (%s)" % ex
        print("%2d  %s  %s" % (number, _version_name(path), text))


def go_back(arguments):
    versions = store.history()[::-1]
    if len(arguments) != 1 or not arguments[0].isdigit() or not 1 <= int(arguments[0]) <= len(versions):
        raise Problem("usage: maltrail go-back N, with N from 'maltrail history'" if versions else "there is no earlier version")
    path = versions[int(arguments[0]) - 1]
    store.replace_all(store.load(path), _who(), "back to the version of %s" % _version_name(path))
    print("back to the settings of %s" % _version_name(path))


def undo(arguments):
    go_back(["1"])


def restore(arguments, content):
    try:
        stored = json.loads(content.decode("utf8"))
        if not isinstance(stored, dict):
            raise ValueError("it holds no settings")
    except ValueError as ex:
        raise Problem("'%s' is not a saved setup (%s)" % (arguments[0], ex))
    store.replace_all(dict((name.upper(), None if value is None else options.clean(name.upper(), value)) for name, value in stored.items()), _who(), "restored from a file")
    print("restored %d setting(s)" % len(stored))


def import_(arguments, content):
    from core import password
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


def doctor(arguments):
    server = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "server.py")
    os.execv(sys.executable, [sys.executable, "-B", server, "--doctor"])


COMMANDS = {
    "settings": settings, "get": get, "set": set_, "reset": reset, "history": history, "undo": undo, "go-back": go_back,
    "restore": restore, "import": import_, "doctor": doctor,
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
        if command in ("restore", "import"):
            with open(arguments[0], "rb") as f:
                content = f.read()
        elif command == "backup" and arguments[0] != "-":
            handle = os.open(arguments[0], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            output = os.fdopen(handle, "w")

        store.drop_privileges()

        if command == "backup":
            json.dump(store.load_or_empty(), output or sys.stdout, indent=2, ensure_ascii=False)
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
