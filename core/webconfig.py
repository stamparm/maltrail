#!/usr/bin/env python3
# coding: utf-8
"""
What the Settings page asks for, /config/<action>. One table says who may do what (ACTIONS), and
answer() is the only way in: a request without the right to an action never reaches its function.

The rule: changing anything needs an admin who logged in, also where viewing needs no login. While
there is no admin only a one-time code creates one, wherever the request comes from.
"""

import collections
import json
import os
import re
import subprocess
import sys
import threading
import time

from core import channels
from core import community
from core import lists
from core import notify
from core import options
from core import password
from core import release
from core import store
from core import users
from core.common import load_json
from core.common import own_location
from core.settings import config
from core.settings import coerce_option
from core.settings import VERSION

Request = collections.namedtuple("Request", ("action", "method", "session", "body", "content_type", "site", "ip", "refused", "failed", "proof"))

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STARTED = "%d.%d" % (time.time() * 1000, os.getpid())    # another value means that it started over

# A new address, port or certificate can cut off the one who set it. Unless somebody confirms from the
# new place within this time, the old values come back by themselves.
UNCONFIRMED_NAME = "unconfirmed.json"
OWN_REQUESTS = ("USERS", "ALERT_CHANNELS")      # changed by requests of their own, which check more
PLACE = ("HTTP_ADDRESS", "HTTP_PORT", "USE_SSL", "SSL_PEM")
# Files that are read, written or handed out. From the browser only inside of the state folder: whoever
# may set any path could have code written into the program, or /trails hand out a private key.
FILES = ("TRAILS_FILE", "USER_WHITELIST", "USER_IGNORELIST", "CUSTOM_TRAILS_DIR")
MAX_BODY_ANYONE = 10000             # a name, a code and a password
CONFIRM_WITHIN = 60
CONFIRM_WITHIN_ELSEWHERE = 180      # another name or HTTPS: a new login, a browser's warning to click through


class Wrong(Exception):
    """An answer other than 200."""

    def __init__(self, status, text, **more):
        Exception.__init__(self, text)
        self.status, self.content = status, dict(more, error=text)


def managed():
    """Do the settings come from settings.json, or from a file somebody chose with '-c'?"""

    return store.is_settings(config.SETTINGS_FILE or "")


def present_users():
    """As the file says now. The server itself notices a change made by `maltrail` a second later."""

    try:
        return users.stored() if managed() else users.everyone(config.USERS)
    except (IOError, OSError, ValueError):
        return users.everyone(config.USERS)


def is_admin(session):
    user = _user(session) if session and session.users else None
    return bool(user and user.admin)


def has_admin():
    return any(_.admin for _ in present_users())


def _user(session):
    """The logged in user as he is now, not as he was when he logged in."""

    if session:
        for user in present_users():
            if user in session.users:
                return user


def _take_over_users(session=None, name=None):
    """A change of users counts at once. The one who made it stays logged in when it was his own entry."""

    fresh = store.effective(store.load_or_empty()).get("USERS") or []
    if session and name == session.username:
        session.users = tuple(session.users) + tuple(_ for _ in users.everyone(fresh) if _.name == name)
    config.USERS = coerce_option("USERS", fresh)


# ---- anyone ----

def _unanswered(name):
    """Neither yes nor no yet, and a place to write the answer to."""

    try:
        return managed() and name not in store.effective(store.load_or_empty())
    except (IOError, OSError, ValueError):
        return False


def _something_seen():
    """Whoever has just installed it knows too little about Maltrail for the question about the community."""

    try:
        return any(re.match(r"\d{4}-\d\d-\d\d\.log", _) for _ in os.listdir(config.LOG_DIR))
    except (IOError, OSError, TypeError):
        return False


def viewing_is_open():
    return config.USE_LOGIN is False or (config.USE_LOGIN is None and not config.USERS)


def me(request, _):
    user = _user(request.session)
    pending = unconfirmed()
    admin = bool(user and user.admin)
    return {
        "user": user.name if user else None, "admin": admin, "networks": user.networks if user else "",
        "open": viewing_is_open(), "has_admin": has_admin(), "managed": managed(),
        "version": VERSION, "started": STARTED,
        "unconfirmed": max(0, int(pending["until"] - time.time())) if pending else None,
        "iterations": password.ITERATIONS,
        "reports": config.ENABLE_REPORTS is not False,
        "ask_community": admin and _unanswered("ENABLE_COMMUNITY") and _something_seen(),
        "update": release.notice() if admin or viewing_is_open() else None,
    }


def _limited(request, function):
    if request.refused():
        raise Wrong(429, "Too many wrong attempts. Wait a few seconds and try again")
    try:
        return function()
    except store.Refused:
        raise
    except ValueError:
        request.failed()
        raise


def code(request, body):
    """What is this one-time code for? Does not use it up."""

    def function():
        record = users.check_code(body.get("code"))
        if record is None:
            raise ValueError("This link has expired or was already used. " + ("Ask an admin for a new one" if has_admin() else "Get a new one with: sudo maltrail setup"))
        return {"kind": record["kind"], "name": record["name"], "admin": record["admin"]}

    return _limited(request, function)


def accept(request, body):
    code(request, body)     # only a wrong code counts as a guess, not a username that will not do
    name = users.accept(body.get("code"), body.get("name"), body.get("field"))
    _take_over_users()
    user = [_ for _ in users.everyone(config.USERS) if _.name == name][0]
    return {"name": name}, user


# ---- whoever is logged in ----

def own_password(request, body):
    user = _user(request.session)
    if request.refused():
        raise Wrong(429, "Too many wrong attempts. Wait a few seconds and try again")
    if not request.proof(user, body.get("nonce"), body.get("proof")):
        request.failed()
        raise Wrong(403, "The current password is wrong")
    problem = users.field_problem(body.get("field") or "")
    if problem:
        raise ValueError(problem)
    users.modify(user.name, _who(request), field=body["field"])
    _take_over_users(request.session, user.name)
    return {}


# ---- admins ----

def _who(request):
    return "%s(%s)" % (request.session.username, request.ip)


def _feeds():
    retval = []
    directory = os.path.join(ROOT_DIR, "feeds")
    for filename in sorted(os.listdir(directory)):
        if filename.endswith(".py") and filename != "__init__.py":
            with open(os.path.join(directory, filename), encoding="utf8", errors="replace") as f:
                found = dict(re.findall(r'(?m)^__(url|info|reference|requires)__ = "([^"]*)"', f.read()))
            retval.append({"name": filename[:-3], "url": found.get("url", ""), "info": found.get("info", ""), "requires": found.get("requires")})
    return retval


def everything(request, _):
    stored = store.load_or_empty()
    raw, fixed = store.effective(stored), store.locked()
    listed = []
    extra = sorted(_ for _ in set(stored) | set(fixed) if _ not in options.BY_NAME and _ != "USERS" and _ not in options.INTERNAL)
    for name in [_.name for _ in options.OPTIONS if _.name not in OWN_REQUESTS] + extra:
        option = options.get(name)
        value = raw.get(name)
        secret = bool(option and option.secret)
        item = {"name": name, "group": option.group if option else "blocking" if options.is_array(name) else "old", "kind": option.kind if option else "text",
                "label": option.label if option else name, "help": option.help if option else "", "default": option.default if option else None, "unset": option.unset if option else "",
                "low": option.low if option else None, "high": option.high if option else None, "choices": option.choices if option else None, "unit": option.unit if option else "",
                "example": option.example if option else "", "words": option.words if option else (), "columns": option.columns if option else (),
                "advanced": bool(option and option.advanced), "secret": secret, "changed": name in stored, "environment": name in fixed,
                "value": bool(value) if secret else value, "restarts": options.needs(name) != ("live",)}
        listed.append(item)
    return {
        "options": listed, "logo": options.logo(raw.get("HEADER_LOGO")), "groups": options.GROUPS, "feeds": _feeds(), "state_dir": store.state_dir(), "log": _log(), "history": _history(),
        "refused": refusals(), "lists": dict((kind, dict(lists.read(kind), title=_.title, hint=_.hint)) for kind, _ in lists.KINDS.items()),
        "alerts": _alerts(), "users": _users(), "trails": trails_status(), "community": community.status(), "listening": {"address": config.HTTP_ADDRESS, "port": config.HTTP_PORT, "https": bool(config.USE_SSL)},
    }


def locate(request, _):
    latitude, longitude = own_location()
    return {"lat": "%.2f" % latitude, "lon": "%.2f" % longitude}


def _log(count=50):
    try:
        with open(os.path.join(store.state_dir(), store.CHANGES_NAME), "rb") as f:
            return f.read()[-20000:].decode("utf8", "replace").split("\n")[-count - 1:-1][::-1]
    except (IOError, OSError):
        return []


def _history():
    retval = []
    for path in store.history()[::-1]:
        try:
            retval.append({"id": os.path.basename(path), "differs": store.differs(store.load(path))})
        except (IOError, OSError, ValueError):
            continue
    return retval


def _users():
    return {"users": [{"name": _.name, "admin": _.admin, "networks": _.networks, "weak": not password.parse(_.field) or password.is_published(_.field)} for _ in present_users()],
            "invited": users.invited(), "locked": "USERS" in store.locked()}


def refusals():
    """[[who, why]] of settings that the server or the sensor could not start with and went on without."""

    retval = []
    for who in ("server", "sensor"):
        try:
            with open(os.path.join(store.state_dir(), "refused.%s" % who), "rb") as f:
                retval.append([who, f.read(4000).decode("utf8", "replace").strip()])
        except (IOError, OSError):
            pass
    return retval


def receiver_problem(raw):
    """Why events of other sensors could not be received at this UDP address and port, or None."""

    import socket
    from core.doctor import _port_free
    address, port = raw["UDP_ADDRESS"], int(raw.get("UDP_PORT") or 8337)
    return _port_free(socket.SOCK_DGRAM, socket.AF_INET6 if ":" in address else socket.AF_INET, address, port if port != config.UDP_PORT else 0)


def check_place(changes):
    """[(option, problem)] of a new address, port or certificate, tried before it is saved."""

    if set(changes) & {"UDP_ADDRESS", "UDP_PORT"}:
        raw = store.effective(dict(store.load_or_empty(), **changes))
        if raw.get("UDP_ADDRESS") and not any(options.check(_, raw.get(_)) for _ in ("UDP_ADDRESS", "UDP_PORT")):
            wrong = receiver_problem(raw)
            if wrong:
                return [("UDP_ADDRESS", "cannot be used: %s" % wrong)]
    if not set(changes) & set(PLACE):
        return []
    raw = store.effective(dict(store.load_or_empty(), **changes))
    raw = dict((name, value) for name, value in raw.items() if not options.check(name, value))
    address, port = raw.get("HTTP_ADDRESS") or "0.0.0.0", int(raw.get("HTTP_PORT") or 0)
    if set(changes) & {"HTTP_ADDRESS", "HTTP_PORT"} and (address, port) != (config.HTTP_ADDRESS or "0.0.0.0", int(config.HTTP_PORT or 0)):
        import socket
        from core.doctor import _port_free
        taken = _port_free(socket.SOCK_STREAM, socket.AF_INET6 if ":" in address else socket.AF_INET, address, port if port != int(config.HTTP_PORT or 0) else 0)
        if taken:
            return [("HTTP_PORT" if port != int(config.HTTP_PORT or 0) else "HTTP_ADDRESS", "cannot be used: %s" % taken)]
    if options.truth(raw.get("USE_SSL") or "") and raw.get("SSL_PEM"):
        problem = certificate_problem(raw["SSL_PEM"])
        if problem:
            return [("SSL_PEM", problem)]
    return []


def file_problem(name, value, before):
    """Why this path is not taken from a browser, or None."""

    if name not in FILES or not value or value == before.get(name):
        return None
    path, folder = os.path.realpath(os.path.expanduser(value)), os.path.realpath(store.state_dir())
    # no $NAME: what it stands for is not known to realpath(), and '$HOME/..' went up two levels
    if "$" not in value and path.startswith(folder + os.sep) and (name != "TRAILS_FILE" or path.endswith(".csv")):
        return None
    return "must be inside '%s' when set here%s. To use another folder, run: sudo maltrail set %s '%s'" % (folder, ", and end with .csv" if name == "TRAILS_FILE" else "", name, value)


def certificate_problem(path):
    import ssl
    from core.common import uses_published_key
    path = coerce_option("SSL_PEM", path)       # the way the server reads it: $HOME, ~
    try:
        with open(path, "rb") as f:
            if re.search(br"(?m)^(-----BEGIN ENCRYPTED|Proc-Type:.*ENCRYPTED)", f.read()):
                return "has a private key with a password, which nobody could enter at the start. Remove it first, for example with: openssl pkey -in OLD.pem -out NEW.pem"
        # with a password= OpenSSL does not ask for one on the terminal the server was started from
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(path, password="")  # nosec B106
    except (IOError, OSError, ValueError) as ex:
        return "does not contain a valid certificate and private key (%s)" % ex
    if uses_published_key(path):
        return "is the example key that was published with Maltrail, so it protects nothing"


def save_changes(changes, who, function=None):
    """Change settings from the browser. {"saved": names, "server": does it start over, "moved": seconds to confirm or None}"""

    changes = dict((name.upper(), value) for name, value in changes.items())
    for name in changes:
        if name in OWN_REQUESTS or name in options.INTERNAL:
            raise ValueError("%s is not changed this way" % name)
        if not (changes[name] is None or isinstance(changes[name], str) or (isinstance(changes[name], list) and all(isinstance(_, str) for _ in changes[name]))):
            raise ValueError("%s has the wrong form" % name)
    before = store.load_or_empty()
    wrong = [(name, "is not a setting" if not options.known(name) else options.check(name, options.clean(name, value))) for name, value in changes.items() if value or not (options.known(name) or name in before)]
    # first, so that nobody learns here which files there are
    outside = [_ for _ in ((name, file_problem(name, value, before)) for name, value in changes.items()) if _[1]]
    wrong = outside or [_ for _ in wrong if _[1]] or check_place(changes)
    if wrong:
        raise store.Refused(wrong)

    moved = None
    old, new = store.effective(before), store.effective(dict(before, **changes))
    if any((old.get(_) or "") != (new.get(_) or "") for _ in PLACE):
        elsewhere = any((old.get(_) or "") != (new.get(_) or "") for _ in ("HTTP_ADDRESS", "USE_SSL"))
        moved = CONFIRM_WITHIN_ELSEWHERE if elsewhere else CONFIRM_WITHIN
        # first the way back, then the change
        earlier = unconfirmed()
        previous = earlier["previous"] if earlier else dict((_, before.get(_, "") if _ in before else False) for _ in PLACE)
        _write_unconfirmed({"until": time.time() + moved, "previous": previous})
    try:
        names = store.change(changes, who)
    except Exception:
        if moved and earlier:
            _write_unconfirmed(earlier)
        elif moved:
            _forget_unconfirmed()
        raise
    return {"saved": names, "server": any("server" in options.needs(_) for _ in names), "moved": moved,
            "place": {"address": new.get("HTTP_ADDRESS"), "port": new.get("HTTP_PORT"), "https": options.truth(new.get("USE_SSL") or "")}}


def _merged(typed, was, present):
    """
    (`typed`, how many were added) with what others added since the page had loaded `was`, and without what they
    removed. Two admins, or two tabs: the later one deleted the entries of the first without knowing of them.
    """

    if not isinstance(typed, list) or not isinstance(present, list):       # nothing there: nobody removed the entries one by one
        return typed, 0
    clean = lambda entries: [("%s" % _).strip() for _ in entries]
    typed, was, present = clean(typed), clean(was), clean(present)
    added = [_ for _ in present if _ not in was and _ not in typed]
    if len(was) != len(present) or added:
        gone = set(was) - set(present)
        typed = [_ for _ in typed if _ not in gone]
    return typed + added, len(added)


def save(request, body):
    changes = body.get("changes")
    if not isinstance(changes, dict) or not changes:
        raise ValueError("no changes in the request")
    # {name: the list the page had loaded}, see _merged
    present, was = store.effective(store.load_or_empty()), body.get("was") if isinstance(body.get("was"), dict) else {}
    changes = dict((_, _merged(changes[_], was[_], present.get(_))[0] if isinstance(was.get(_), list) else changes[_]) for _ in changes)
    return save_changes(changes, _who(request))


def _unconfirmed_path():
    return os.path.join(store.state_dir(), UNCONFIRMED_NAME)


def unconfirmed():
    try:
        with open(_unconfirmed_path(), "rb") as f:
            retval = json.loads(f.read().decode("utf8"))
        return retval if isinstance(retval["until"], (int, float)) and isinstance(retval["previous"], dict) else None
    except (IOError, OSError, ValueError, KeyError, TypeError):
        return None


def _write_unconfirmed(content):
    store.ensure_state_dir()
    store.write_private(_unconfirmed_path(), json.dumps(content).encode("utf8"))


def _forget_unconfirmed():
    try:
        os.unlink(_unconfirmed_path())
    except OSError:
        pass


def go_back_if_unconfirmed(now=None):
    """Called every second by the server, and once before it starts. True when it changed the settings."""

    pending = unconfirmed()
    if not pending or (now or time.time()) < pending["until"]:
        return False
    # False: it was not in the file. None in the file is "left out", which change() cannot say
    changes = dict((name, None if value is False else value or "") for name, value in pending["previous"].items() if name in PLACE and name not in store.locked())
    try:
        retval = bool(store.change(changes, "server", "nobody confirmed the new address, back to the old one"))
    except store.Refused:
        _forget_unconfirmed()       # the old ones cannot be used any more, and will not be a second later
        raise
    _forget_unconfirmed()           # last: on a full disk it is tried again
    return retval


def confirm(request, _):
    _forget_unconfirmed()
    return {}


def go_back(request, body):
    paths = dict((os.path.basename(_), _) for _ in store.history())
    if body.get("id") not in paths:
        raise ValueError("there is no such version")
    return _replaced(request, store.load(paths[body["id"]]), "back to the version %s" % body["id"][:15])


def _replaced(request, stored, text):
    """Everything at once, but never the address one is talking to, and never the last admin."""

    before = store.load_or_empty()
    for name in PLACE + tuple(_ for _ in FILES if file_problem(_, stored.get(_), before)):
        stored.pop(name, None)
        if name in before:
            stored[name] = before[name]
    store.replace_keeping_users(stored, _who(request), text)
    _take_over_users()
    after = store.load_or_empty()
    return {"server": any("server" in options.needs(_) for _ in set(before) | set(after) if before.get(_, "") != after.get(_, ""))}


def reset_everything(request, _):
    stored = collections.OrderedDict((name, value) for name, value in store.load_or_empty().items() if name == "USERS")
    return _replaced(request, stored, "reset everything")


def backup(request, _):
    return store.backup()


def restore(request, body):
    stored, saved_lists = store.from_backup(body.get("content"))
    retval = _replaced(request, stored, "restored from a file")
    lists.put_back(saved_lists, _who(request))
    if saved_lists.get("trails"):
        update_trails()
    return retval


# users

def user_invite(request, body):
    name = (body.get("name") or "").strip()
    admin = body.get("admin") is True
    return {"code": users.invite(name, admin, body.get("networks") or "", _who(request))}


def user_reset(request, body):
    return {"code": users.reset(body.get("name"), _who(request))}


def user_change(request, body):
    name = body.get("name")
    admin = body.get("admin") is True
    users.modify(name, _who(request), admin=admin, networks=body.get("networks") or "")
    _take_over_users(request.session if admin else None, name)      # who gives up his own rights logs in again
    return _users()


def user_remove(request, body):
    users.remove(body.get("name"), _who(request))
    _take_over_users()
    return _users()


def user_log_out(request, body):
    users.log_out(body.get("name"), _who(request))
    return {}


# trails

_update = {"pid": None, "started": None, "ended": None, "failed": False, "again": False}
_update_lock = threading.Lock()


def _update_file(name):
    return os.path.join(store.state_dir(), name)


def _update_output():
    try:
        with open(_update_file("trails-update.log"), "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 3000))
            return f.read().decode("utf8", "replace").replace("\r", "\n")
    except (IOError, OSError):
        return ""


def _follow(wait):
    """`wait` until the update has ended, and start another one when something was saved meanwhile."""

    def run():
        failed = wait() != 0
        with _update_lock:
            again = _update["again"]
            _update.update(pid=None, ended=int(time.time()), failed=failed, again=False)
        if again:
            update_trails()

    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()


def keep_update():
    """The server starts over in place: an update is a process of its own and goes on, and this one's child still."""

    with _update_lock:
        store.write_private(_update_file("trails-update.json"), json.dumps(_update).encode("utf8"))


def take_back_update():
    path = _update_file("trails-update.json")
    try:
        with open(path, "rb") as f:
            kept = json.loads(f.read().decode("utf8"))
        os.unlink(path)
        with _update_lock:
            _update.update((_, kept[_]) for _ in _update)
    except (IOError, OSError, ValueError, KeyError, TypeError):
        return

    def wait():
        try:
            return os.waitpid(kept["pid"], 0)[1]
        except OSError:
            return 0        # not a child of this process: it was not kept by a restart in place

    if kept["pid"]:
        _follow(wait)


def trails_status():
    path = config.TRAILS_FILE or ""
    try:
        stat = os.stat(path)
        changed, size = int(stat.st_mtime), stat.st_size
    except OSError:
        changed = size = None
    with _update_lock:
        running = _update["pid"] is not None
        return {"path": path, "changed": changed, "size": size, "now": int(time.time()), "running": running, "started": _update["started"], "ended": _update["ended"],
                "failed": _update["failed"], "output": _update_output() if _update["started"] else ""}


def update_trails():
    """
    core/update.py in a process of its own, the way the sensor runs it. False when one is running: it has read
    the lists already, so another one follows it.
    """

    with _update_lock:
        if _update["pid"] is not None:
            _update["again"] = True
            return False
        command = [sys.executable, "-B", os.path.join(ROOT_DIR, "core", "update.py"), "-c", config.SETTINGS_FILE]
        # a file and no pipe, which would end the update when the server starts over with new settings
        with open(_update_file("trails-update.log"), "wb") as f:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, cwd=ROOT_DIR)
        _update.update(pid=process.pid, started=int(time.time()), ended=None, failed=False)
    _follow(process.wait)
    return True


def trails_update(request, _):
    update_trails()
    return trails_status()


def trails_state(request, _):
    return trails_status()


def community_report(request, _):
    """What was sent last, or would be, word for word."""

    return dict(community.status(), report=community.report(community.yesterday()))


def list_save(request, body):
    entries = body.get("entries")
    if not isinstance(entries, list) or not all(isinstance(_, str) for _ in entries):
        raise ValueError("no entries in the request")
    kind, kept = body.get("kind"), 0
    if isinstance(body.get("was"), list) and kind in lists.KINDS:
        entries, kept = _merged(entries, body["was"], lists.read(kind)["lists"].get(body.get("name") or kind))
    count = lists.save(kind, body.get("name"), entries, _who(request))
    if kind == "trails":
        update_trails()
    unused = lists.never_match(entries) if kind == "trails" else []
    return dict(lists.read(kind), count=count, kept=kept, unused=unused[:5], title=lists.KINDS[kind].title, hint=lists.KINDS[kind].hint)


# alerts

def _alerts():
    from core import alert
    return {"kinds": notify.KINDS, "channels": [channels.shown(_) for _ in channels.stored()], "status": alert.delivery_status()["channels"], "locked": "ALERT_CHANNELS" in store.locked(),
            "old_webhook": bool(config.ALERT_WEBHOOK_URL)}


def alert_save(request, body):
    channels.save(body.get("channel"), _who(request))
    config.ALERT_CHANNELS = store.effective(store.load_or_empty()).get("ALERT_CHANNELS")
    return _alerts()


def alert_remove(request, body):
    channels.remove(body.get("id"), _who(request))
    config.ALERT_CHANNELS = store.effective(store.load_or_empty()).get("ALERT_CHANNELS")
    return _alerts()


def alert_test(request, body):
    """Send a test now, with what is in the form, and say what the other side answered."""

    from core import alert
    channel = channels.complete(body.get("channel"))
    try:
        notify.send(channel["kind"], channel["settings"], alert.test_message())
    except notify.Failed as ex:
        return {"delivered": False, "answer": ex.text}
    return {"delivered": True}


def alert_mute(request, body):
    return {"entry": channels.mute(body.get("source"), body.get("trail"), _who(request))}


# HTTPS

def certificate(request, body):
    """Make a certificate, or store the pasted one. Switching HTTPS on is another request."""

    return {"path": store_certificate(body.get("pem"), _who(request))}


def store_certificate(pem, who):
    path = os.path.join(store.state_dir(), "server.pem")
    if os.path.exists(path):        # another name: that is a change, which the server takes over and can take back
        path = os.path.join(store.state_dir(), "server-%s.pem" % time.strftime("%Y%m%d-%H%M%S"))
    store.ensure_state_dir()
    trial = path + ".new"
    if not pem:
        import socket
        name = re.sub(r"[^\w.-]", "", socket.gethostname()) or "maltrail"
        command = ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "3650", "-subj", "/CN=%s" % name[:60], "-keyout", "-", "-out", "-"]
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError:
            raise ValueError("'openssl' is not installed on this machine. Paste a certificate and its key instead")
        if result.returncode:
            raise ValueError("the certificate could not be created: %s" % result.stderr.decode("utf8", "replace").strip()[-300:])
        pem = result.stdout.decode("ascii")
    store.write_private(trial, pem.encode("utf8"))
    problem = certificate_problem(trial)
    if problem:
        os.unlink(trial)
        raise ValueError("this %s" % problem)
    os.replace(trial, path)
    store.note(who, "new certificate")
    return path


Action = collections.namedtuple("Action", ("function", "who", "method"))
ANYONE, USER, ADMIN = "anyone", "user", "admin"
ACTIONS = {
    "me": Action(me, ANYONE, "GET"),
    "code": Action(code, ANYONE, "POST"),
    "accept": Action(accept, ANYONE, "POST"),
    "password": Action(own_password, USER, "POST"),
    "all": Action(everything, ADMIN, "GET"),
    "save": Action(save, ADMIN, "POST"),
    "confirm": Action(confirm, ADMIN, "POST"),
    "go-back": Action(go_back, ADMIN, "POST"),
    "reset": Action(reset_everything, ADMIN, "POST"),
    "locate": Action(locate, ADMIN, "POST"),
    "backup": Action(backup, ADMIN, "GET"),
    "restore": Action(restore, ADMIN, "POST"),
    "certificate": Action(certificate, ADMIN, "POST"),
    "user/invite": Action(user_invite, ADMIN, "POST"),
    "user/reset": Action(user_reset, ADMIN, "POST"),
    "user/change": Action(user_change, ADMIN, "POST"),
    "user/remove": Action(user_remove, ADMIN, "POST"),
    "user/logout": Action(user_log_out, ADMIN, "POST"),
    "trails": Action(trails_state, ADMIN, "GET"),
    "trails/update": Action(trails_update, ADMIN, "POST"),
    "community": Action(community_report, ADMIN, "GET"),
    "alert/save": Action(alert_save, ADMIN, "POST"),
    "alert/remove": Action(alert_remove, ADMIN, "POST"),
    "alert/test": Action(alert_test, ADMIN, "POST"),
    "alert/mute": Action(alert_mute, ADMIN, "POST"),
    "list/save": Action(list_save, ADMIN, "POST"),
}


def answer(request):
    """(HTTP status, content, user to log in or None)"""

    try:
        action = ACTIONS.get(request.action)
        if action is None:
            raise Wrong(404, "There is no such request")
        if request.method != action.method:
            raise Wrong(405, "This request must use %s" % action.method)
        if action.who != ANYONE:
            user = _user(request.session)
            if user is None:
                raise Wrong(401, "Please log in")
            if action.who == ADMIN and not user.admin:
                raise Wrong(403, "Only admins can do this")
        body = {}
        if action.method == "POST":
            # A form on another page cannot send this type, and a script there is stopped by its browser
            if request.content_type.split(";")[0].strip().lower() != "application/json" or request.site not in (None, "same-origin", "none"):
                raise Wrong(403, "This request did not come from the Settings page")
            if action.who == ANYONE and len(request.body or "") > MAX_BODY_ANYONE:
                raise Wrong(413, "The request is too long")
            try:
                body = load_json(request.body or "{}")
            except ValueError:
                body = None
            if not isinstance(body, dict):
                raise Wrong(400, "The request is not valid JSON")
        if not managed() and request.action != "me":
            raise Wrong(409, "This server uses the configuration file '%s'. Change the settings there" % config.SETTINGS_FILE)
        retval = action.function(request, body)
        return (200,) + (retval if isinstance(retval, tuple) else (retval, None))
    except Wrong as ex:
        return ex.status, ex.content, None
    except channels.Wrong as ex:
        return 422, {"error": "Please correct the marked fields", "problems": ex.problems}, None
    except store.Refused as ex:
        return 422, {"error": "Nothing was saved", "problems": ex.problems}, None
    except (ValueError, TypeError, AttributeError, KeyError) as ex:
        if not isinstance(ex, ValueError) and config.SHOW_DEBUG:
            import traceback
            traceback.print_exc()
        text = "%s" % ex if isinstance(ex, ValueError) else "The request is not understood"
        return 400, {"error": text[:1].upper() + text[1:]}, None
    except (IOError, OSError) as ex:
        return 500, {"error": "Not saved: %s" % ex}, None
