#!/usr/bin/env python3
# coding: utf-8
"""
Who may log in: the USERS entries of the settings, and the one-time codes that let somebody choose a
password. Shared by the dashboard (core/webconfig.py) and the command line (core/cli.py).

An entry is still name:password_field:uid:networks. An admin has a uid under 1000 and sees everything;
an old entry with uid 0 and networks was limited to those, so it does not get to change the settings.
"""

import base64
import collections
import hashlib
import json
import os
import re
import time

from core import options
from core import password
from core import store

CODES_NAME = "codes.json"
ENDED_NAME = "logged-out.json"
VIEWER_UID = 1000
LIFETIME = {"setup": 7 * 86400, "invite": 7 * 86400, "reset": 86400}
EVERYTHING = ("", "*", "::", "0.0.0.0/0")

User = collections.namedtuple("User", ("name", "field", "uid", "networks", "admin"))


def parse(entry):
    """
    >>> parse("bob:x:0:").admin, parse("eve:x:1000:10.0.0.0/8,10.9.0.1").networks, parse("old:x:0:10.0.0.0/8").admin, parse("junk")
    (True, '10.0.0.0/8,10.9.0.1', False, None)
    """

    parts = re.sub(r"\s", "", entry).split(":", 3)
    if len(parts) != 4 or not parts[0]:
        return None
    name, field, uid, networks = parts
    uid = int(uid) if re.match(r"\A[0-9]{1,9}\Z", uid) else None
    networks = "" if networks in EVERYTHING else networks
    return User(name, field, uid, networks, uid is not None and uid < VIEWER_UID and not networks)


def everyone(entries):
    return [_ for _ in (parse(entry) for entry in entries or ()) if _]


def stored():
    try:
        content = store.load_or_empty()
    except ValueError:
        content = store.last_good()[1]      # what the server runs with then, see store.read()
    return everyone(store.effective(content).get("USERS"))


def _entry(name, field, admin, networks=""):
    return "%s:%s:%d:%s" % (name, field, 0 if admin else VIEWER_UID, "" if admin else networks)


def name_problem(name):
    if not re.match(r"\A[\w.@-]{1,64}\Z", name or ""):
        return "the username can have 1 to 64 letters, digits and . _ @ -"


def networks_problem(networks):
    """What login understands: addresses, networks and ranges, IPv4."""

    import ipaddress
    for item in [_.strip() for _ in re.split(r"[,;\s]+", networks or "") if _.strip()]:
        try:
            if "-" in item:
                low, high = [ipaddress.IPv4Address(_) for _ in item.split("-")]
                if not 0 <= int(high) - int(low) <= 65536:
                    return "'%s' is not a usable range" % item
            else:
                ipaddress.IPv4Network(item, strict=False)
        except ValueError:
            return "'%s' is not an IPv4 address, network or range, e.g. 192.168.1.0/24" % item


def field_problem(field):
    """A password field made in a browser: only today's form, no weaker than ours, and not the published one."""

    parsed = password.parse(field)
    if not parsed or not re.match(r"\Apbkdf2-sha256\$[0-9]{1,8}\$[0-9a-f]{32,128}\$[0-9a-f]{64}\Z", field) or not password.ITERATIONS <= int(field.split("$")[1]) <= 100 * password.ITERATIONS:
        return "not a password this version can store"
    if password.is_published(field):
        return "this is a well-known default password, choose another one"


def password_problem(text):
    if len(text) < 8:
        return "the password must have at least 8 characters"
    if text == "changeme!":
        return "this is a well-known default password, choose another one"


def _change(function, who, text, first=False):
    """function([User]) -> [entry], in one step with everybody else's changes."""

    def changes(before):
        entries = [_ for _ in before.get("USERS") or []]
        if first and any(_.admin for _ in everyone(entries)):
            raise ValueError("an admin account already exists")
        after = function([(entry, parse(entry)) for entry in entries])
        if any(_.admin for _ in everyone(entries)) and not any(_.admin for _ in everyone(after)):
            raise ValueError("this is the last admin, and at least one is needed to change the settings")
        return {"USERS": after or None}

    store.change(changes, who, text)


def _must_exist(name):
    if name not in [_.name for _ in stored()]:
        raise ValueError("the user '%s' does not exist" % name)


def add(name, field, admin, networks, who, first=False):
    problem = name_problem(name) or networks_problem(networks)
    if problem:
        raise ValueError(problem)
    networks = ",".join(_ for _ in re.split(r"[,;\s]+", networks or "") if _)

    def function(entries):
        if name in [user.name for _, user in entries if user]:
            raise ValueError("the user '%s' already exists" % name)
        return [entry for entry, _ in entries] + [_entry(name, field, admin, networks)]

    _change(function, who, "added user %s (%s)" % (name, "admin" if admin else "viewer"), first)


def remove(name, who):
    pending = [digest for digest, code in _codes().items() if code.get("name") == name]
    if name in [_.name for _ in stored()]:
        _change(lambda entries: [entry for entry, user in entries if not user or user.name != name], who, "removed user %s" % name)
    elif not pending:
        raise ValueError("the user '%s' does not exist" % name)
    _drop_codes(lambda code: code.get("name") == name or _made_by(code, name))


def _made_by(code, name):
    """A link this admin made on the page: used after they are not one any more, it was their way back in."""

    who = code.get("by") or ""
    return who.startswith(name + "(") and not who.endswith("(command line)")


def modify(name, who, field=None, admin=None, networks=None, first=False):
    _must_exist(name)
    problem = networks_problem(networks) if networks else None
    if problem:
        raise ValueError(problem)
    if networks is not None:
        networks = ",".join(_ for _ in re.split(r"[,;\s]+", networks) if _)

    def function(entries):
        retval = []
        for entry, user in entries:
            if user and user.name == name:
                if admin is None and networks is None:      # the rest of an old entry stays as it is
                    parts = re.sub(r"\s", "", entry).split(":", 3)
                    entry = ":".join([parts[0], field or parts[1]] + parts[2:])
                else:
                    entry = _entry(name, field or user.field, user.admin if admin is None else admin, user.networks if networks is None else networks)
            retval.append(entry)
        return retval

    what = [_ for _ in ("password" if field else "", "admin" if admin else "viewer" if admin is not None else "", "networks" if networks is not None else "") if _]
    _change(function, who, "changed user %s (%s)" % (name, ", ".join(what)), first)
    if admin is False:
        _drop_codes(lambda code: _made_by(code, name))
    if field:
        _drop_codes(lambda code: code.get("name") == name)      # a link for a new password, still unused


# ---- log out ----

_ended = [None, {}]


def ended(name):
    """Sessions of this user from before this moment are over. Asked on every request, so the file is read once."""

    path = os.path.join(store.state_dir(), ENDED_NAME)
    try:
        now = os.stat(path).st_mtime_ns
    except OSError:
        return 0
    if _ended[0] != (path, now):
        try:
            with open(path, "rb") as f:
                _ended[1] = json.loads(f.read().decode("utf8"))
        except ValueError:
            _ended[1] = None
        _ended[0] = (path, now)
    # not known who: then everybody, else no request of a logged in user was answered any more
    return _ended[1].get(name, 0) if isinstance(_ended[1], dict) else now / 1e9


def log_out(name, who):
    _must_exist(name)
    path = os.path.join(store.state_dir(), ENDED_NAME)
    store.ensure_state_dir()
    with store.lock():
        try:
            with open(path, "rb") as f:
                content = json.loads(f.read().decode("utf8"))
        except (IOError, OSError, ValueError):
            content = {}
        content[name] = time.time()
        store.write_private(path, json.dumps(content).encode("utf8"))
    store.note(who, "logged %s out" % name)


# ---- one-time codes ----

def _path():
    return os.path.join(store.state_dir(), CODES_NAME)


def _codes():
    """{sha256(code): {"kind", "name", "admin", "networks", "expires"}} of those still good."""

    try:
        with open(_path(), "rb") as f:
            codes = json.loads(f.read().decode("utf8"))
        return dict((digest, code) for digest, code in codes.items() if code["expires"] > time.time())
    except (IOError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _change_codes(function):
    store.ensure_state_dir()
    with store.lock():
        codes = _codes()
        retval = function(codes)
        store.write_private(_path(), json.dumps(codes).encode("utf8"))
        return retval


def _drop_codes(matches):
    if any(matches(_) for _ in _codes().values()):
        _change_codes(lambda codes: [codes.pop(digest) for digest in list(codes) if matches(codes[digest])])


def _digest(code):
    return hashlib.sha256(re.sub(r"[^A-Z0-9]", "", (code or "").upper()).encode("utf8")).hexdigest()


def _new_code(kind, name=None, admin=True, networks="", who=None):
    """60 random bits, written so that it can be read out: K7QF-92MD-ABCD"""

    code = base64.b32encode(os.urandom(10)).decode("ascii")[:12]
    record = {"kind": kind, "name": name, "admin": admin, "networks": networks, "expires": int(time.time()) + LIFETIME[kind], "by": who}

    def function(codes):
        for digest in [_ for _ in codes if name and codes[_].get("name") == name]:
            del codes[digest]       # a newer link replaces the older one
        codes[_digest(code)] = record

    _change_codes(function)
    return "-".join(code[_:_ + 4] for _ in range(0, 12, 4))


def setup_code():
    """For the first admin. Only while there is none."""

    if any(_.admin for _ in stored()):
        raise ValueError("an admin account already exists")
    return _new_code("setup")


def invite(name, admin, networks, who):
    problem = name_problem(name) or networks_problem(networks)
    if problem:
        raise ValueError(problem)
    if name in [_.name for _ in stored()]:
        raise ValueError("the user '%s' already exists" % name)
    code = _new_code("invite", name, bool(admin), "" if admin else networks or "", who)
    store.note(who, "invited %s (%s)" % (name, "admin" if admin else "viewer"))
    return code


def reset(name, who):
    _must_exist(name)
    code = _new_code("reset", name, who=who)
    store.note(who, "made a link for a new password of %s" % name)
    return code


def invited():
    return sorted((dict(code) for code in _codes().values() if code["kind"] == "invite"), key=lambda _: _["name"])


def check_code(code):
    """What a code is for, or None."""

    record = _codes().get(_digest(code))
    if record and record["kind"] == "setup" and any(_.admin for _ in stored()):
        return None
    return record


def accept(code, name, field):
    """Use a code up. Returns the user's name."""

    record = check_code(code)
    if record is None:
        raise ValueError("this link has expired or was already used, ask an admin for a new one")
    problem = field_problem(field)
    if problem:
        raise ValueError(problem)
    name = record["name"] or name
    if name_problem(name):
        raise ValueError(name_problem(name))

    # taken first: two requests with the same code must not both get a user
    if not _change_codes(lambda codes: codes.pop(_digest(code), None)):
        raise ValueError("this link was already used")
    try:
        if record["kind"] == "reset":
            modify(name, name, field=field)
        elif record["kind"] == "setup" and name in [_.name for _ in stored()]:
            modify(name, name, field=field, admin=True, networks="", first=True)
        else:
            add(name, field, record["admin"], record["networks"], name, first=record["kind"] == "setup")
    except Exception:
        _change_codes(lambda codes: codes.__setitem__(_digest(code), record))
        raise
    if record["kind"] == "setup":
        _drop_codes(lambda _: _["kind"] == "setup")
    return name


def from_environment():
    """
    MALTRAIL_ADMIN_PASSWORD (or a file named in MALTRAIL_ADMIN_PASSWORD_FILE, as Docker secrets are):
    the user 'admin' has this password, for an installation nobody clicks through.
    """

    text = os.environ.get("MALTRAIL_ADMIN_PASSWORD")
    path = os.environ.get("MALTRAIL_ADMIN_PASSWORD_FILE")
    if not text and path:
        with open(path, encoding="utf8") as f:
            text = f.read().strip()
    if not text:
        return None
    problem = password_problem(text)
    if problem:
        raise ValueError("MALTRAIL_ADMIN_PASSWORD: %s" % problem)
    current = [_ for _ in stored() if _.name == "admin"]
    if not current:
        add("admin", password.make(text), True, "", "environment")
    elif not password.is_password(current[0].field, text) or not current[0].admin:
        modify("admin", "environment", field=password.make(text), admin=True, networks="")
    return "admin"


def link(code):
    return "%s/settings#code=%s" % (dashboard(), code)


def dashboard(raw=None):
    """
    How this dashboard is reached. With no DASHBOARD_URL it is made from the listen address, and when that
    is everywhere the routing table is asked for this machine's own (nothing is sent).
    """

    raw = raw or store.effective(store.load_or_empty())
    if raw.get("DASHBOARD_URL"):
        return raw["DASHBOARD_URL"].rstrip("/")
    host = raw.get("HTTP_ADDRESS") or "0.0.0.0"
    if host in ("0.0.0.0", "::"):
        import socket
        if os.path.exists("/.dockerenv"):
            return "%s://localhost:%s" % ("https" if options.truth("%s" % raw.get("USE_SSL")) else "http", raw.get("HTTP_PORT"))      # its own address is of no use outside
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))
            host = s.getsockname()[0]
            s.close()
        except OSError:
            host = "127.0.0.1"
    elif ":" in host:
        host = "[%s]" % host
    return "%s://%s:%s" % ("https" if options.truth("%s" % raw.get("USE_SSL")) else "http", host, raw.get("HTTP_PORT") or options.get("HTTP_PORT").default)
