#!/usr/bin/env python3
# coding: utf-8
"""
The lists somebody keeps himself: own trails, own whitelist, ignore rules. Edited in the dashboard and
with `maltrail list`, kept as plain text files in the state directory.

Somebody who already has such files elsewhere (USER_WHITELIST and so on) keeps them. The first edit
here copies their entries over, and from then on the copy counts. Only lines that are entries are ever
shown: the path is a setting, and a setting must not become a way to read other files.
"""

import collections
import glob
import ipaddress
import os
import re
import time

from core import meta
from core import options
from core import store

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_ENTRIES = 200000

# option, where it is kept, what one entry is
Kind = collections.namedtuple("Kind", ("option", "place", "title", "hint"))
KINDS = collections.OrderedDict((
    ("whitelist", Kind("USER_WHITELIST", "whitelist.txt", "Whitelist", "192.168.1.0/24, 8.8.8.8 or example.com")),
    ("ignore", Kind("USER_IGNORELIST", "ignore.txt", "Ignore rules", "192.168.1.0/24;*;*;22")),
    ("trails", Kind("CUSTOM_TRAILS_DIR", "trails", "Custom trails", "evil.example, 203.0.113.9, 203.0.113.0/24 or evil.example/login.php")),
))
DEFAULT_NAME = "own"

_HOST = r"[^\s;,:/#'\"\x00-\x20]+"


def _is_network(text):
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def entry_problem(kind, entry):
    """
    >>> entry_problem("whitelist", "10.0.0.0/8"), entry_problem("trails", "http://evil.example/a.php"), entry_problem("ignore", "*;*;*;22")
    (None, None, None)
    >>> [bool(entry_problem(*_)) for _ in (("whitelist", "root:x:0:0:root:/root:/bin/bash"), ("ignore", "10.0.0.0/33;*;*;*"), ("trails", "PasswordAuthentication no"), ("trails", "10.0.0.0/8"), ("trails", "2001:db8::/64"), ("whitelist", "1.2.3.4-1.2.3.9"), ("whitelist", "*example.com"), ("trails", "com"), ("whitelist", "0.0.0.0/0"))]
    [True, True, True, True, True, True, True, True, True]
    """

    entry = entry.strip()
    if len(entry) > 1000:
        return "is too long"
    if kind == "ignore":
        parts = re.sub(r"\s+", "", entry).split(";")
        if len(parts) != 4:
            return "must have four parts, such as 192.168.1.0/24;*;*;22"
        for host in (parts[0], parts[2]):
            low, _, high = host.partition("-")
            if not (host == "*" or _is_network(host) or (high and _is_network(low) and "/" not in host and (_is_network(high) or re.match(r"\A[0-9]{1,3}\Z", high)))):
                return "'%s' is not an address, a network or a range" % host
        for port in (parts[1], parts[3]):
            if not re.match(r"\A(\*|-|[0-9]{1,5}(-[0-9]{1,5})?)\Z", port) or any(int(_) > 65535 for _ in re.findall(r"[0-9]+", port)):
                return "'%s' is not a port or a range of ports" % port
        if parts == ["*"] * 4:
            return "would ignore every event"
        return None
    if _is_network(entry):
        if entry.endswith("/0"):
            return "would match every address"
        # own trails are matched one address at a time, see core/custom_trails.py
        if kind == "trails" and ipaddress.ip_network(entry, strict=False).num_addresses > (65536 if ":" not in entry else 1):
            return "is too big a network for a trail, an IPv4 network from /16 to /32 is possible"
        return None
    if kind == "trails":
        entry = re.sub(r"\A\w+://", "", entry)
        if not re.match(r"\A[^\s;,#'\"\x00-\x20]+\Z", entry):
            return "is not a domain, an address, a network or a URL"
        host, _, path = entry.partition("/")
        host = host.partition(":")[0]
        if (not host and path) or (host and _is_network(host)):
            return None
    else:
        host = entry
        if re.match(r"\A[a-z0-9_-]+\Z", host, re.I):
            return None         # 'lan', 'corp'
    if not re.match(r"\A(\*?\.)?([a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}\.?\Z", host, re.I) or re.match(r"\A[0-9.-]+\Z", host):
        return "is not a domain, an address%s" % (" or a network" if kind == "whitelist" else ", a network or a URL")


def own_path(kind):
    return os.path.join(store.state_dir(), KINDS[kind].place)


def _configured(kind):
    path = store.effective(store.load_or_empty()).get(KINDS[kind].option)
    return os.path.abspath(os.path.join(ROOT_DIR, os.path.expanduser(path))) if path else None


def _entries(kind, path):
    """(entries, how many lines are none)"""

    good, bad = [], 0
    try:
        with open(path, "rb") as f:
            for line in f.read().decode("utf8", "replace").split("\n"):
                line = re.sub(r"\s*#.*", "", line).strip()
                if line:
                    if entry_problem(kind, line):
                        bad += 1
                    else:
                        good.append(line)
    except (IOError, OSError):
        pass
    return good, bad


def read(kind):
    """{"lists": {name: [entry]}, "path": where from, "own": is that ours, "odd": lines that are no entries}"""

    path, bad = _configured(kind) or own_path(kind), 0
    lists = collections.OrderedDict()
    for filename in sorted(glob.glob(os.path.join(path, "*.txt"))) if kind == "trails" else [path]:
        name = os.path.splitext(os.path.basename(filename))[0] if kind == "trails" else kind
        lists[name], odd = _entries(kind, filename)
        bad += odd
    return {"lists": lists, "path": path, "own": path == own_path(kind), "odd": bad}


def _check_name(kind, name):
    if kind == "trails" and not re.match(r"\A\w[\w-]{0,39}\Z", name or ""):
        raise ValueError("the name of a list can have 1 to 40 letters, digits, _ and -")


def _check_locked(kind):
    if KINDS[kind].option in store.locked():
        raise ValueError("the list '%s' is set by the environment variable MALTRAIL_%s" % (KINDS[kind].title, KINDS[kind].option))


def checked(kind, entries):
    """The entries as they are stored, or a ValueError that names the wrong ones."""

    seen = collections.OrderedDict((re.sub(r"\s+", " ", meta.refang(_) if kind != "ignore" else _).strip(), None) for _ in entries)
    entries = [_ for _ in seen if _ and not _.startswith("#")]
    if len(entries) > MAX_ENTRIES:
        raise ValueError("a list can have at most %d entries" % MAX_ENTRIES)
    wrong = [(entry, entry_problem(kind, entry)) for entry in entries]
    wrong = ["'%s' %s" % _ for _ in wrong if _[1]]
    if wrong:
        raise ValueError("%s%s" % ("; ".join(wrong[:5]), " (and %d more)" % (len(wrong) - 5) if len(wrong) > 5 else ""))
    return entries


def save(kind, name, entries, who):
    """
    Replace one list. An empty one of own trails is removed. Returns the number of entries.
    `name` says what an event of own trails is called, the other kinds have only one list.
    """

    if kind not in KINDS:
        raise ValueError("there is no list '%s'" % kind)
    _check_name(kind, name)
    _check_locked(kind)

    entries = checked(kind, entries)
    present = read(kind)
    store.ensure_state_dir()
    lists = {} if present["own"] else dict(present["lists"])
    lists[name if kind == "trails" else kind] = entries
    if kind == "trails":
        if not os.path.isdir(own_path(kind)):
            os.mkdir(own_path(kind), 0o700)
        for each, content in lists.items():
            path = os.path.join(own_path(kind), "%s.txt" % each)
            if content:
                _write(path, content)
            elif os.path.isfile(path):
                os.unlink(path)
        os.utime(own_path(kind))
    else:
        _write(own_path(kind), entries)

    # the option says where, the revision makes the sensor and the server read the file again
    changes = {KINDS[kind].option: own_path(kind)}
    if kind != "trails":
        changes["LISTS_REVISION"] = "%d" % (time.time() * 1000)
    store.change(changes, who, "%s changed (%d entries)" % (KINDS[kind].title if kind != "trails" else "%s '%s'" % (KINDS[kind].title, name), len(entries)))
    return len(entries)


def never_match(entries):
    """Own trails that are on a whitelist as well. The trail update leaves those out."""

    from core.common import check_whitelisted
    own = set(_.lower() for _ in read("whitelist")["lists"]["whitelist"])
    return [_ for _ in entries if _.lower() in own or check_whitelisted(_.lower())]


def _write(path, entries):
    store.write_private(path, ("\n".join(entries) + "\n" if entries else "").encode("utf8"))


def everything():
    """For a backup: {kind: {name: [entry]}} of the lists that are kept here."""

    return dict((kind, _["lists"]) for kind, _ in ((kind, read(kind)) for kind in KINDS) if _["own"] and any(_["lists"].values()))


def check_saved(saved):
    """Before anything of a backup is put in place."""

    for kind in saved:
        if kind not in KINDS:
            raise ValueError("there is no list '%s'" % kind)
        _check_locked(kind)
        for name, entries in saved[kind].items():
            _check_name(kind, name)
            checked(kind, entries)


def put_back(saved, who):
    for kind in saved:
        gone = [_ for _ in read(kind)["lists"] if _ not in saved[kind]] if kind == "trails" else []
        for name, entries in list(saved[kind].items()) + [(_, []) for _ in gone]:
            save(kind, name, entries, who)


assert all(_.option in options.BY_NAME for _ in KINDS.values())
