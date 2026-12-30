#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission

Per-account dashboard state - triage status, hidden threats, tags, notes, IP aliases and the view
whitelist - kept on the server, so it follows the analyst to another browser or machine.

Stored per item, and changed per item: a client sends only what it changed ({kind: {key: value or
None}}), and gets the whole merged state back. Two tabs marking two different alerts both stick;
saving one tab's whole copy would silently undo the other's.
"""

import json
import os
import re
import sqlite3
import threading
import time
import traceback

from core.common import load_json
from core.settings import config

KINDS = frozenset(("triage", "hidden", "tags", "notes", "aliases", "wl.src", "wl.trail"))
MAX_ITEMS = 50000       # per account, all kinds together
MAX_BYTES = 16 * 1024 * 1024    # per account: with USERS unset everyone shares one, and 50k items of 4 KB were ~220 MB
MAX_KEY, MAX_VALUE = 4096, 4096  # characters
MAX_DELTA = 4 * 1024 * 1024

_lock = threading.Lock()   # ponytail: one lock for every account; a dashboard save is a few rows

def _path():
    return os.path.join(config.LOG_DIR, "triage.sqlite") if getattr(config, "LOG_DIR", None) else None

def _connect():
    path = _path()
    if not path:
        return None
    con = sqlite3.connect(path, timeout=10)
    con.execute("CREATE TABLE IF NOT EXISTS state (account TEXT, kind TEXT, key TEXT, value TEXT, updated INTEGER, PRIMARY KEY(account, kind, key))")
    return con

def parse(text):
    """A client's delta as a dict, or None."""
    if not text or len(text) > MAX_DELTA:
        return None
    try:
        value = load_json(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None

def _state(con, account):
    retval = dict((_, {}) for _ in KINDS)
    for kind, key, value in con.execute("SELECT kind, key, value FROM state WHERE account = ?", (account,)):
        if kind in retval:
            retval[kind][key] = json.loads(value)
    return retval

def sync(account, delta=None, refused=None):
    """Applies `delta` ({kind: {key: value, or None to remove}}) for `account` and returns the
    account's whole state, or None when there is nowhere to keep it (no LOG_DIR) or it failed.
    Malformed parts of a delta are skipped, never stored; the keys of values that were too big or
    over the account's budget go into `refused` ({kind: [key]}), so the client keeps them locally
    instead of adopting a state without them."""
    refused = {} if refused is None else refused
    try:
        with _lock:
            con = _connect()
            if con is None:
                return None
            try:
                with con:
                    count, size = con.execute("SELECT COUNT(*), IFNULL(SUM(LENGTH(value)), 0) FROM state WHERE account = ?", (account,)).fetchone()
                    for kind, items in (delta or {}).items():
                        if kind not in KINDS or not isinstance(items, dict):
                            continue
                        for key, value in items.items():
                            # without a login everybody shares one account: a number as a tag left the page empty for all
                            if len(key) > MAX_KEY or not (value is None or (value == 1 if kind in ("hidden", "wl.src", "wl.trail") else isinstance(value, str))):
                                continue
                            old = con.execute("SELECT LENGTH(value) FROM state WHERE account = ? AND kind = ? AND key = ?", (account, kind, key)).fetchone()
                            if value is None:
                                if old:
                                    con.execute("DELETE FROM state WHERE account = ? AND kind = ? AND key = ?", (account, kind, key))
                                    count, size = count - 1, size - old[0]
                                continue
                            # characters, not ASCII escapes: a 1000-character Cyrillic note was 6000
                            value = json.dumps(value, ensure_ascii=False)
                            grows = len(value) - (old[0] if old else 0)
                            if len(value) > MAX_VALUE or (not old and count >= MAX_ITEMS) or (grows > 0 and size + grows > MAX_BYTES):
                                refused.setdefault(kind, []).append(key)
                                continue
                            count, size = count + (0 if old else 1), size + grows
                            con.execute("INSERT OR REPLACE INTO state VALUES (?, ?, ?, ?, ?)", (account, kind, key, value, int(time.time())))
                return _state(con, account)
            finally:
                con.close()
    except Exception:
        traceback.print_exc()
        return None

def false_positives():
    """The ids of the threats somebody marked as a false positive, of every account."""

    try:
        with _lock:
            if not _path() or not os.path.isfile(_path()):
                return set()
            con = _connect()
            try:
                return set(_[0] for _ in con.execute("SELECT key FROM state WHERE kind = 'triage' AND value = ?", (json.dumps("fp"),)))
            finally:
                con.close()
    except sqlite3.Error:
        return set()

if __name__ == "__main__":
    import tempfile
    config.LOG_DIR = tempfile.mkdtemp()
    assert sync("a", {"triage": {"u1": "fp"}, "notes": {"u1": "x&y=1 +%"}})["notes"] == {"u1": "x&y=1 +%"}
    assert sync("a", {"triage": {"u2": "resolved"}})["triage"] == {"u1": "fp", "u2": "resolved"}   # merged, not replaced
    assert sync("a", {"triage": {"u1": None}, "bogus": {"k": 1}, "hidden": []})["triage"] == {"u2": "resolved"}
    assert sync("a", {"tags": {"u": 5}, "hidden": {"u": 1, "v": "<b>"}, "notes": {"w": ["x"]}})["tags"] == {} and sync("a")["hidden"] == {"u": 1} and "w" not in sync("a")["notes"]
    assert sync("b")["triage"] == {}                                                                 # per account
    refused = {}
    assert "u3" not in sync("a", {"notes": {"u3": "x" * (MAX_VALUE + 1), "u4": u"ж" * 2000}}, refused)["notes"] and refused == {"notes": ["u3"]}
    assert parse("[" * 10000 + "]" * 10000) is None and parse('{"notes": {"u": "[[[[[[[[[[[["}}') == {"notes": {"u": "[[[[[[[[[[[["}}
    print("ok")
