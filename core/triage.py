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
import sqlite3
import threading
import time
import traceback

from core.settings import config

KINDS = frozenset(("triage", "hidden", "tags", "notes", "aliases", "wl.src", "wl.trail"))
MAX_ITEMS = 50000       # per account, all kinds together
MAX_KEY, MAX_VALUE = 256, 4096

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

def _state(con, account):
    retval = dict((_, {}) for _ in KINDS)
    for kind, key, value in con.execute("SELECT kind, key, value FROM state WHERE account = ?", (account,)):
        if kind in retval:
            retval[kind][key] = json.loads(value)
    return retval

def sync(account, delta=None):
    """Applies `delta` ({kind: {key: value, or None to remove}}) for `account` and returns the
    account's whole state, or None when there is nowhere to keep it (no LOG_DIR) or it failed.
    Malformed parts of a delta are skipped, never stored."""
    try:
        with _lock:
            con = _connect()
            if con is None:
                return None
            try:
                with con:
                    count = con.execute("SELECT COUNT(*) FROM state WHERE account = ?", (account,)).fetchone()[0]
                    for kind, items in (delta or {}).items():
                        if kind not in KINDS or not isinstance(items, dict):
                            continue
                        for key, value in items.items():
                            if len(key) > MAX_KEY:
                                continue
                            if value is None:
                                count -= con.execute("DELETE FROM state WHERE account = ? AND kind = ? AND key = ?", (account, kind, key)).rowcount
                                continue
                            value = json.dumps(value)
                            if len(value) > MAX_VALUE:
                                continue
                            exists = con.execute("SELECT 1 FROM state WHERE account = ? AND kind = ? AND key = ?", (account, kind, key)).fetchone()
                            if not exists:
                                if count >= MAX_ITEMS:
                                    continue
                                count += 1
                            con.execute("INSERT OR REPLACE INTO state VALUES (?, ?, ?, ?, ?)", (account, kind, key, value, int(time.time())))
                return _state(con, account)
            finally:
                con.close()
    except Exception:
        traceback.print_exc()
        return None

if __name__ == "__main__":
    import tempfile
    config.LOG_DIR = tempfile.mkdtemp()
    assert sync("a", {"triage": {"u1": "fp"}, "notes": {"u1": "x&y=1 +%"}})["notes"] == {"u1": "x&y=1 +%"}
    assert sync("a", {"triage": {"u2": "resolved"}})["triage"] == {"u1": "fp", "u2": "resolved"}   # merged, not replaced
    assert sync("a", {"triage": {"u1": None}, "bogus": {"k": 1}, "hidden": []})["triage"] == {"u2": "resolved"}
    assert sync("b")["triage"] == {}                                                                 # per account
    print("ok")
