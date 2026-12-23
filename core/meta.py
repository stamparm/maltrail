#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""


import os
import re
import socket
import sqlite3
import traceback

# Condensed "observable" store (LOG_DIR/meta.sqlite): one cumulative aggregate row per distinct
# thing seen on the wire - a domain OR an IP - with first_seen / last_seen / count. It answers
# "have I EVER seen this, since when, how often" (novelty + retro-hunt of newly-known IOCs against
# pre-detection traffic) WITHOUT storing raw traffic.
#
# This is the READ side only. The sensor (sensor/src/meta.rs) writes and prunes the store; the
# server serves /meta from it with lookup(). The file's shape is the contract between the two: WITHOUT ROWID, IPs as 4/16-byte BLOBs and domains as TEXT, a rollback journal rather
# than WAL, world-readable - the sensor writes it as root and the server usually reads it as a
# non-root user, so the read side opens it truly read-only (URI mode=ro).

# flags byte: bit0 = kind (0=ip, 1=dns); bits1-2 = scope (0=n/a, 1=local, 2=remote)
FLAG_DNS = 0x1
SCOPE_LOCAL = 0x1
SCOPE_REMOTE = 0x2
_SCOPE_NAME = {0: "", SCOPE_LOCAL: "local", SCOPE_REMOTE: "remote"}

_V4_RE = re.compile(r"\A\d{1,3}(?:\.\d{1,3}){3}\Z")

# module state (set by configure())
_db_path = None

# seconds a read waits for the sensor's write lock before answering Busy
_TIMEOUT = 5


def configure(db_path, enabled=False):
    """Point lookup() at the store. `enabled` is accepted for compatibility and ignored: there is
    nothing here to enable, the sensor is the writer."""
    global _db_path
    _db_path = db_path


def _pack_lookup(observable):
    """A user-supplied observable string -> (storage key, kind). IP if it parses, else domain TEXT."""
    if ":" in observable:
        try:
            return sqlite3.Binary(socket.inet_pton(socket.AF_INET6, observable)), "ip"
        except Exception:
            pass
    elif _V4_RE.match(observable):
        try:
            return sqlite3.Binary(socket.inet_aton(observable)), "ip"
        except Exception:
            pass
    return observable, "dns"


MAX_NAMES_UNDER = 2000      # looked at one by one for a domain, a tunnel has thousands

_REFANG = ((re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.I), "."),
           (re.compile(r"\[:\]|\[://\]", re.I), lambda m: m.group(0)[1:-1]),
           (re.compile(r"\Ah(?:xx|\*\*|00)p(s?)(?=\[?:)", re.I), r"http\1"))
_DOMAIN_RE = re.compile(r"\A(?=.{1,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}\Z")


def refang(value):
    """
    >>> refang("hxxps://evil[.]com/x")
    'https://evil.com/x'
    """

    for regex, replacement in _REFANG:
        value = regex.sub(replacement, value)
    return value


def normalize(observable):
    """What an analyst pastes -> the key the store holds, or None when it is not an address or a name.

    IOC lists come defanged (evil[.]com, hxxps://evil[.]com/x, 1.2.3[.]4), as URLs, in mixed case,
    with ports: the store holds bare lower-case names and canonical addresses. Measured against
    tripice's store: of `oast.fun`, `OAST.fun`, `oast[.]fun`, `hxxps://oast[.]fun/x` and
    `https://oast.fun/`, only the first was found before this.

    >>> [normalize(_) for _ in ("OAST.fun", "oast[.]fun", "hxxps://oast[.]fun/x?a=1", "<1.2.3[.]4>", "[2001:db8::1]:443", "evil.com:8080", "not an ioc", "5.6.0.0/16")]
    ['oast.fun', 'oast.fun', 'oast.fun', '1.2.3.4', '2001:db8::1', 'evil.com', None, None]
    """
    value = refang((observable or "").strip().strip("<>\"'`,;"))
    if "://" in value:
        value = value.split("://", 1)[1]
        value = re.split(r"[/?#]", value, 1)[0]
        value = value.rsplit("@", 1)[-1]
    value = value.strip().rstrip(".").lower()
    if value.startswith("[") and "]" in value:          # [v6] or [v6]:port
        value = value[1:value.index("]")]
    elif value.count(":") == 1:                         # host:port or v4:port
        value = value.split(":")[0]
    if ":" in value:
        try:
            return socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, value))
        except Exception:
            return None
    if _V4_RE.match(value):
        try:
            return socket.inet_ntoa(socket.inet_aton(value))
        except Exception:
            return None
    return value if _DOMAIN_RE.match(value) and not value.replace(".", "").isdigit() else None


def _ro_uri(path):
    return "file:" + os.path.abspath(path).replace("?", "%3F").replace("#", "%23") + "?mode=ro"


class Busy(Exception):
    """The store is there but cannot be read right now (a fold holds it, or a hot journal is waiting
    for the sensor to roll it back). Not the same answer as "never seen"."""


def _connect(db_path=None):
    """A connection in one read snapshot (BEGIN; close() ends it), None when there is no store; Busy
    when there is one that cannot be read."""
    db_path = db_path or _db_path
    if db_path is None or not os.path.exists(db_path):
        return None
    # The sensor writes this as root; the server usually reads it as a NON-root user. A truly read-only
    # open (URI mode=ro) needs no write access to the DB or any journal sidecar -> works across that uid
    # split. But a mode=ro connection cannot roll back a hot journal (a writer killed mid-transaction),
    # so every read fails with "attempt to write a readonly database" until the sensor opens it again:
    # a plain open does the rollback when it may (same user / writable).
    error = None
    for opener in (lambda: sqlite3.connect(_ro_uri(db_path), uri=True, timeout=_TIMEOUT, isolation_level=None),
                   lambda: sqlite3.connect(db_path, timeout=_TIMEOUT, isolation_level=None)):
        con = None
        try:
            con = opener()
            # One snapshot for everything read through this connection: the main and the delta table
            # are read by separate statements, and a fold committing in between would make a key that
            # was only in the delta read as never seen.
            con.execute("BEGIN")
            con.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            return con
        except Exception as ex:
            error = ex
            if con is not None:
                con.close()
            if "readonly" not in str(ex):   # locked: the plain open would only wait as long again
                break
    raise Busy(str(error))


def _query(db_path, default, function):
    """function(con) in one snapshot; `default` when there is no store, Busy when it cannot be read."""
    con = _connect(db_path)
    if con is None:
        return default
    try:
        return function(con)
    except sqlite3.OperationalError as ex:   # locked, busy, a hot journal: the store, not the question
        raise Busy(str(ex))
    except Exception:
        traceback.print_exc()
        return default
    finally:
        con.close()


def _columns(con, table):
    """The table's column names, or an empty set when it does not exist (PRAGMA: any SQLite)."""
    return set(row[1] for row in con.execute("PRAGMA table_info(%s)" % table))


def _render_address(value):
    value = bytes(value or b"")
    try:
        if len(value) == 4:
            return socket.inet_ntoa(value)
        if len(value) == 16:
            return socket.inet_ntop(socket.AF_INET6, value)
    except Exception:
        pass
    return None


def _read(con, key):
    """The main row and the unfolded delta rows of one key, combined the way the sensor's fold
    combines them (sensor/src/meta.rs:FOLD_CHUNK_SQL). Plain SELECTs and Python arithmetic: opening the
    store at all needs SQLite 3.8.2 (WITHOUT ROWID), and the system SQLite a server links may be older than
    upsert (3.24) or row values (3.15), so neither is used here."""
    main_cols = _columns(con, "observables")
    if not main_cols:
        return None
    v2 = "days" in main_cols
    row = con.execute("SELECT flags, first_seen, last_seen, count%s FROM observables WHERE observable = ?" % (", peer, days" if v2 else ""), (key,)).fetchone()  # nosec B608 (literal column list)
    delta_cols = _columns(con, "observables_delta")
    delta = []
    if delta_cols:
        delta = con.execute("SELECT flags, first_seen, last_seen, count%s FROM observables_delta WHERE observable = ?" % (", peer" if "peer" in delta_cols else ""), (key,)).fetchall()  # nosec B608
    if row is None and not delta:
        return None
    flags, first_seen, last_seen, count = row[:4] if row else (delta[0][0], delta[0][1], delta[0][2], 0)
    peer, peer_seen = (row[4], last_seen) if (row and v2 and row[4] is not None) else (None, -1)
    for d in delta:
        flags, first_seen, last_seen, count = max(flags, d[0]), min(first_seen, d[1]), max(last_seen, d[2]), count + d[3]
        if len(d) > 4 and d[4] is not None and d[2] >= peer_seen:
            peer, peer_seen = d[4], d[2]
    retval = {"flags": flags, "first_seen": first_seen, "last_seen": last_seen, "count": count}
    if v2:
        delta_days = set(d[2] // 86400 for d in delta)
        if row:
            retval["days"] = (row[5] or 0) + len(delta_days) - (1 if row[2] // 86400 in delta_days else 0)
        else:
            retval["days"] = len(delta_days)
        retval["peer"] = _render_address(peer)
    return retval


def lookup(observable, under=False):
    """Read side (/meta): O(1) PK lookup. Returns dict or None. `under` counts the names below a domain in.

    A store the sensor wrote with schema 2 also answers `days` (distinct UTC days seen on) and `peer`
    (the latest local host on the other side); a v1 store keeps answering the v1 shape."""
    observable = normalize(observable)
    if not observable:
        return None
    if under:
        return lookup_many([observable])[0]["row"]
    return _query(None, None, lambda con: _lookup_with(con, observable))


def available():
    """Is there a store to answer from? A batch answer of all-misses means something else without one."""
    return bool(_db_path) and os.path.isfile(_db_path)


def lookup_many(observables, limit=1000):
    """Batch lookup: [{"observable": as given, "key": normalized or None, "row": dict or None}].

    A listed domain also matches every name below it, so those count too: a report says evil.com where the
    network talked to cdn.evil.com. Such a row has the latest of them in "names" and how many in "names_total"."""
    wanted, seen = [], set()
    for raw in observables:
        if len(wanted) >= limit:
            break
        raw = (raw or "").strip()
        if raw and raw not in seen:
            seen.add(raw)
            wanted.append((raw, normalize(raw)))

    def _all(con):
        below = _names_under(con, set(key for _, key in wanted if key and "." in key and ":" not in key and not _V4_RE.match(key)))
        return [{"observable": raw, "key": key, "row": _with_names(con, key, below.get(key)) if key else None} for raw, key in wanted]

    return _query(None, None, _all) or [{"observable": raw, "key": key, "row": None} for raw, key in wanted]


def _names_under(con, domains):
    """{domain: [names seen below it]}. One pass over the names, in pages: the sensor waits to write while a read is open."""

    retval, tails = {}, {}
    for domain in domains:
        tails.setdefault(".".join(domain.split(".")[-2:]), []).append(domain)
    if not tails:
        return retval
    con.execute("COMMIT")       # _connect() opened one read around everything
    for table in ("observables", "observables_delta"):
        last = "" if _columns(con, table) else None
        while last is not None:
            page = [_[0] for _ in con.execute("SELECT DISTINCT observable FROM %s WHERE observable > ? AND typeof(observable) = 'text' ORDER BY observable LIMIT 50000" % table, (last,))]  # nosec B608 (table from a literal tuple)
            for name in page:
                for domain in tails.get(name[name.rfind(".", 0, max(0, name.rfind("."))) + 1:], ()):
                    if name.endswith("." + domain):
                        retval.setdefault(domain, set()).add(name)
            last = page[-1] if len(page) == 50000 else None
    return retval


def _with_names(con, observable, names):
    retval = _lookup_with(con, observable)
    if names:
        rows = [_ for _ in (_lookup_with(con, name) for name in sorted(names)[:MAX_NAMES_UNDER]) if _]
        if rows:
            rows.sort(key=lambda _: -_["last_seen"])
            every = rows + ([retval] if retval else [])
            latest = max(every, key=lambda _: _["last_seen"])
            retval = {"observable": observable, "kind": "dns", "scope": latest["scope"], "first_seen": min(_["first_seen"] for _ in every),
                      "last_seen": latest["last_seen"], "count": sum(_["count"] for _ in every),
                      "names": [_["observable"] for _ in rows[:3]], "names_total": len(names)}
            if latest.get("peer"):
                retval["peer"] = latest["peer"]
    return retval


def contacts(observable):
    """{local host: (first, last)} of everybody who used a name or one below it, or opened a connection to an address.
    `first` is None for a host that is only known as the last one, from before the sensor kept them all."""

    observable = normalize(observable)
    return _query(None, {}, lambda con: _contacts_with(con, observable)) if observable else {}


def _contacts_with(con, observable, under=True):
    key, kind = _pack_lookup(observable)
    keys = [key]
    if kind == "dns" and under and "." in observable:
        keys += sorted(_names_under(con, [observable]).get(observable, ()))[:MAX_NAMES_UNDER]
    retval, tables = {}, [_ for _ in ("contacts", "contacts_delta") if _columns(con, _)]
    for key in keys:
        found = False
        for table in tables:
            for host, first, last in con.execute("SELECT host, first_seen, last_seen FROM %s WHERE observable = ?" % table, (key,)):  # nosec B608 (table from a literal tuple)
                host, found = _render_address(host), True
                known = retval.get(host)
                retval[host] = (min(known[0] or first, first), max(known[1], last)) if known else (first, last)
        # the last one of an address may be who was knocked at from there
        row = _read(con, key) if kind == "dns" and not found else None
        if row and row.get("peer"):
            known = retval.get(row["peer"])
            retval[row["peer"]] = (known[0], max(known[1], row["last_seen"])) if known else (None, row["last_seen"])
    return retval


def _lookup_with(con, observable):
    key, _ = _pack_lookup(observable)
    row = _read(con, key)
    if row is None:
        return None
    retval = {
        "observable": observable,
        "kind": "dns" if (row["flags"] & FLAG_DNS) else "ip",
        "scope": _SCOPE_NAME.get((row["flags"] >> 1) & 0x3, ""),
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "count": row["count"],
    }
    for extra in ("days", "peer"):
        if row.get(extra) is not None:
            retval[extra] = row[extra]
    return retval


_CCSLD = frozenset(("ac", "co", "com", "edu", "gov", "go", "ne", "net", "or", "org"))

def registered_domain(name):
    """Heuristic registrable domain: the last two labels, three under a ccTLD's generic second level
    (example.co.uk, example.com.hr). No public suffix list, so a dynamic DNS or hosting suffix
    (foo.duckdns.org) counts as one domain."""
    labels = name.split(".")
    n = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _CCSLD else 2
    return ".".join(labels[-n:])

def new_domains(start, end, limit=500, db_path=None):
    """Registered domains this network had never seen a name under before `start`, whose first name
    appeared in [start, end). Oldest first, each with its names. A new subdomain of a known domain
    (another cdn node of a vendor already in use) is only counted, in "subdomains"."""
    return _query(db_path, None, lambda con: _new_domains_with(con, start, end, limit))

def _new_domains_with(con, start, end, limit):
    union = " UNION ALL ".join("SELECT observable, first_seen FROM %s WHERE typeof(observable) = 'text'" % table  # nosec B608 (table from a literal tuple)
                               for table in ("observables", "observables_delta") if _columns(con, table))
    rows = con.execute("SELECT observable, MIN(first_seen) FROM (%s) GROUP BY observable HAVING MIN(first_seen) < ?" % union, (end,)).fetchall()  # nosec B608
    con.execute("COMMIT")   # the store is free again before the grouping below (a sensor commit waits on this read)
    known, fresh = set(), {}
    for name, first_seen in rows:
        if not name or name.rpartition(".")[2].isdigit():   # no TLD is numeric: r94.75.215.179, 1.2.3.4
            continue
        domain = registered_domain(name)
        if first_seen < start:
            known.add(domain)
        else:
            fresh.setdefault(domain, []).append((first_seen, name))
    subdomains = sum(len(_) for domain, _ in fresh.items() if domain in known)
    domains = sorted(((min(_)[0], domain, sorted(name for _, name in _)) for domain, _ in fresh.items() if domain not in known))
    return {"domains": [{"domain": domain, "first_seen": first_seen, "names": names} for first_seen, domain, names in domains[:limit]],
            "total": len(domains), "subdomains": subdomains}

def related(observable, limit=16, db_path=None):
    """Local passive DNS (schema 2): for a name, the addresses it resolved to; for an address, the
    names that resolved to it. Newest first, main and delta tables combined. [] when there are none
    or the store predates the table."""
    if not observable:
        return []
    return _query(db_path, [], lambda con: _related_with(con, observable, limit))

def _related_with(con, observable, limit=16):
    key, kind = _pack_lookup(observable)
    if kind == "dns":
        key = key.lower()
    column, other = ("name", "address") if kind == "dns" else ("address", "name")
    merged = {}
    for table in ("dns_pairs", "dns_pairs_delta"):
        if not _columns(con, table):
            continue
        for value, first_seen, last_seen, count in con.execute("SELECT %s, first_seen, last_seen, count FROM %s WHERE %s = ?" % (other, table, column), (key,)):  # nosec B608 (names from a literal tuple)
            value = _render_address(value) if other == "address" else value
            if not value:
                continue
            prev = merged.get(value)
            merged[value] = (min(prev[0], first_seen), max(prev[1], last_seen), prev[2] + count) if prev else (first_seen, last_seen, count)
    rows = sorted(merged.items(), key=lambda _: -_[1][1])[:limit]
    return [{"observable": value, "first_seen": fs, "last_seen": ls, "count": cnt} for value, (fs, ls, cnt) in rows]
