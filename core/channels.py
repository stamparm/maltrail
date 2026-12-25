#!/usr/bin/env python3
# coding: utf-8
"""
Where alerts go and which ones: the ALERT_CHANNELS setting, one channel per line as JSON. Shared by
core/alert.py, the dashboard and `maltrail alert`. How a message is delivered is core/notify.py.

    {"id": "a1b2c3", "kind": "slack", "name": "team", "on": true, "severity": "high", "landed": true,
     "sensors": true, "summary": "", "settings": {"url": "https://..."}}

`severity` is the lowest one that is sent, or "none". `landed` adds whatever is new and got through,
however low its severity. `summary` is the time of a daily summary ("08:00"), or empty.
"""

import binascii
import json
import os
import re

from core import notify
from core import store
from core.addr import addr_in
from core.common import load_json
from core.settings import config

SEVERITIES = ("high", "medium", "low", "none")
DEFAULTS = {"name": "", "on": True, "severity": "high", "landed": True, "sensors": True, "summary": ""}
MAX_CHANNELS = 50

# What ALERT_WEBHOOK_URL, ALERT_SEVERITY and ALERT_FORMAT describe, for a maltrail.conf used as it is and
# for a container that sets them in its environment. An import makes an ordinary channel of them.
OLD_ID = "webhook"


def parse(lines):
    retval = []
    for line in lines or ():
        try:
            channel = load_json(line)
            if isinstance(channel, dict) and isinstance(channel.get("id"), str) and channel["id"] and isinstance(channel.get("settings"), dict) and channel.get("kind") in [_["key"] for _ in notify.KINDS]:
                channel = dict(DEFAULTS, **channel)
                if channel["severity"] in SEVERITIES and isinstance(channel["summary"], str) and isinstance(channel["name"], str):
                    retval.append(channel)
        except (TypeError, ValueError):
            pass
    return retval


def check_saved(lines):
    """Before a backup is put in place: a line that is no channel would be left out, and nobody would be told."""

    if not isinstance(lines, list) or len(lines) > MAX_CHANNELS:
        raise ValueError("this is not a Maltrail backup")
    for line in lines:
        found = parse([line])
        problems = notify.check(found[0]["kind"], found[0]["settings"]) if found else [("", "It is not an alert channel.")]
        if problems:
            raise ValueError("the alert channel '%s' in it cannot be used: %s" % (found[0]["name"] if found else str(line)[:40], problems[0][1]))


def old_webhook(url, severity, template):
    return dict(DEFAULTS, id=OLD_ID, kind="webhook", name="webhook", severity=(severity or "high").strip().lower(), landed=False, settings={"url": url, "format": template or ""})


def active():
    """The channels in force, from the running configuration."""

    retval = parse(config.ALERT_CHANNELS)
    if config.ALERT_WEBHOOK_URL:
        retval.append(old_webhook(config.ALERT_WEBHOOK_URL, config.ALERT_SEVERITY, config.ALERT_FORMAT))
    return [_ for _ in retval if _["on"]]


def stored():
    return parse(store.effective(store.load_or_empty()).get("ALERT_CHANNELS"))


def _fields(kind):
    for each in notify.KINDS:
        if each["key"] == kind:
            return each["fields"]
    raise ValueError("there is no channel '%s'. There are %s" % (kind, ", ".join(_["key"] for _ in notify.KINDS)))


def shown(channel):
    """For the browser: secrets are only said to be set."""

    secret = [_["key"] for _ in _fields(channel["kind"]) if _["secret"]]
    return dict(channel, settings=dict((key, bool(value) if key in secret else value) for key, value in channel["settings"].items()))


def complete(given):
    """
    A channel as a form sent it -> as it is stored. A secret that was not typed again (absent, or the `true`
    of shown()) is the stored one, but only for the same receiver: otherwise whoever may edit a channel could
    have its password sent to an address of his own. Raises ValueError, or Wrong with a problem per field.
    """

    if not isinstance(given, dict) or not isinstance(given.get("settings"), dict):
        raise ValueError("this is not a channel")
    kind = given.get("kind")
    fields = _fields(kind)
    before = next((_ for _ in stored() if _["id"] == given.get("id")), None)
    if before and before["kind"] != kind:
        raise ValueError("the kind of a channel cannot be changed, add another one")

    values, problems = {}, []
    for field in fields:
        key = field["key"]
        value = given["settings"].get(key)
        if field["secret"] and (value is None or value is True):
            value = (before or {}).get("settings", {}).get(key) or ""
            if value and any(str(given["settings"].get(_["key"]) or "") != str(before["settings"].get(_["key"]) or "") for _ in fields if _["key"] in ("server", "port", "security")):
                problems.append((key, "Enter the password again, because the mail server was changed."))
        values[key] = str(value if value is not None else field["default"]).strip()
    # the token in a header belongs to the address it was typed for, too
    if kind == "webhook" and values["header_value"] and given["settings"].get("header_value") in (None, True) and values["url"] != before["settings"].get("url"):
        problems.append(("header_value", "Enter the value again, because the URL was changed."))
    problems += [_ for _ in notify.check(kind, values) if _[0] not in dict(problems)]

    severity, summary, name = given.get("severity") or "high", given.get("summary") or "", re.sub(r"\s+", " ", str(given.get("name") or kind)).strip()[:40]
    if severity not in SEVERITIES:
        problems.append(("severity", "Must be one of: %s." % ", ".join(SEVERITIES)))
    if summary and not re.match(r"\A([01][0-9]|2[0-3]):[0-5][0-9]\Z", summary):
        problems.append(("summary", "Enter a time such as 08:00."))
    if problems:
        raise Wrong(problems)
    return {"id": before["id"] if before else binascii.hexlify(os.urandom(4)).decode(), "kind": kind, "name": name, "on": given.get("on", True) is True, "severity": severity,
            "landed": given.get("landed", True) is True, "sensors": given.get("sensors", True) is True, "summary": summary, "settings": dict((key, value) for key, value in values.items() if value)}


class Wrong(ValueError):
    def __init__(self, problems):
        ValueError.__init__(self, " ".join(_[1] for _ in problems))
        self.problems = problems


def _line(channel):
    return json.dumps(channel, sort_keys=True, ensure_ascii=False)


def _change(function, who, text):
    store.change(lambda before: {"ALERT_CHANNELS": [_line(_) for _ in function(parse(before.get("ALERT_CHANNELS")))] or None}, who, text)


def save(given, who):
    channel = complete(given)

    def function(present):
        ids = [_["id"] for _ in present]
        if channel["id"] in ids:
            return [channel if _["id"] == channel["id"] else _ for _ in present]
        if len(present) >= MAX_CHANNELS:
            raise ValueError("there can be at most %d channels" % MAX_CHANNELS)
        return present + [channel]

    _change(function, who, "alert channel %s '%s' saved" % (channel["kind"], channel["name"]))
    return channel


def remove(ident, who):
    found = [_ for _ in stored() if _["id"] == ident]
    if not found:
        raise ValueError("this channel no longer exists")
    _change(lambda present: [_ for _ in present if _["id"] != ident], who, "alert channel %s '%s' removed" % (found[0]["kind"], found[0]["name"]))


# ---- muting ----

def _fits(pattern, value):
    """
    Whether `pattern`, with * for any text, is `value`. Not a regular expression: '*a*a*a*a*b' as one never ended.

    >>> _fits("*.cdn.example", "a.CDN.example"), _fits("a*a", "a"), _fits("a*b*c", "a-b-b-c"), _fits("a*c", "a-b"), _fits("ab", "ab")
    (True, False, True, False, True)
    """

    parts, value = pattern.strip().lower().split("*"), value.lower()
    if len(parts) == 1:
        return parts[0] == value
    first, last = parts[0], parts[-1]
    if len(value) < len(first) + len(last) or not value.startswith(first) or not value.endswith(last):
        return False
    position, end = len(first), len(value) - len(last)
    for part in parts[1:-1]:
        position = value.find(part, position, end)
        if position < 0:
            return False
        position += len(part)
    return True


def muted(patterns, src, trail):
    """
    >>> muted(["10.9.1.0/24;*"], "10.9.1.7", "x"), muted(["10.9.1.0/24;*"], "10.9.2.7", "x"), muted(["fd00::/8;*"], "fd00::7", "x")
    (True, False, True)
    >>> muted(["10.0.0.5;evil.example", "*;*.cdn.example"], "10.0.0.5", "evil.example"), muted(["*;*.cdn.example"], "10.0.0.9", "a.cdn.example"), muted(["10.0.0.5;evil.example"], "10.0.0.6", "evil.example")
    (True, True, False)
    """

    for pattern in patterns or ():
        source, _, what = pattern.partition(";")
        if (_fits(source, src) or "/" in source and addr_in(src, source)) and _fits(what, trail):
            return True
    return False


def mute(source, trail, who):
    source, trail = (source or "").strip(), (trail or "").strip()
    if not source or not trail or ";" in source or re.search(r"[\r\n]", source + trail) or (source == "*" and not trail.strip("*")):
        raise ValueError("this needs a source and a trail")
    entry = "%s;%s" % (source, trail)

    def function(before):
        present = before.get("ALERT_MUTED") or []
        return {"ALERT_MUTED": present + ([entry] if entry not in present else [])}

    store.change(function, who)
    return entry
