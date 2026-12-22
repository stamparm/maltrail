#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

# Sends ONE message to ONE alert channel. Queue, retries and throttle are the caller's (core/alert.py).
#
#   check(kind, settings)          -> [(field, problem in plain words)]
#   send(kind, settings, message)  -> None, or raises Failed
#
# A message is a dict, everything but the title optional:
#
#   title     one line
#   text      plain text, may have several lines
#   severity  "low" / "medium" / "high"
#   link      http(s) address of the threat in the dashboard
#   fields    [(label, value), ...] in the order to show them
#   kind      "threat" / "sensor" / "summary" / "test"
#   event     the raw event (core/alert.py:parse_event_line), only for the names in a webhook's body format
#
# What an event says is written by the attacker (domains, URLs, user agents), so every channel gets it
# as literal text, and what cannot be printed is shown as an escape ("\n", "\u202e"), never dropped.

import base64
import collections
import email.message
import email.headerregistry
import email.policy
import email.utils
import html
import http.client
import json
import math
import re
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request

from core.common import load_json
from core.settings import ALERT_TIMEOUT
from core.settings import NAME
from core.settings import PROXIES
from core.settings import UNICODE_ENCODING
from core.settings import VERSION


class Failed(Exception):
    """Why a message was not delivered. `permanent`: the same message will be refused again.
    `retry_after`: the seconds the other side asked to wait, or None. `settings`: it is the settings that
    are refused and not this message, so whatever is sent waits for somebody to correct them."""

    def __init__(self, text, permanent=False, retry_after=None, settings=False):
        Exception.__init__(self, text)
        self.text, self.permanent, self.retry_after, self.settings = text, permanent, retry_after, settings


def _(key, label, help, required=False, secret=False, kind="text", choices=None, default="", example=""):
    return {"key": key, "label": label, "help": help, "required": required, "secret": secret, "kind": kind, "choices": choices, "default": default, "example": example}


# The settings form is made from this table.
KINDS = (
    {"key": "email", "label": "Email", "help": "Sends alerts through the SMTP server of your mail provider.", "fields": (
        _("server", "Mail server", "The SMTP server of your mail provider.", required=True, example="smtp.example.com"),
        _("port", "Port", "Usually 587 for STARTTLS and 465 for TLS.", kind="int", default=587),
        _("security", "Encryption", "Without encryption, others on the network can read the password and the messages.", kind="choice", choices=("starttls", "tls", "none"), default="starttls"),
        _("username", "Username", "Often your full email address. Leave it empty if the server needs no login.", example="maltrail@example.com"),
        _("password", "Password", "Some providers, such as Gmail, need an app password instead of your normal one.", secret=True),
        _("from", "From", "The sender of the alerts. Most providers accept only an address of the account above.", required=True, example="maltrail@example.com"),
        _("to", "To", "Who receives the alerts. Separate several addresses with commas.", required=True, example="admin@example.com"),
    )},
    {"key": "slack", "label": "Slack", "help": "Create an app at api.slack.com/apps, turn on Incoming Webhooks and add a webhook for your channel.", "fields": (
        _("url", "Webhook URL", "Copy it from the Incoming Webhooks page of your Slack app.", example="https://hooks.slack.com/services/...", required=True, secret=True),
    )},
    {"key": "teams", "label": "Microsoft Teams", "help": "In the channel's menu choose Workflows, then the template 'Send webhook alerts to a channel', and copy the URL it shows.", "fields": (
        _("url", "Workflow URL", "Shown after you save the workflow. The old connector URLs (webhook.office.com) no longer work.", required=True, secret=True),
    )},
    {"key": "telegram", "label": "Telegram", "help": "Send /newbot to @BotFather to create a bot. Then send the bot a message or add it to a group.", "fields": (
        _("token", "Bot token", "You get it from @BotFather.", required=True, example="123456:ABC-DEF", secret=True),
        _("chat", "Chat ID", "The number of the chat (negative for groups), or the @name of a public channel.", required=True, example="-1001234567890"),
    )},
    {"key": "discord", "label": "Discord", "help": "In the channel's settings open Integrations, then Webhooks, create a webhook and copy its URL.", "fields": (
        _("url", "Webhook URL", "Copy it from Integrations in the settings of the channel.", example="https://discord.com/api/webhooks/...", required=True, secret=True),
    )},
    {"key": "webhook", "label": "Webhook", "help": "Sends alerts as an HTTP POST request, for example to your own script.", "fields": (
        _("url", "URL", "Where the request is sent.", example="https://example.com/hook", required=True, secret=True),
        _("format", "Message body", "Leave it empty to send all fields as JSON. For your own format, use a Python format string with fields such as %(title)s, %(text)s, %(severity)s, %(link)s, %(src_ip)s, %(trail)s and %(json)s."),
        _("header_name", "Header name", "Only if the receiver needs a token in a request header.", example="Authorization"),
        _("header_value", "Header value", "The value of that header.", secret=True, example="Bearer abc123"),
    )},
)

# Names a webhook body format can use: the message's own, and the event's, as in ALERT_FORMAT.
MESSAGE_NAMES = ("title", "text", "severity", "link", "kind", "json")
EVENT_NAMES = ("timestamp", "time", "sensor", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference", "threat")

TELEGRAM_API = "https://api.telegram.org"
COLOURS = {"high": 0xd32f2f, "medium": 0xf57c00, "low": 0xfbc02d}
OTHER_COLOUR = 0x1976d2
MAX_LINK = 1500             # a longer link is left out: cut, it would lead nowhere
MAX_RETRY_AFTER = 3600      # no answer may silence a channel for longer than this
MAX_ANSWER = 64 * 1024

_URL_RE = re.compile(r"\Ahttps?://[!-~]+\Z", re.I)
_ADDRESS_RE = re.compile(r"\A[!-~]+\Z")
_MAIL_RE = re.compile(r"\A[^@\s<>()\[\],;:\\\"]+@[A-Za-z0-9.-]+\Z")
_SLACK_RE = re.compile(r"\Ahttps://hooks\.slack(-gov)?\.com/(?!workflows/|triggers/).", re.I)
_DISCORD_RE = re.compile(r"\Ahttps://(\w+\.)?discord(app)?\.com/api/(v\d+/)?webhooks/\d+/[\w-]+/?(\?.*)?\Z", re.I)


def _kind(kind):
    for entry in KINDS:
        if entry["key"] == kind:
            return entry
    raise ValueError("no such alert channel")


def _values(kind, settings):
    """The settings as stripped text, defaults filled in."""

    result = {}
    for field in _kind(kind)["fields"]:
        value = settings.get(field["key"])
        value = str(field["default"] if value is None or value == "" else value)
        result[field["key"]] = value if field["key"] == "password" else value.strip()
    return result


def _address(url):
    """The parts of an http(s) address, or None. A name and password in it are not supported by urllib."""

    try:
        parts = urllib.parse.urlsplit(url)
        return parts if _URL_RE.match(url) and parts.hostname and parts.port != 0 and "@" not in parts.netloc else None
    except ValueError:
        return None


def _recipients(value):
    return [part.strip() for part in value.split(",") if part.strip()]


def check(kind, settings):
    """[(field, problem in plain words)], empty when the settings can be used."""

    values, problems = _values(kind, settings), []

    def bad(field, text):
        if field not in [seen for seen, _text in problems]:
            problems.append((field, text))

    for field in _kind(kind)["fields"]:
        value = values[field["key"]]
        if field["required"] and not value:
            bad(field["key"], "This field is required.")
        elif field["kind"] == "choice" and value not in field["choices"]:
            bad(field["key"], "Must be one of: %s." % ", ".join(field["choices"]))
        elif field["key"] == "port" and not (re.match(r"\A[0-9]{1,5}\Z", value) and 0 < int(value) < 65536):
            bad("port", "Must be a number from 1 to 65535.")

    if "url" in values and values["url"]:
        url = values["url"]
        parts = _address(url)
        if parts is None:
            bad("url", "Enter a full URL that starts with https://.")
        elif kind != "webhook" and parts.scheme.lower() != "https":
            bad("url", "The URL must start with https://.")
        elif kind == "slack" and not _SLACK_RE.match(url):
            bad("url", "This is not a Slack webhook URL. It must start with https://hooks.slack.com/services/.")
        elif kind == "discord" and not _DISCORD_RE.match(url):
            bad("url", "This is not a Discord webhook URL. It must look like https://discord.com/api/webhooks/number/token.")
        elif kind == "teams" and re.search(r"(\A|\.)(webhook|outlook)\.office(365)?\.com\Z", parts.hostname):
            bad("url", "This is an old connector URL. Microsoft turned those off in May 2026. Create a workflow and use its URL.")

    if kind == "email":
        if values["server"] and not re.match(r"\A([A-Za-z0-9._-]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)\Z", values["server"]):
            bad("server", "Enter only the name of the mail server, without a port or a prefix such as smtp://.")
        if values["password"] and not values["username"]:
            bad("username", "Enter the username for this password.")
        if values["username"] and not values["password"]:
            bad("password", "Enter the password for this username.")
        for field in ("username", "password"):
            # smtplib can only send these
            if not re.match(r"\A[ -~]*\Z", values[field]):
                bad(field, "Use only plain letters, digits and symbols, without accents.")
        if values["from"] and not (_MAIL_RE.match(values["from"]) and _ADDRESS_RE.match(values["from"])):
            bad("from", "Enter one email address.")
        for address in _recipients(values["to"]):
            if not (_MAIL_RE.match(address) and _ADDRESS_RE.match(address)):
                bad("to", "'%s' is not an email address." % _cut(_clean(address), 100))
        if not _recipients(values["to"]):
            bad("to", "This field is required.")

    elif kind == "telegram":
        if not re.match(r"\A[0-9]+:[A-Za-z0-9_-]+\Z", values["token"]):
            bad("token", "This is not a bot token. It must look like 123456:ABC-DEF.")
        if not re.match(r"\A(-?[0-9]+|@[A-Za-z0-9_]+)\Z", values["chat"]):
            bad("chat", "Enter a number, or the @name of a public channel.")

    elif kind == "webhook":
        name, value = values["header_name"], values["header_value"]
        if value and not name:
            bad("header_name", "Enter the name of the header.")
        if name and not value:
            bad("header_value", "Enter the value of the header.")
        if name and (not re.match(r"\A[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", name) or name.lower() in ("host", "content-length", "transfer-encoding", "connection")):
            bad("header_name", "This is not a valid header name.")
        if not re.match(r"\A[ -~]*\Z", value):
            bad("header_value", "Use only plain letters, digits and symbols.")
        if values["format"]:
            sample = dict.fromkeys(MESSAGE_NAMES + EVENT_NAMES, "x")
            sample.update(json='{"title": "x"}', timestamp=0)
            try:
                if re.search(r"%\(\w+\)[^a-zA-Z%]*([0-9]{4}|\*)", values["format"]):
                    raise ValueError
                body = values["format"] % sample
                if _is_json(values["format"]):
                    json.loads(body)
            except KeyError as ex:
                bad("format", "There is no field %%(%s)s." % _cut(_clean(ex.args[0]), 50))
            except (TypeError, ValueError):
                bad("format", "This format is not valid. Write fields as %(title)s, a percent sign as %%, and put fields in JSON in double quotes.")

    return problems


# ---- text ----

def _clean(text, lines=False):
    """What cannot be seen is written as an escape: control characters, direction overrides, lone surrogates.

    >>> print(_clean(u"a\\nb\\u202ec"), _clean("a\\r\\nb", True) == "a\\nb")
    a\\nb\\u202ec True
    """

    text = str("" if text is None else text)[:30000]
    if lines:
        text = text.replace("\r\n", "\n")
    return "".join(ch if ch.isprintable() or (lines and ch == "\n") else ch.encode("unicode_escape").decode("ascii") for ch in text).strip()


def _units(text):
    # UTF-16 units, the largest of the ways the services may count a character
    return len(text) + sum(ch > "\uffff" for ch in text)


def _cut(text, limit, escape=str):
    """`text` escaped, at most `limit` long, and never cut inside an escape.

    >>> _cut("a<b>c", 9, html.escape), _cut("a<b", 9, html.escape)
    ('a&lt;b\u2026', 'a&lt;b')
    """

    pieces, used = [], 0
    for ch in text:
        piece = escape(ch)
        size = _units(piece)
        if used + size > limit:
            while pieces and used + 1 > limit:
                used -= _units(pieces.pop())
            return "".join(pieces) + "\u2026"
        pieces.append(piece)
        used += size
    return "".join(pieces)


def _link(message):
    link = urllib.parse.quote(str(message.get("link") or ""), safe="%/:=&?#+,;@[]~", errors="replace")
    return link if _URL_RE.match(link) and len(link) <= MAX_LINK else ""


def _rows(message):
    rows = [(str(label), str("" if value is None else value)) for label, value in message.get("fields") or ()]
    if message.get("severity") and "severity" not in [label.strip().lower() for label, _value in rows]:
        rows.insert(0, ("Severity", str(message["severity"])))
    return rows


def _layout(message, total, escape=str, title=200, text=2000, label=100, value=1000, count=25):
    """(title, text, [(label, value)]), escaped, each inside its own limit and together inside `total`."""

    head = _cut(_clean(message.get("title")) or NAME, title, escape)
    left = total - _units(head)
    text = _cut(_clean(message.get("text"), True), min(text, left // 2), escape)
    left -= _units(text)

    rows, result = _rows(message), []
    for i, (name, content) in enumerate(rows):
        name, content = _cut(_clean(name) or "-", label, escape), _cut(_clean(content) or "-", value, escape)
        left -= _units(name) + _units(content) + 4      # 4: what a channel puts around them
        if left < 50 or (len(result) == count - 1 and i < len(rows) - 1):
            result.append(("More", "%d not shown" % (len(rows) - i)))
            break
        result.append((name, content))
    return head, text, result


# ---- one renderer per channel ----

def _slack(message):
    # rich_text and plain_text are shown as written, so nothing in them is markup or a mention. The
    # top-level text (what a notification shows) is parsed, so there & < > are escaped.
    # https://docs.slack.dev/reference/block-kit/blocks/rich-text-block (header: 150 characters)
    title, text, rows = _layout(message, 6000, title=150)
    runs = [{"type": "text", "text": text + "\n"}] if text else []
    for name, value in rows:
        runs += [{"type": "text", "text": name + ": ", "style": {"bold": True}}, {"type": "text", "text": value + "\n"}]
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title, "emoji": False}}]
    if runs:
        blocks.append({"type": "rich_text", "elements": [{"type": "rich_text_section", "elements": runs}]})
    if _link(message):
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "verbatim": True, "text": "<%s|Open in %s>" % (_slack_escape(_link(message)), NAME)}})
    return {"text": _slack_escape(title), "blocks": blocks}


def _slack_escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _teams(message):
    # A TextRun has no Markdown, a TextBlock has. A mention needs an "msteams" entity, there is none.
    # 28 KB for all of it: https://learn.microsoft.com/en-us/connectors/teams/
    title, text, rows = _layout(message, 6000)
    colour = {"high": "Attention", "medium": "Warning"}.get(message.get("severity"), "Accent")
    body = [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": title, "weight": "Bolder", "size": "Medium", "color": colour}]}]
    body += [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": line}]} for line in ([text] if text else [])]
    body += [{"type": "RichTextBlock", "spacing": "Small", "inlines": [{"type": "TextRun", "text": name + ": ", "weight": "Bolder"}, {"type": "TextRun", "text": value}]} for name, value in rows]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2", "body": body}
    if _link(message):
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in %s" % NAME, "url": _link(message)}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


def _telegram(message, chat):
    # 4096 characters after the markup is parsed: https://core.telegram.org/bots/api#sendmessage
    # Telegram makes links, @mentions and /commands out of plain text by itself, but not inside <code>.
    link = html.escape(_link(message))
    title, text, rows = _layout(message, 4096 - _units(link) - 100, html.escape)

    def show(escaped, tag):
        tag = "code" if re.search(r"[@#$/.:]\S|\d{7}", escaped) else tag
        return "<%s>%s</%s>" % (tag, escaped, tag) if tag else escaped

    lines = [show(title, "b")] + ([show(text, "")] if text else [])
    lines += ["%s: <code>%s</code>" % (show(name, "b"), value) for name, value in rows] + ([link] if link else [])
    return {"chat_id": chat, "text": "\n".join(lines), "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}


def _discord_escape(ch):
    return "\\" + ch if ch in "\\*_~`|<>[]()#-+:@" else ch


def _discord(message):
    # Limits: https://docs.discord.com/developers/resources/message#embed-object-embed-limits
    link = _link(message)
    title, text, rows = _layout(message, 6000 - len(link) - 100, _discord_escape, title=256, label=256, value=1024)
    embed = {"title": title, "color": COLOURS.get(message.get("severity"), OTHER_COLOUR),
             "fields": [{"name": name, "value": value, "inline": len(value) <= 40} for name, value in rows]}
    # The link is text: an embed "url" Discord does not like (a name without a dot) is a refused alert.
    if text or link:
        embed["description"] = "\n".join(_part for _part in (text, link) if _part)
    return {"embeds": [embed], "allowed_mentions": {"parse": []}}


def _email(message, sender, recipients):
    title, text, rows = _layout(message, 60000, title=150, text=20000, value=4000, count=100)
    link = _link(message)

    mail = email.message.EmailMessage(policy=email.policy.SMTP.clone(cte_type="7bit"))
    mail["Subject"] = "[%s] %s" % (NAME, title)
    mail["From"] = email.headerregistry.Address(NAME, addr_spec=sender)
    mail["To"] = ", ".join(recipients)
    mail["Date"] = email.utils.formatdate(localtime=True)
    mail["Message-ID"] = email.utils.make_msgid(domain=sender.split("@")[1])
    mail["Auto-Submitted"] = "auto-generated"       # RFC 3834: no out-of-office replies

    plain = [title, ""] + ([text, ""] if text else []) + ["%s: %s" % row for row in rows] + (["", link] if link else [])
    mail.set_content("\n".join(plain) + "\n")
    colour = "#%06x" % COLOURS.get(message.get("severity"), OTHER_COLOUR)
    markup = ['<html><body style="font-family:sans-serif">', '<h3 style="border-left:4px solid %s;padding-left:8px">%s</h3>' % (colour, html.escape(title))]
    if text:
        markup.append("<p>%s</p>" % html.escape(text).replace("\n", "<br>\n"))
    if rows:
        markup += ["<table>"] + ['<tr><th align="left" valign="top">%s</th><td>%s</td></tr>' % (html.escape(name), html.escape(value)) for name, value in rows] + ["</table>"]
    if link:
        markup.append('<p><a href="%s">Open in %s</a></p>' % (html.escape(link), NAME))
    mail.add_alternative("\n".join(markup + ["</body></html>"]) + "\n", subtype="html")
    return mail


def _is_json(template):
    return template.lstrip().startswith(("{", "[", "%(json)s"))


def _webhook(message, template):
    """(body, content type). The JSON is the event as ALERT_FORMAT's %(json)s has it, plus the message."""

    event = dict(message.get("event") or {})
    whole = collections.OrderedDict((name, event[name]) for name in EVENT_NAMES if name in event)
    for name in ("kind", "title", "text", "severity", "link"):
        whole[name] = message.get(name) or ""
    whole["fields"] = [{"label": label, "value": value} for label, value in _rows(message)]
    whole = json.dumps(whole)
    if not template:
        return whole, "application/json"

    names = dict.fromkeys(EVENT_NAMES, "")
    names.update((name, value) for name, value in event.items() if name in names)
    names.update((name, message.get(name) or "") for name in MESSAGE_NAMES)
    if _is_json(template):
        names = dict((name, json.dumps(value)[1:-1] if isinstance(value, str) else value) for name, value in names.items())
    else:
        names = dict((name, _clean(value, name == "text") if isinstance(value, str) else value) for name, value in names.items())
    names["json"] = whole
    try:
        return template % names, "application/json" if _is_json(template) else "text/plain; charset=utf-8"
    except (KeyError, TypeError, ValueError):
        raise Failed("The body format of the webhook is not valid.", True) from None


# ---- sending ----

def _secrets(kind, values):
    """Every text that must not show up in an error: the secret fields, and the telling parts of an address."""

    found = set()
    for field in _kind(kind)["fields"]:
        value = values[field["key"]]
        if not field["secret"] or not value:
            continue
        found.add(value)
        found.update(part for part in re.split(r"[\s:]+", value) if len(part) >= 8)     # "Bearer x", "id:token"
        if field["key"] == "url":
            pieces = [part for part in re.split(r"[/?&=#@:]+", value.partition("://")[2].partition("/")[2]) if len(part) >= 6]
            found.update(pieces + [urllib.parse.unquote(part) for part in pieces])
        if field["key"] == "password":
            # a mail server can quote the login command it did not understand
            for text in (value, "\0%s\0%s" % (values["username"], value)):
                found.add(base64.b64encode(text.encode(UNICODE_ENCODING)).decode("ascii"))
    return sorted((secret for secret in found if secret), key=len, reverse=True)


def _said(answer, secrets):
    """The other side's own words, on one line, without a secret and without a web page."""

    if isinstance(answer, bytes):
        answer = answer.decode(UNICODE_ENCODING, "replace")
    answer = str(answer)
    try:
        parsed = load_json(answer)
        for name in ("description", "message", "error"):
            value = parsed.get(name) if isinstance(parsed, dict) else None
            value = value.get("message") if isinstance(value, dict) else value
            if value:
                answer = str(value)
                break
    except (ValueError, RecursionError):
        pass
    if answer.lstrip()[:1] == "<":
        return ""
    if secrets:
        answer = re.sub("|".join(re.escape(secret) for secret in secrets), "***", answer, flags=re.I)
    return _cut(_clean(" ".join(answer.split())), 200)


def _retry_after(header, body):
    values = [header]
    try:
        parsed = load_json(body)
        values += [parsed.get("retry_after"), (parsed.get("parameters") or {}).get("retry_after")]   # Discord, Telegram
    except (AttributeError, ValueError, RecursionError):
        pass
    for value in values:
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if value >= 0 and math.isfinite(value):
            return min(value, MAX_RETRY_AFTER)
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # The address is the secret, and a redirected POST loses its body anyway. None makes it an HTTPError.
    def redirect_request(self, *args, **kwargs):
        return None


def _post(name, url, body, headers, secrets, timeout):
    """POST, and return the body of a 2xx answer. Anything else raises Failed."""

    parts = _address(url)
    if parts is None:
        raise Failed("%s cannot be used, its address is not a web address." % name, True, settings=True)
    where = parts.netloc

    # PROXIES is empty without PROXY_ADDRESS, then the environment decides, as for urlopen() in core/alert.py.
    # The context is made here because core/update.py turns the default one into one that verifies nothing.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(PROXIES or None), _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    failure = None
    try:
        request = urllib.request.Request(url, data=body, headers=headers)
        with opener.open(request, timeout=timeout) as response:
            return response.read(MAX_ANSWER)
    except urllib.error.HTTPError as ex:
        try:
            answer = ex.read(MAX_ANSWER)
        except Exception:
            answer = b""
        finally:
            ex.close()
        if 300 <= ex.code < 400:
            target = re.match(r"https?://([^/?#@]+)([/?#]|\Z)", ex.headers.get("Location") or "", re.I)
            failure = Failed("%s answered %d, a redirect%s that is not followed. Use the final address." % (name, ex.code, " to %s" % _said(target.group(1), secrets) if target else ""), True, settings=True)
        else:
            text = _said(answer, secrets) or http.client.responses.get(ex.code, "no explanation")
            temporary = ex.code >= 500 or ex.code in (408, 425, 429)
            failure = Failed("%s answered %d: %s" % (name, ex.code, text), not temporary, _retry_after(ex.headers.get("Retry-After"), answer) if temporary else None, settings=ex.code in (401, 403, 404, 405, 407, 410))
    except Exception as ex:
        failure = _no_answer(getattr(ex, "reason", None) or ex, where, secrets, timeout)
    # Raised out here, so that urllib's exception (it can hold the address) is not chained to it.
    raise failure


def _no_answer(ex, where, secrets, timeout):
    # ssl.CertificateError is a ValueError in Python 3.6
    if isinstance(ex, ssl.CertificateError) or "CERTIFICATE_VERIFY_FAILED" in str(ex):
        return Failed("The certificate of %s was not accepted (%s)" % (where, _said(getattr(ex, "verify_message", "") or ex, secrets)))
    if isinstance(ex, ValueError):
        return Failed("The settings for %s cannot be used, an address, name or password in them is not valid." % where, True, settings=True)
    if "timed out" in str(ex):
        return Failed("No answer from %s in %g seconds" % (where, timeout))
    return Failed("No answer from %s (%s)" % (where, _said(getattr(ex, "strerror", None) or str(ex) or type(ex).__name__, secrets)))


def _send_email(values, mail, recipients, secrets, timeout):
    where = "%s:%s" % (values["server"], values["port"])
    context = ssl.create_default_context()
    server, failure = None, None
    try:
        if values["security"] == "tls":
            server = smtplib.SMTP_SSL(values["server"], int(values["port"]), timeout=timeout, context=context)
        else:
            server = smtplib.SMTP(values["server"], int(values["port"]), timeout=timeout)
        if values["security"] == "starttls":
            server.starttls(context=context)
        if values["username"]:
            server.login(values["username"], values["password"])
        refused = server.send_message(mail, values["from"], recipients)
        if refused:
            # The others have it, so sending again would only repeat it to them.
            failure = Failed("The mail server refused %s, the others got the message" % _refused(refused, secrets), True)
        try:
            server.quit()
        except Exception:
            pass                # it is delivered, a failed goodbye must not send it again
    except smtplib.SMTPRecipientsRefused as ex:
        failure = Failed("The mail server refused %s" % _refused(ex.recipients, secrets), all(code >= 500 for code, _text in ex.recipients.values()))
    except smtplib.SMTPResponseException as ex:
        what = "the login" if isinstance(ex, smtplib.SMTPAuthenticationError) else "the sender" if isinstance(ex, smtplib.SMTPSenderRefused) else "the message" if isinstance(ex, smtplib.SMTPDataError) else "the connection"
        failure = Failed("The mail server refused %s (%d %s)" % (what, ex.smtp_code, _said(ex.smtp_error, secrets)), ex.smtp_code >= 500, settings=not isinstance(ex, smtplib.SMTPDataError))
    except smtplib.SMTPServerDisconnected as ex:
        # smtplib reports a timeout as a closed connection too
        failure = _no_answer(ex, where, secrets, timeout) if "timed out" in str(ex) else Failed("%s closed the connection" % where)
    except smtplib.SMTPNotSupportedError as ex:
        failure = Failed("The mail server offers no %s on port %s" % ("STARTTLS" if "STARTTLS" in str(ex) else "login", values["port"]), True, settings=True)
    except smtplib.SMTPException as ex:
        failure = Failed("The mail server cannot be used (%s)" % _said(ex, secrets), True)
    except Exception as ex:
        failure = _no_answer(ex, where, secrets, timeout)
    finally:
        if server is not None:
            server.close()
    if failure is not None:
        raise failure


def _refused(recipients, secrets):
    return ", ".join("%s (%d %s)" % (address, code, _said(text, secrets)) for address, (code, text) in sorted(recipients.items()))


def send(kind, settings, message, timeout=ALERT_TIMEOUT):
    """Deliver `message`, or raise Failed. The settings are expected to have passed check()."""

    values = _values(kind, settings)
    missing = [field["label"] for field in _kind(kind)["fields"] if field["required"] and not values[field["key"]]]
    if missing:
        raise Failed("%s is not set up: %s is missing." % (_kind(kind)["label"], ", ".join(missing)), True, settings=True)
    secrets = _secrets(kind, values)

    if kind == "email":
        recipients = _recipients(values["to"])
        try:
            mail = _email(message, values["from"], recipients)
        except (IndexError, ValueError):
            raise Failed("The From or To address is not an email address.", True) from None
        return _send_email(values, mail, recipients, secrets, timeout)

    name, url = _kind(kind)["label"], values.get("url")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "%s/%s" % (NAME, VERSION)}
    if kind == "webhook":
        name = "The webhook"
        body, headers["Content-Type"] = _webhook(message, values["format"])
        if values["header_name"]:
            headers[values["header_name"]] = values["header_value"]
    else:
        if kind == "slack":
            body = _slack(message)
        elif kind == "teams":
            body = _teams(message)
        elif kind == "telegram":
            url, body = "%s/bot%s/sendMessage" % (TELEGRAM_API, values["token"]), _telegram(message, values["chat"])
        else:
            # Without wait=true Discord does not say when a message was not saved. It blocks unknown user agents.
            parts = urllib.parse.urlsplit(url)
            query = [pair for pair in urllib.parse.parse_qsl(parts.query) if pair[0] != "wait"] + [("wait", "true")]
            url, body = parts._replace(query=urllib.parse.urlencode(query)).geturl(), _discord(message)
            headers["User-Agent"] = "DiscordBot (https://github.com/stamparm/maltrail, %s)" % VERSION
        body = json.dumps(body, ensure_ascii=False)

    answer = _post(name, url, body.encode(UNICODE_ENCODING, "replace"), headers, secrets, timeout)

    # A 200 from something else (a proxy's login page) is not a delivered alert.
    if kind == "slack" and answer.strip() != b"ok" or kind == "telegram" and not re.search(br'"ok"\s*:\s*true', answer):
        raise Failed("%s did not confirm the message: %s" % (name, _said(answer, secrets) or "the answer was a web page"))
