# coding: utf-8
"""Unit tests for core/notify.py -- one message to one alert channel.

Everything goes to fake servers on 127.0.0.1. The settings are given to send() directly, because
check() would (rightly) refuse a Slack address that is not Slack's."""

import base64
import doctest
import email
import email.policy
import html
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import traceback
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import core.update  # noqa: F401 - it turns off certificate checks for the whole process, which must not reach alerts
from core import notify

TOKEN = "123456:SECRETtokenSECRETtoken"  # nosec B105
PATH = "/services/T0SECRET0/B0SECRET0/xoSECRETxoSECRETxo"
MESSAGE = {
    "title": "Malware contact", "text": "First line\nSecond line", "severity": "high", "kind": "threat",
    "link": "https://maltrail.example/#threat=1a2b", "fields": [("Source", "10.0.0.5"), ("Trail", "evil.biz")],
    "event": {"src_ip": "10.0.0.5", "trail": "evil.biz", "timestamp": 7, "src_port": "4421"},
}
HOSTILE = u"@everyone <!channel> <@U123> <!here> *b* _i_ `c` [x](http://evil.biz) </b><a href='tg://user?id=1'>&amp; \"q\" ||s|| \\\u202e\N{PILE OF POO}\ud800\r\nBcc: victim@example.com"
# what is left of it once the invisible is written out
SHOWN = HOSTILE.replace(u"\u202e", "\\u202e").replace(u"\ud800", "\\ud800").replace("\r", "\\r").replace("\n", "\\n")


class Web(object):
    """An HTTP server that gives the same answer to everything and keeps what it was sent."""

    def __init__(self, code=200, body=b"ok", headers=(), certificate=None):
        self.requests = requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                requests.append((self.path, dict((name.lower(), value) for name, value in self.headers.items()), data))
                self.send_response(code)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *args: None
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.PROTOCOL_TLS)
            context.load_cert_chain(certificate)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = "http%s://127.0.0.1:%d" % ("s" if certificate else "", self.server.server_port)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()

    def json(self):
        return json.loads(self.requests[0][2].decode("utf-8"))


class Mail(object):
    """A tiny SMTP server. `answers` replaces the answer to a command ("MAIL": "451 later"), or to "end" of the data."""

    def __init__(self, answers=None, certificate=None, offer=("AUTH PLAIN LOGIN",)):
        self.answers, self.certificate, self.offer = answers or {}, certificate, offer
        self.commands, self.data, self.tls = [], None, False
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(1)
        self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        # closing a socket does not wake an accept() on it
        try:
            socket.create_connection(("127.0.0.1", self.port), 1).close()
        except OSError:
            pass
        self.thread.join(5)
        self.socket.close()

    def serve(self):
        try:
            client = self.socket.accept()[0]
            client.settimeout(5)
            self.talk(client)
        except (OSError, ValueError):
            pass

    def talk(self, client):
        stream = client.makefile("rwb")

        def say(text):
            stream.write(text.encode("utf-8") + b"\r\n")
            stream.flush()

        say(self.answers.get("connect", "220 fake"))
        while True:
            line = stream.readline().decode("utf-8").rstrip("\r\n")
            if not line:
                break
            self.commands.append(line)
            verb = line.split(" ")[0].split(":")[0].upper()
            answer = self.answers.get(line.lower(), self.answers.get(verb))
            if answer == "close":
                break
            if answer:
                say(answer)
            elif verb == "EHLO":
                lines = ["fake"] + list(self.offer)
                for i, text in enumerate(lines):
                    say("250%s%s" % ("-" if i < len(lines) - 1 else " ", text))
            elif verb == "STARTTLS":
                say("220 go")
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.PROTOCOL_TLS)
                context.load_cert_chain(self.certificate)
                client = context.wrap_socket(client, server_side=True)
                stream, self.tls = client.makefile("rwb"), True
            elif verb == "AUTH":
                say("235 welcome")
            elif verb == "DATA":
                say("354 go on")
                lines = []
                while True:
                    line = stream.readline()
                    if line in (b".\r\n", b""):
                        break
                    lines.append(line[1:] if line.startswith(b".") else line)
                self.data = b"".join(lines)
                say(self.answers.get("end", "250 queued"))
            elif verb == "QUIT":
                say("221 bye")
                break
            else:
                say("250 fine")
        client.close()

    def message(self):
        return email.message_from_bytes(self.data, policy=email.policy.default)


class Base(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.environ = dict(os.environ)
        for name in list(os.environ):
            if name.lower().endswith("_proxy"):
                del os.environ[name]
        self.api, self.proxies = notify.TELEGRAM_API, dict(notify.PROXIES)
        notify.PROXIES.clear()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.environ)
        notify.TELEGRAM_API = self.api
        notify.PROXIES.clear()
        notify.PROXIES.update(self.proxies)

    def failed(self, kind, settings, message=MESSAGE, timeout=5):
        """The Failed that send() raises. No secret may be in it, nor in its traceback."""
        try:
            notify.send(kind, settings, message, timeout=timeout)
        except notify.Failed as ex:
            shown = str(ex) + repr(ex) + "".join(traceback.format_exception(type(ex), ex, ex.__traceback__))
            self.assertNotIn("SECRET", shown)
            self.assertIsNone(ex.__context__ if ex.__suppress_context__ is False else None)
            return ex
        self.fail("it was reported as delivered")

    def sent(self, kind, message=MESSAGE, body=b"ok", **settings):
        with Web(body=body) as web:
            notify.TELEGRAM_API = web.url
            if kind != "telegram":
                settings["url"] = web.url + settings.get("url", PATH)
            self.assertIsNone(notify.send(kind, settings, message, timeout=5))
            self.assertEqual(len(web.requests), 1)
            return web.requests[0]


class CheckTest(unittest.TestCase):
    GOOD = {
        "email": {"server": "smtp.example.com", "from": "maltrail@example.com", "to": "a@example.com, b@example.com"},
        "slack": {"url": "https://hooks.slack.com/services/T00000000/B00000000/XXXX"},
        "teams": {"url": "https://default1.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/1/triggers/manual/paths/invoke?api-version=1&sig=x"},
        "telegram": {"token": "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11", "chat": "-1001234567890"},  # nosec B105
        "discord": {"url": "https://discord.com/api/webhooks/123/abc-DEF_1"},
        "webhook": {"url": "http://127.0.0.1:8080/hook"},
    }
    BAD = (
        ("email", "server", ""), ("email", "server", "smtp.example.com:587"), ("email", "server", "smtp://x"),
        ("email", "port", "0"), ("email", "port", "x"), ("email", "port", 65536), ("email", "security", "ssl"),
        ("email", "from", "x"), ("email", "from", "a@b.c\nBcc: x@y.z"), ("email", "from", "a@b.c, d@e.f"),
        ("email", "to", "a@b.c,nobody"), ("email", "to", ","), ("email", "to", "a@b.c\r\nX: y"),
        ("slack", "url", ""), ("slack", "url", "http://hooks.slack.com/services/T/B/X"), ("slack", "url", "https://example.com/services/T/B/X"),
        ("slack", "url", "https://hooks.slack.com/triggers/T/1/X"),
        ("teams", "url", "https://example.webhook.office.com/webhookb2/1"), ("teams", "url", "https://outlook.office.com/webhook/1"), ("teams", "url", "teams"),
        ("telegram", "token", "bot"), ("telegram", "token", "1:a/../b"), ("telegram", "chat", "me"), ("telegram", "chat", ""),
        ("discord", "url", "https://discord.com/channels/1/2"), ("discord", "url", "https://discord.com/api/webhooks/1/x/slack"), ("discord", "url", "https://discord.com.evil.biz/api/webhooks/1/x"),
        ("webhook", "url", "file:///etc/passwd"), ("webhook", "url", "http://a b/"), ("webhook", "url", "http://u:p@host/"), ("webhook", "url", "http://host:x/"), ("webhook", "url", "http://"),
        ("webhook", "format", "%(titel)s"), ("webhook", "format", "%(title)"), ("webhook", "format", "50% off %(title)s"), ("webhook", "format", '{"a": %(title)s}'),
    )

    def test_good(self):
        self.assertEqual(sorted(self.GOOD), sorted(entry["key"] for entry in notify.KINDS))
        for kind, settings in self.GOOD.items():
            self.assertEqual(notify.check(kind, settings), [], kind)
        extra = {"url": "https://example.com/x", "header_name": "Authorization", "header_value": "Bearer x", "format": '{"text": "100%% %(title)s %(src_ip)s", "at": %(timestamp)s, "all": %(json)s}'}
        self.assertEqual(notify.check("webhook", extra), [])

    def test_bad(self):
        for kind, field, value in self.BAD:
            problems = notify.check(kind, dict(self.GOOD[kind], **{field: value}))
            self.assertEqual([name for name, _text in problems], [field], (kind, field, value, problems))
            self.assertTrue(problems[0][1].endswith("."), problems)

    def test_pairs(self):
        mail, hook = self.GOOD["email"], self.GOOD["webhook"]
        for kind, settings, field in (("email", dict(mail, username="u"), "password"), ("email", dict(mail, password="p"), "username"),  # nosec B106
                                      ("email", dict(mail, username="u", password=u"p\xe9"), "password"),  # nosec B106
                                      ("webhook", dict(hook, header_name="X"), "header_value"), ("webhook", dict(hook, header_value="X"), "header_name"),
                                      ("webhook", dict(hook, header_name="X: y", header_value="z"), "header_name"), ("webhook", dict(hook, header_name="Host", header_value="z"), "header_name"),
                                      ("webhook", dict(hook, header_name="X", header_value="a\r\nY: b"), "header_value")):
            self.assertEqual([name for name, _text in notify.check(kind, settings)], [field], settings)

    def test_every_kind_reports_what_is_missing(self):
        for entry in notify.KINDS:
            required = set(field["key"] for field in entry["fields"] if field["required"])
            self.assertTrue(required)
            self.assertEqual(set(name for name, _text in notify.check(entry["key"], {})), required)
            with self.assertRaises(notify.Failed) as caught:
                notify.send(entry["key"], {}, MESSAGE)
            self.assertTrue(caught.exception.permanent)
        self.assertRaises(ValueError, notify.check, "pigeon", {})

    def test_doctests(self):
        result = doctest.testmod(notify)
        self.assertGreater(result.attempted, 0)
        self.assertEqual(result.failed, 0)


class PayloadTest(Base):
    def test_slack(self):
        path, headers, data = self.sent("slack")
        self.assertEqual((path, headers["content-type"]), (PATH, "application/json; charset=utf-8"))
        self.assertEqual(json.loads(data.decode("utf-8")), {"text": "Malware contact", "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "Malware contact", "emoji": False}},
            {"type": "rich_text", "elements": [{"type": "rich_text_section", "elements": [
                {"type": "text", "text": "First line\nSecond line\n"},
                {"type": "text", "text": "Severity: ", "style": {"bold": True}}, {"type": "text", "text": "high\n"},
                {"type": "text", "text": "Source: ", "style": {"bold": True}}, {"type": "text", "text": "10.0.0.5\n"},
                {"type": "text", "text": "Trail: ", "style": {"bold": True}}, {"type": "text", "text": "evil.biz\n"}]}]},
            {"type": "section", "text": {"type": "mrkdwn", "verbatim": True, "text": "<https://maltrail.example/#threat=1a2b|Open in Maltrail>"}}]})

    def test_teams(self):
        def row(name, value):
            return {"type": "RichTextBlock", "spacing": "Small", "inlines": [{"type": "TextRun", "text": name, "weight": "Bolder"}, {"type": "TextRun", "text": value}]}

        self.assertEqual(json.loads(self.sent("teams", body=b"")[2].decode("utf-8")), {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2",
                "body": [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "Malware contact", "weight": "Bolder", "size": "Medium", "color": "Attention"}]},
                         {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "First line\nSecond line"}]},
                         row("Severity: ", "high"), row("Source: ", "10.0.0.5"), row("Trail: ", "evil.biz")],
                "actions": [{"type": "Action.OpenUrl", "title": "Open in Maltrail", "url": "https://maltrail.example/#threat=1a2b"}]}}]})

    def test_telegram(self):
        path, _headers, data = self.sent("telegram", body=b'{"ok":true,"result":{}}', token=TOKEN, chat="-100123")
        self.assertEqual(path, "/bot%s/sendMessage" % TOKEN)
        self.assertEqual(json.loads(data.decode("utf-8")), {
            "chat_id": "-100123", "parse_mode": "HTML", "link_preview_options": {"is_disabled": True},
            "text": "<b>Malware contact</b>\nFirst line\nSecond line\n<b>Severity</b>: <code>high</code>\n<b>Source</b>: <code>10.0.0.5</code>\n"
                    "<b>Trail</b>: <code>evil.biz</code>\nhttps://maltrail.example/#threat=1a2b"})

    def test_discord(self):
        path, headers, data = self.sent("discord", body=b"{}", url="/api/webhooks/1/SECRET?thread_id=5&wait=false")
        self.assertEqual(path, "/api/webhooks/1/SECRET?thread_id=5&wait=true")
        self.assertRegex(headers["user-agent"], r"\ADiscordBot \(https://\S+, [\d.]+\)\Z")
        self.assertEqual(json.loads(data.decode("utf-8")), {"allowed_mentions": {"parse": []}, "embeds": [{
            "title": "Malware contact", "color": 0xd32f2f, "description": "First line\nSecond line\nhttps://maltrail.example/#threat=1a2b",
            "fields": [{"name": "Severity", "value": "high", "inline": True}, {"name": "Source", "value": "10.0.0.5", "inline": True}, {"name": "Trail", "value": "evil.biz", "inline": True}]}]})

    def test_webhook(self):
        path, headers, data = self.sent("webhook", header_name="X-Token", header_value="s3")
        self.assertEqual((path, headers["x-token"], headers["content-type"]), (PATH, "s3", "application/json"))
        self.assertEqual(json.loads(data.decode("utf-8")), {
            "timestamp": 7, "src_ip": "10.0.0.5", "src_port": "4421", "trail": "evil.biz", "kind": "threat", "title": "Malware contact", "text": "First line\nSecond line",
            "severity": "high", "link": "https://maltrail.example/#threat=1a2b",
            "fields": [{"label": "Severity", "value": "high"}, {"label": "Source", "value": "10.0.0.5"}, {"label": "Trail", "value": "evil.biz"}]})

    def test_webhook_format(self):
        hostile = dict(MESSAGE, title=HOSTILE, event={"src_ip": '1"}\\'})
        _path, headers, data = self.sent("webhook", hostile, format='{"t": "%(title)s", "ip": "%(src_ip)s", "none": "%(dst_ip)s", "all": %(json)s}')
        body = json.loads(data.decode("utf-8"))
        self.assertEqual((body["t"], body["ip"], body["none"], body["all"]["title"]), (HOSTILE, '1"}\\', "", HOSTILE))
        _path, headers, data = self.sent("webhook", hostile, format="%(severity)s 100%% %(title)s")
        self.assertEqual((headers["content-type"], data.decode("utf-8")), ("text/plain; charset=utf-8", "high 100% " + SHOWN))
        self.assertTrue(self.failed("webhook", {"url": "http://127.0.0.1:1/", "format": "%(nope)s"}).permanent)

    def test_the_smallest_message(self):
        for kind, body in (("slack", b"ok"), ("teams", b""), ("telegram", b'{"ok": true}'), ("discord", b""), ("webhook", b"")):
            data = json.loads(self.sent(kind, {"title": "Test", "link": "javascript:alert(1)"}, body=body, token=TOKEN, chat="1")[2].decode("utf-8"))
            self.assertIn("Test", json.dumps(data))
            if kind != "webhook":
                self.assertNotIn("javascript", json.dumps(data))
                self.assertNotIn("actions", json.dumps(data))


class HostileTest(Base):
    HOSTILE_MESSAGE = {"title": HOSTILE, "text": HOSTILE, "severity": "high", "fields": [(HOSTILE, HOSTILE), ("Agent", HOSTILE)], "link": "https://x.example/?q=<a>|'\" \n@everyone"}
    LONG = tuple((name, {"title": unit * 5000, "text": unit * 50000, "severity": "high", "link": "https://x.example/" + "a" * 1400, "fields": [(unit * 500, unit * 5000)] * 200})
                 for name, unit in (("plain", "a"), ("markup", "<"), ("star", "*"), ("quote", '"'), ("ampersand", "&"), ("emoji", u"\N{PILE OF POO}"), ("cjk", u"\u4e2d"), ("control", "\x00")))

    def test_slack(self):
        body = notify._slack(self.HOSTILE_MESSAGE)
        self.assertNotRegex(body["text"], r"[<>]")
        self.assertTrue(SHOWN.startswith(html.unescape(body["text"]).rstrip(u"\u2026")))
        runs = body["blocks"][1]["elements"][0]["elements"]
        self.assertEqual(set(run["type"] for run in runs), {"text"})
        self.assertEqual(runs[-1]["text"], SHOWN + "\n")
        link = body["blocks"][2]["text"]["text"]
        self.assertRegex(link, r"\A<https://[^<>|\s]+\|Open in Maltrail>\Z")

    def test_teams(self):
        card = notify._teams(self.HOSTILE_MESSAGE)["attachments"][0]["content"]
        self.assertEqual(set(block["type"] for block in card["body"]), {"RichTextBlock"})     # a TextBlock would be Markdown
        self.assertEqual(card["body"][-1]["inlines"][1]["text"], SHOWN)
        self.assertNotIn("msteams", card)

    def telegram_parts(self, text):
        """[(tag or None, literal text)], failing on markup that is not ours."""
        parts, position = [], 0
        for match in re.finditer(r"<(b|code)>([^<>]*)</\1>", text):
            parts += [(None, text[position:match.start()]), match.groups()]
            position = match.end()
        parts.append((None, text[position:]))
        for _tag, part in parts:
            self.assertNotRegex(part, r"[<>]")
            self.assertNotRegex(part, r"&(?!(amp|lt|gt|quot|#x27);)")
        return parts

    def test_telegram(self):
        parts = self.telegram_parts(notify._telegram(dict(self.HOSTILE_MESSAGE, link=""), "1")["text"])
        for tag, part in parts:
            if "everyone" in part:
                self.assertEqual(tag, "code")       # outside of <code> Telegram makes mentions and links by itself
        self.assertEqual(html.unescape(parts[-2][1]), SHOWN)

    def test_discord(self):
        body = notify._discord(dict(self.HOSTILE_MESSAGE, link=""))
        self.assertEqual(body["allowed_mentions"], {"parse": []})
        self.assertNotIn("content", body)
        value = body["embeds"][0]["fields"][-1]["value"]
        self.assertNotRegex(re.sub(r"\\[!-/:-@\[-`{-~]", "", value), r"[*_~`|<>\[\]()#:@\\]")
        self.assertEqual(re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", value), SHOWN)

    def test_email(self):
        mail = notify._email(self.HOSTILE_MESSAGE, "maltrail@example.com", ["a@example.com"])
        parsed = email.message_from_bytes(mail.as_bytes(), policy=email.policy.default)
        self.assertEqual(sorted(parsed.keys()), sorted(["Subject", "From", "To", "Date", "Message-ID", "Auto-Submitted", "MIME-Version", "Content-Type"]))
        plain, markup = [part.get_content() for part in parsed.iter_parts()]
        self.assertIn("Agent: %s\n" % SHOWN, plain.replace("\r\n", "\n"))
        self.assertEqual(sorted(set(re.findall(r"<(\w+)", markup))), ["a", "body", "br", "h3", "html", "p", "table", "td", "th", "tr"])
        self.assertEqual(re.findall(r"href=(\S+)", markup)[-1][:20], '"https://x.example/?')
        self.assertEqual(markup.count("<a "), 1)
        self.assertIn("<td>%s</td>" % html.escape(SHOWN), markup)

    def test_limits(self):
        size = notify._units
        for name, message in self.LONG:
            slack = notify._slack(message)
            self.assertLessEqual(size(slack["blocks"][0]["text"]["text"]), 150, name)
            self.assertLessEqual(len(slack["blocks"]), 50)
            self.assertLessEqual(max(size(run["text"]) for run in slack["blocks"][1]["elements"][0]["elements"]), 3000)

            teams = json.dumps(notify._teams(message), ensure_ascii=False).encode("utf-8")
            self.assertLessEqual(len(teams), 28 * 1024, name)

            text = notify._telegram(message, "1")["text"]
            self.assertLessEqual(size(html.unescape(re.sub(r"</?(b|code)>", "", text))), 4096, name)
            self.telegram_parts(text)
            self.assertTrue(text.endswith("a" * 1400), name)

            embed = notify._discord(message)["embeds"][0]
            total = size(embed["title"]) + size(embed["description"]) + sum(size(field["name"]) + size(field["value"]) for field in embed["fields"])
            self.assertLessEqual(size(embed["title"]), 256, name)
            self.assertLessEqual(size(embed["description"]), 4096, name)
            self.assertLessEqual(len(embed["fields"]), 25, name)
            for field in embed["fields"]:
                self.assertTrue(1 <= size(field["name"]) <= 256 and 1 <= size(field["value"]) <= 1024, name)
                self.assertRegex(field["value"], r"\A(\\.|[^\\])*\Z")       # no lone backslash where it was cut
            self.assertLessEqual(total, 6000, name)
            # the limits are used, not dodged, and what was left out is said
            self.assertGreater(total, 4000, name)
            self.assertRegex(embed["fields"][-1]["value"], r"\A\d+ not shown\Z")
            self.assertIn(u"\u2026", embed["title"])

    def test_many_short_fields(self):
        embed = notify._discord({"title": "x", "fields": [(str(i), "v") for i in range(26)]})["embeds"][0]
        self.assertEqual((len(embed["fields"]), embed["fields"][-1]), (25, {"name": "More", "value": "2 not shown", "inline": True}))
        embed = notify._discord({"title": "x", "fields": [(str(i), "v") for i in range(25)]})["embeds"][0]
        self.assertEqual((len(embed["fields"]), embed["fields"][-1]["name"]), (25, "24"))


class FailureTest(Base):
    def answer(self, code, body=b"", headers=(), kind="slack", **settings):
        with Web(code, body, headers) as web:
            notify.TELEGRAM_API = web.url
            result = self.failed(kind, dict({"url": web.url + PATH, "token": TOKEN, "chat": "1"}, **settings))
            self.assertEqual(len(web.requests), 1)
            return result

    def test_permanent_or_not(self):
        for code in (400, 401, 403, 404, 410, 413, 422):
            self.assertTrue(self.answer(code).permanent, code)
        for code in (408, 429, 500, 502, 503):
            self.assertFalse(self.answer(code).permanent, code)

    def test_the_other_sides_words(self):
        for expected, code, body, kind in (
                ("Slack answered 404: no_service", 404, b"no_service", "slack"),
                ("Telegram answered 401: Unauthorized", 401, b'{"ok":false,"error_code":401,"description":"Unauthorized"}', "telegram"),
                ("Discord answered 404: Unknown Webhook", 404, b'{"message": "Unknown Webhook", "code": 10015}', "discord"),
                ("Microsoft Teams answered 401: The signature is wrong", 401, b'{"error": {"code": "X", "message": "The signature is wrong"}}', "teams"),
                ("The webhook answered 502: Bad Gateway", 502, b"<html><body>proxy</body></html>", "webhook"),
                ("The webhook answered 500: a b\\x1b", 500, b"a\r\n b\x1b", "webhook"),
                ("The webhook answered 500: 7", 500, b"7", "webhook")):
            self.assertEqual(str(self.answer(code, body, kind=kind)), expected)
        self.assertLess(len(str(self.answer(500, b"x" * 100000))), 300)
        self.answer(500, b"[" * 50000)

    def test_retry_after(self):
        for expected, body, headers in ((30, b"", [("Retry-After", "30")]), (64.57, b'{"message": "slow", "retry_after": 64.57}', []),
                                        (7, b'{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":7}}', []),
                                        (3600, b"", [("Retry-After", "999999999")]), (None, b"", [("Retry-After", "nan")]), (None, b"", [("Retry-After", "-1")]),
                                        (None, b'{"retry_after": "soon", "parameters": []}', []), (None, b"", [])):
            self.assertEqual(self.answer(429, body, headers).retry_after, expected)
        self.assertIsNone(self.answer(404, b"", [("Retry-After", "30")]).retry_after)

    def test_a_200_that_is_not_the_service(self):
        for kind in ("slack", "telegram"):
            failure = self.answer(200, b"<html>please log in</html>", kind=kind)
            self.assertIn("did not confirm", str(failure))
            self.assertFalse(failure.permanent)

    def test_redirect_is_not_followed(self):
        with Web() as other:
            for code in (301, 302, 303, 307, 308):
                failure = self.answer(code, b"", [("Location", other.url + PATH)])
                self.assertTrue(failure.permanent)
                self.assertIn("redirect to 127.0.0.1", str(failure))
            self.assertEqual(other.requests, [])

    def test_no_answer(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))           # bound but not listening: refused, and nobody else can take it
            where = "127.0.0.1:%d" % unused.getsockname()[1]
            failure = self.failed("webhook", {"url": "http://%s%s" % (where, PATH)})
            self.assertEqual(str(failure), "No answer from %s (Connection refused)" % where)
            self.assertFalse(failure.permanent)

        with socket.socket() as silent:
            silent.bind(("127.0.0.1", 0))
            silent.listen(1)
            where = "127.0.0.1:%d" % silent.getsockname()[1]
            for kind, settings in (("webhook", {"url": "http://" + where + PATH}), ("email", dict(server="127.0.0.1", port=silent.getsockname()[1], security="none", **{"from": "a@b.c", "to": "a@b.c"}))):
                failure = self.failed(kind, settings, timeout=0.3)
                self.assertEqual((str(failure), failure.permanent), ("No answer from %s in 0.3 seconds" % where, False))

    def test_secrets_are_masked(self):
        # an answer that quotes what it was sent, whole or in part
        for kind, body in (("slack", "Cannot POST %s" % PATH), ("slack", "no such hook: xosecretxosecretxo or xoSECRETxoSECRETxo"), ("telegram", "bad token %s" % TOKEN),
                           ("telegram", TOKEN.split(":")[1]), ("webhook", "wrong token abcSECRETdef"), ("webhook", '{"message": "Bearer abcSECRETdef"}')):
            failure = self.answer(403, body.encode("utf-8"), kind=kind, header_name="Authorization", header_value="Bearer abcSECRETdef")
            self.assertIn("***", str(failure))
        # urllib puts what it cannot use into the exception
        for url in ("http://user:SECRETpass@127.0.0.1:1/", "http://127.0.0.1:SECRET/", "http://127.0.0.1:1/SECRET\r\nX: y", "file:///SECRET", "SECRET"):
            self.failed("webhook", {"url": url})
        with Web() as web:
            failure = self.failed("webhook", {"url": web.url, "header_name": "X", "header_value": "a\r\nSECRET: b"})
            self.assertTrue(failure.permanent)
            self.assertEqual(web.requests, [])

    def test_proxy(self):
        # as core/settings.py sets it from PROXY_ADDRESS, and from the environment
        with Web() as proxy:
            notify.PROXIES.update({"http": proxy.url, "https": proxy.url})
            notify.send("webhook", {"url": "http://alerts.invalid/x"}, MESSAGE, timeout=5)
            notify.PROXIES.clear()
            os.environ["http_proxy"] = proxy.url
            notify.send("webhook", {"url": "http://alerts.invalid/y"}, MESSAGE, timeout=5)
            self.assertEqual([request[0] for request in proxy.requests], ["http://alerts.invalid/x", "http://alerts.invalid/y"])


class MailTest(Base):
    def settings(self, server, **more):
        return dict({"server": "127.0.0.1", "port": server.port, "security": "none", "from": "maltrail@example.com", "to": "a@example.com, b@example.com",
                     "username": "me", "password": "SECRETpass"}, **more)  # nosec B105

    def test_delivered(self):
        with Mail() as server:
            self.assertIsNone(notify.send("email", self.settings(server), MESSAGE, timeout=5))
        self.assertIn("AUTH PLAIN " + base64.b64encode(b"\0me\0SECRETpass").decode("ascii"), server.commands)
        self.assertEqual([line.lower().split(" ")[0:2] for line in server.commands if line[:4].upper() in ("MAIL", "RCPT")],
                         [["mail", "from:<maltrail@example.com>"], ["rcpt", "to:<a@example.com>"], ["rcpt", "to:<b@example.com>"]])
        message = server.message()
        self.assertEqual((message["Subject"], message["From"], message["To"], message["Auto-Submitted"]),
                         ("[Maltrail] Malware contact", "Maltrail <maltrail@example.com>", "a@example.com, b@example.com", "auto-generated"))
        self.assertTrue(message["Date"] and message["Message-ID"].endswith("@example.com>"))
        plain, markup = [part.get_content().replace("\r\n", "\n") for part in message.iter_parts()]
        self.assertEqual(plain, "Malware contact\n\nFirst line\nSecond line\n\nSeverity: high\nSource: 10.0.0.5\nTrail: evil.biz\n\nhttps://maltrail.example/#threat=1a2b\n")
        self.assertIn('<a href="https://maltrail.example/#threat=1a2b">', markup)
        self.assertIn("First line<br>\nSecond line", markup)

    def test_no_login(self):
        with Mail(offer=()) as server:
            notify.send("email", self.settings(server, username="", password=""), dict(MESSAGE, title=u"\u4e2d" * 100, text=u"\xe9" * 3000), timeout=5)  # nosec B106
        self.assertFalse([line for line in server.commands if line.startswith("AUTH")])
        self.assertTrue(all(byte < 128 for byte in server.data))
        self.assertLessEqual(max(len(line) for line in server.data.split(b"\r\n")), 998)
        self.assertEqual(server.message()["Subject"], "[Maltrail] " + u"\u4e2d" * 100)

    def test_refusals(self):
        for answers, expected, permanent in (
                ({"AUTH": "535 5.7.8 wrong"}, "The mail server refused the login (535 5.7.8 wrong)", True),
                ({"AUTH": "454 4.7.0 later"}, "The mail server refused the login (454 4.7.0 later)", False),
                ({"MAIL": "553 not yours"}, "The mail server refused the sender (553 not yours)", True),
                ({"RCPT": "550 unknown"}, "The mail server refused a@example.com (550 unknown), b@example.com (550 unknown)", True),
                ({"RCPT": "451 greylisted"}, "The mail server refused a@example.com (451 greylisted), b@example.com (451 greylisted)", False),
                ({"end": "554 spam"}, "The mail server refused the message (554 spam)", True),
                ({"end": "452 disk full"}, "The mail server refused the message (452 disk full)", False),
                ({"connect": "554 go away"}, "The mail server refused the connection (554 go away)", True),
                ({"DATA": "close"}, "closed the connection", False)):
            with Mail(answers) as server:
                failure = self.failed("email", self.settings(server))
            self.assertIn(expected, str(failure))
            self.assertEqual(failure.permanent, permanent, answers)

    def test_one_of_two_refused(self):
        with Mail({"rcpt to:<b@example.com>": "550 unknown"}) as server:
            failure = self.failed("email", self.settings(server))
        self.assertEqual((str(failure), failure.permanent), ("The mail server refused b@example.com (550 unknown), the others got the message", True))
        self.assertIsNotNone(server.data)

    def test_a_failed_goodbye_is_still_delivered(self):
        for answer in ("close", "500 what"):
            with Mail({"QUIT": answer}) as server:
                self.assertIsNone(notify.send("email", self.settings(server), MESSAGE, timeout=5))
            self.assertIsNotNone(server.data)

    def test_password_in_an_answer(self):
        with Mail({"AUTH": "500 unknown command AUTH PLAIN %s SECRETpass" % base64.b64encode(b"\0me\0SECRETpass").decode("ascii")}) as server:
            failure = self.failed("email", self.settings(server))
        self.assertIn("AUTH PLAIN *** ***", str(failure))

    def test_no_password_without_the_encryption_asked_for(self):
        with Mail() as server:
            failure = self.failed("email", self.settings(server, security="starttls"))
        self.assertIn("offers no STARTTLS", str(failure))
        self.assertTrue(failure.permanent)
        self.assertFalse([line for line in server.commands if line.startswith("AUTH")])


@unittest.skipUnless(shutil.which("openssl"), "needs openssl for a throwaway certificate")
class TlsTest(Base):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        cls.certificate = os.path.join(cls.directory, "test.pem")
        config = os.path.join(cls.directory, "openssl.cnf")
        with open(config, "w") as f:
            f.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n")
        subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", config, "-keyout", cls.certificate + ".key", "-out", cls.certificate + ".crt"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(cls.certificate, "w") as f:
            for part in (".key", ".crt"):
                with open(cls.certificate + part) as g:
                    f.write(g.read())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory)

    def test_https(self):
        with Web(certificate=self.certificate) as web:
            failure = self.failed("slack", {"url": web.url + PATH})
            self.assertRegex(str(failure), r"\AThe certificate of 127\.0\.0\.1:\d+ was not accepted \(.+\)\Z")
            self.assertEqual(web.requests, [])
            os.environ["SSL_CERT_FILE"] = self.certificate + ".crt"     # the positive control: trusted, it goes through
            notify.send("slack", {"url": web.url + PATH}, MESSAGE, timeout=5)
            self.assertEqual(len(web.requests), 1)

    def test_starttls(self):
        settings = {"server": "127.0.0.1", "from": "a@example.com", "to": "b@example.com", "username": "me", "password": "SECRETpass"}  # nosec B105
        with Mail(certificate=self.certificate, offer=("STARTTLS", "AUTH PLAIN")) as server:
            failure = self.failed("email", dict(settings, port=server.port))
        self.assertIn("was not accepted", str(failure))
        self.assertFalse([line for line in server.commands if line.startswith("AUTH")])

        os.environ["SSL_CERT_FILE"] = self.certificate + ".crt"
        with Mail(certificate=self.certificate, offer=("STARTTLS", "AUTH PLAIN")) as server:
            notify.send("email", dict(settings, port=server.port), MESSAGE, timeout=5)
        self.assertTrue(server.tls)
        self.assertIn(b"Malware contact", server.data)
        names = [line.split(" ")[0].upper() for line in server.commands]
        self.assertLess(names.index("STARTTLS"), names.index("AUTH"))


if __name__ == "__main__":
    unittest.main()
