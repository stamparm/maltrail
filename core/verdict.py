#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import calendar
import collections
import decimal
import re

from core.log import severity_of

# What the dashboard decides about a threat, for the server: did it get through, is it background
# noise, and the sentence that says so. A port of html/js/engine.js (grouping, facts, isNoise) and
# html/js/main.js (landed, verdictOf, askedBy); tests/test_verdict.py runs both on the same events.
#
#     day = Day()                         # one per daily log, as the dashboard shows one day
#     threat = day.add(event)             # core/alert.py:parse_event_line, one event at a time
#     if landed(threat): sentence(threat)
#
# The answer to a threat may come with a later event, and for a lookup made by the network's DNS
# resolver with ANOTHER threat's event (the client's own connection). So whoever waits for one asks
# landed() again; it costs a few comparisons.

MAX_THREATS = 50000     # per Day; past it the one longest without an event is forgotten
MAX_NAMES = 2000        # names with a lookup or a connection remembered, for main.js:askedBy
MAX_PER_NAME = 50       # the latest lookups and connections, each, per name

_PATH_LIST_RE = re.compile(r"\A/\S*(?:, /\S*){2,}\Z")
_MORE_RE = re.compile(r" \(\+\d+ more\)\Z")
_FWD_CLIENT_RE = re.compile(r"\A(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F.]*:[0-9a-fA-F:.]*)\Z")
_TYPE_RE = re.compile(r"\A[A-Z0-9]+\Z")
_IPV4_RE = re.compile(r"\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_PRIVATE_RE = re.compile(r"\A(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|22[4-9]\.|23[0-9]\.|255\.)")
_LOCAL6_RE = re.compile(r"\A(?:::1\Z|f[cd]|fe80:)", re.I)
_HTTP_RE = re.compile(r" \(HTTP ([0-9]{3})\)\Z")
_OUTCOME_RE = re.compile(r" \((connected|refused|no answer|NXDOMAIN|SERVFAIL|REFUSED|sinkholed|resolved)\b[^()]*\)\Z", re.A)
_CONNECTED_RE = re.compile(r" \(connected ([^)]+)\)\Z")
_ASKED_RE = re.compile(r" \(connected, asked for ([^()]+)\)\Z")     # main.js:ASKED_RE
_BLOCKED_RE = re.compile(r" \(resolved (?:0\.0\.0\.0|::)[ ,)]")
_NOTE_RE = re.compile(r" \([^()]*\)\Z")
_TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)")

# engine.js:FAMILY_RE and MIXED_RE
_FAMILY_RE = re.compile(r"(?:\(malware\)|\bpua \(suspicious\))\Z")
_TOR_RE = re.compile(r"\Ator exit node|\(tor node\)\Z")
_MIXED_RE = re.compile(r"\b(?:generic|fakeapp|fakeav|unknown)\b")

# engine.js:CONTEXT_RE and KNOCK_RE
_CONTEXT_RE = re.compile(r"\A(?:ipinfo|domain) \(suspicious\)\Z")
_KNOCKS = ("UA", "PATH", "JA3", "JA4", "DNS")
MAX_ENDS = 1000         # addresses kept per threat, and of ours per Day

TOR_THRESH = 5          # engine.js:TOR_THRESH
ASK_WAIT_SECS = 10      # main.js:ASK_WAIT_SECS, the sensor's CONNECT_WAIT_SECS


# An alert is about a THREAT, the unit the dashboard shows: html/js/engine.js:aggregateRows groups
# events by this key, and core/alert.py:threat_uid is the 8-hex id it displays (and its search
# finds). Keyed on the raw (source, trail) instead, every heuristic or alias spelling of one threat -
# "(a8f3k).com", "(b91x).com" - was a message of its own: 8,978 at ALERT_SEVERITY low over a week of
# a home network, 2,427 threats. A flood is the one grouping left out: whether a trail is one depends
# on the whole day, which an alert sent as the event happens cannot know.
def _fwd_client(src):
    """engine.js:fwdClient - "edge,client" (a request through a CDN) is the client's threat; a tail that
    is not an address ("2", an IPv6 client a sensor before the fix cut short) leaves the edge.

    >>> _fwd_client("172.71.247.142,2a02:8388:1:2::9"), _fwd_client("172.71.247.142,2"), _fwd_client("10.0.0.5")
    ('2a02:8388:1:2::9', '172.71.247.142', '10.0.0.5')
    """

    edge, sep, client = src.partition(",")
    if not sep:
        return src
    return client if _FWD_CLIENT_RE.match(client) else edge


def _norm_trail(trail):
    # engine.js:normTrail
    if _PATH_LIST_RE.match(trail):
        return "*"
    trail = re.sub(r"\\([\\()])", lambda m: m.group(0) if m.group(1) == "\\" else "", trail)
    end = trail.rfind(")") + 1      # nothing to find after it, and 60 KB of "(" took seconds
    return (re.sub(r"\([^)]+\)", "", trail[:end]) + trail[end:]).strip(" ").strip(".")


def normalized(trail):
    """What the list of trails calls it: the logged trail without what the sensor saw around it.

    >>> normalized("(cdn).evil.example (connected 1.2.3.4:443)")
    'evil.example'
    """

    return _norm_trail(trail)


def is_family(event):
    """One malware on one device is one threat, whatever name it tries (engine.js:isFamily, which says why).

    >>> [is_family({"type": "DNS", "info": _, "reference": "(static)"}) for _ in ("android pua (suspicious)", "emotet (malware)", "generic (malware)", "domain (suspicious)")]
    [True, True, False, False]
    """

    info = _MORE_RE.sub("", event.get("info", ""))
    if event.get("type") == "IP" and _TOR_RE.search(info):      # a device of ours and the exits it went to
        return _norm_trail(event["trail"]) != _fwd_client(event["src_ip"])
    return event.get("type") == "DNS" and "heuristic" not in event.get("reference", "") and bool(_FAMILY_RE.search(info)) and not _MIXED_RE.search(info)


def is_sweep(event):
    """One finding of one attacker is one threat, whichever of our sites it was tried on (engine.js:isSweep).

    >>> [is_sweep({"type": "URL", "src_ip": _}) for _ in ("91.92.47.138", "2a02:8388::9", "10.0.0.5", "fe80::1")]
    [True, True, False, False]
    """

    return event.get("type") == "URL" and event["src_ip"] != "-" and outside(_fwd_client(event["src_ip"]))


def another_got_through(event):
    """Did this name of a family, or this site of a sweep, answer? Worth a message even when an earlier one had its own.

    >>> [another_got_through({"type": "DNS", "info": "emotet (malware)", "reference": "(static)", "src_ip": "10.0.0.5", "proto": "UDP", "dst_port": "53", "trail": _}) for _ in ("a.example (NXDOMAIN)", "b.example (connected 203.0.113.9:443)")]
    [False, True]
    """

    if not is_family(event) and not is_sweep(event):
        return False
    fact = _fact(event["trail"])
    return fact == "connected" or fact[:1] == "2" or not fact and event["type"] == "DNS" and event.get("proto") == "TCP" and event.get("dst_port") != "53"


def threat_key(event, families=True):
    """The dashboard's threat_text for one event (engine.js: normTrail, infoKey, the ttext ladder). Without
    `families` every name of a malware, and every site of an attack, has its own.

    >>> threat_key({"src_ip": "10.0.0.5", "trail": "(api).ipify.org", "info": "ipinfo (suspicious)", "reference": "(static)"})
    '10.0.0.5~>ipify.org'
    >>> threat_key({"src_ip": "10.0.0.5", "trail": "(a8f3k).com", "info": "long domain (suspicious)", "reference": "(heuristic)"})
    '10.0.0.5~>comlong domain (suspicious)'
    """

    src, info, ref = _fwd_client(event.get("src_ip", "")), event.get("info", ""), event.get("reference", "")
    trail = _norm_trail(event.get("trail", ""))
    ikey = _MORE_RE.sub("", info)
    if " dns exhaustion " in info:
        return "%s~>%s" % (ikey, trail)
    if " dga " in info:
        return "%s~>%s" % (src, ikey)
    if families and (is_family(event) or is_sweep(event)):
        return "%s~>%s" % (src, ikey)
    if "heuristic" in ref:
        return "%s~>%s%s" % (src, trail, ikey)
    return "%s~>%s" % (src, trail)


def _is_private(ip):
    # main.js:isPrivIP - IPv4 only, IPv6 is judged in outside()
    return bool(_IPV4_RE.match(ip) and _PRIVATE_RE.match(ip))


def _fact(trail):
    # engine.js:factOf - what the sensor appended once it saw the answer: "404", "connected", "nxdomain"...
    if not trail.endswith(")"):
        return ""
    match = _HTTP_RE.search(trail)
    if match:
        return match.group(1)
    match = _OUTCOME_RE.search(trail)
    if not match:
        return ""
    # REFUSED is a DNS server that will not answer, refused a reset
    if _BLOCKED_RE.search(trail):
        return "blocked"
    if match.group(1) == "resolved":        # alone: that host's connections do not pass the sensor
        return "no-connection" if trail.endswith(", no connection)") else "resolved"
    return {"REFUSED": "dns-refused"}.get(match.group(1)) or match.group(1).lower().replace(" ", "-")


def full_name(trail):
    # main.js:askedBy's name(): the trail as read, without its status and outcome
    text = _OUTCOME_RE.sub("", _HTTP_RE.sub("", trail)).replace("\\(", "\ue000").replace("\\)", "\ue001")
    notes = ""
    match = _NOTE_RE.search(text)
    while match:
        notes, text = match.group(0) + notes, text[:match.start()]
        match = _NOTE_RE.search(text)
    return (re.sub(r"[()]", "", text) + notes).replace("\ue000", "(").replace("\ue001", ")").lower()


def subject(event, norm):
    """What a mute rule names. A listed TLD ("(next-tv).xyz") groups on "xyz", which would mute every .xyz there is."""

    return full_name(event["trail"]) if event["type"] == "DNS" and "." not in norm and "heuristic" not in event["reference"] else norm


def _seconds(when):
    # The zone does not matter, only differences are used
    match = _TIME_RE.search(when)
    if not match:
        return None
    values = match.groups()
    return calendar.timegm(tuple(int(_) for _ in values[:5]) + (0, 0, 0, 0)) + float(values[5])


def severity(event):
    """severity_of() for a whole event: a request that came from outside says that somebody tries, not that anything of ours is
    infected. So the name of a malware in it is at most medium, unless the server answered with a 2xx. What the user listed keeps
    its rank. Mirrored by engine.js:severityOfRow and sensor/src/output.rs:severity_of.

    >>> tried = lambda **more: _tried(dict({"src_ip": "45.146.55.185", "dst_ip": "192.168.0.200", "type": "URL", "trail": "(a.example)/systembc/password.php (HTTP 404)", "reference": "(static)"}, **more))
    >>> tried(), tried(trail="/systembc/password.php"), tried(dst_ip="10.0.0.1,10.0.0.2"), tried(src_ip="172.71.247.142,2a02:8388::9"), tried(type="UA")
    (True, True, True, True, True)
    >>> tried(trail="/systembc/password.php (HTTP 200)"), tried(src_ip="192.168.0.7"), tried(dst_ip="8.8.8.8"), tried(type="DNS"), tried(type="IP"), tried(reference="(custom)"), tried(src_ip="-")
    (False, False, False, False, False, False, False)
    """

    retval = severity_of(event["info"], event.get("reference", ""))
    return "medium" if retval == "high" and _tried(event) else retval


def _tried(event):
    ours = lambda ip: ip == "\u2026" or _is_private(ip) or bool(_LOCAL6_RE.match(ip))
    return (event["type"] in ("URL", "HTTP", "UA", "PATH") and "custom" not in (event.get("reference") or "") and " (HTTP 2" not in event["trail"]
            and all(re.match(r"[0-9a-fA-F.:]+\Z", _) and not ours(_) for _ in event["src_ip"].split(",")) and all(ours(_) for _ in event["dst_ip"].split(",")))


class Threat(object):
    """What the answers below need, not the events: its size does not grow with them."""

    __slots__ = ("day", "key", "src", "trail", "norm", "info", "ref", "type", "low", "medium", "facts",
                 "dst", "wan", "spoke", "unseen", "tcp_to", "connected_to", "asked_for", "asks", "lans", "hit", "names", "ends", "serves")

    def __init__(self, day, key, event):
        self.day, self.key = day, key
        self.src = _fwd_client(event["src_ip"])
        self.trail, self.info, self.ref, self.type = event["trail"], event["info"], event["reference"], event["type"]
        self.norm = _norm_trail(self.trail)
        # not event["severity"]: a JSON line carries its writer's, the dashboard applies the server's regex
        rank = severity(event)
        self.low, self.medium = rank == "low", rank == "medium"
        self.facts = set()
        self.dst = ""               # the first destination
        self.wan = False            # it went to the internet
        self.spoke = False          # a TCP event that was not DNS
        self.unseen = False         # one of those has no answer on record
        self.tcp_to = ""            # where the first of those went
        self.connected_to = ""      # "(connected 1.2.3.4:443)"
        self.asked_for = ""         # "(connected, asked for www.example.com)"
        self.asks = False           # a lookup on port 53 by a local host: a resolver, maybe
        self.lans = set()           # local hosts it went to: the resolver, when it asks
        self.names = {self.norm: self.trail}    # normalized -> as logged first: a family has several
        self.ends = set()           # every address it went to
        self.serves = False         # it spoke from port 53, 80 or 443: a server's answer
        self.hit = None             # (delay, src, dst, dport): who connected after this lookup


class Day(object):
    """The threats of one day's log, built one event at a time."""

    def __init__(self, families=True):
        self.families = families                    # False: every name of a malware is a threat of its own, for who asks about names
        self.threats = collections.OrderedDict()    # threat_key -> Threat, the longest quiet first
        self._asking = collections.Counter()        # local source -> its threats that are lookups (Threat.asks)
        self._asking_total = 0
        self._asked = set()                         # local hosts that another one sent a lookup to
        self._upstream = set()                      # local hosts whose own lookups went to the internet
        self._resolver = None                       # (what it was worked out from, the address): see resolver()
        self.own = set()                            # engine.js:visited, addresses that a listed one came to: ours
        self._names = collections.OrderedDict()     # normalized trail -> (lookups, connections), each (seconds, name, ...)

    def add(self, event):
        """Fold one parsed event in; returns its Threat, or None for a line that is not an event."""

        if not _TYPE_RE.match(event["type"]):
            return None

        key = threat_key(event, self.families)
        threat = self.threats.get(key)
        if threat is None:
            while len(self.threats) >= MAX_THREATS:
                self._forget(self.threats.popitem(last=False)[1])
            threat = self.threats[key] = Threat(self, key, event)
        else:
            self.threats.move_to_end(key)

        if threat.medium and " (HTTP 2" in event["trail"] and severity(event) == "high":
            threat.medium = False       # one of the requests got through
        if len(threat.names) < MAX_PER_NAME:
            threat.names.setdefault(_norm_trail(event["trail"]), event["trail"])
        trail, dst, dport, tcp = event["trail"], event["dst_ip"], event["dst_port"], event["proto"] == "TCP"
        fact = _fact(trail)
        if fact:
            threat.facts.add(fact)
            if fact == "connected" and not threat.asked_for:
                match = _ASKED_RE.search(trail)
                threat.asked_for = match.group(1) if match else ""
            if fact == "connected" and not threat.connected_to:
                match = _CONNECTED_RE.search(trail)
                threat.connected_to = match.group(1) if match else ""
        if not threat.dst:
            threat.dst = next((_ for _ in dst.split(",") if _), "")
        ends = [_ for _ in dst.split(",") if _]
        if len(threat.ends) < MAX_ENDS:
            threat.ends.update(ends)
        threat.serves = threat.serves or any(_ in ("53", "80", "443") for _ in event["src_port"].split(","))
        if threat.type == "IP" and threat.norm == threat.src and outside(threat.src) and len(self.own) < MAX_ENDS:
            self.own.update(ends)
        # an address or a port alone is flagged on the first packet, answered or not
        if tcp and dport != "53" and event["src_port"] != "53" and threat.type not in ("IP", "IPORT", "PORT"):
            threat.tcp_to = threat.tcp_to or _host(dst, dport)
            threat.spoke = True
            threat.unseen = threat.unseen or not fact
        if _is_private(threat.src):
            if not threat.asks and threat.type == "DNS" and "53" in dport.split(","):
                threat.asks = True
                self._asking[threat.src] += 1
                self._asking_total += 1
                self._resolver = None
            if threat.type == "DNS" and len(threat.lans) < 100:
                threat.lans.update(_ for _ in dst.split(",") if _is_private(_) and _ != threat.src)
            threat.wan = threat.wan or any(_IPV4_RE.match(_) and not _is_private(_) for _ in dst.split(","))
            if threat.asks:
                self._asked |= threat.lans
                if threat.wan:
                    self._upstream.add(threat.src)
            self._pair(threat, event)
        return threat

    def _forget(self, threat):
        if threat.asks:
            self._asking_total -= 1
            self._resolver = None
            self._asking[threat.src] -= 1
            if not self._asking[threat.src]:
                del self._asking[threat.src]

    def resolver(self):
        """main.js:dnsResolver, the local host that asks for the others, or None."""

        state = (len(self._asked), len(self._upstream))     # the counts drop it when they change
        if self._resolver is None or self._resolver[0] != state:
            found = [(-count, src) for src, count in self._asking.items()
                     if src in self._asked and (src in self._upstream or count >= 2 and count * 3 >= self._asking_total * 2)]
            self._resolver = (state, min(found)[1] if found else None)
        return self._resolver[1]

    def _pair(self, threat, event):
        """main.js:askedBy. The network's resolver looks a listed name up, and the client that asked then
        makes its own flagged event for that name: "no connection" on the lookup, a connection after all.
        The client's line is often written first (the lookup's waits for its outcome), so both are kept."""

        at = _seconds(event["time"])
        if at is None:
            return
        norm = _norm_trail(event["trail"])          # not threat.norm: a family has several
        lookups, connections = self._names.pop(norm, None) or (collections.deque(maxlen=MAX_PER_NAME), collections.deque(maxlen=MAX_PER_NAME))
        self._names[norm] = (lookups, connections)
        if len(self._names) > MAX_NAMES:
            self._names.popitem(last=False)

        name = full_name(event["trail"])
        connection = (at, name, threat.src, event["src_ip"], event["dst_ip"], event["dst_port"])
        if "53" not in event["src_port"].split(",") + event["dst_port"].split(","):    # else it asked for the name too
            connections.append(connection)
            for lookup in lookups:
                _match(lookup, connection)
        if threat.type == "DNS" and _fact(event["trail"]) in ("no-connection", "resolved"):
            lookup = (at, name, threat)
            lookups.append(lookup)
            for connection in connections:
                _match(lookup, connection)


def _match(lookup, connection):
    asked, name, threat = lookup
    delay = connection[0] - asked
    if connection[1] == name and connection[2] != threat.src and 0 <= delay <= ASK_WAIT_SECS and (threat.hit is None or delay < threat.hit[0]):
        threat.hit = (delay,) + connection[3:]


def _host(ip, port):
    return "%s:%s" % (ip, port) if port else ip


def outside(src):
    """Is this source not in the own network?"""

    return bool(src) and not _is_private(src) and not _LOCAL6_RE.match(src)


def from_outside(threat):
    """Did it come to us? The sensor logs an outcome (connected, NXDOMAIN...) only of what the source itself
    reached for, so a public source with one is a server of ours with a public address, not a visitor."""

    return outside(threat.src) and all(_.isdigit() for _ in threat.facts)


def _is_resolver(threat):
    return threat.src == threat.day.resolver()


def _spoke(threat):
    # What a client says once its TCP connection stands (a name, URL, user agent) proves the other side was there
    return threat.spoke and not from_outside(threat)


def _codes(threat):
    return sorted(_ for _ in threat.facts if _.isdigit())


def landed(threat):
    """Did it get through? True, False (known not to have), or None: how it ended was not seen."""

    codes = _codes(threat)
    if from_outside(threat):
        if any(_[0] == "2" for _ in codes):
            return True
        return False if codes and not threat.unseen and not any(_[0] == "5" and _ != "501" for _ in codes) else None
    if codes or "connected" in threat.facts or _spoke(threat):
        return True
    if _is_resolver(threat) and threat.facts & {"no-connection", "resolved"}:
        return True if threat.hit else None     # the client connects, not the resolver
    if "resolved" in threat.facts:
        return None
    return False if threat.facts else None


def is_noise(threat):
    """What the dashboard's 'denoise' hides: a LOW list hit or a Tor exit on the address that came to us, nothing else seen."""

    return (threat.low or is_tor_visit(threat)) and "heuristic" not in threat.ref and threat.norm == threat.src


def is_background(threat):
    """What else 'denoise' hides: a stranger who got nothing, and a lookup that says something only beside a real
    threat (engine.js:isBackground, which says why)."""

    if not outside(threat.src) or threat.src == "-" or any(outside(_) and _ not in threat.day.own for _ in threat.ends):
        return threat.low and threat.type == "DNS" and "heuristic" not in threat.ref and bool(_CONTEXT_RE.match(_MORE_RE.sub("", threat.info)))
    codes = _codes(threat)
    if not (threat.low or threat.medium) or threat.serves or threat.facts - set(codes) or any(_[0] == "2" or _[0] == "5" and _ != "501" for _ in codes):
        return False
    if threat.type in ("URL", "HTTP"):
        return bool(codes) and not threat.unseen
    return threat.type in _KNOCKS or "heuristic" in threat.ref


def is_infected(info):
    """The sensor's verdict on a device that gave two different signs (sensor/src/heuristics/device.rs)."""

    return info.startswith("potential malware infection")


def is_tor_visit(threat):
    """A Tor exit that came to us, rated as the feed rates it. engine.js folds TOR_THRESH of a day into one threat."""

    return threat.info.startswith("tor exit node") and threat.medium and threat.norm == threat.src


def sentence(threat, names=None):
    """How it ended, in the words of the dashboard's drawer. `names`: address -> alias, for the local host."""

    headline, text = _verdict(threat, names or {})
    return "%s. %s" % (headline, text)


def _verdict(threat, names):
    # main.js:verdictOf, without its colour and without the drawer's /hunt for how other days answered
    codes, facts, resolver = _codes(threat), threat.facts, _is_resolver(threat)
    who, code = names.get(threat.src) or threat.src, ", ".join(codes)
    ask = " Which device asked is in the resolver's query log (Pi-hole: Query Log, search the name)." if resolver else ""

    if threat.src == "-":
        return "Seen here before it was listed", "No device of this network is known to have asked for it. It can also be a visitor from outside who asked your own server for that name. Retro-hunt searches the logs of that day."
    if is_infected(threat.info):
        return "%s looks infected" % who, "These signs came from it within a day. Each alone can be harmless, together they rarely are. Take it off the network until you know what it runs."
    if from_outside(threat):
        if codes:
            through = landed(threat)
            if through:
                return "Your server answered %s" % code, "Look at what it gave back. Many servers say 200 to anything, so this is a question, not a verdict."
            if threat.unseen and not any(_[0] == "5" and _ != "501" for _ in codes):
                return "Not every answer was seen", "Your server answered %s to some of the requests. How the others ended is not on record, look in its access log." % code
            if through is None:
                return "Your server failed on it: %s" % code, "The request reached the application and broke something. Worth a look in its error log."
            return "Your server turned it away: %s" % code, "It was sent elsewhere (a redirect), not served." if codes[-1][0] == "3" else "What was asked for was not served."
        if is_noise(threat):
            return "A listed address came to you", "Its bad reputation is the whole finding. No request was flagged."
        return "How it ended was not seen", "The sensor saw it come in, but no answer to it."

    if resolver and threat.hit and "connected" not in facts:
        delay, src, dst, dport = threat.hit
        # half up, as JavaScript's toFixed()
        delay = decimal.Decimal(delay).quantize(decimal.Decimal("0.01"), decimal.ROUND_HALF_UP)
        return "%s connected to it" % src, "Your DNS resolver looked the name up, and that host opened %s %s s later under the same name." % (_host(dst, dport), delay)
    if "connected" in facts:
        return "The connection was made", "%s reached %s%s." % (who, threat.connected_to or (threat.type != "DNS" and threat.dst) or "it", " and asked it for %s" % threat.asked_for if threat.asked_for else "")
    if threat.info.startswith("sinkhole response"):
        return "Taken down: a sinkhole answered", "Nobody is at the other end any more, but what made %s ask is probably still there." % who
    if not codes and _spoke(threat):
        return "The connection was made", "%s opened %s and %s" % (who, threat.tcp_to, "named it there." if threat.type == "DNS" else "sent this.")
    if codes:
        return "The other side answered HTTP %s" % code, "%s sent the request and got a reply." % who
    if "sinkholed" in facts:
        return "Taken down: the name leads to a sinkhole", "Nobody is at the other end any more, but whatever asked is probably still there." + ask
    if "resolved" in facts and not resolver:
        return "Looked up, the rest was not seen", "The name resolved. The connections of %s do not pass this sensor, so whether it went there is not known." % who
    if "no-connection" in facts or "resolved" in facts:
        if resolver:
            return "Looked up by your DNS resolver", "The name resolves. Whether the client went there was not seen." + ask
        return "Looked up, never contacted", "The name resolved, but %s did not connect to it." % who
    if "blocked" in facts:
        return "Blocked by a DNS filter", "The name was answered with 0.0.0.0, which leads nowhere. Whatever asked for it is still there." + ask
    if "refused" in facts:
        return "Refused", "The other side answered with a reset. %s tried." % who
    if "no-answer" in facts:
        return "Nobody answered", "%s tried." % who
    if "nxdomain" in facts:
        return "The name does not exist", "There was nothing to connect to, but something asked for it." + ask
    if facts:
        return "The name could not be resolved", "There was nothing to connect to." + ask
    if resolver:
        return "Looked up by your DNS resolver", "For a client on your network." + ask
    return "How it ended was not seen", "The sensor saw the traffic, but not what came of it."
