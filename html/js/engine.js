/* Maltrail dashboard engine: the event-log parser and the threat aggregator, and nothing that
   touches a document. The page loads it (index.html, before main.js) and so does js/worker.js,
   which runs the same functions off the main thread. Everything here must stay free of `window`
   and `document` - the worker has neither. */
(function (root) {
  "use strict";

  // ---- canonical murmurhash3 (Gary Court) — matches Maltrail's bundled murmurhash3_32_gc ----
  function murmur3(key, seed) {
    var remainder = key.length & 3, bytes = key.length - remainder,
        h1 = seed >>> 0, c1 = 0xcc9e2d51, c2 = 0x1b873593, i = 0, k1, h1b;
    while (i < bytes) {
      k1 = (key.charCodeAt(i) & 0xff) | ((key.charCodeAt(++i) & 0xff) << 8) |
           ((key.charCodeAt(++i) & 0xff) << 16) | ((key.charCodeAt(++i) & 0xff) << 24);
      ++i;
      k1 = (((k1 & 0xffff) * c1) + ((((k1 >>> 16) * c1) & 0xffff) << 16)) & 0xffffffff;
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = (((k1 & 0xffff) * c2) + ((((k1 >>> 16) * c2) & 0xffff) << 16)) & 0xffffffff;
      h1 ^= k1;
      h1 = (h1 << 13) | (h1 >>> 19);
      h1b = (((h1 & 0xffff) * 5) + ((((h1 >>> 16) * 5) & 0xffff) << 16)) & 0xffffffff;
      h1 = ((h1b & 0xffff) + 0x6b64) + ((((h1b >>> 16) + 0xe654) & 0xffff) << 16);
    }
    k1 = 0;
    switch (remainder) {
      case 3: k1 ^= (key.charCodeAt(i + 2) & 0xff) << 16;
      case 2: k1 ^= (key.charCodeAt(i + 1) & 0xff) << 8;
      case 1: k1 ^= (key.charCodeAt(i) & 0xff);
        k1 = (((k1 & 0xffff) * c1) + ((((k1 >>> 16) * c1) & 0xffff) << 16)) & 0xffffffff;
        k1 = (k1 << 15) | (k1 >>> 17);
        k1 = (((k1 & 0xffff) * c2) + ((((k1 >>> 16) * c2) & 0xffff) << 16)) & 0xffffffff;
        h1 ^= k1;
    }
    h1 ^= key.length;
    h1 ^= h1 >>> 16;
    h1 = (((h1 & 0xffff) * 0x85ebca6b) + ((((h1 >>> 16) * 0x85ebca6b) & 0xffff) << 16)) & 0xffffffff;
    h1 ^= h1 >>> 13;
    h1 = (((h1 & 0xffff) * 0xc2b2ae35) + ((((h1 >>> 16) * 0xc2b2ae35) & 0xffff) << 16)) & 0xffffffff;
    h1 ^= h1 >>> 16;
    return h1 >>> 0;
  }
  var DGA_INFIX = " dga ", DNS_EXH_INFIX = " dns exhaustion ", HEUR_INFIX = "heuristic", FLOOD_PREFIX = "...", FLOOD_THRESH = 50, TOR = "tor exit node", TOR_THRESH = 5, BOTNET = "\u001fbotnet", BOTNET_THRESH = 10;
  var MAX_CONDENSED = 100, MAX_SOURCES = 20000;   // per-threat caps on the distinct values of a column. Sources are searched for and exported: at 100, a third of 150 attackers could not be found
  var MAX_STORED_EVENTS = 60000;   // global cap on retained raw event rows (drawer drill-down) — bounds memory at 100MB+ scale
  var MAX_THREATS = 120000;        // hard ceiling on distinct threats kept — prevents OOM on pathological high-cardinality logs

  // A threat compacts many events: each of these columns collects the DISTINCT values seen across the threat's events.
  // Per-threat distinct-value collector. vals is a Set (NOT a plain object): accum runs 5×/event and at 100MB scale
  // V8 demotes objects with many dynamic string keys (IPs) to dictionary mode -> slow lookups. Set is ~3× faster here.
  function newSet(cap) { return { n: 0, capped: false, vals: new Set(), cap: cap || MAX_CONDENSED }; }
  function accum(s, raw) {
    if (s.capped) return;
    var v = s.vals;
    if (v.has(raw)) return;       // fast path: already collected (the common case — a threat's src never changes, ports/proto are low-cardinality)
    raw = "" + raw;
    if (raw.indexOf(",") < 0) {   // single value
      if (!raw || v.has(raw)) return;
      if (s.n >= s.cap) { v.add("…"); s.capped = true; return; }
      v.add(raw); s.n++;
      return;
    }
    var parts = raw.split(",");   // condensed multi-value ("a,b,c")
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i]; if (!p || v.has(p)) continue;
      if (s.n >= s.cap) { v.add("…"); s.capped = true; return; }
      v.add(p); s.n++;
    }
  }
  function setList(s) { return Array.from(s.vals); }
  // "edge,client": behind a CDN or proxy the sensor names the client a forwarded-for header gave
  // (sensor process.rs:http_source_field). The CLIENT is the threat's source: keyed on the edge, one
  // scan through Cloudflare was a dozen threats with no attacker in sight. The edge stays in the raw
  // rows (the table's "via" tag). A tail that is not an address - sensors before the IPv6 fix cut
  // 2a02:... to "2" - is dropped. Mirrored by core/verdict.py:_fwd_client (threat ids must agree).
  function fwdClient(src) {
    var i = src.indexOf(","); if (i < 0) return src;
    var c = src.slice(i + 1);
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(c) || (c.indexOf(":") > -1 && /^[0-9a-f:.]+$/i.test(c)) ? c : src.slice(0, i);
  }
  // The facts the sensor appended to a trail once it saw the answer (process.rs:write_annotated): a flagged
  // request's HTTP status, '... (HTTP 404)' -> "404", and what came of an outbound hit, '... (NXDOMAIN)',
  // '... (connected 1.2.3.4:443)' -> "nxdomain", "connected". Collected per threat over EVERY event (t.facts,
  // "404,200"): the stored rows stop at 500 a threat, and a scan's one 200 after hundreds of 404s - or the one
  // lookup that connected after a day of NXDOMAINs - is the fact that matters.
  var OUTCOME_RE = / \((connected|refused|no answer|NXDOMAIN|SERVFAIL|REFUSED|sinkholed|resolved)\b[^()]*\)$/, BLOCKED_RE = / \(resolved (?:0\.0\.0\.0|::)[ ,)]/;   // the second: what a DNS filter answers
  function factOf(trail) {
    var n = trail.length, c, m;
    if (n < 9 || trail.charCodeAt(n - 1) !== 41) return "";
    if (n > 11 && trail.substr(n - 11, 7) === " (HTTP " && /^\d{3}$/.test(c = trail.substr(n - 4, 3))) return c;
    m = OUTCOME_RE.exec(trail);
    // REFUSED is a DNS server that will not answer, refused a reset
    // "resolved" alone: that host's connections do not pass the sensor, so whether it made one is not known
    return !m ? "" : m[1] === "resolved" ? BLOCKED_RE.test(trail) ? "blocked" : /, no connection\)$/.test(trail) ? "no-connection" : "resolved" : m[1] === "REFUSED" ? "dns-refused" : m[1].toLowerCase().replace(" ", "-");
  }
  // A name, URL or user agent is read from what a client says once its TCP connection stands, so such a hit is
  // itself the proof that the other side was there (TLS SNI, HTTP Host). Not over UDP, nor a DNS question (:53).
  function spokeOf(t, proto, sport, dport) { return proto === "TCP" && sport !== "53" && dport !== "53" && t.type !== "IP" && t.type !== "IPORT" && t.type !== "PORT" ? "spoke" : ""; }
  // "unseen": a request without an answer on record. One of those beside a 403 is no "turned away"
  function addFacts(t, trail, proto, sport, dport) {
    var f = factOf(trail), s = spokeOf(t, proto, sport, dport);
    addFact(t, f); addFact(t, s); if (s && !f) addFact(t, "unseen");
  }
  function addFact(t, c) { if (c && ("," + t.facts + ",").indexOf("," + c + ",") < 0) t.facts += (t.facts ? "," : "") + c; }
  function charTrim(s, ch) { while (s.substr(0, 1) === ch) s = s.substr(1); while (s.substr(s.length - 1) === ch) s = s.substr(0, s.length - 1); return s; }
  // normTrail runs per EVENT (×2 passes) but a trail is one of relatively few distinct values -> memoize (huge at 100MB scale)
  var _ntCache = Object.create(null), _ntCacheN = 0;
  // A web scan names the paths it tried ("/admin, /.env, ...", #18247); grouping, flood folding and
  // the whitelist treat every such list as the one indicator it used to be logged as: "*".
  var PATH_LIST_RE = /^\/\S*(?:, \/\S*){2,}$/;
  // A user agent is logged with its own parentheses escaped - "Nikto (Mozilla/5.00 \(Nikto/2.1.5\) ...)" -
  // and the first "\)" used to end the strip: every Nikto test string normalized to "Nikto  \ \)", a row
  // apart from the "Nikto (*)" summary of the same scan. The escapes go first - pairwise, left to right,
  // so a literal backslash before a real ")" (a traversal path's "..\\)") is not read as an escape.
  // No lookbehind: an older Safari cannot parse one, and this file would then not load at all.
  function unescParen(m, c) { return c === "\\" ? m : ""; }
  function normTrail(trail) { var c = _ntCache[trail]; if (c !== undefined) return c; if (_ntCacheN > 200000) { _ntCache = Object.create(null); _ntCacheN = 0; }  /* bound memory on pathological unique-trail (DGA) days */ c = PATH_LIST_RE.test(trail) ? "*" : charTrim(charTrim(("" + trail).replace(/\\([\\()])/g, unescParen).replace(/\([^)]+\)/g, ""), " "), "."); _ntCache[trail] = c; _ntCacheN++; return c; }
  // A throttle summary line ends its info with " (+N more)" when it held more than it could carry;
  // the detection is the same, so grouping ignores the suffix (it used to open a second threat).
  function infoKey(info) { return ("" + info).replace(/ \(\+\d+ more\)$/, ""); }
  // One malware on one device is one threat, whatever name it tries: an Android app asked for int.vaicore.site,
  // int.akisinn.info, int.dewrain.site... one every half an hour, and each was a row and an alert of its own. Only
  // where the info names what it is. "domain", "ipinfo" or "generic" are lists of things that have nothing in
  // common. Mirrored by core/verdict.py:is_family.
  var FAMILY_RE = /(?:\(malware\)|\bpua \(suspicious\))$/, MIXED_RE = /\b(?:generic|fakeapp|fakeav|unknown)\b/;
  var TOR_RE = /^tor exit node|\(tor node\)$/;
  var _famCache = Object.create(null), _famCacheN = 0;
  function isFamily(type, ikey, heur, src, nt) {
    if (type === "IP" && TOR_RE.test(ikey)) return nt !== src;   // a device of ours and the Tor nodes it went to, a torrent met 14 a day
    if (heur || type !== "DNS") return false;
    var c = _famCache[ikey]; if (c !== undefined) return c;
    if (_famCacheN > 20000) { _famCache = Object.create(null); _famCacheN = 0; }
    _famCacheN++; return (_famCache[ikey] = FAMILY_RE.test(ikey) && !MIXED_RE.test(ikey));
  }
  // One finding of one attacker is one threat, whichever of our sites it was tried on: a scan for "/.git/head" was a row
  // and an alert per site, and five names of web shells were five. Mirrored by core/verdict.py:is_sweep.
  var LOCAL_RE = /^(?:(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|255\.)[\d.]+|::1|(?:f[cd]|fe80:).*|-?)$/i;
  function isSweep(type, src) { return type === "URL" && !LOCAL_RE.test(src); }
  // The trails in a threat, normalized. ponytail: of the rows it keeps (500), as every list in the drawer
  function trailsOf(t) {
    if (t.kind !== "family" && t.kind !== "sweep" && t.kind !== "dga") return [normTrail(t.trail)];
    if (t._trailsN !== t.events.length) {
      var s = new Set([normTrail(t.trail)]); t.events.forEach(function (r) { s.add(normTrail(r[8])); });
      t._trails = Array.from(s); t._trailsN = t.events.length;
    }
    return t._trails;
  }
  // Denoise: a LOW threat whose only verdict is a bad-IP list hit ("known attacker", "mass scanner") on
  // the address that came AT the sensor is the internet's background, the same on every install. The
  // listed address must be the SOURCE (trail === src): a local host reaching OUT to it is a threat of
  // its own and stays, as does anything the sensor itself observed (a heuristic). Not "dst is private":
  // on a server with a public address - where this noise is worst - the destination is public too.
  // A Tor exit that came by is the same background, although the feed's verdict is not low. Many of them on one day
  // are not: whoever is behind them changes exits, so they become one threat (floodKey) that is never noise.
  function isNoise(t) { return (t.sev === 1 || (t.sev === 2 && torVisit(t.trail, t.info, t.src))) && ("" + t.ref).indexOf(HEUR_INFIX) < 0 && normTrail(t.trail) === t.src; }
  function torVisit(trail, info, src) { return ("" + info).indexOf(TOR) === 0 && normTrail(trail) === src; }
  // Nobody has to act on a stranger who got nothing: of 1,580 on one network in 58 days not one was let in, and they were
  // two rows of three. At most medium, and only with proof on both ends. Theirs: a source outside, not a server that
  // answers (port 53, 80, 443). Ours: every destination is private or was visited by a listed address (visited()), or
  // else it is a machine of ours with a public address that went somewhere, and that is a threat.
  // A request whose answer nobody saw stays. What says nothing of an answer (user agent, list of paths, a scan) is a knock.
  // "ipinfo" and "domain" are what a device does all day, and tell something only beside a threat of the same device:
  // the opened threat has them there. Mirrored by core/verdict.py:is_background.
  var CONTEXT_RE = /^(?:ipinfo|domain) \(suspicious\)$/, KNOCK_RE = /^(?:UA|PATH|JA3|JA4|DNS)$/;
  function visited(threats) {
    var out = new Set();
    threats.forEach(function (t) { if (t.type === "IP" && !LOCAL_RE.test(t.src) && (t.trail === TOR && t.kind === "flood" || normTrail(t.trail) === t.src)) t.dstS.vals.forEach(function (d) { out.add(d); }); });
    return out;
  }
  function isBackground(t, own) {
    var heur = ("" + t.ref).indexOf(HEUR_INFIX) > -1, f = t.facts ? t.facts.split(",") : [], codes, asked;
    var knock = !LOCAL_RE.test(t.src) && setList(t.dstS).every(function (d) { return d === "\u2026" || LOCAL_RE.test(d) || own.has(d); });
    if (!knock) return t.sev === 1 && t.type === "DNS" && !heur && CONTEXT_RE.test(infoKey(t.info));
    if (t.sev > 2 || setList(t.srcS).some(function (s) { return LOCAL_RE.test(s); }) || setList(t.sportS).some(function (p) { return p === "53" || p === "80" || p === "443"; })) return false;
    codes = f.filter(function (c) { return /^\d/.test(c); }); asked = t.type === "URL" || t.type === "HTTP";
    if (f.some(function (c) { return !/^\d|^spoke$|^unseen$/.test(c); }) || codes.some(function (c) { return c.charAt(0) === "2" || c.charAt(0) === "5" && c !== "501"; })) return false;
    return asked ? codes.length > 0 && f.indexOf("unseen") < 0 : KNOCK_RE.test(t.type) || heur;
  }
  // The events one line stands for. A throttled or condensed line writes each field its events
  // differed in as a comma list - one source port per connection - and the overflow as " (+N more)".
  // Counted as one, a replayed tripice day showed 286 events for 7,126; this reads back 7,064, and
  // cannot read more than happened (each event adds at most one value to a list).
  var MORE_RE = / \(\+(\d+) more\)$/;
  function rowWeight(row) {
    var w = 1, i, n, m, info = "" + row[9];
    for (i = 3; i < 7; i++) if (("" + row[i]).indexOf(",") > -1 && (n = ("" + row[i]).split(",").length) > w) w = n;
    if (info.charCodeAt(info.length - 1) === 41 && (m = MORE_RE.exec(info))) w += +m[1];
    return w;
  }
  // What "the same trail from many sources" (flood) means. For a heuristic the normalized trail is
  // often just a TLD - "(label).com" -> "com" - so keyed on that alone, every heuristic on .com from
  // 50+ hosts folded into ONE threat (a DGA bot vanished inside 60 hosts' long-domain events);
  // the detection is part of the key for heuristics.
  // Tor exits that came by share a key whatever their address, and TOR_THRESH of them on one day are enough. Not per
  // server: a condensed line names several servers at once.
  // A botnet sends one exploit to one server from wherever it is: 30 addresses a day were 30 rows with the same words.
  // Only for what a request carries, since 10 devices of ours with a long domain each are no such thing.
  function isFull(fk, n) { return fk.slice(-BOTNET.length) === BOTNET ? n >= BOTNET_THRESH : n > FLOOD_THRESH && fk.indexOf(TOR) !== 0; }
  function floodKey(trail, info, ref, src, type) {
    if (torVisit(trail, info, src)) return TOR;
    var n = normTrail(trail); if (("" + ref).indexOf(HEUR_INFIX) < 0) return n;
    return n + "\u001f" + infoKey(info) + ((type === "URL" || type === "HTTP") && !LOCAL_RE.test(src) ? BOTNET : "");
  }
  function padz(s, w) { s = "" + s; while (s.length < w) s = "0" + s; return s; }
  // legacy-exact getThreatUID: murmur3(threat_text, seed 13); 6-hex + N0/F0/D0 for dns-exhaustion/flood/dga, else 8-hex
  function threatUID(text, kind) {
    var hex = (murmur3(text, 13) >>> 0).toString(16);
    if (kind === "dnsx") return padz(hex, 6).substring(0, 6) + "N0";
    if (kind === "flood") return padz(hex, 6).substring(0, 6) + "F0";
    if (kind === "dga") return padz(hex, 6).substring(0, 6) + "D0";
    return padz(hex, 8);
  }

  // Severity — the legacy Maltrail ladder (main.js), with one deliberate addition below for the sensor's
  // own heuristics. Order matters; default is MEDIUM. Feed trails keep the legacy verdict,
  // but for two: in 52 days of real traffic "ipinfo (suspicious)" and "domain (suspicious)" (a name under
  // .xyz, .cc ..) were 60% of the medium rows and led to nothing, so they are LOW.
  // Severity is a POLICY, not a property of the event: it is whatever maltrail.conf's
  // REMOTE_SEVERITY_REGEX says, and an operator tunes that. This used to be a second
  // implementation of the same policy - a keyword table plus a handful of special cases - and the
  // two drifted twice. The dashboard ranked "long domain (suspicious)" LOW while the alert that
  // fired on it said MEDIUM, and after the IoT-dropper fix two green tests asserted opposite
  // severities for one event. So the page is served the regex itself (<meta name="mt-severity">,
  // core/httpd.py:_severity) and applies it, exactly as core/log.py:severity_of() and
  // sensor/src/output.rs:severity_for() do. One definition, three appliers.
  //
  // Matched against "<info> <reference>": whether a verdict was corroborated lives in the
  // reference - "(heuristic)" is the sensor's own guess, "(static)" is a feed hit - and the rule
  // that a guess ranks below a feed hit cannot be written without it.
  var SEVERITY_FALLBACK = "(?P<high>(remote )?custom\\)|malwaredomainlist|malware(?! (distribution|site))|adversary|ransomware)|(?P<medium>potential malware site|malware distribution|c2 cert|iot-malware|potential infection|potential dga)|(?P<low>mass scanner|reputation|attacker|spammer|compromised|crawler|scanning|^(ipinfo|domain) \\(suspicious\\)|detection test|\\(suspicious\\) \\(heuristic\\))";
  var _sevRe = null;
  // The page hands over the regex it was served (<meta name="mt-severity">, read in main.js), and
  // the worker gets the same string in its first message. Python named groups (?P<x>) are a
  // syntax error in JS; (?P< is not valid JS either way, so rewriting it can only fix. A tuned
  // regex that does not compile falls back rather than taking the dashboard down with it.
  // Python's syntax that JS reads differently, not just fails on: \A and \Z are anchors there and plain
  // letters here, and leading global flags "(?i)" are a SyntaxError here - which fell back to the shipped
  // regex, so the page ranked by a policy the server was not using.
  function pyRegex(src) {
    var flags = "", m = /^\(\?([aiLmsux]+)\)/.exec(src);
    if (m) { src = src.slice(m[0].length); flags = m[1].replace(/[^ims]|(.)(?=.*\1)/g, ""); }
    src = src.split("(?P<").join("(?<").replace(/\\(.)/g, function (all, c) { return c === "A" ? "^" : c === "Z" ? "$" : all; });
    return new RegExp(src, flags);
  }
  function setSeverity(raw) {
    _sevRe = null;
    for (var i = 0; i < 2; i++) {
      var src = (i === 0 ? raw : SEVERITY_FALLBACK);
      if (!src) continue;
      try { _sevRe = pyRegex(src); return; } catch (e) { }
    }
  }
  setSeverity("");
  function severityOf(info, ref) {
    if (!_sevRe) return 2;
    var m = (("" + (info || "")).replace(/ \(\+\d+ more\)$/, "") + " " + (ref || "")).match(_sevRe);   // the count is no part of the verdict
    if (!m || !m.groups) return 2;                 // unmatched is MEDIUM, as the server has it
    // truthy, as core/log.py has it: a group that matched the empty string counts as no match
    if (m.groups.low) return 1;
    if (m.groups.medium) return 2;
    if (m.groups.high) return 3;
    return 2;
  }

  // A request that came from outside says that somebody tries, not that anything of ours is infected: the name of a malware in it
  // is at most medium, unless the server answered with a 2xx. As core/verdict.py:severity and output.rs:severity_of.
  var REQUEST_RE = /^(?:URL|HTTP|UA|PATH)$/;
  function severityOfRow(row) {
    var sev = severityOf(row[9], row[10]);
    if (sev < 3 || !REQUEST_RE.test(row[7]) || ("" + row[10]).indexOf("custom") > -1 || ("" + row[8]).indexOf(" (HTTP 2") > -1) return sev;
    var ours = function (ip) { return ip === "\u2026" || LOCAL_RE.test(ip); };
    return ("" + row[2]).split(",").every(function (ip) { return /^[0-9a-f.:]+$/i.test(ip) && !ours(ip); }) && ("" + row[4]).split(",").every(ours) ? 2 : sev;
  }

  function hourOf(t) { var h = +("" + t).substr(11, 2); return h >= 0 && h < 24 ? h : 0; }   // "YYYY-MM-DD HH:.." -> HH (substr, no regex; per-event hot path)

  // Event-log fields, in the order every row here is indexed by (row[2] is src_ip, row[7] type,
  // row[8] trail). LOCAL_LOG_FORMAT lets the server write these lines as JSON, so a row can arrive
  // either way — and a single .log file can hold BOTH, because flipping the option and restarting
  // mid-day appends JSON after the text already written that morning.
  var EVENT_FIELDS = ["time", "sensor", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference"];

  function jsonEventRow(line) {
    var o, i, v, row = [];
    try { o = JSON.parse(line); } catch (e) { return null; }
    if (!o || typeof o !== "object") return null;
    for (i = 0; i < EVENT_FIELDS.length; i++) {
      v = o[EVENT_FIELDS[i]];
      // the wire form (LOGSTASH_SERVER) carries no "time"; the epoch keeps such a line readable
      if (v == null && EVENT_FIELDS[i] === "time") v = o.timestamp;
      if (v == null) return null;
      row.push(typeof v === "string" ? v : String(v));
    }
    return row;
  }

  // Rows from a chunk of event log, whichever format the lines are in.
  function parseEvents(text) {
    if (!text) return [];
    // Fast path: no JSON anywhere, so this is exactly the call it has always been.
    if (text.charAt(0) !== "{" && text.indexOf("\n{") === -1)
      return root.Papa.parse(text, { delimiter: " ", skipEmptyLines: true }).data;

    var lines = text.split("\n"), out = [], buf = [], i, line, row;
    function flush() {
      if (!buf.length) return;
      var d = root.Papa.parse(buf.join("\n"), { delimiter: " ", skipEmptyLines: true }).data;
      for (var k = 0; k < d.length; k++) out.push(d[k]);
      buf = [];
    }
    for (i = 0; i < lines.length; i++) {
      line = lines[i];
      if (!line) continue;
      if (line.charAt(0) === "{") {
        // text lines are batched through Papa rather than parsed one at a time: a day can be
        // 100k+ lines and per-line parser setup is what makes that slow
        flush();
        row = jsonEventRow(line);
        if (row) out.push(row);
      } else {
        buf.push(line);
      }
    }
    flush();
    return out;
  }

  function aggregate(csv) { return aggregateRows(parseEvents(csv)); }
  // NOTE: trail types are matched with /^[A-Z0-9]+$/, NOT /^[A-Z]+$/. The point of the test is to
  // reject a row whose field 7 is not a type at all (a shifted or truncated line), but JA3, JA3S
  // and JA4 carry a digit - and the sensor emits TRAIL::JA3 and TRAIL::JA4 - so the letters-only
  // form dropped every TLS-fingerprint detection here in silence: no error, no count, simply
  // missing from the table, the type breakdown and the charts.
  function aggregateRows(rows) {
    var r, row, type, nt;
    // pass 1: flood detection — a normalized trail seen from > FLOOD_THRESH distinct source IPs
    var flood = new Set(), trailSrcs = new Map();   // Map<floodKey, Set<src>> — Map/Set, not plain objects: V8 keeps these fast at 100k+ keys (objects degrade to dictionary mode)
    for (r = 0; r < rows.length; r++) {
      row = rows[r];
      if (!row || row.length < 11 || !/^[A-Z0-9]+$/.test(row[7])) continue;
      nt = floodKey(row[8], row[9], row[10], fwdClient(row[2]), row[7]); var ts0 = trailSrcs.get(nt); if (!ts0) trailSrcs.set(nt, ts0 = new Set()); ts0.add(fwdClient(row[2]));
      if (nt === TOR) { nt += row[0].slice(0, 10); ts0 = trailSrcs.get(nt); if (!ts0) trailSrcs.set(nt, ts0 = new Set()); ts0.add(fwdClient(row[2])); if (ts0.size >= TOR_THRESH) flood.add(TOR); }
    }
    trailSrcs.forEach(function (ts, fk) { if (isFull(fk, ts.size)) flood.add(fk); });
    // pass 2: group into threats by legacy-exact threat_text
    var threats = new Map(), order = [], events = 0, evStored = 0, dropped = 0,
        hours = new Array(24).fill(0),
        sevHours = { 3: new Array(24).fill(0), 2: new Array(24).fill(0), 1: new Array(24).fill(0) },
        sevCount = { 3: 0, 2: 0, 1: 0 },
        typeCounts = {}, srcCounts = new Map(), trailCounts = new Map(), typeHours = {};
    for (r = 0; r < rows.length; r++) {
      row = rows[r];
      if (!row || row.length < 11) continue;
      var time = row[0], sensor = row[1], src = fwdClient(row[2]), sport = row[3], dst = row[4],
          dport = row[5], proto = row[6], trail = row[8], info = row[9], ref = row[10];
      type = row[7];
      if (!/^[A-Z0-9]+$/.test(type)) continue;
      var w = rowWeight(row);
      events += w;
      var hr = hourOf(time); hours[hr] += w;
      nt = normTrail(trail);
      srcCounts.set(src, (srcCounts.get(src) || 0) + w);
      trailCounts.set(nt, (trailCounts.get(nt) || 0) + w);   // distinct INDICATORS, not raw strings: normTrail strips the variable (...) part so heuristic families ((x).com, rDNS, UA detail) collapse — matches legacy semantics
      typeCounts[type] = (typeCounts[type] || 0) + w;
      (typeHours[type] || (typeHours[type] = new Array(24).fill(0)))[hr] += w;
      var ikey = infoKey(info), fk = floodKey(trail, info, ref, src, type);
      var dnsx = info.indexOf(DNS_EXH_INFIX) > -1, isFlood = flood.has(fk),
          dga = info.indexOf(DGA_INFIX) > -1, heur = ref.indexOf(HEUR_INFIX) > -1;
      var ttext, kind = null;
      if (dnsx) { ttext = ikey + "~>" + nt; kind = "dnsx"; }
      else if (isFlood) { ttext = FLOOD_PREFIX + "~>" + fk; kind = "flood"; }
      else if (dga) { ttext = src + "~>" + ikey; kind = "dga"; }
      else if (isFamily(type, ikey, heur, src, nt)) { ttext = src + "~>" + ikey; kind = "family"; }
      else if (isSweep(type, src)) { ttext = src + "~>" + ikey; kind = "sweep"; }
      else if (heur) { ttext = src + "~>" + nt + ikey; }
      else { ttext = src + "~>" + nt; }
      var t = threats.get(ttext);
      if (!t) {
        if (order.length >= MAX_THREATS && severityOfRow(row) < 3) { dropped++; continue; }   // safeguard: don't create unbounded threat objects (OOM)
        t = { key: ttext, kind: kind, sensor: sensor, src: src, sport: sport, dst: dst, dport: dport, proto: proto,
              type: type, trail: kind && fk === TOR ? TOR : trail, info: info, ref: ref, count: 0, first: time, last: time,
              hours: new Array(24).fill(0), sev: severityOfRow(row),
              // uidc/_hay/_risk* are filled in later but are declared HERE so every threat leaves this
              // literal with the same shape. Adding them afterwards transitions the hidden class of each
              // of ~70k objects, and V8 then reads every property on them through a slower path - which
              // showed up as the filter pass getting measurably worse when the risk memo was introduced.
              uidc: "", _hay: null, _riskT: undefined, _riskN: -1, _risk: 0, facts: "",
              srcS: newSet(MAX_SOURCES), sportS: newSet(), dstS: newSet(), dportS: newSet(), protoS: newSet(), sensorS: newSet(), events: [] };
        threats.set(ttext, t); order.push(t);
      }
      if (t.sev === 2 && ("" + trail).indexOf(" (HTTP 2") > -1 && severityOfRow(row) > 2) t.sev = 3;      // one of the requests got through
      t.count += w; t.hours[hr] += w;
      // a threat compacts many events: collect the distinct values seen per column
      accum(t.srcS, src); accum(t.sportS, sport); accum(t.dstS, dst); accum(t.dportS, dport); accum(t.protoS, proto); accum(t.sensorS, sensor);
      addFacts(t, trail, proto, sport, dport);
      if (evStored < MAX_STORED_EVENTS && t.events.length < 500) { t.events.push(row); evStored++; }   // bounded total raw rows (drawer)
      if (time < t.first) t.first = time;
      if (time > t.last) t.last = time;
    }
    for (var i = 0; i < order.length; i++) {
      var th = order[i]; th.uidc = threatUID(th.key, th.kind); sevCount[th.sev]++;
      for (var h = 0; h < 24; h++) sevHours[th.sev][h] += th.hours[h];
      // _hay (search haystack) is built lazily on first free-text search, not here — see hay()
    }
    return { threats: order, events: events, sources: srcCounts.size,
             trailsN: trailCounts.size, hours: hours, sevHours: sevHours, sevCount: sevCount,
             typeCounts: typeCounts, srcCounts: srcCounts, trailCounts: trailCounts, typeHours: typeHours,
             // internal maps retained so live deltas can merge in O(new rows) instead of re-aggregating everything
             _byKey: threats, _trailSrcs: trailSrcs, _flood: flood, _evN: evStored, _dropped: dropped };
  }
  // Incremental merge: fold ONLY the newly-appended rows into an existing aggregate, in O(new rows).
  // Mirrors aggregateRows' per-event logic exactly so the result matches a full re-aggregate, also when a
  // trail crosses the flood threshold half way (foldFlood). This is what makes live cheap on a 50MB/day log: no full re-parse, no full re-walk.
  // `into`, when given, collects the touched threats across calls (the worker's deltas); it is
  // what agg._touched then refers to.
  // A trail just became a flood: the threats its sources had until now are folded into the one a re-aggregate
  // would show. Left standing, a day read in chunks showed 5,592 threats or 1,092 depending on where they were cut.
  function foldFlood(agg, fk, srcs, nt, ikey, heur, gone, touched) {
    var parts = [], split = [], key = FLOOD_PREFIX + "~>" + fk, p;
    srcs.forEach(function (src) { p = agg._byKey.get(src + "~>" + (fk === TOR ? src : nt + (heur ? ikey : ""))) || agg._byKey.get(src + "~>" + ikey);
      if (p && (!p.kind || (p.kind === "family" || p.kind === "sweep") && trailsOf(p).join() === nt)) parts.push(p); else if (p && p.kind && whole(p)) split.push(p); });
    split.forEach(function (p) { unfold(agg, p, gone, touched); });
    if (parts.length) foldParts(agg, fk, parts, key, gone, touched);
    if (split.length) {
      // their rows again, now that the trail is a flood
      mergeRows(agg, [].concat.apply([], split.map(function (p) { return p.events; })).sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; }), touched);
      agg._gone.forEach(function (x) { gone.add(x); });
    }
    // named after its first event, as a re-aggregate does
    var t = split.length && agg._byKey.get(key), e = t && t.events.reduce(function (a, b) { return b[0] < a[0] ? b : a; }, t.events[0]);
    if (e) { t.sensor = e[1]; t.src = fwdClient(e[2]); t.sport = e[3]; t.dst = e[4]; t.dport = e[5]; t.proto = e[6]; t.info = e[9]; t.ref = e[10]; if (fk !== TOR) t.trail = e[8]; }
  }
  // A threat of several trails is split by its rows, when all of them are still kept
  function whole(p) { return p.events.reduce(function (n, r) { return n + rowWeight(r); }, 0) === p.count; }
  function unfold(agg, p, gone, touched) {
    p.events.forEach(function (r) {
      var w = rowWeight(r), h = hourOf(r[0]), src = fwdClient(r[2]), nt = normTrail(r[8]);
      agg.events -= w; agg.hours[h] -= w; agg.sevHours[p.sev][h] -= w; agg.typeCounts[r[7]] -= w; agg.typeHours[r[7]][h] -= w;
      agg.srcCounts.set(src, agg.srcCounts.get(src) - w); agg.trailCounts.set(nt, agg.trailCounts.get(nt) - w);
    });
    agg.sevCount[p.sev]--; agg._evN -= p.events.length; agg._byKey.delete(p.key); touched.delete(p); gone.add(p);
  }
  function foldParts(agg, fk, parts, key, gone, touched) {
    var i, h, p, t;
    p = parts[0];
    t = Object.assign({}, p, { key: key, kind: "flood", trail: fk === TOR ? TOR : p.trail, uidc: threatUID(key, "flood"), count: 0, hours: new Array(24).fill(0), facts: "", _hay: null, _riskT: undefined, _riskN: -1, events: [],
      srcS: newSet(MAX_SOURCES), sportS: newSet(), dstS: newSet(), dportS: newSet(), protoS: newSet(), sensorS: newSet() });
    var sets = ["srcS", "sportS", "dstS", "dportS", "protoS", "sensorS"];
    for (i = 0; i < parts.length; i++) {
      p = parts[i]; t.count += p.count; agg.sevCount[p.sev]--;
      for (h = 0; h < 24; h++) { t.hours[h] += p.hours[h]; agg.sevHours[p.sev][h] -= p.hours[h]; agg.sevHours[t.sev][h] += p.hours[h]; }
      if (p.first < t.first) t.first = p.first;
      if (p.last > t.last) t.last = p.last;
      p.facts.split(",").forEach(function (f) { addFact(t, f); });
      sets.forEach(function (k) {
        p[k].vals.forEach(function (v) { if (v !== "…") accum(t[k], v); });
        if (p[k].capped && !t[k].capped) { t[k].vals.add("…"); t[k].capped = true; }
      });
      t.events = t.events.concat(p.events); agg._evN -= p.events.length;
      agg._byKey.delete(p.key); touched.delete(p); gone.add(p);
    }
    t.events = t.events.sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; }).slice(0, 500); agg._evN += t.events.length;
    agg._byKey.set(key, t); agg.threats.push(t); agg.sevCount[t.sev]++; touched.add(t);
  }
  function drop(list, gone) {   // in place: the page and the worker hold on to the array
    for (var i = 0, n = 0; i < list.length; i++) if (!gone.has(list[i])) list[n++] = list[i];
    list.length = n;
  }
  function mergeRows(agg, rows, into) {
    if (!agg || !agg._byKey) return aggregateRows(rows);   // no baseline -> full
    var threats = agg._byKey, order = agg.threats, trailSrcs = agg._trailSrcs, flood = agg._flood;
    var touched = into || new Set(), gone = new Set();
    for (var r = 0; r < rows.length; r++) {
      var row = rows[r];
      if (!row || row.length < 11) continue;
      var type = row[7]; if (!/^[A-Z0-9]+$/.test(type)) continue;
      var time = row[0], sensor = row[1], src = fwdClient(row[2]), sport = row[3], dst = row[4],
          dport = row[5], proto = row[6], trail = row[8], info = row[9], ref = row[10];
      var w = rowWeight(row);
      agg.events += w;
      var hr = hourOf(time); agg.hours[hr] += w;
      var sc = agg.srcCounts.get(src); if (sc === undefined) { agg.sources++; agg.srcCounts.set(src, w); } else agg.srcCounts.set(src, sc + w);   // running distinct counters (avoid O(total) re-count per tick)
      var nt = normTrail(trail);
      var tc = agg.trailCounts.get(nt); if (tc === undefined) { agg.trailsN++; agg.trailCounts.set(nt, w); } else agg.trailCounts.set(nt, tc + w);   // distinct INDICATORS (normalized)
      agg.typeCounts[type] = (agg.typeCounts[type] || 0) + w;
      (agg.typeHours[type] || (agg.typeHours[type] = new Array(24).fill(0)))[hr] += w;
      var fk0 = floodKey(trail, info, ref, src, type), tset = trailSrcs.get(fk0); if (tset === undefined) trailSrcs.set(fk0, tset = new Set());
      if (fk0 === TOR) {
        var day = fk0 + time.slice(0, 10), dset = trailSrcs.get(day); if (!dset) trailSrcs.set(day, dset = new Set());
        tset.add(src); dset.add(src);
        if (!flood.has(TOR) && dset.size >= TOR_THRESH) { flood.add(TOR); foldFlood(agg, TOR, tset, nt, infoKey(info), false, gone, touched); }
      } else if (!tset.has(src)) { tset.add(src); if (!flood.has(fk0) && isFull(fk0, tset.size)) { flood.add(fk0); foldFlood(agg, fk0, tset, nt, infoKey(info), ref.indexOf(HEUR_INFIX) > -1, gone, touched); } }   // count distinct srcs only when a NEW one appears
      var ikey = infoKey(info), fk = floodKey(trail, info, ref, src, type);
      var dnsx = info.indexOf(DNS_EXH_INFIX) > -1, isFlood = flood.has(fk),
          dga = info.indexOf(DGA_INFIX) > -1, heur = ref.indexOf(HEUR_INFIX) > -1;
      var ttext, kind = null;
      if (dnsx) { ttext = ikey + "~>" + nt; kind = "dnsx"; }
      else if (isFlood) { ttext = FLOOD_PREFIX + "~>" + fk; kind = "flood"; }
      else if (dga) { ttext = src + "~>" + ikey; kind = "dga"; }
      else if (isFamily(type, ikey, heur, src, nt)) { ttext = src + "~>" + ikey; kind = "family"; }
      else if (isSweep(type, src)) { ttext = src + "~>" + ikey; kind = "sweep"; }
      else if (heur) { ttext = src + "~>" + nt + ikey; }
      else { ttext = src + "~>" + nt; }
      var t = threats.get(ttext);
      if (!t) {
        if (order.length >= MAX_THREATS && severityOfRow(row) < 3) { agg._dropped = (agg._dropped || 0) + 1; continue; }   // OOM safeguard
        t = { key: ttext, kind: kind, sensor: sensor, src: src, sport: sport, dst: dst, dport: dport, proto: proto,
              type: type, trail: kind && fk === TOR ? TOR : trail, info: info, ref: ref, count: 0, first: time, last: time,
              hours: new Array(24).fill(0), sev: severityOfRow(row),
              // uidc/_hay/_risk* are filled in later but are declared HERE so every threat leaves this
              // literal with the same shape. Adding them afterwards transitions the hidden class of each
              // of ~70k objects, and V8 then reads every property on them through a slower path - which
              // showed up as the filter pass getting measurably worse when the risk memo was introduced.
              uidc: "", _hay: null, _riskT: undefined, _riskN: -1, _risk: 0, facts: "",
              srcS: newSet(MAX_SOURCES), sportS: newSet(), dstS: newSet(), dportS: newSet(), protoS: newSet(), sensorS: newSet(), events: [] };
        t.uidc = threatUID(ttext, kind);
        threats.set(ttext, t); order.push(t); agg.sevCount[t.sev]++;
      }
      if (t.sev === 2 && ("" + trail).indexOf(" (HTTP 2") > -1 && severityOfRow(row) > 2) {      // one of the requests got through
        agg.sevCount[2]--; agg.sevCount[3]++; for (var sh = 0; sh < 24; sh++) { agg.sevHours[2][sh] -= t.hours[sh]; agg.sevHours[3][sh] += t.hours[sh]; }
        t.sev = 3;
      }
      t.count += w; t.hours[hr] += w; agg.sevHours[t.sev][hr] += w;
      accum(t.srcS, src); accum(t.sportS, sport); accum(t.dstS, dst); accum(t.dportS, dport); accum(t.protoS, proto); accum(t.sensorS, sensor);
      addFacts(t, trail, proto, sport, dport);
      if ((agg._evN || 0) < MAX_STORED_EVENTS && t.events.length < 500) { t.events.push(row); agg._evN = (agg._evN || 0) + 1; }
      if (time < t.first) t.first = time;
      if (time > t.last) t.last = time;
      touched.add(t);
    }
    if (gone.size) drop(order, gone);
    agg._gone = gone;   // folded into a flood by these rows: the worker tells the page
    if (!into) touched.forEach(function (t) { t._hay = null; });   // INVALIDATE haystack (cheap); rebuilt lazily in hay() only if a free-text search needs it — avoids rebuilding a long string for every touched threat on every chunk during a 100MB load
    agg._touched = touched;   // what changed (since `into` was last emptied): the worker ships exactly these to the page
    return agg;   // sources / trailsN already maintained as running counters above
  }

  // A query string the page's own requests carry in one opaque parameter (httpd.py:do_GET takes it apart). In the clear,
  // asking about "/.env, /shell.php" over HTTP was an attack to the sensor that watches the dashboard's network.
  function quiet(query) { return "?x=" + btoa(unescape(encodeURIComponent(query))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }

  root.MT_ENGINE = {
    murmur3: murmur3, padz: padz, threatUID: threatUID, hourOf: hourOf,
    newSet: newSet, accum: accum, setList: setList, fwdClient: fwdClient, charTrim: charTrim, normTrail: normTrail, trailsOf: trailsOf, factOf: factOf, infoKey: infoKey, isNoise: isNoise, visited: visited, isBackground: isBackground, rowWeight: rowWeight, floodKey: floodKey,
    SEVERITY_FALLBACK: SEVERITY_FALLBACK, setSeverity: setSeverity, severityOf: severityOf, severityOfRow: severityOfRow,
    EVENT_FIELDS: EVENT_FIELDS, jsonEventRow: jsonEventRow, parseEvents: parseEvents, aggregate: aggregate, aggregateRows: aggregateRows, mergeRows: mergeRows,
    DGA_INFIX: DGA_INFIX, DNS_EXH_INFIX: DNS_EXH_INFIX, HEUR_INFIX: HEUR_INFIX, FLOOD_PREFIX: FLOOD_PREFIX, FLOOD_THRESH: FLOOD_THRESH, TOR: TOR, torVisit: torVisit,
    drop: drop, quiet: quiet, MAX_CONDENSED: MAX_CONDENSED, MAX_SOURCES: MAX_SOURCES, MAX_STORED_EVENTS: MAX_STORED_EVENTS, MAX_THREATS: MAX_THREATS
  };
})(typeof self !== "undefined" ? self : this);
