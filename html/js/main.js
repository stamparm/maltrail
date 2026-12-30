/* Maltrail v2 — vanilla presentation layer (no jQuery/DataTables).
   Parses the event log (same space-delimited 11-col contract), aggregates into threats, renders an interactive
   grid + stat tiles. Threat-UID uses canonical murmur3 (verify byte-compat with thirdparty.min.js before
   production integration — see journal). */
(function () {
  "use strict";

  var IP_ALIASES = {};       // address -> device name, from the settings (/names)

  // The parser and the aggregator live in js/engine.js, shared with the worker that runs them off
  // the main thread; the names below are the ones this file always used.
  var E = window.MT_ENGINE;
  var murmur3 = E.murmur3, threatUID = E.threatUID, setList = E.setList, charTrim = E.charTrim, normTrail = E.normTrail, severityOf = E.severityOf, infoKey = E.infoKey,
      parseEvents = E.parseEvents, aggregate = E.aggregate, aggregateRows = E.aggregateRows, mergeRows = E.mergeRows, MAX_CONDENSED = E.MAX_CONDENSED;
  // Severity is the server's policy (REMOTE_SEVERITY_REGEX), served in <meta name="mt-severity">
  // and compiled by the engine; see engine.js for why there is no second copy of it here.
  var SEV_RAW = (function () {
    var raw = "";
    try {
      var tag = document.querySelector('meta[name="mt-severity"]');
      raw = (tag && tag.content) || "";
      // Opened from disk (or from a build that forgot to substitute): the template token lands in
      // the attribute verbatim, because a parser only drops "<!...!>" in element CONTENT. Compared
      // exactly rather than by prefix - a regex is free to start with "<!" and would have been
      // thrown away.
      if (raw === "<!SEVERITY!>") raw = "";
    } catch (e) { raw = ""; }
    return raw;
  })();
  E.setSeverity(SEV_RAW);

  // CSS-escape a value used inside an attribute selector ([data-ip="..."]); raw log fields can contain "/]/\ which throw
  function cssEsc(s) { s = "" + s; return (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/["\\\]\[]/g, "\\$&"); }
  // performance.now() where available; Date.now() is enough for the millisecond thresholds we use it for
  function _now() { return (window.performance && performance.now) ? performance.now() : +new Date(); }

  // legacy Maltrail type colors (PREFERRED_TRAIL_COLORS + Google palette for the rest): blue DNS, red IP, etc.
  var TYPE_COLORS = { DNS: "#3366cc", IP: "#dc3912", URL: "#e67300", UA: "#990099", HTTP: "#109618", TCP: "#0099c6", UDP: "#dd4477", PORT: "#0f9b8e", IPORT: "#a61e4d", PATH: "#5c6bc0", CERT: "#827717", JA3: "#ab47bc", JA4: "#ab47bc" };   /* the two TLS client fingerprints share a chip colour - same kind of indicator, and the label already says which */   /* olive: furthest in Lab from all of the above (dE 42), 4.56:1 under the chip's white text, and reads against both the dark and light surface */
  // Threat class = the trailing "(malware)|(malicious)|(suspicious)" in the info field, shown as a
  // color-coded icon (word in the tooltip) instead of raw paren text. Icons are the official Lucide set
  // (biohazard / skull / circle-question-mark), path data inlined so it stays offline/CSP-safe — currentColor per class.
  var _lucideTag = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
  var CLASS_ICON = {
    malware: _lucideTag + '<circle cx="12" cy="11.9" r="2"/><path d="M6.7 3.4c-.9 2.5 0 5.2 2.2 6.7C6.5 9 3.7 9.6 2 11.6"/><path d="m8.9 10.1 1.4.8"/><path d="M17.3 3.4c.9 2.5 0 5.2-2.2 6.7 2.4-1.2 5.2-.6 6.9 1.5"/><path d="m15.1 10.1-1.4.8"/><path d="M16.7 20.8c-2.6-.4-4.6-2.6-4.7-5.3-.2 2.6-2.1 4.8-4.7 5.2"/><path d="M12 13.9v1.6"/><path d="M13.5 5.4c-1-.2-2-.2-3 0"/><path d="M17 16.4c.7-.7 1.2-1.6 1.5-2.5"/><path d="M5.5 13.9c.3.9.8 1.8 1.5 2.5"/></svg>',
    malicious: _lucideTag + '<path d="m12.5 17-.5-1-.5 1h1z"/><path d="M15 22a1 1 0 0 0 1-1v-1a2 2 0 0 0 1.56-3.25 8 8 0 1 0-11.12 0A2 2 0 0 0 8 20v1a1 1 0 0 0 1 1z"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="12" r="1"/></svg>',
    suspicious: _lucideTag + '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',   // Lucide triangle-alert
    custom: _lucideTag + '<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/></svg>'   // Lucide user-round: the operator's own trail (#19623)
  };
  // Feed infos that carry no trailing class marker, mapped to the class they belong to. Static
  // trail files get "<filename> (<category>)" for free, and the heuristics all say "(suspicious)",
  // but the feeds never adopted the convention: urlhaus has read "malware" since 2018 and openphish
  // "phishing" since 2015. Those strings are matched by other people's tooling, so the class is
  // inferred for the ICON here rather than by rewriting eleven-year-old output. Substrings, first
  // match wins. severityOf() reads the info separately and is deliberately untouched by this - none
  // of these severities move (#19621).
  var UNMARKED_INFO_CLASS = [["malware", "malware"], ["phishing", "malicious"],
    ["attacker", "suspicious"], ["reputation", "suspicious"], ["spammer", "suspicious"],
    ["crawler", "suspicious"]];
  // Custom trails take their file name as info, so they carry no marker: the reference says what they are.
  function classOf(info, ref) {
    var text = "" + info, m = text.match(/\(([^)]+)\)\s*$/);
    if (m) {
      var c = m[1].toLowerCase().trim();
      if (CLASS_ICON[c]) return c;
    }
    if (("" + (ref || "")).indexOf("custom") >= 0) return "custom";
    var lower = text.toLowerCase();
    for (var i = 0; i < UNMARKED_INFO_CLASS.length; i++)
      if (lower.indexOf(UNMARKED_INFO_CLASS[i][0]) >= 0) return UNMARKED_INFO_CLASS[i][1];
    return null;
  }
  // small "local network" icon (Lucide network) shown beside private/LAN IPs, like the legacy lan.gif
  var LAN_ICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/></svg>';
  function isPrivIP(ip) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !isPubIP(ip); }   // valid IPv4 in a private/reserved range
  var sevName = function (s) { return s === 3 ? "high" : s === 2 ? "medium" : "low"; };
  var sevClass = function (s) { return s === 3 ? "h" : s === 2 ? "m" : "l"; };
  // ---- inline Lucide glyphs (offline/CSP-safe, currentColor) for type / severity / ATT&CK tactic / drawer headers ----
  function _lu(p, sz) { return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="' + sz + '" height="' + sz + '" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + p + "</svg>"; }
  var TYPE_ICON_P = {
    DNS: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    IP: '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01"/><path d="M6 18h.01"/>',
    URL: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    HTTP: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
    UA: '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    PORT: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
    PATH: '<circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/>'
  };
  TYPE_ICON_P.IPORT = '<rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6.01 18H6"/><path d="M10.01 18H10"/><path d="M15 10v4"/><path d="M17.84 7.17a4 4 0 0 0-5.66 0"/><path d="M20.66 4.34a8 8 0 0 0-11.31 0"/>';   // router (IP:port endpoint), distinct from PORT's plug
  TYPE_ICON_P.CERT = '<path d="M15.477 12.89 17 22l-5-3-5 3 1.523-9.11"/><circle cx="12" cy="8" r="6"/>';   // award/seal: a TLS server certificate, unlike any other glyph here
  TYPE_ICON_P.TCP = TYPE_ICON_P.UDP = '<path d="M8 3 4 7l4 4"/><path d="M4 7h16"/><path d="m16 21 4-4-4-4"/><path d="M20 17H4"/>';
  function typeIcon(t) { var p = TYPE_ICON_P[t]; return p ? '<span class="ticon">' + _lu(p, 12) + "</span>" : ""; }
  var SEV_ICON_P = {
    3: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',   // triangle-alert
    2: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4"/><path d="M12 16h.01"/>',                                                       // circle-alert
    1: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>'                                                        // info
  };
  function sevIcon(s) { return '<span class="sicon">' + _lu(SEV_ICON_P[s] || SEV_ICON_P[1], 11) + "</span>"; }
  var TACTIC_ICON_P = {
    "Command & Control": '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>',
    "Reconnaissance": '<circle cx="12" cy="12" r="10"/><line x1="22" x2="18" y1="12" y2="12"/><line x1="6" x2="2" y1="12" y2="12"/><line x1="12" x2="12" y1="6" y2="2"/><line x1="12" x2="12" y1="22" y2="18"/>',
    "Impact": '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
    "Initial Access": '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" x2="3" y1="12" y2="12"/>',
    "Persistence": '<path d="M12 22V8"/><path d="M5 12H2a10 10 0 0 0 20 0h-3"/><circle cx="12" cy="5" r="3"/>',
    "Credential Access": '<path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/>'
  };
  function tacticIcon(name) { var p = TACTIC_ICON_P[name]; return p ? _lu(p, 11) + " " : ""; }
  var HDR_ICON = {
    history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>',
    note: '<path d="M12 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4Z"/>',
    related: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" x2="15.42" y1="13.51" y2="17.49"/><line x1="15.41" x2="8.59" y1="6.51" y2="10.49"/>',
    sources: '<path d="M7 7h10v10"/><path d="M7 17 17 7"/>',
    destinations: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
    ports: TYPE_ICON_P.PORT,
    protocols: '<rect width="8" height="6" x="2" y="4" rx="1"/><rect width="8" height="6" x="14" y="14" rx="1"/><path d="M6 10v3a1 1 0 0 0 1 1h11"/>',
    tags: '<path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
    events: '<line x1="8" x2="21" y1="6" y2="6"/><line x1="8" x2="21" y1="12" y2="12"/><line x1="8" x2="21" y1="18" y2="18"/><line x1="3" x2="3.01" y1="6" y2="6"/><line x1="3" x2="3.01" y1="12" y2="12"/><line x1="3" x2="3.01" y1="18" y2="18"/>'
  };
  function hdrIcon(k) { return '<span class="h4icon">' + _lu(HDR_ICON[k], 13) + "</span>"; }
  // trail ORIGIN (from the event's reference field) - restores the at-a-glance "static list vs heuristic vs feed
  // vs custom" cue in the table. static=curated list (database), heuristic=behavioural (activity/pulse),
  // feed=external subscription (rss), custom=operator-defined (wrench). Colour-coded + titled, small & muted.
  var ORIGIN = {
    heuristic: { t: "Heuristic (behavioural detection)", p: '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>' },
    custom: { t: "Custom (your own trail)", p: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>' },
    static: { t: "Static (bundled trail list)", p: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/>' },
    feed: { t: "Feed (external subscription)", p: '<path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/>' }
  };
  function originClass(ref) {
    var r = ("" + (ref || "")).toLowerCase();
    if (r.indexOf("heuristic") >= 0) return "heuristic";
    if (r.indexOf("custom") >= 0) return "custom";
    if (r.indexOf("static") >= 0) return "static";
    return r ? "feed" : null;   // any other reference value == a feed's own citation
  }
  function originGlyph(ref) {
    var c = originClass(ref); if (!c) return "";
    return '<span class="origin origin-' + c + '" title="Source: ' + ORIGIN[c].t + '">' + _lu(ORIGIN[c].p, 12) + "</span>";
  }
  var sevColor = function (s) { return s === 3 ? "#F43F5E" : s === 2 ? "#F59E0B" : "#64748B"; };

  // contrast-aware label text for FILLED chips: pick whichever of white/near-black has the better WCAG contrast
  // against the fill (more correct than a YIQ threshold). Returns "#ffffff" or "#0b1220".
  function _lum(r, g, b) { function f(v) { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); } return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); }
  function _bestText(r, g, b) { var L = _lum(r, g, b); return (1.05 / (L + 0.05)) >= ((L + 0.05) / 0.056) ? "#ffffff" : "#0b1220"; }
  function _hslRgb(h, s, l) {
    var c = (1 - Math.abs(2 * l - 1)) * s, x = c * (1 - Math.abs((h / 60) % 2 - 1)), m = l - c / 2, r, g, b;
    if (h < 60) { r = c; g = x; b = 0; } else if (h < 120) { r = x; g = c; b = 0; } else if (h < 180) { r = 0; g = c; b = x; }
    else if (h < 240) { r = 0; g = x; b = c; } else if (h < 300) { r = x; g = 0; b = c; } else { r = c; g = 0; b = x; }
    return [(r + m) * 255, (g + m) * 255, (b + m) * 255];
  }
  function hexText(hex) { hex = ("" + hex).replace("#", ""); return _bestText(parseInt(hex.substr(0, 2), 16), parseInt(hex.substr(2, 2), 16), parseInt(hex.substr(4, 2), 16)); }
  function hslText(h, s, l) { var c = _hslRgb(h, s, l); return _bestText(c[0], c[1], c[2]); }
  function ltClass(color) { return color === "#ffffff" ? "lt-w" : "lt-d"; }   // text-outline direction (legacy 4-way outline) for legibility on mid-tones
  // per-threat color (deterministic): used by the threat-id chip fill, the Threats donut, and the mini — kept identical
  function uidHue(uidc) { return (murmur3(uidc, 7) >>> 0) % 360; }
  function uidColor(uidc) { return "hsl(" + uidHue(uidc) + ",60%,48%)"; }
  function uidText(uidc) { return hslText(uidHue(uidc), 0.60, 0.48); }
  function otherColor() { return document.body.classList.contains("light") ? "#aeb9c7" : "#3a4a63"; }   // "other" donut slice — softer slate in light (dark gray clashed on white)
  function hms(t) { var m = /(\d{2}):(\d{2}):(\d{2})/.exec(t); return m ? m[0] : t; }
  // "ip:port", or just the address when the protocol has no ports (ICMP logs an empty port field)
  function hostPort(ip, port) { return esc(ip) + (port === "" || port == null ? "" : ":" + esc(port)); }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]; }); }
  // Memoized like normTrail above, and for the same reason: this is called from inside the sort
  // comparator, twice per comparison, so sorting by source or destination ran it ~4M times on a
  // busy day - a regex match, two array allocations and a per-octet string concat each time. That
  // single column took 780ms while every other column took under 100. Distinct addresses are few
  // relative to comparisons, so the cache is small and hits almost always; bounded the same way
  // normTrail's is, in case a day brings pathologically many.
  var _ipkCache = new Map();
  function ipKey(s) {
    var c = _ipkCache.get(s);
    if (c !== undefined) return c;
    if (s && s.indexOf(":") > -1) {   // IPv6, after every IPv4: its groups written out, "::" too
      var h = s.toLowerCase().split("::"), a = h[0] ? h[0].split(":") : [], b = h[1] ? h[1].split(":") : [];
      while (h.length > 1 && a.length + b.length < 8) a.push("0");
      c = "~" + a.concat(b).map(function (n) { return ("000" + n).slice(-4); }).join(":");
    } else c = ((s || "").match(/\d+/g) || []).map(function (n) { return ("00" + n).slice(-3); }).join(".");
    if (_ipkCache.size > 200000) _ipkCache.clear();
    _ipkCache.set(s, c);
    return c;
  }

  // Dense inline 24h activity sparkline for a table row — a string of <rect> bars (one per hour of the day)
  // as an SVG, so it drops straight into the row HTML with no per-row canvas. Empty hours draw nothing; the
  // busiest hour is drawn full-height. ~50×13px so it fits the events cell without widening the row height.
  function rowSpark(hours) {
    if (!hours) return "";
    var max = 1, i, total = 0;
    for (i = 0; i < 24; i++) { if (hours[i] > max) max = hours[i]; total += hours[i]; }
    if (!total) return "";
    var bw = 1.6, gap = 0.5, H = 13, W = 24 * (bw + gap), bars = "", peakH = 0, peakHr = 0;
    for (i = 0; i < 24; i++) {
      if (hours[i] > peakH) { peakH = hours[i]; peakHr = i; }
      var x = (i * (bw + gap)).toFixed(2);
      if (hours[i] <= 0) { bars += '<rect class="z" x="' + x + '" y="' + (H - 1.2).toFixed(1) + '" width="' + bw + '" height="1.2"/>'; continue; }   // empty hour: baseline dot so the full 0-24h axis always shows
      var bh = Math.max(2, hours[i] / max * (H - 1)), y = (H - bh).toFixed(2);
      bars += '<rect x="' + x + '" y="' + y + '" width="' + bw + '" height="' + bh.toFixed(2) + '"' + (hours[i] === max ? ' class="pk"' : '') + '/>';
    }
    var hh = (peakHr < 10 ? "0" : "") + peakHr;
    return '<svg class="rowspark" viewBox="0 0 ' + W.toFixed(1) + ' ' + H + '" width="' + Math.round(W) + '" height="' + H + '" aria-hidden="true"><title>Activity over 24 hours, peak ' + peakH + '/h at ' + hh + ':00</title>' + bars + '</svg>';
  }

  function spark(cv, data, color) {
    var dpr = window.devicePixelRatio || 1, w = 64, h = 22;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var ctx = cv.getContext("2d"); ctx.scale(dpr, dpr);
    var max = Math.max.apply(null, data.concat([1])), bw = w / data.length;
    for (var i = 0; i < data.length; i++) {
      var bh = Math.max(2, (data[i] / max) * h);
      ctx.fillStyle = color; ctx.globalAlpha = 0.35 + 0.65 * (data[i] / max);
      ctx.fillRect(i * bw + 1, h - bh, Math.max(1, bw - 1.5), bh);
    }
  }

  // mini line sparkline — the minified form of a line chart (Events expands to a multi-line-by-type chart)
  function sparkLine(cv, data, color) {
    var dpr = window.devicePixelRatio || 1, w = 64, h = 22, pad = 2;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var ctx = cv.getContext("2d"); ctx.scale(dpr, dpr);
    var max = Math.max.apply(null, data.concat([1])), n = data.length, gx = (w - pad * 2) / (n - 1 || 1);
    ctx.strokeStyle = color; ctx.lineWidth = 1.5; ctx.lineJoin = "round"; ctx.beginPath();
    for (var i = 0; i < n; i++) { var x = pad + gx * i, y = h - pad - (h - pad * 2) * (data[i] / max); if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); }
    ctx.stroke();
    ctx.lineTo(pad + gx * (n - 1), h); ctx.lineTo(pad, h); ctx.closePath(); ctx.globalAlpha = 0.13; ctx.fillStyle = color; ctx.fill();   // soft area fill
  }
  // mini multi-line — the minified form of the full Events chart: same per-type series + colors, shared y-scale,
  // and each line runs to endHour() (the whole day, or now for today), exactly like drawLines.
  function sparkLines(cv, series) {
    var dpr = window.devicePixelRatio || 1, w = 64, h = 22, pad = 2;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var ctx = cv.getContext("2d"); ctx.scale(dpr, dpr);
    var max = 1, lastIdx = 0;
    series.forEach(function (s) { s.data.forEach(function (v, i) { if (v > max) max = v; if (v > 0) lastIdx = Math.max(lastIdx, i); }); });
    lastIdx = endHour(lastIdx);
    var gx = (w - pad * 2) / 23;   // x maps hours 0..23 across the width (matches the full chart)
    series.forEach(function (s, si) {
      ctx.strokeStyle = s.c || PALETTE[si % PALETTE.length]; ctx.lineWidth = 1; ctx.lineJoin = "round"; ctx.globalAlpha = 0.95; ctx.beginPath();
      for (var i = 0; i <= lastIdx; i++) { var x = pad + gx * i, y = h - pad - (h - pad * 2) * (s.data[i] / max); if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); }
      ctx.stroke();
    });
  }
  // like spark() but each bar takes its own palette color — for categorical minis (Sources) that match a multicolor big chart
  function sparkMulti(cv, data) {
    var dpr = window.devicePixelRatio || 1, w = 64, h = 22;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var ctx = cv.getContext("2d"); ctx.scale(dpr, dpr);
    var max = Math.max.apply(null, data.concat([1])), bw = w / data.length;
    for (var i = 0; i < data.length; i++) {
      var bh = Math.max(2, (data[i] / max) * h);
      ctx.fillStyle = PALETTE[i % PALETTE.length]; ctx.globalAlpha = 0.55 + 0.45 * (data[i] / max);
      ctx.fillRect(i * bw + 1, h - bh, Math.max(1, bw - 1.5), bh);
    }
  }
  // The other names a trail file gives its family ("# Aliases:", /aliases): "hidden cobra" must find "apt lazarus".
  var _aka = {};
  function akaOf(info) { var k = E.infoKey(("" + info).replace(RETRO_RX, "")); return _aka.hasOwnProperty(k) ? _aka[k] : []; }
  function loadAka() {
    fetch("/aliases", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (!d) return; _aka = d; (state.all || []).forEach(function (t) { t._hay = null; }); if (state.agg && (state.input || state.filters.length)) searchAgain(); }).catch(function () { });
  }
  // what the Maltrail community found to be a false alarm: {trail: why} (core/community.py)
  var _falseAlarms = {}, RETIRED = "no longer on Maltrail's list";       // the second as in core/community.py
  function falseAlarm(t) {   // all of its names, or it is none
    var l = E.trailsOf(t); if (/custom|heuristic/.test(t.ref) || !l.every(function (x) { return Object.prototype.hasOwnProperty.call(_falseAlarms, x); })) return null;
    var why = _falseAlarms[l[0]]; if (why === RETIRED && !/static/.test(t.ref)) return null;      // a feed may still have it
    return why || "Seen on many networks";
  }
  // a detection test ("Test detection", maltrail test) is there to be seen, but on its own day
  function oldTest(t, today) { return E.infoKey(t.info) === "detection test" && ("" + t.last).slice(0, 10) < today; }
  function isNoise(t) { return E.isNoise(t) || E.isBackground(t, state._mine || new Set()) || oldTest(t, todayStr()) || falseAlarm(t) !== null || !!(state._echo || {})[t.uidc]; }
  function loadFalseAlarms() {
    fetch("/false_alarms", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (!d || JSON.stringify(d) === JSON.stringify(_falseAlarms)) return; _falseAlarms = d; if (state.agg) searchAgain(); }).catch(function () { });
  }
  function loadNames() {
    fetch("/names", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (!d || !Object.keys(d).length) return; IP_ALIASES = d; if (state.agg) refresh(); }).catch(function () { });
  }
  // what a query matches on has arrived: rows AND cards again (the cards were kept, at the 0 of the first pass)
  function searchAgain() { _viewVer++; state._statsSig = null; refresh(); }
  // ---- country:de (#19577) ---- the address the map plots for a threat, looked up in the map's own table, and only
  // once a query asks: { ip: "DE" or "" }.
  var _cc = {}, _ccBusy = 0;
  function _pub(ip) { return isPubIP(ip) || (("" + ip).indexOf(":") > -1 && !/^(::1?$|f[cdef])/i.test(ip)); }
  function _firstPub(list) { for (var k = 0; k < list.length; k++) if (_pub(list[k])) return list[k]; return ""; }
  function plottedIPs(t) {   // one for each of its events: a flood is one row, and its sources are all over the map
    var seen = {}; seen[plottedIP(t.type, t.trail, setList(t.srcS), setList(t.dstS))] = 1;
    t.events.forEach(function (r) { seen[plottedIP(r[7], r[8], [E.fwdClient(r[2])], [("" + r[4]).split(",")[0]])] = 1; });
    delete seen[""]; return Object.keys(seen);
  }
  function plottedIP(type, trail, srcs, dsts) {   // core/geo.py:event_country's decision
    var n = "" + (trail || ""), m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:[:/ ]|$)/.exec(n);
    if (m && isPubIP(m[1])) return m[1];                      // 1. the IOC itself is the malicious endpoint ("our.address(/path)" is not: the bracket is what was asked for)
    if (/^[0-9a-f]*:[0-9a-f:.]+$/i.test(n) && _pub(n)) return n;
    if (type === "DNS") return "";                            // 2. the dst is only the resolver -> honestly unmapped
    var s = _firstPub(srcs), d = _firstPub(dsts);
    return type === "PATH" || type === "PORT" ? s || d : d || s;   // 3. inbound, 4. outbound
  }
  function loadCC() {
    var want = {}, ips;
    (state.all || []).forEach(function (t) { plottedIPs(t).forEach(function (ip) { if (_cc[ip] == null) want[ip] = 1; }); });
    ips = Object.keys(want).slice(0, 20000); if (!ips.length || +new Date() < _ccBusy) return;
    if (DEMO) { ips.forEach(function (ip) { _cc[ip] = demoCC(ip); }); return; }
    _ccBusy = +new Date() + 30000;   // one request at a time; a failed one is tried again after this
    fetch("/countries", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "ips=" + ips.join(",") })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (!d) return; ips.forEach(function (ip) { _cc[ip] = d[ip] || ""; }); _ccBusy = 0; searchAgain(); }).catch(function () {});
  }
  var _ccNames; try { _ccNames = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) {}
  function matchCC(t, part) {   // "de" is the code, "germ" a part of the name
    return !!part && plottedIPs(t).some(function (ip) { return isCC(_cc[ip] || "", part); });
  }
  function isCC(cc, part) {
    var name = ""; if (!cc) return false;
    if (part.length === 2) return cc.toLowerCase() === part;
    try { name = _ccNames.of(cc).toLowerCase(); } catch (e) {}
    return name.indexOf(part) > -1;
  }
  // A flood holds the threats of its sources, and a link in an alert sent before it was one has the id of its own.
  // Up to 4.0-rc6 every name of a malware was a threat too, and its id is in those alerts
  function partIds(th) {
    if (th.kind === "sweep") return E.trailsOf(th).map(function (nt) { return threatUID(th.src + "~>" + nt + (/heuristic/i.test(th.ref) ? infoKey(th.info) : "")); }).join(" ") + " " + namesOf(th).join(" ") + " ";
    if (th.kind === "family") return E.trailsOf(th).map(function (nt) { return threatUID(th.src + "~>" + nt); }).join(" ") + " " + namesOf(th).join(" ") + " ";
    if (th.kind !== "flood") return "";
    var nt = normTrail(th.trail), tail = /heuristic/i.test(th.ref) ? infoKey(th.info) : "";
    return setList(th.srcS).map(function (ip) { return threatUID(ip + "~>" + (th.trail === E.TOR ? ip : nt + tail)) + (th.type === "URL" || th.type === "DNS" ? " " + threatUID(ip + "~>" + infoKey(th.info)) : ""); }).join(" ") + " ";
  }
  // what the threat's fields do not hold of its lines: the edge in front of a client, a source port after the first 100,
  // the feed that a later event names. All of it is in the log and in a hunt, so the day has to find it too
  function lineWords(th) {
    var s = new Set(); (th.events || []).forEach(function (r) { s.add(r[2]); s.add(r[3]); s.add(infoKey(r[9])); s.add(r[10]); });
    return Array.from(s).join(" ");
  }
  function threatHay(th) {
    return (th.uidc + " " + partIds(th) + setList(th.srcS).join(" ") + " " + setList(th.dstS).join(" ") + " " +
            setList(th.sportS).join(" ") + " " + setList(th.dportS).join(" ") + " " + setList(th.protoS).join(" ") + " " + setList(th.sensorS).join(" ") + " " +
            th.type + " " + th.trail + " " + otherTrails(th).join(" ") + " " + th.info + " " + akaOf(th.info).join(" ") + " " + th.ref + " " + sevName(th.sev) + " " + lineWords(th)).toLowerCase();
  }

  // The trail as it reads, and those of the threat's later events: one visitor who asked for two names is one row, named
  // after the first, and a hunt for the second found "no threats" on the very day it had just pointed at.
  function otherTrails(th) {
    var seen = {}, out = [];
    [th.trail].concat((th.events || []).map(function (r) { return r[8]; })).forEach(function (x) {
      if (seen[x]) return; seen[x] = 1;
      var r = ("" + x).indexOf("(") > -1 ? readableTrail(x) : "" + x;
      if (x !== th.trail) out.push(x);
      if (r !== x) out.push(r);
    });
    return out;
  }

  function fmtK(n) { return n >= 1000 ? (n / 1000).toFixed(1).replace(/\.0$/, "") + "k" : "" + n; }
  // exact integer with thousands separators (deterministic "," grouping — no locale ambiguity); for the big stat counts
  function fmtN(n) { return ("" + n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  // Log timestamps are written in the SENSOR's local time. The server injects its UTC offset (minutes east) into
  // <body data-tz>, so "x ago" / spans are correct even when the viewer's timezone differs from the sensor's.
  // Unknown (demo / file:// / pre-token build) -> interpret as the viewer's local time (prior behavior, no drift vs itself).
  var _srvTz;
  function srvTz() { if (_srvTz !== undefined) return _srvTz; var v = null; try { var b = document.body && document.body.getAttribute("data-tz"); if (b && /^-?\d+$/.test(b.trim())) v = parseInt(b, 10); } catch (e) {} _srvTz = v; return v; }
  // The offset at that moment, not today's: data-tzs lists the clock changes of the last two years, "epoch:minutes,..."
  var _tzs;
  function tzAt(sec) {
    if (_tzs === undefined) { _tzs = []; try { _tzs = (document.body.getAttribute("data-tzs") || "").split(",").filter(function (x) { return /^\d+:-?\d+$/.test(x); }).map(function (x) { return x.split(":").map(Number); }); } catch (e) {} }
    for (var i = _tzs.length - 1; i > 0; i--) if (sec >= _tzs[i][0]) return _tzs[i][1];
    return _tzs.length && sec >= _tzs[0][0] ? _tzs[0][1] : srvTz();
  }
  // a time as the log has it -> with its offset, so that it can be read anywhere
  function zoned(t) {
    var ms = parseTs(t); if (ms == null || srvTz() == null) return t;
    var tz = tzAt(ms / 1000), m = Math.abs(tz);
    return t + (tz < 0 ? "-" : "+") + ("0" + Math.floor(m / 60)).slice(-2) + ":" + ("0" + m % 60).slice(-2);
  }
  function parseTs(t) {
    var m = ("" + t).match(/(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/); if (!m) return null;
    var tz = srvTz();
    if (tz == null) return new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime();   // unknown -> viewer-local
    var utc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    return utc - tzAt(utc / 1000 - tz * 60) * 60000;                // sensor-local components -> true UTC epoch
  }
  function durationStr(a, b) {
    var pa = parseTs(a), pb = parseTs(b); if (pa == null || pb == null) return "";
    var s = Math.max(0, Math.round((pb - pa) / 1000));
    return s < 60 ? s + "s" : s < 3600 ? Math.round(s / 60) + "m" : (s / 3600).toFixed(1) + "h";
  }
  // "12s / 3m / 5h ago" for events within the last 24h (great for live); null => caller shows the absolute time
  function relAge(ts) {
    var p = parseTs(ts); if (p == null) return null;
    var now = (DEMO && state._demoNow) ? state._demoNow : +new Date();
    var s = Math.floor((now - p) / 1000); if (s < 0) s = 0;
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return null;
  }
  // the day it was, when more than one is on screen, and "5h ago" only for today
  function firstShown(ts) {
    var d = currentDate(), m = /^\d{4}-(\d\d)-(\d\d) (\d\d:\d\d)/.exec(ts);
    if (isRange(d) && m) return "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ")[m[1] - 1] + " " + +m[2] + " " + m[3];
    return (d === todayStr() && relAge(ts)) || hms(ts);
  }
  function refreshRelTimes() {   // tick the relative labels in place so live stays fresh between renders
    var els = document.querySelectorAll('#rows .reltime[data-ts]');
    for (var i = 0; i < els.length; i++) { var ts = els[i].getAttribute('data-ts'), a = firstShown(ts); els[i].textContent = a; }
  }

  // severity mini bar: width of each segment is PROPORTIONAL to its count, and a ZERO count draws NO segment
  // (the old `count || 1` fallback drew a full-flex bar for 0 -> e.g. 2hi/1md/0lo wrongly showed a "low" segment).
  function sevPillrow(sev) {
    var cols = ["var(--sev-high)", "var(--sev-med)", "var(--sev-low)"], out = "";
    for (var i = 0; i < 3; i++) if (sev[i] > 0) out += '<i style="background:' + cols[i] + ';flex:' + sev[i] + '"></i>';
    return '<div class="sev-pillrow">' + (out || '<i style="background:var(--line-solid);flex:1"></i>') + "</div>";   // all-zero -> one muted bar (not empty)
  }
  function renderStats(d) {
    // no threats -> "none": the >= ladder alone named an empty day (or a filter matching nothing) "high"
    // the WORST present, not the most common: a day with one high and twenty lows said "low" in 30px
    var worst = d.sevCount[3] ? 3 : d.sevCount[2] ? 2 : d.sevCount[1] ? 1 : 0;
    var worstTxt = worst ? fmtN(d.sevCount[worst]) + "\u00a0" + ["", "low", "medium", "high"][worst] : "none";
    var restTxt = [3, 2, 1].filter(function (k) { return k !== worst; }).map(function (k) { return d.sevCount[k] + "\u00a0" + ["", "low", "medium", "high"][k]; }).join(" · ");
    // each mini previews the chart its card opens: Threats/Sources/Trails => top-N magnitude bars
    // (the same data the big donut/bars chart draws), Events => 24h volume, Severity => hi/md/lo split.
    var vals = function (obj, n) { return topN(obj, n, d.events).items.map(function (x) { return x[1]; }); };
    // Each mini mirrors the chart its card opens: Threats/Trails = donut, Sources = multicolor bars,
    // Severity = hi/md/lo split pill-row, Events = the SAME multi-line-by-type series as its full chart.
    var topThreats = d.threats.slice().sort(function (a, b) { return b.count - a.count; });
    var threatSlices = topThreats.slice(0, 6).map(function (t) { return { v: t.count, c: uidColor(t.uidc) }; });
    var tOther = topThreats.slice(6).reduce(function (s, t) { return s + t.count; }, 0); if (tOther) threatSlices.push({ v: tOther, c: otherColor() });
    var trN = topN(d.trailCounts, 6, d.events), trailSlices = trN.items.map(function (x, i) { return { v: x[1], c: PALETTE[i % PALETTE.length] }; });
    if (trN.other) trailSlices.push({ v: trN.other, c: otherColor() });
    var etypes = Object.keys(d.typeHours).sort(function (a, b) { return d.typeCounts[b] - d.typeCounts[a]; }).slice(0, 5);
    var eseries = etypes.map(function (t, i) { return { data: d.typeHours[t], c: TYPE_COLORS[t] || PALETTE[i] }; });
    var cards = [
      { lbl: "Threats", num: fmtN(d.threats.length), sub: "Distinct threats", donut: threatSlices.length ? threatSlices : null, color: "#38BDF8", data: vals(d.srcCounts, 18) },
      { lbl: "Events", num: fmtN(d.events), sub: d._view && state.agg ? "Of " + fmtN(state.agg.events) + " logged" : isRange(currentDate()) ? "By hour of the day" : "Across 24 hours", lines: eseries.length ? eseries : null, color: "#6366F1", data: d.hours },
      // hi/md/lo, not high/med/low: spelled out, this line wraps on a 1024px window (measured 2026-11-20)
      { lbl: "Severity", num: worstTxt, numCls: worst ? sevClass(worst) : "", sub: restTxt,   // nbsp: a wrap (phone) never strands a label away from its number
        sev: [d.sevCount[3], d.sevCount[2], d.sevCount[1]] },
      { lbl: "Sources", num: fmtN(d.sources), sub: "Distinct addresses", multi: true, color: "#34D399", data: vals(d.srcCounts, 18) },
      { lbl: "Trails", num: fmtN(d.trailsN), sub: "Distinct indicators", donut: trailSlices.length ? trailSlices : null, color: "#A78BFA", data: vals(d.trailCounts, 18) }
    ];
    // a partial paint (only the first load gets here: later loads keep the old cards) must not show a
    // count that is about to jump (13,762 -> 53,000 in Firefox): the shapes yes, the numbers no
    if (state._partial) cards.forEach(function (c) { c.num = "…"; if (c.sev) c.sub = "\u00a0"; });
    var sc = document.getElementById("stats"); sc.innerHTML = "";
    cards.forEach(function (s) {
      var el = document.createElement("div"); el.className = "card"; el.dataset.chart = s.lbl;
      el.onclick = function () { showChart(s.lbl); };
      el.innerHTML = '<span class="tick"></span><div class="cardtxt"><div class="lbl">' + s.lbl + '</div><div class="num' + (s.numCls ? ' ' + s.numCls : '') + '">' + s.num +
        '</div><div class="sub">' + s.sub + '</div></div>' +
        (s.sev ? sevPillrow(s.sev) : '<canvas></canvas>');
      sc.appendChild(el);
      var cv = el.querySelector("canvas"); if (cv) { if (s.donut) miniDonut(cv, s.donut); else if (s.lines) sparkLines(cv, s.lines); else if (s.multi) sparkMulti(cv, s.data); else spark(cv, s.data, s.color); }
    });
  }

  // Rebuild the dashboard aggregate from a FILTERED threat list so the 5 cards + open chart report only what's
  // shown, not the whole day. Threats / Severity / Events / Trails are exact (rebuilt from each threat's stored
  // per-hour counts + trail). Sources are approximate: per-src event counts aren't kept per threat (srcS is a
  // capped distinct set), so events attribute to each threat's PRIMARY src; the distinct-source COUNT uses the union.
  function buildViewAgg(list) {
    var srcCounts = new Map(), trailCounts = new Map(), typeHours = {}, typeCounts = {},
        hours = new Array(24).fill(0), sevCount = { 1: 0, 2: 0, 3: 0 }, srcDistinct = new Set(), events = 0;
    for (var i = 0; i < list.length; i++) {
      var t = list[i], th = t.hours;
      events += t.count; sevCount[t.sev] = (sevCount[t.sev] || 0) + 1;
      for (var h = 0; h < 24; h++) hours[h] += th[h];
      typeCounts[t.type] = (typeCounts[t.type] || 0) + t.count;
      var tph = typeHours[t.type] || (typeHours[t.type] = new Array(24).fill(0));
      for (var h2 = 0; h2 < 24; h2++) tph[h2] += th[h2];
      if (t.kind && t.events.length < 500) t.events.forEach(function (r) {
        var w = E.rowWeight(r), nt = normTrail(r[8]), s = E.fwdClient(r[2]);
        trailCounts.set(nt, (trailCounts.get(nt) || 0) + w); srcCounts.set(s, (srcCounts.get(s) || 0) + w);
      }); else {
        E.trailsOf(t).forEach(function (nt, i) { trailCounts.set(nt, (trailCounts.get(nt) || 0) + (i ? 0 : t.count)); });
        srcCounts.set(t.src, (srcCounts.get(t.src) || 0) + t.count);
      }
      if (t.srcS && t.srcS.vals) t.srcS.vals.forEach(function (x) { srcDistinct.add(x); });
    }
    return { threats: list, events: events, hours: hours, srcCounts: srcCounts, sources: srcDistinct.size || srcCounts.size,
             trailCounts: trailCounts, trailsN: trailCounts.size, typeHours: typeHours, typeCounts: typeCounts, sevCount: sevCount, _view: true };
  }
  // signature of the active filter inputs — used to re-render the cards/chart only when the filtered SET changes
  function statsFilterSig() {
    return (state.input || "") + "" + (state.sev == null ? "" : state.sev) + "" +
           (state.filters || []).join("") + "" + (state.showHidden ? "1" : "0") + (state.showFp ? "f" : "") + (state.denoise ? "d" : "") + (state.newOnly ? "n" : "") + (state.landedOnly ? "l" : "") + (state._seen ? state._seenFor : "") + "" +
           _viewVer + "\u0001" + wlCount() + "" + Object.keys(state.hidden || {}).length;
  }

  // ---- canvas charts (no D3 / Chart.js) ----
  var PALETTE = ["#38BDF8", "#A78BFA", "#34D399", "#F472B6", "#FBBF24", "#22D3EE", "#F43F5E", "#818CF8", "#FB923C", "#2DD4BF"];
  // m is a Map<key,count> (srcCounts / trailCounts). `total` is the sum of every count in the
  // map, which is the aggregate's event count: when the day is built by the worker the page only
  // holds the map's top entries, and "other" has to come from the total rather than the rest.
  function topN(m, n, total) {
    var arr = []; m.forEach(function (v, k) { arr.push([k, v]); }); arr.sort(function (a, b) { return b[1] - a[1]; });
    if (arr.length <= n) return { items: arr, other: 0 };
    var items = arr.slice(0, n), top = items.reduce(function (s, x) { return s + x[1]; }, 0);
    return { items: items, other: total != null ? total - top : arr.slice(n).reduce(function (s, x) { return s + x[1]; }, 0) };
  }
  function cctx(cv) { var dpr = window.devicePixelRatio || 1; cv.width = cv._w * dpr; cv.height = cv._h * dpr; cv.style.width = cv._w + "px"; cv.style.height = cv._h + "px"; var c = cv.getContext("2d"); c.scale(dpr, dpr); return c; }
  function themeColors() {
    var cs = getComputedStyle(document.body), g = function (n, fb) { var v = (cs.getPropertyValue(n) || "").trim(); return v || fb; };
    return { surface: g("--surface", "#161D2B"), text: g("--text", "#E6EDF3"), muted: g("--muted", "#8A97AD"), faint: g("--faint", "#5A6678"), line: g("--line-solid", "#273145") };
  }
  // Where the disc and its legend column sit horizontally. The pair used to be nailed to the left
  // edge (cx = h/2 + 6), which is invisible in a narrow panel and glaring in a wide one: disc on the
  // far left, legend beside it, half the canvas empty. Measure the widest legend row, then centre
  // the whole block. `fs` is the legend's font size — it has to be the one the caller then draws
  // with, or the measurement is off. Type sizes scale with the disc; see donutType().
  function donutPlacement(ctx, cv, slices, R, fs) {
    ctx.font = (fs || 12) + "px ui-monospace,monospace";
    var colw = 0, n = Math.min(slices.length, 11);
    slices.slice(0, n).forEach(function (s) {
      var k = s.k.length > 24 ? s.k.slice(0, 23) + "…" : s.k;
      colw = Math.max(colw, 16 + ctx.measureText(k + "   " + s.v).width);
    });
    colw += 26;
    if (cv._disc < cv._h) return { cx: cv._w / 2, lx: Math.max(4, (cv._w - colw + 26) / 2), colw: colw, cols: 1, rows: n };
    // A tall disc next to one thin column of ten rows reads as lopsided. With room, split the legend
    // into two columns: the block gets wider and shorter, which sits better beside the circle.
    var cols = (cv._w >= 1100 && n > 6) ? 2 : 1, rows = Math.ceil(n / cols);
    var lw = cols * colw - 26, block = R * 2 + 26 + lw, x0 = Math.max(6, (cv._w - block) / 2);
    return { cx: x0 + R, lx: x0 + R * 2 + 26, colw: colw, cols: cols, rows: rows };
  }
  // The legend column(s) beside a donut. Shared so the static and interactive donuts cannot drift.
  function paintDonutLegend(ctx, tc, P, T, cy, slices, hovered) {
    var n = Math.min(slices.length, 11), hits = [];
    var top = Math.max(T.row / 2 + 4, cy - P.rows * T.row / 2 + T.row / 2);   // centred against the disc
    slices.slice(0, n).forEach(function (s, i) {
      var x = P.lx + Math.floor(i / P.rows) * P.colw, y = top + (i % P.rows) * T.row;
      ctx.fillStyle = s.c || PALETTE[i % PALETTE.length]; ctx.fillRect(x, y - T.fs / 2 - 1, T.fs - 2, T.fs - 2);
      ctx.fillStyle = tc.text; ctx.font = (i === hovered ? "600 " : "") + T.fs + "px ui-monospace,monospace";
      ctx.textAlign = "left"; ctx.textBaseline = "middle";
      var k = s.k.length > 24 ? s.k.slice(0, 23) + "…" : s.k, disp = k + "   " + s.v;
      ctx.fillText(disp, x + 16, y);
      if (s.token) hits.push({ x: x - 4, y: y - T.row / 2, w: 20 + ctx.measureText(disp).width, h: T.row - 3, token: s.token, label: s.k });
    });
    return hits;
  }
  // Type and ring thickness for a disc of radius R. A big disc drawn with the small-chart's 12px
  // legend and 22px centre number looks like a mistake: the hole reads as empty and the legend as an
  // afterthought. Ring also thins out as the disc grows (0.6R is chunky once R passes ~140).
  function donutType(R) {
    return { fs: R >= 140 ? 13 : 12, row: R >= 140 ? 22 : 19,
             num: Math.round(Math.min(34, Math.max(22, R * 0.2))), hole: R >= 140 ? 0.66 : 0.6 };
  }
  // centerNum/centerLabel: what the hole shows (e.g. 498 / "threats"). Slice ANGLES stay proportional to event
  // counts (s.v), but the center reflects the card's distinct metric — not the event total (which confused users).
  function drawDonut(cv, slices, centerNum, centerLabel) {
    var tc = themeColors();
    var w = cv._w, h = cv._h, ctx = cctx(cv), cy = h / 2, R = h / 2 - 12, T = donutType(R), r = R * T.hole, a = -Math.PI / 2,
        P = donutPlacement(ctx, cv, slices, R, T.fs), cx = P.cx,
        total = slices.reduce(function (s, x) { return s + x.v; }, 0) || 1;
    slices.forEach(function (s, i) { var ang = s.v / total * Math.PI * 2; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a, a + ang); ctx.closePath(); ctx.fillStyle = s.c || PALETTE[i % PALETTE.length]; ctx.fill(); a += ang; });
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fillStyle = tc.surface; ctx.fill();
    var centerVal = centerNum != null ? centerNum : total, centerTxt = centerLabel || "total";
    ctx.fillStyle = tc.text; ctx.font = "600 " + T.num + "px ui-monospace,monospace"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(fmtN(centerVal), cx, cy - T.num * 0.3);
    ctx.fillStyle = tc.muted; ctx.font = Math.round(T.num * 0.42) + "px system-ui"; ctx.fillText(centerTxt, cx, cy + T.num * 0.5);
    return paintDonutLegend(ctx, tc, P, T, cy, slices, -1);   // includes the trailing "other" slice (was cut at 9)
  }
  // Interactive donut: same look as drawDonut, but slices pop out + enlarge (with a soft glow) on hover,
  // a tooltip shows label · count · %, and slices are click-to-filter. Returns the legend hits (unchanged
  // contract) so showChart's overlay-button code keeps working. Respects prefers-reduced-motion (snaps).
  function drawInteractiveDonut(cv, slices, centerNum, centerLabel) {
    var reduce = false; try { reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { }
    var total = slices.reduce(function (s, x) { return s + x.v; }, 0) || 1;
    var a = -Math.PI / 2;   // slice ANGLES are fixed; hover only changes each slice's radius/offset (s._t: 0→1 eased)
    slices.forEach(function (s) { var ang = s.v / total * Math.PI * 2; s._a0 = a; s._a1 = a + ang; s._mid = a + ang / 2; s._t = 0; a = s._a1; });
    var hovered = -1, legendHits = [], raf = 0, tipEl = null, place = null;
    cv._disc = cv._h;
    if (cv._w < 600) { cv._disc = 240; cv._h = 246 + Math.min(slices.length, 11) * 19; }   // a phone has no room beside the disc: legend under it
    // reserve 16px so the hover pop/grow/glow (below) can't spill outside the canvas and get clipped.
    // `place` is filled by the first paint (it needs a context to measure the legend); hit-testing
    // only runs after that, and until then the old left-edge position is the honest fallback.
    function geo() {
      var h = cv._disc, R = h / 2 - 16, T = donutType(R);
      return { cx: place ? place.cx : h / 2 + 6, cy: h / 2, R: R, r: R * T.hole, T: T };
    }

    function paint() {
      var tc = themeColors(), ctx = cctx(cv), R0 = cv._disc / 2 - 16, T = donutType(R0);
      place = donutPlacement(ctx, cv, slices, R0, T.fs);
      var G = geo();
      slices.forEach(function (s, i) {
        var t = s._t, full = (s._a1 - s._a0) >= Math.PI * 2 - 0.001;   // a single (full-circle) slice must NOT pop — it would shift the whole disc off-center and clip
        var pop = full ? 0 : t * 7, oR = G.R + (full ? t * 2 : t * 5),
            ox = G.cx + Math.cos(s._mid) * pop, oy = G.cy + Math.sin(s._mid) * pop;
        ctx.beginPath(); ctx.moveTo(ox, oy); ctx.arc(ox, oy, oR, s._a0, s._a1); ctx.closePath();
        ctx.fillStyle = s.c || PALETTE[i % PALETTE.length];
        if (t > 0.01) { ctx.save(); ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = 12 * t; ctx.fill(); ctx.restore(); } else ctx.fill();
      });
      ctx.beginPath(); ctx.arc(G.cx, G.cy, G.r, 0, Math.PI * 2); ctx.fillStyle = tc.surface; ctx.fill();
      // center ALWAYS shows the card's distinct metric (e.g. "498 threats") — never the hovered slice's event
      // count, which is what confused people (hover said "47", filtering to that 1 threat then said "1"). The
      // per-slice event count + share lives in the hover tooltip, clearly labelled, instead.
      ctx.fillStyle = tc.text; ctx.font = "600 " + T.num + "px ui-monospace,monospace"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(fmtN(centerNum != null ? centerNum : total), G.cx, G.cy - T.num * 0.3);
      ctx.fillStyle = tc.muted; ctx.font = Math.round(T.num * 0.42) + "px system-ui"; ctx.fillText(centerLabel || "total", G.cx, G.cy + T.num * 0.5);
      legendHits = paintDonutLegend(ctx, tc, place, T, cv._disc < cv._h ? (cv._disc + cv._h) / 2 : G.cy, slices, hovered);
    }
    function tick() {
      raf = 0; var moving = false;
      slices.forEach(function (s, i) {
        var tgt = i === hovered ? 1 : 0;
        if (reduce) { s._t = tgt; } else if (Math.abs(tgt - s._t) < 0.01) { s._t = tgt; } else { s._t += (tgt - s._t) * 0.28; moving = true; }
      });
      paint();
      if (moving && document.body.contains(cv)) raf = requestAnimationFrame(tick);
    }
    function kick() { if (!raf) raf = requestAnimationFrame(tick); }
    function sliceAt(mx, my) {
      var G = geo(), dx = mx - G.cx, dy = my - G.cy, dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < G.r * 0.85 || dist > G.R + 18) return -1;
      var ang = Math.atan2(dy, dx); while (ang < -Math.PI / 2) ang += Math.PI * 2;
      for (var i = 0; i < slices.length; i++) if (ang >= slices[i]._a0 && ang < slices[i]._a1) return i;
      return -1;
    }
    function tip(i, mx, my) {
      var host = cv.parentNode; if (!host) return;
      if (!tipEl) { tipEl = document.createElement("div"); tipEl.className = "donut-tip"; host.appendChild(tipEl); }
      var s = slices[i], pct = Math.round(s.v / total * 100);
      tipEl.innerHTML = "<b>" + esc(s.k) + "</b><span>" + fmtN(s.v) + " event" + (s.v === 1 ? "" : "s") + " · " + pct + "%</span>";
      tipEl.style.display = "block"; tipEl.style.left = (mx + 14) + "px"; tipEl.style.top = (my + 14) + "px";
    }
    cv.onmousemove = function (e) {
      var p = evXY(cv, e), mx = p[0], my = p[1], i = sliceAt(mx, my);
      cv.style.cursor = (i >= 0 && slices[i].token) ? "pointer" : "default";
      if (i >= 0) tip(i, mx, my); else if (tipEl) tipEl.style.display = "none";
      if (i !== hovered) { hovered = i; kick(); }
    };
    cv.onmouseleave = function () { if (tipEl) tipEl.style.display = "none"; if (hovered !== -1) { hovered = -1; cv.style.cursor = "default"; kick(); } };
    cv.onclick = function () { if (hovered >= 0 && slices[hovered].token) { hideChart(); addFilter(slices[hovered].token); } };
    paint();   // initial static frame (also populates legendHits)
    return legendHits;
  }
  // Y axis for whole-number counts. Two bugs came out of not having this: the line chart labelled five
  // gridlines with `Math.round(max * g / 4)`, so a peak of 2 produced "0 1 1 2 2" - two pairs of
  // identical numbers on different lines (#19570) - and the bar charts drew the gridlines with no
  // labels at all, leaving a chart you cannot read a value off (#19571).
  //
  // Returns the tick values, ascending, from 0. The last one is the top of the scale, so it is also
  // what the bars/lines are scaled against - a tick above the data is what keeps the tallest bar off
  // the ceiling. The step is a whole number from the 1/2/5×10^k progression, which is why no two
  // labels can round to the same text: events are counted, never halved.
  function axisTicks(max) {
    max = Math.max(1, Math.ceil(max));
    var pow = Math.max(1, Math.pow(10, Math.floor(Math.log(max / 4) / Math.LN10))), step = 10 * pow, out = [];
    [1, 2, 5, 10].some(function (m) { if (Math.ceil(max / (m * pow)) <= 5) { step = m * pow; return true; } return false; });
    for (var v = 0; v <= max; v += step) out.push(v);
    if (out[out.length - 1] < max) out.push(out.length * step);
    return out;
  }
  // Left margin wide enough for the largest y label: a fixed 30px cut "1,000" to ",000".
  function yPad(ctx, ticks) { ctx.font = "10px ui-monospace,monospace"; return Math.max(30, Math.ceil(ctx.measureText(fmtN(ticks[ticks.length - 1])).width) + 10); }
  function drawLines(cv, series) {
    var tc = themeColors();
    var w = cv._w, h = cv._h, ctx = cctx(cv), pad = 30, gh = h - pad * 2, peak = 1;
    var lastIdx = 0;
    series.forEach(function (s) { s.data.forEach(function (v, i) { if (v > peak) peak = v; if (v > 0) lastIdx = Math.max(lastIdx, i); }); });
    lastIdx = endHour(lastIdx);   // 23, or "now" for today: the day is not over yet, so the lines stop there
    var ticks = axisTicks(peak), max = ticks[ticks.length - 1], lp = yPad(ctx, ticks), gw = w - lp - pad - 96;
    ctx.fillStyle = tc.faint; ctx.textBaseline = "middle";
    ticks.forEach(function (v) { var yy = pad + gh - gh * v / max; ctx.strokeStyle = tc.line; ctx.beginPath(); ctx.moveTo(lp, yy); ctx.lineTo(lp + gw, yy); ctx.stroke(); ctx.textAlign = "right"; ctx.fillStyle = tc.faint; ctx.fillText(fmtN(v), lp - 6, yy); });
    var lastX = lp + gw * lastIdx / 23;
    if (lastIdx < 23) { ctx.strokeStyle = tc.line; ctx.setLineDash([3, 4]); ctx.beginPath(); ctx.moveTo(lastX, pad); ctx.lineTo(lastX, pad + gh); ctx.stroke(); ctx.setLineDash([]); }  // "now" marker (today only)
    series.forEach(function (s, si) {
      var col = s.c || PALETTE[si % PALETTE.length];
      ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.beginPath();
      for (var i = 0; i <= lastIdx; i++) { var x = lp + gw * i / 23, y = pad + gh - gh * s.data[i] / max; if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); }
      ctx.stroke();
      if (lastIdx < 23) { var ey = pad + gh - gh * s.data[lastIdx] / max; ctx.fillStyle = col; ctx.beginPath(); ctx.arc(lastX, ey, 2.6, 0, Math.PI * 2); ctx.fill(); }   // endpoint dot: still running
    });
    // hour labels thin out on a narrow chart and fill in on a wide one — every 4h across 2000px reads as stretched
    var hstep = gw >= 1200 ? 1 : gw >= 700 ? 2 : 4;
    ctx.fillStyle = tc.faint; ctx.textAlign = "center"; for (var hh = 0; hh < 24; hh += hstep) { var x = lp + gw * hh / 23; ctx.fillText((hh < 10 ? "0" : "") + hh + "h", x, pad + gh + 12); }
    var lx = lp + gw + 18, ly = pad + 4, hits = []; series.forEach(function (s, i) { ctx.fillStyle = s.c || PALETTE[i % PALETTE.length]; ctx.fillRect(lx, ly - 5, 12, 3); ctx.fillStyle = tc.text; ctx.font = "11px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.fillText(s.name, lx + 18, ly); if (s.token) hits.push({ x: lx - 4, y: ly - 9, w: 24 + ctx.measureText(s.name).width, h: 15, token: s.token, label: s.name }); ly += 18; });
    return hits;
  }
  // mini donut for the Threats/Trails stat cards — same shape as their big chart, scaled to the card corner
  function miniDonut(cv, slices) {
    var dpr = window.devicePixelRatio || 1, w = 56, h = 30;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var ctx = cv.getContext("2d"); ctx.scale(dpr, dpr);
    var cx = w - 15, cy = h / 2, R = 14, r = 7.5, a = -Math.PI / 2, tc = themeColors();
    var total = slices.reduce(function (s, x) { return s + x.v; }, 0) || 1;
    slices.forEach(function (s, i) { var ang = s.v / total * Math.PI * 2; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a, a + ang); ctx.closePath(); ctx.fillStyle = s.c || PALETTE[i % PALETTE.length]; ctx.fill(); a += ang; });
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fillStyle = tc.surface; ctx.fill();
  }
  // horizontal stacked split bar (severity breakdown) — the expanded form of the card's sev-pillrow
  function drawSplitBar(cv, segs) {
    var tc = themeColors(), w = cv._w, h = cv._h, ctx = cctx(cv);
    var pad = 44, bw = w - pad * 2, by = h / 2 - 40, bh = 34, x = pad;
    var total = segs.reduce(function (s, v) { return s + v.v; }, 0) || 1;
    ctx.fillStyle = tc.muted; ctx.font = "12px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic"; ctx.fillText(total + " threats", pad, by - 12);
    segs.forEach(function (s) { var sw = bw * s.v / total; if (sw > 0) { ctx.fillStyle = s.c; ctx.fillRect(x, by, sw, bh); } x += sw; });
    // legend row, evenly spaced
    var ly = by + bh + 34, slot = bw / segs.length, hits = [];
    segs.forEach(function (s, i) {
      var lx = pad + slot * i, pct = Math.round(s.v / total * 100);
      ctx.fillStyle = s.c; ctx.fillRect(lx, ly - 10, 12, 12);
      ctx.fillStyle = tc.text; ctx.font = "13px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.textBaseline = "middle";
      ctx.fillText(s.k, lx + 18, ly - 4);
      var sub = s.v + " · " + pct + "%"; ctx.fillStyle = tc.muted; ctx.font = "11px ui-monospace,monospace"; ctx.fillText(sub, lx + 18, ly + 10);
      if (s.token) hits.push({ x: lx - 4, y: ly - 18, w: 24 + Math.max(ctx.measureText(s.k).width, ctx.measureText(sub).width), h: 36, token: s.token, label: s.k });
    });
    return hits;
  }
  // ---- shared interactive-chart helpers (used by the donut/bars/split hover) ----
  function prefersReduced() { try { return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; } }
  // Mouse position in the canvas's LOGICAL coordinate space (0.._w × 0.._h). Uses getBoundingClientRect ratios,
  // not e.offsetX/offsetY — the latter is wrong under the accessibility CSS `zoom`, so the hit-test would light
  // up the wrong slice/bar at any zoom ≠ 1. The ratio is measured in one consistent space, so zoom cancels out.
  function evXY(cv, e) { var r = cv.getBoundingClientRect(); return [(e.clientX - r.left) / (r.width || 1) * cv._w, (e.clientY - r.top) / (r.height || 1) * cv._h]; }
  function chartTip(cv, html, mx, my) {
    var host = cv.parentNode; if (!host) return;
    var el = host.querySelector(".donut-tip"); if (!el) { el = document.createElement("div"); el.className = "donut-tip"; host.appendChild(el); }
    if (html == null) { el.style.display = "none"; return; }
    el.innerHTML = html; el.style.display = "block"; el.style.left = (mx + 14) + "px"; el.style.top = (my + 14) + "px";
  }
  // Sources bars: hovered bar brightens + widens + glows (others dim), tooltip shows count · %, whole column
  // is click-to-filter. Handles all interaction on the canvas -> returns [] so showChart lays no blocking overlay.
  function drawInteractiveBars(cv, items, all) {
    var reduce = prefersReduced(), hovered = -1, raf = 0, total = all || items.reduce(function (s, x) { return s + x[1]; }, 0) || 1;
    items.forEach(function (it) { it._t = 0; });
    function paint() {
      var tc = themeColors(), ctx = cctx(cv), w = cv._w, h = cv._h, pad = 30, gh = h - pad * 2 - 18, peak = 1;
      items.forEach(function (it) { if (it[1] > peak) peak = it[1]; });
      var ticks = axisTicks(peak), max = ticks[ticks.length - 1], lp = cv._lp = yPad(ctx, ticks),
          n = items.length || 1, gap = (w - lp - pad) / n, bw = Math.min(gap * 0.6, 72);   // cap: on a wide panel 14 bars would otherwise be billboards
      ctx.textBaseline = "middle"; ctx.textAlign = "right";
      ticks.forEach(function (v) { var yy = pad + gh - gh * v / max; ctx.strokeStyle = tc.line; ctx.beginPath(); ctx.moveTo(lp, yy); ctx.lineTo(w - pad, yy); ctx.stroke(); ctx.fillStyle = tc.faint; ctx.fillText(fmtN(v), lp - 6, yy); });
      items.forEach(function (it, i) {
        var t = it._t, bh = gh * it[1] / max, gw = bw + t * 6, x = lp + gap * i + (gap - gw) / 2, y = pad + gh - bh, col = PALETTE[i % PALETTE.length];
        ctx.globalAlpha = (hovered < 0 || i === hovered) ? 1 : 0.4; ctx.fillStyle = col;
        if (t > 0.01) { ctx.save(); ctx.shadowColor = col; ctx.shadowBlur = 16 * t; ctx.fillRect(x, y, gw, bh); ctx.restore(); } else ctx.fillRect(x, y, gw, bh);
        ctx.globalAlpha = 1;
        ctx.save(); ctx.translate(x + gw / 2, pad + gh + 6); ctx.rotate(Math.PI / 5); ctx.fillStyle = i === hovered ? tc.text : tc.muted; ctx.font = "9px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.fillText(it[0].length > 18 ? it[0].slice(0, 17) + "…" : it[0], 0, 0); ctx.restore();
      });
    }
    function tick() { raf = 0; var moving = false; items.forEach(function (it, i) { var tgt = i === hovered ? 1 : 0; if (reduce) it._t = tgt; else if (Math.abs(tgt - it._t) < 0.01) it._t = tgt; else { it._t += (tgt - it._t) * 0.3; moving = true; } }); paint(); if (moving && document.body.contains(cv)) raf = requestAnimationFrame(tick); }
    function kick() { if (!raf) raf = requestAnimationFrame(tick); }
    function barAt(mx, my) { var w = cv._w, pad = 30, lp = cv._lp || pad, n = items.length || 1, gap = (w - lp - pad) / n; if (mx < lp || mx > w - pad || my < pad) return -1; var i = Math.floor((mx - lp) / gap); return (i >= 0 && i < items.length) ? i : -1; }
    cv.onmousemove = function (e) {
      var p = evXY(cv, e), mx = p[0], my = p[1], i = barAt(mx, my); cv.style.cursor = i >= 0 ? "pointer" : "default";
      if (i >= 0) { var it = items[i]; chartTip(cv, "<b>" + esc(it[0]) + "</b><span>" + fmtN(it[1]) + " event" + (it[1] === 1 ? "" : "s") + " · " + Math.round(it[1] / total * 100) + "%</span>", mx, my); } else chartTip(cv, null);
      if (i !== hovered) { hovered = i; kick(); }
    };
    cv.onmouseleave = function () { chartTip(cv, null); if (hovered !== -1) { hovered = -1; cv.style.cursor = "default"; kick(); } };
    cv.onclick = function () { if (hovered >= 0) { hideChart(); addFilter("src:" + items[hovered][0]); } };
    paint(); return [];
  }
  // Severity split bar: hovered segment brightens + expands + glows (others dim), tooltip shows count · %,
  // click-to-filter. The bottom legend stays as overlay hits (keyboard-clickable; it doesn't overlap the bar).
  function drawInteractiveSplit(cv, segs) {
    var reduce = prefersReduced(), hovered = -1, raf = 0, hits = [], total = segs.reduce(function (s, x) { return s + x.v; }, 0) || 1;
    segs.forEach(function (s) { s._t = 0; s._x = 0; s._w = 0; });
    // caption sits 24px above the bar and the legend 80px below it, so by = h/2 - 28 centres the
    // whole composition (h/2 - 40 hung it below centre, which showed as a gap under the legend)
    function geom() { var w = cv._w, h = cv._h, pad = 44; return { w: w, h: h, pad: pad, bw: w - pad * 2, by: h / 2 - 28, bh: 34 }; }
    function paint() {
      var tc = themeColors(), ctx = cctx(cv), G = geom();
      ctx.fillStyle = tc.muted; ctx.font = "12px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic"; ctx.fillText(total + " threats", G.pad, G.by - 12);
      var x = G.pad;
      segs.forEach(function (s, i) {
        var sw = G.bw * s.v / total, t = s._t, exp = t * 7;
        if (sw > 0) { ctx.globalAlpha = (hovered < 0 || i === hovered) ? 1 : 0.4; ctx.fillStyle = s.c;
          if (t > 0.01) { ctx.save(); ctx.shadowColor = s.c; ctx.shadowBlur = 18 * t; ctx.fillRect(x, G.by - exp, sw, G.bh + exp * 2); ctx.restore(); } else ctx.fillRect(x, G.by, sw, G.bh);
          ctx.globalAlpha = 1; }
        s._x = x; s._w = sw; x += sw;
      });
      var ly = G.by + G.bh + 34, slot = G.bw / segs.length; hits = [];
      segs.forEach(function (s, i) {
        var lx = G.pad + slot * i, pct = Math.round(s.v / total * 100);
        ctx.fillStyle = s.c; ctx.fillRect(lx, ly - 10, 12, 12);
        ctx.fillStyle = tc.text; ctx.font = (i === hovered ? "600 " : "") + "13px ui-monospace,monospace"; ctx.textAlign = "left"; ctx.textBaseline = "middle"; ctx.fillText(s.k, lx + 18, ly - 4);
        var sub = s.v + " · " + pct + "%"; ctx.fillStyle = tc.muted; ctx.font = "11px ui-monospace,monospace"; ctx.fillText(sub, lx + 18, ly + 10);
        if (s.token) hits.push({ x: lx - 4, y: ly - 18, w: 24 + Math.max(ctx.measureText(s.k).width, ctx.measureText(sub).width), h: 36, token: s.token, label: s.k });
      });
    }
    function tick() { raf = 0; var moving = false; segs.forEach(function (s, i) { var tgt = i === hovered ? 1 : 0; if (reduce) s._t = tgt; else if (Math.abs(tgt - s._t) < 0.01) s._t = tgt; else { s._t += (tgt - s._t) * 0.3; moving = true; } }); paint(); if (moving && document.body.contains(cv)) raf = requestAnimationFrame(tick); }
    function kick() { if (!raf) raf = requestAnimationFrame(tick); }
    function segAt(mx, my) { var G = geom(); if (my < G.by - 12 || my > G.by + G.bh + 12) return -1; for (var i = 0; i < segs.length; i++) if (segs[i]._w > 0 && mx >= segs[i]._x && mx < segs[i]._x + segs[i]._w) return i; return -1; }
    cv.onmousemove = function (e) {
      var p = evXY(cv, e), mx = p[0], my = p[1], i = segAt(mx, my); cv.style.cursor = (i >= 0 && segs[i].token) ? "pointer" : "default";
      if (i >= 0) { var s = segs[i]; chartTip(cv, "<b>" + esc(s.k) + "</b><span>" + fmtN(s.v) + " threat" + (s.v === 1 ? "" : "s") + " · " + Math.round(s.v / total * 100) + "%</span>", mx, my); } else chartTip(cv, null);
      if (i !== hovered) { hovered = i; kick(); }
    };
    cv.onmouseleave = function () { chartTip(cv, null); if (hovered !== -1) { hovered = -1; cv.style.cursor = "default"; kick(); } };
    cv.onclick = function () { if (hovered >= 0 && segs[hovered].token) { hideChart(); addFilter(segs[hovered].token); } };
    paint(); return hits;
  }
  function showChart(type) {
    var area = document.getElementById("chart_area"), d = state.viewAgg || state.agg; if (!area || !d) return;   // follow the filtered set
    if (state.chart === type) { hideChart(); return; }
    state.chart = type; state._openChart = type; syncHash();   // keep the URL's chart= in sync (bookmarkable)
    document.querySelectorAll(".card").forEach(function (c) { c.classList.toggle("active", c.dataset.chart === type); });
    area.innerHTML = '<div class="chart-panel"><div class="chart-head"><span>' + esc(type) + ' breakdown' + (/^(Threats|Trails|Sources)$/.test(type) ? ' · by events' : '') + '</span><span class="chart-x">' + icon("close", 13) + '</span></div><div class="chart-cv"><canvas id="bigchart"></canvas></div></div>';   // esc(): `type` can come from the attacker-controlled #chart= URL fragment (parseHash) -> DOM XSS if raw
    area.querySelector(".chart-x").onclick = hideChart;
    // Fill the panel. `main` is full-width (no centered 1500px column any more), so the old hard
    // 980px cap left the chart marooned in the left third of a wide screen with dead space beside
    // it. Height follows width so a 2560px monitor doesn't get a letterbox strip.
    var cv = document.getElementById("bigchart");
    cv._w = Math.max(240, (area.clientWidth || 940) - 34);
    // Height per chart shape, because they want different things from it:
    //   Severity  one horizontal bar + three labels; a tall canvas is just empty space
    //   donuts    the disc is sized off the HEIGHT, so this is what makes the pie big enough to read
    //   lines/bars a plot area, which reads badly if it gets too square
    cv._h = type === "Severity" ? 190
          : (type === "Threats" || type === "Trails") ? Math.round(Math.max(320, Math.min(400, cv._w * 0.26)))
          : Math.round(Math.max(250, Math.min(340, cv._w * 0.22)));
    var hits = [];
    if (type === "Severity") hits = drawInteractiveSplit(cv, [{ k: "high", v: d.sevCount[3], c: "#F43F5E", token: "sev:high" }, { k: "medium", v: d.sevCount[2], c: "#F59E0B", token: "sev:medium" }, { k: "low", v: d.sevCount[1], c: "#64748B", token: "sev:low" }]);
    else if (type === "Trails") { var tn = topN(d.trailCounts, 9, d.events), sl = tn.items.map(function (x) { return { k: x[0], v: x[1], token: x[0] === "*" ? null : "trail:" + x[0] }; }); if (tn.other) sl.push({ k: "other", v: tn.other, c: otherColor() }); hits = drawInteractiveDonut(cv, sl, d.trailsN, "trails"); }
    else if (type === "Threats") { var ts = (d.threats || state.all).slice().sort(function (a, b) { return b.count - a.count; }), sl = ts.slice(0, 9).map(function (t) { return { k: t.uidc, v: t.count, c: uidColor(t.uidc), token: "uid:" + t.uidc }; }); var oth = ts.slice(9).reduce(function (s, t) { return s + t.count; }, 0); if (oth) sl.push({ k: "other", v: oth, c: otherColor() }); hits = drawInteractiveDonut(cv, sl, d.threats.length, "threats"); }   // include "other" so the big donut matches the mini (like Trails)
    else if (type === "Sources") hits = drawInteractiveBars(cv, topN(d.srcCounts, 14, d.events).items, d.events);
    else { var types = Object.keys(d.typeHours).sort(function (a, b) { return d.typeCounts[b] - d.typeCounts[a]; }).slice(0, 5); hits = drawLines(cv, types.map(function (t, i) { return { name: t, data: d.typeHours[t], c: TYPE_COLORS[t] || PALETTE[i], token: "type:" + t }; })); }
    // overlay transparent clickable buttons on the painted legend (canvas text isn't clickable) -> apply that filter
    var ov = area.querySelector(".chart-cv");
    hits.forEach(function (hit) {
      var bt = document.createElement("button"); bt.className = "chart-hit"; bt.title = "Filter: " + hit.token;
      bt.style.left = hit.x + "px"; bt.style.top = hit.y + "px"; bt.style.width = hit.w + "px"; bt.style.height = hit.h + "px";
      bt.setAttribute("aria-label", "Filter by " + hit.label);
      bt.onclick = function () { hideChart(); addFilter(hit.token); };
      ov.appendChild(bt);
    });
  }
  function hideChart() { state.chart = null; state._openChart = ""; var a = document.getElementById("chart_area"); if (a) a.innerHTML = ""; document.querySelectorAll(".card").forEach(function (c) { c.classList.remove("active"); }); syncHash(); }
  // The canvas is sized once, in pixels, when the chart opens - so without this a window resize (or a
  // sidebar/zoom change) left it at the old width: too small for the panel, or overflowing it.
  var _chartResizeT = null;
  window.addEventListener("resize", function () {
    if (!state.chart) return;
    if (_chartResizeT) clearTimeout(_chartResizeT);
    _chartResizeT = setTimeout(function () {
      _chartResizeT = null;
      var open = state.chart; if (!open) return;
      state.chart = null; showChart(open);   // showChart toggles when asked for the open one, so clear it first
    }, 120);
  });

  // ---- interactive view state ----
  // ---- local persistence (hidden threats, UID-keyed; UID is byte-compatible with the legacy frontend) ----
  var LS_HIDDEN = "mt_hidden_v2";
  function lsGet(k, d) { try { var v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }
  // Bumped by every persisted preference change, which is what invalidates the cached grid view
  // below. Hooking it HERE rather than at each individual saver is deliberate: hidden threats,
  // whitelist, tags and triage all filter the grid, and a preference added later would otherwise
  // have to remember to invalidate or leave the grid showing rows it no longer matches. An extra
  // invalidation costs one recompute; a missed one shows the analyst the wrong threats.
  var _viewVer = 0;
  // The two keys that are written often and can never change WHICH rows are shown: the RIPE
  // geo/ASN cache (saved every time an enrichment lookup returns) and the page-size preference.
  // Everything else that goes through here - hidden, whitelist, tags, triage, notes, aliases - is
  // a filter input, so the default stays "invalidate", and a preference added later gets correct
  // behaviour without anyone having to remember to wire it up.
  var LS_NOT_A_FILTER = { "mt_ripe": 1, "mt_prefs": 1, "mt_live": 1, "mt_sync": 1 };
  function lsSet(k, v) { if (!LS_NOT_A_FILTER[k]) _viewVer++; try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } if (SYNCED_LS[k]) syncSoon(); }

  // ---- server-side copy of the analyst's state (core/triage.py), merged per item ----
  // localStorage stays the working copy. A sync sends only the items that changed since the last one
  // (against "mt_sync", the last state the server confirmed) and adopts the merged state it answers,
  // so two tabs or two machines marking different alerts both keep their marks.
  var SYNCED_LS = { "mt_hidden_v2": 1, "mt_triage_v2": 1, "mt_tags_v2": 1, "mt_notes_v2": 1, "mt_aliases_v2": 1, "mt_whitelist_v2": 1 };
  // `base` is what the server last confirmed TO THIS TAB, in memory. Shared through localStorage, a tab
  // whose state was older than another tab's base sent that tab's new marks as deletions. It starts
  // from the stored copy, which was read together with the state it describes.
  var _sync = { on: false, busy: false, again: false, timer: null, base: lsGet("mt_sync", null), account: null };
  function syncMaps() {
    return { triage: state.triage, hidden: state.hidden, tags: state.tags, notes: state.notes, aliases: state.aliases, "wl.src": state.wl.src, "wl.trail": state.wl.trail };
  }
  function syncSnap(maps) {   // {kind: {key: JSON}}: comparable, and a copy
    var o = {}; Object.keys(maps).forEach(function (k) { o[k] = {}; Object.keys(maps[k] || {}).forEach(function (i) { o[k][i] = JSON.stringify(maps[k][i]); }); }); return o;
  }
  function syncDiff(a, b) {   // what turns snapshot a into snapshot b; null when nothing
    var d = {}, n = 0;
    Object.keys(b).forEach(function (k) {
      var x = a[k] || {}, y = b[k];
      Object.keys(y).forEach(function (i) { if (x[i] !== y[i]) { (d[k] = d[k] || {})[i] = JSON.parse(y[i]); n++; } });
      Object.keys(x).forEach(function (i) { if (!(i in y)) { (d[k] = d[k] || {})[i] = null; n++; } });
    });
    return n ? d : null;
  }
  function syncSoon() { if (_sync.on) { clearTimeout(_sync.timer); _sync.timer = setTimeout(syncState, 400); } }
  function syncState() {
    if (DEMO) return;
    if (_sync.busy) { _sync.again = true; return; }
    var base = _sync.base, sent = syncSnap(syncMaps());
    // a base another account confirmed (a shared browser, a re-login): this state is that account's,
    // so nothing is sent and the server's is adopted. No base at all: every local item, merged in.
    var other = base && _sync.account !== null && base.account !== _sync.account;
    var delta = other ? null : syncDiff(base && base.state || {}, sent);
    _sync.busy = true;
    // the server URL-decodes a POST body twice (do_POST, then parse_qs): encode twice, or a note with "&" splits
    fetch("/triage", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" },
                       body: delta ? "delta=" + encodeURIComponent(encodeURIComponent(JSON.stringify(delta))) : "" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        _sync.busy = false;
        if (!d || !d.available) return;
        var late = syncDiff(sent, syncSnap(syncMaps()));     // edited while the request was out: keep, send next
        var st = d.state, m = {};
        Object.keys(st).forEach(function (k) { m[k] = st[k]; });
        // too big or over the account's budget: still the analyst's, kept here (and offered again)
        Object.keys(d.refused || {}).forEach(function (k) { (d.refused[k] || []).forEach(function (i) { if (sent[k] && i in sent[k]) { m[k] = m[k] || {}; m[k][i] = JSON.parse(sent[k][i]); } }); });
        if (late) Object.keys(late).forEach(function (k) { m[k] = m[k] || {}; Object.keys(late[k]).forEach(function (i) { if (late[k][i] === null) delete m[k][i]; else m[k][i] = late[k][i]; }); });
        var changed = syncDiff(sent, syncSnap(m)) !== null;
        _sync.base = { account: d.account, state: syncSnap(st) };
        _sync.account = d.account;
        lsSet("mt_sync", _sync.base);
        _sync.on = true;
        if (changed) {
          state.triage = m.triage || {}; state.hidden = m.hidden || {}; state.tags = m.tags || {}; state.notes = m.notes || {}; state.aliases = m.aliases || {};
          state.wl = { src: m["wl.src"] || {}, trail: m["wl.trail"] || {} };
          _sync.on = false;   // these saves are the server's state, not edits to send back
          saveTriage(); saveHidden(); saveTags(); saveNotes(); saveAliases(); saveWL();
          _sync.on = true; refresh();
        }
        if (late || _sync.again) { _sync.again = false; syncState(); }
      })
      .catch(function () { _sync.busy = false; });
  }
  document.addEventListener("visibilitychange", function () { if (document.visibilityState === "visible") syncState(); });
  function loadHidden() { var o = lsGet(LS_HIDDEN, {}); return (o && typeof o === "object") ? o : {}; }
  function saveHidden() { lsSet(LS_HIDDEN, state.hidden); }
  function toggleHide(uid) { if (!uid) return; if (state.hidden[uid]) delete state.hidden[uid]; else state.hidden[uid] = 1; saveHidden(); refresh(); }
  function unhideAll() { state.all.forEach(function (t) { delete state.hidden[t.uidc]; }); saveHidden(); refresh(); }

  // ===== Triage: whitelist rules + right-click context menu + OSINT lookups =====
  var LS_WL = "mt_whitelist_v2";
  function loadWL() { var o = lsGet(LS_WL, null); o = (o && typeof o === "object") ? o : {}; o.src = o.src || {}; o.trail = o.trail || {}; return o; }
  function saveWL() { lsSet(LS_WL, state.wl); }
  function wlCount() { return Object.keys(state.wl.src).length + Object.keys(state.wl.trail).length; }
  // Whether ANY whitelist rule exists, memoized against the same counter that invalidates the grid
  // view (saveWL goes through lsSet). Most deployments have none, and isWL runs once per threat per
  // filter pass - so without this the empty case still paid a normTrail call and an Array.from
  // allocation for every one of ~120k threats, to answer "no" every time.
  var _wlAny = false, _wlAnyVer = -1;
  function wlAny() {
    if (_wlAnyVer !== _viewVer) {
      _wlAnyVer = _viewVer;
      var w = state.wl;
      _wlAny = !!(w && (Object.keys(w.src).length || Object.keys(w.trail).length));
    }
    return _wlAny;
  }
  function isWL(t) {
    if (!wlAny()) return false;
    var w = state.wl;
    if (E.trailsOf(t).every(function (x) { return w.trail[x]; }) || (t.kind === "family" || t.kind === "sweep") && namesOf(t).every(function (x) { return w.trail[x]; })) return true;
    // "(next-tv).xyz" groups on "xyz": the rule names next-tv.xyz, and hides the threat while that is all there is in it
    if (t.type === "DNS" && normTrail(t.trail).indexOf(".") < 0 && wlNames(t).every(function (x) { return w.trail[x]; })) return true;
    // every source, not any: one whitelisted host among sixty hid the whole flood.
    // iterate the Set directly rather than materialising it - setList() is an Array.from, and this
    // runs per threat
    var vals = t.srcS && t.srcS.vals;
    if (!vals || !vals.size) return !!w.src[t.src];
    var it = vals.values(), r; while (!(r = it.next()).done) if (!w.src[r.value]) return false;
    return true;
  }
  function whitelistSrc(ip) { if (ip) { state.wl.src[ip] = 1; saveWL(); state.page = 0; refresh(); } }
  function wlNames(t) {   // what a rule for this threat names: "(missav).ws" and "(tilda).ws" are one row
    var l = t.type === "DNS" && normTrail(t.trail).indexOf(".") < 0 ? t.events.map(function (r) { return obsOf({ type: t.type, trail: r[8] }); }) : namesOf(t);
    return Array.from(new Set(l.map(normTrail))).filter(function (x) { return x && x !== "*"; });
  }
  function whitelistTrail(t) { wlNames(t).forEach(function (tr) { tr = normTrail(tr); if (tr && tr !== "*") state.wl.trail[tr] = 1; }); saveWL(); state.page = 0; refresh(); }
  function unWL(kind, val) { if (state.wl[kind]) delete state.wl[kind][val]; saveWL(); refresh(); }
  function clearWL() { state.wl = { src: {}, trail: {} }; saveWL(); refresh(); }
  function openLookup(kind, val) {
    if (!val) return;
    var u = kind === "vt-ip" ? "https://www.virustotal.com/gui/ip-address/" + encodeURIComponent(val)
      : kind === "abuse" ? "https://www.abuseipdb.com/check/" + encodeURIComponent(val)
      : kind === "shodan" ? "https://www.shodan.io/host/" + encodeURIComponent(val)
      : kind === "vt-dom" ? "https://www.virustotal.com/gui/domain/" + encodeURIComponent(val)
      : kind === "urlscan" ? "https://urlscan.io/search/#" + encodeURIComponent(val) : null;
    if (u) window.open(u, "_blank", "noopener");
  }
  // The external/malicious IP to hand to VT/AbuseIPDB/Shodan — NOT the local source (looking up a LAN address is
  // pointless). Mirrors the server's event_country direction logic: 1) an IP carried by the trail itself (bare IP
  // or an IP-based URL) IS the IOC; 2) else a public destination (outbound C2/download); 3) else a public source
  // (inbound attacker). null when the threat has no public IP at all (internal-only) -> callers hide the buttons.
  function threatExtIP(t) {
    if (!t) return null;
    var m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:[:/]|$)/.exec(normTrail(t.trail) || "");
    if (m && isPubIP(m[1])) return m[1];
    var i, d = t.dstS ? setList(t.dstS) : [], s = t.srcS ? setList(t.srcS) : [];
    if (t.type !== "DNS") for (i = 0; i < d.length; i++) if (isPubIP(d[i])) return d[i];   // a DNS threat's destination is the RESOLVER (9.9.9.9 is not the IOC)
    for (i = 0; i < s.length; i++) if (isPubIP(s[i])) return s[i];
    return null;
  }
  // MITRE ATT&CK - CONSERVATIVE, NETWORK-OBSERVABLE mapping only, matched against a threat's `info`. A threat with
  // no clear behavioural signal gets NO tag: we never fabricate host-side techniques (cred access, priv-esc,
  // persistence, execution) from a network IOC hit - that's the lazy mapping a senior analyst rightly dismisses.
  var ATTACK_MAP = [
    [/\bscan(ning|ner)?\b|mass.?scanner/, "T1595", "Active Scanning", "Reconnaissance"],
    [/sinkhol|seiz(ed|ure)|cobalt|\bc2\b|_c2\b|c2_|beacon|\bsliver\b|\bhavoc\b|\bmythic\b|meterpreter|metasploit|\bempire\b|poshc2|covenant|brute.?ratel/, "T1071", "Application Layer Protocol", "Command & Control"],
    [/dns.?tunnel/, "T1071.004", "Application Layer Protocol: DNS", "Command & Control"],
    [/\bdga\b|dns exhaustion|no such domain/, "T1568.002", "Domain Generation Algorithms", "Command & Control"],
    [/dynamic.?domain|dynamic.?dns|fast.?flux|blockchain.?dns/, "T1568", "Dynamic Resolution", "Command & Control"],
    [/\b(tor|onion|i2p)\b/, "T1090.003", "Multi-hop Proxy", "Command & Control"],
    [/proxy/, "T1090", "Proxy", "Command & Control"],
    [/ingress|download/, "T1105", "Ingress Tool Transfer", "Command & Control"],
    [/meshagent|simplehelp|connectwise|nezha|wiseremote|anydesk|teamviewer|screenconnect|rustdesk|\batera\b|splashtop|kaseya|remote.?utilities/, "T1219", "Remote Access Software", "Command & Control"],
    [/ransomware|ransom\b/, "T1486", "Data Encrypted for Impact", "Impact"],
    [/crypto.?min|coin.?min|\bminer\b|cryptojack/, "T1496", "Resource Hijacking", "Impact"],
    [/\bddos\b|denial of service/, "T1498", "Network Denial of Service", "Impact"],
    [/phish/, "T1566", "Phishing", "Initial Access"],
    [/web.?shell/, "T1505.003", "Web Shell", "Persistence"],
    [/brute.?force|bruteforce/, "T1110", "Brute Force", "Credential Access"]
  ];
  var _atkCache = Object.create(null), _atkCacheN = 0;
  function attackTechniques(info) {   // -> [{id,name,tactic}], deduped; memoized (info repeats heavily)
    if (!info) return [];
    var hit = _atkCache[info]; if (hit) return hit;
    if (_atkCacheN > 100000) { _atkCache = Object.create(null); _atkCacheN = 0; }
    var s = ("" + info).toLowerCase(), out = [], seen = {};
    for (var i = 0; i < ATTACK_MAP.length; i++) {
      var e = ATTACK_MAP[i];
      if (!seen[e[1]] && e[0].test(s)) { seen[e[1]] = 1; out.push({ id: e[1], name: e[2], tactic: e[3] }); }
    }
    _atkCache[info] = out; _atkCacheN++; return out;
  }
  function attackChipsHTML(info) {   // drawer chips linking to the technique page on attack.mitre.org (on-demand)
    var a = attackTechniques(info); if (!a.length) return "";
    return '<div class="dwr-attack" title="MITRE ATT&CK techniques inferred from this detection">' + a.map(function (x) {
      return '<a class="atk-chip" href="https://attack.mitre.org/techniques/' + x.id.replace(".", "/") + '/" target="_blank" rel="noopener noreferrer" title="' + esc(x.tactic) + '">' + tacticIcon(x.tactic) + esc(x.id) + " · " + esc(x.name) + "</a>";
    }).join("") + "</div>";
  }
  // ===== Export: current filtered view -> CSV / JSON / defanged IOCs (client-side download) =====
  function csvCell(v) { v = "" + (v == null ? "" : v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; /* neutralize spreadsheet formula injection (=cmd…, @SUM…) from attacker-controlled trail/info/tag fields opened in Excel/Sheets */ return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }
  function buildCSV() {
    var rows = viewList();
    var out = ["severity,uid,events,first_seen,last_seen,sensors,sources,destinations,ports,protocols,type,trail,info,reference,tags,status,result,note"];
    rows.forEach(function (t) {
      out.push([sevName(t.sev), t.uidc, t.count, zoned(t.first), zoned(t.last), setList(t.sensorS).join("|"), setList(t.srcS).join("|"), setList(t.dstS).join("|"),
        setList(t.dportS).join("|"), setList(t.protoS).join("|"), t.type, [t.trail].concat(namesOf(t).slice(1)).join("|"), t.info, t.ref, (state.tags[t.uidc] || ""), state.triage[t.uidc] || "new", verdictOf(t)[1], getNote(t.uidc)].map(csvCell).join(","));
    });
    return out.join("\n");
  }
  function buildJSON() {
    return JSON.stringify(viewList().map(function (t) {
      return { severity: sevName(t.sev), uid: t.uidc, events: t.count, first_seen: zoned(t.first), last_seen: zoned(t.last),
        sensors: setList(t.sensorS), sources: setList(t.srcS), destinations: setList(t.dstS), ports: setList(t.dportS), protocols: setList(t.protoS),
        type: t.type, trail: t.trail, other_trails: namesOf(t).slice(1), info: t.info, reference: t.ref, tags: tagsOf(t.uidc),
        status: state.triage[t.uidc] || "new", result: verdictOf(t)[1], note: getNote(t.uidc) };
    }), null, 2);
  }
  function defang(s) { return ("" + s).replace(/http/gi, "hxxp").replace(/:\/\//g, "[://]").replace(/\./g, "[.]"); }
  // The indicators of one threat, for the export and the drawer's copy: the real domain/IP, and the outside
  // address - never a DNS threat's resolver, nor the server of yours an attack came at.
  var CDN_RE = /cloudflare|fastly|akamai|cloudfront/i;   // the edge a request came through is not who sent it, and half the web is behind it
  function iocsOf(t) {
    if (t.kind === "family") return namesOf(t);
    var out = [], inbound = fromOutside(t), heur = /heuristic/i.test(t.ref);
    if (t.type === "UA" && !inbound) return out;   // a program's name is nothing to block
    if (inbound && t.type === "DNS" && setList(t.sportS).indexOf("53") > -1) inbound = false;   // a DNS server's answer to a question of ours
    // Decode escaped parens, drop a TRAILING " (annotation)" (reverse-DNS / UA detail),
    // then strip the remaining (embedded) paren chars so a heuristic "(sld).tld" yields "sld.tld" — the old
    // remove-parens-AND-content turned "(btmaq).com" into the useless bare suffix "com".
    var bare = charTrim(charTrim(("" + t.trail).replace(HTTP_CODE_RE, "").replace(/\\\(/g, "(").replace(/\\\)/g, ")").replace(/\s*\([^()]*\)\s*$/, "").replace(/[()]/g, ""), " "), ".");
    // a heuristic's trail on a request from outside is your own host and path; the attacker is the source
    if (bare && t.type !== "UA" && t.type !== "PORT" && !(inbound && t.type !== "DNS" && !/^(IP|IPORT)$/.test(t.type)) && !(heur && (inbound || t.type !== "DNS")) && !isPrivIP(bare.split(/[:\/]/)[0])) out.push(bare);
    var named = t.type === "IPORT" && !inbound && / \(([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)\)$/i.exec(t.trail);   // "1.2.3.4:443 (cdn.example)": the name it was reached by
    if (named && !/^[\d.]+$/.test(named[1])) out.push(named[1].toLowerCase());
    if (inbound || (t.type !== "DNS" && !heur)) setList(inbound ? t.srcS : t.dstS).forEach(function (ip) { if (_pub(ip) && !CDN_RE.test((ripe[ip] || {}).holder || "") && out.indexOf(ip) < 0) out.push(ip); });
    return out;
  }
  function buildIOC() {
    var rows = viewList(), set = {};
    rows.forEach(function (t) { iocsOf(t).forEach(function (x) { set[x] = 1; }); });
    var list = Object.keys(set).sort();
    return "# Maltrail IOC export · " + list.length + " indicators (defanged) · " + (currentDate() || todayStr()) +
      "\n" + list.map(defang).join("\n");
  }
  function download(name, text, mime) {
    try {
      var blob = new Blob([text], { type: mime || "text/plain" }), url = URL.createObjectURL(blob);
      var a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    } catch (e) { }
  }
  function exportAs(kind) {
    var date = currentDate() || todayStr();
    if (kind === "csv") download("maltrail-threats-" + date + ".csv", buildCSV(), "text/csv");
    else if (kind === "json") download("maltrail-threats-" + date + ".json", buildJSON(), "application/json");
    else if (kind === "raw") { var a = document.createElement("a"); a.href = "/events?date=" + encodeURIComponent(date); a.download = "maltrail-events-" + date + ".log"; document.body.appendChild(a); a.click(); a.remove(); }
    else if (kind === "ioc") download("maltrail-iocs-" + date + ".txt", buildIOC(), "text/plain");
  }
  // ===== Saved views / filter presets (localStorage) =====
  function loadViews() { var a = lsGet("mt_views", null); return Array.isArray(a) ? a : []; }
  function saveViews() { lsSet("mt_views", savedViews); }
  var savedViews = loadViews();
  function applySavedView(v) {
    state.filters = (v.filters || []).slice(); state.sev = normSev(v.sev);
    state.sortKey = v.sortKey || "first"; state.sortDir = v.sortDir || -1; state.input = v.input || "";
    state.page = 0; var f = document.getElementById("filter"); if (f) f.value = state.input;
    if (v.denoise !== undefined) { setDenoise(v.denoise); setNovel(v.novel); setLanded(v.landed); }      // an older view has no switches
    refresh();
  }
  function deleteView(i) { var n = JSON.stringify(savedViews[i]); savedViews = loadViews().filter(function (v) { return JSON.stringify(v) !== n; }); saveViews(); }
  function openSaveView() {
    closeCtx();
    if (document.getElementById("sv_overlay")) return;
    var o = document.createElement("div"); o.id = "sv_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal"><div class="modal-h">Save current view</div>' +
      '<label for="sv_name">View name</label><input id="sv_name" autocomplete="off" placeholder="e.g. High malware \u00b7 external">' +
      '<div class="modal-actions"><button class="btn-ghost" id="sv_cancel">Cancel</button><button class="btn-primary" id="sv_save">Save</button></div></div>';
    document.body.appendChild(o);
    var inp = o.querySelector("#sv_name"); inp.focus();
    o.onclick = function (e) { if (e.target === o) o.remove(); };
    o.querySelector("#sv_cancel").onclick = function () { o.remove(); };
    function save() {
      var n = inp.value.trim(); if (!n) { inp.focus(); return; }
      savedViews = loadViews(); savedViews.push({ name: n.slice(0, 40), filters: state.filters.slice(), sev: state.sev, sortKey: state.sortKey, sortDir: state.sortDir, input: state.input.trim(), denoise: state.denoise, novel: state.newOnly, landed: state.landedOnly });
      saveViews(); o.remove();
    }
    o.querySelector("#sv_save").onclick = save;
    inp.onkeydown = function (e) { if (e.key === "Enter") { e.preventDefault(); save(); } };
  }
  // set / edit / clear a user alias for an IP (shown beside that IP everywhere it appears)
  function openAlias(ip) {
    closeCtx();
    if (document.getElementById("al_overlay")) return;
    var cur = (state.aliases && state.aliases[ip]) || "";
    var o = document.createElement("div"); o.id = "al_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal"><div class="modal-h">Name for ' + esc(ip) + '</div>' +
      '<label for="al_name">Name (empty to remove)</label><input id="al_name" autocomplete="off" maxlength="40" placeholder="e.g. corp-proxy">' +
      '<div class="modal-actions"><button class="btn-ghost" id="al_cancel">Cancel</button><button class="btn-primary" id="al_save">Save</button></div></div>';
    document.body.appendChild(o);
    var inp = o.querySelector("#al_name"); inp.value = cur; inp.focus(); inp.select();
    function close() { o.remove(); }
    o.onclick = function (e) { if (e.target === o) close(); };
    o.querySelector("#al_cancel").onclick = close;
    function save() { setAlias(ip, inp.value); close(); }   // empty -> clears
    o.querySelector("#al_save").onclick = save;
    inp.onkeydown = function (e) { if (e.key === "Enter") { e.preventDefault(); save(); } };
  }
  function openViewsMenu(btn) {
    var m = document.getElementById("ctxmenu"); if (!m) return; m.innerHTML = "";
    var sv = document.createElement("button"); sv.type = "button"; sv.className = "ctxitem"; sv.textContent = "\uFF0B Save current view\u2026";
    sv.onclick = function (e) { e.stopPropagation(); openSaveView(); }; m.appendChild(sv);
    var sep = document.createElement("div"); sep.className = "ctxsep"; m.appendChild(sep);
    if (!savedViews.length) { var note = document.createElement("div"); note.className = "ctxnote"; note.textContent = "No saved views yet"; m.appendChild(note); }
    else savedViews.forEach(function (v, i) {
      var row = document.createElement("div"); row.className = "ctxview";
      var ap = document.createElement("button"); ap.type = "button"; ap.className = "ctxitem viewapply"; ap.textContent = "\u25B8 " + v.name;
      ap.onclick = function (e) { e.stopPropagation(); closeCtx(); applySavedView(v); };
      var del = document.createElement("button"); del.type = "button"; del.className = "viewdel"; del.title = "Delete view"; del.innerHTML = icon("close", 11);
      del.onclick = function (e) { e.stopPropagation(); deleteView(i); openViewsMenu(btn); };
      row.appendChild(ap); row.appendChild(del); m.appendChild(row);
    });
    m.style.display = "block"; m.setAttribute("aria-hidden", "false");
    _placeBelow(m, btn, 4);
  }
  // ===== Live mode: auto-refresh + new-threat detection + opt-in alerts =====
  var LIVE_MS = 5000;   // poll fallback cadence (only when SSE push is unavailable; merge is cheap so this is fine)
  // Explicit end meaning "to EOF", clamped server-side to total-1 — a guaranteed newline boundary
  // on an append-only log. The server has accepted open-ended "bytes=N-" since 888a87ec, so this
  // is no longer a workaround; it is kept because an explicit end is also what pins the response
  // to the length the aggregate was baselined against, and it works against older servers.
  var LIVE_MAX_END = 2147483647;
  function alertNew(list) {
    if (!getMuted()) {   // user can mute the new-threat beep (the desktop notification, if granted, still shows)
      try { var C = window.AudioContext || window.webkitAudioContext; if (C) { var ac = state._ac || (state._ac = new C()); if (ac.state === "suspended") ac.resume(); var o = ac.createOscillator(), g = ac.createGain(); o.type = "sine"; o.frequency.value = 880; g.gain.value = 0.05; o.connect(g); g.connect(ac.destination); o.start(); o.stop(ac.currentTime + 0.13); } } catch (e) { }
    }
    try { if ("Notification" in window && Notification.permission === "granted") new Notification("Maltrail \u00b7 " + list.length + " new high-severity", { body: list.slice(0, 3).map(function (t) { return t.src + " \u2192 " + t.trail; }).join("\n") }); } catch (e) { }
  }
  function clearNew() { state.newCount = 0; state.newUids = {}; refresh(); }
  // "New" means "appeared on the day being viewed since it was first loaded". The seen-set used to
  // live for the whole session, so stepping to yesterday reported all of yesterday as new
  // ("44717 new" after one click, accumulating with every further day) - a number nobody could
  // act on, in the place that is supposed to say what arrived while you were looking.
  function markNew(threats, date) {
    if (state._knownDate !== date) { state.knownUids = {}; state.newUids = {}; state.newCount = 0; state._seenInit = false; state._knownDate = date; }
    var newOnes = [], i;
    if (state._seenInit) { for (i = 0; i < threats.length; i++) if (!state.knownUids[threats[i].uidc]) newOnes.push(threats[i]); }
    for (i = 0; i < threats.length; i++) state.knownUids[threats[i].uidc] = 1;
    state._seenInit = true;
    state.newUids = {}; for (i = 0; i < newOnes.length; i++) state.newUids[newOnes[i].uidc] = 1;
    state.newCount += newOnes.length;
    return newOnes;
  }
  function renderNewPill() {
    var el = document.getElementById("newpill"); if (!el) return;
    if (state.newCount > 0) { el.style.display = ""; el.textContent = state.newCount + " new"; el.onclick = clearNew; }
    else { el.style.display = "none"; }
  }
  function stopLive() {
    if (state._liveTimer) { clearInterval(state._liveTimer); state._liveTimer = null; }
    if (state._es) { try { state._es.close(); } catch (e) {} state._es = null; }
    if (state._liveFlush) { clearTimeout(state._liveFlush); state._liveFlush = null; }
    clearTimeout(state._sseDown); state._sseDown = null;
    state._liveBuf = []; state._liveBufDate = null; state._liveBufEnd = 0;   // discard any buffered lines so they can't merge into another day
  }
  function startPoll() {   // fallback when SSE is unavailable/broken
    if (state._liveTimer) return;
    // A range is a STATIC view: the server's concatenated reader snapshots each file's size when
    // it opens, so a range can never grow under the tail. Only the newest day is still being
    // appended to, and following it while showing seven would put new rows under a heading that
    // does not cover them.
    state._liveTimer = setInterval(function () { var d = currentDate(); if (state.live && !isRange(d)) liveTick(d); }, LIVE_MS);
  }
  // batch lines pushed over SSE and merge them in one render (handles bursts without re-rendering per line)
  // `date` = the day this stream is for; ignore anything that isn't the currently-viewed day (e.g. a late
  // message from the previous day's stream after you navigate) so events never bleed into the wrong date.
  function onLiveLine(line, id, date) {
    if (date !== currentDate()) return;
    if (state._liveBuf.length && state._liveBufDate !== date) state._liveBuf = [];   // day changed mid-batch
    state._liveBufDate = date;
    if (line) state._liveBuf.push(line);
    if (id) { var n = parseInt(id, 10); if (!isNaN(n)) state._liveBufEnd = n; }
    if (!state._liveFlush) state._liveFlush = setTimeout(flushLive, 100);
  }
  function flushLive() {
    state._liveFlush = null;
    var buf = state._liveBuf; state._liveBuf = [];
    if (!buf.length || state._liveBufDate !== currentDate()) return;   // navigated away before flush -> drop
    if (state._liveBufEnd) state._liveBytes = state._liveBufEnd;   // only what is merged counts as read: lines dropped by stopLive() are asked for again
    if (mergeable()) mergeText(buf.join("\n"), false, state._loadSeq);
    else loadEvents(currentDate());   // no baseline yet -> full load
  }
  function openSSE(date) {
    if (typeof EventSource === "undefined") { startPoll(); return; }
    var url = "/live?date=" + encodeURIComponent(date) + (state._liveBytes != null && state._liveDate === date ? "&pos=" + state._liveBytes : "");
    var es;
    try { es = new EventSource(url); } catch (e) { startPoll(); return; }
    state._es = es; state._liveDate = date;
    es.onopen = function () { clearTimeout(state._sseDown); state._sseDown = null; setConnected(true); state._sseOk = true; if (state._liveTimer) { clearInterval(state._liveTimer); state._liveTimer = null; } };   // SSE up -> drop the poll fallback
    es.onmessage = function (e) { onLiveLine(e.data, e.lastEventId, date); };   // tag with this stream's day
    es.onerror = function () {
      // CLOSED (2): server rejected (no /live, 204 restricted, error) -> permanent fallback to polling.
      // CONNECTING (0): transient drop, EventSource auto-reconnects with Last-Event-ID; just ensure a poll safety net.
      // A proxy that recycles idle streams reconnects within seconds; longer than that is an outage, and shown as one.
      if (es.readyState !== 2 && !state._sseDown) state._sseDown = setTimeout(function () { state._sseDown = null; setConnected(false); }, 8000);
      if (es.readyState === 2) { state._es = null; if (state.live) { liveTick(currentDate()); startPoll(); } }
      else if (state.live && !state._sseOk) startPoll();
    };
  }
  // state.live is what the user wants. What the button shows is whether THIS screen follows the log right
  // now: wanted, server reachable, and today on screen (a past day or a range cannot grow). It used to
  // show the wish alone, so it stayed lit over a page that had stopped following anything.
  function liveNow() { return !!state.live && !DEMO && state._connected !== false && currentDate() === todayStr(); }
  function paintLive() {
    var btn = document.getElementById("live_btn"), on = liveNow(); if (!btn) return;
    btn.classList.toggle("on", on); btn.setAttribute("aria-pressed", on ? "true" : "false");
    btn.title = state._connected === false ? "Cannot reach the server, trying again\u2026" : on ? "Following new events, with a notification for each new high severity threat" : "Follow today's events as they arrive, with a notification for each new high severity threat";
  }
  function setLive(on) { state.live = on; stopLive(); follow(); }
  function follow() {   // stream today's log from the bytes the table already holds; any other view is static
    paintLive();
    if (!state.live || DEMO || currentDate() !== todayStr()) return;
    state._sseOk = false;
    if (typeof EventSource !== "undefined") openSSE(currentDate());   // SSE streams everything since the last load (instant); no separate catch-up poll -> no double-delivery
    else { liveTick(currentDate()); startPoll(); }                    // no EventSource: catch up now, then poll
  }
  // The log is one file per day, so a page left open has to change files at midnight. It did not: a wall
  // screen went on "following" yesterday's finished log and never showed, or beeped for, anything again.
  function followToday() {
    var t = todayStr(), was = state._today;
    if (was === t) return;
    state._today = t;
    if (was && state.live && currentDate() === was) { setDate(t); navigate(t); } else { paintLive(); if (!state._hold) syncHash(); }
  }
  // An outage (a server restart, a proxy's 502) ends by itself, so ask again: 5 s, doubling to 30 s.
  function retryLoad(date, seq) {
    state._retryMs = Math.min(30000, (state._retryMs || 2500) * 2);
    setTimeout(function () { if (seq === state._loadSeq) loadEvents(date, true); }, state._retryMs);
  }
  function openQueryHelp(btn) {
    var m = document.getElementById("ctxmenu"); if (!m) return; m.innerHTML = "";
    var h = document.createElement("div"); h.className = "ctxnote qhelp-h"; h.textContent = "Search syntax \u00b7 space = AND \u00b7 click to try"; m.appendChild(h);
    [["sev:high", "High severity"], ["type:dns,http", "Type (OR-list)"], ["port:443,8080", "Port list"], ["port:1000-2000", "Port range"], ["port:>1024", "Port compare"],
     ["count:>=100", "Noisy threats"], ["src:10.0.0.0/8", "Source subnet (CIDR)"], ["dst:8.8.8.8", "Destination"], ["country:de", "Where the outside party is, as the map counts it"], ["dir:out", "Flagged reply (→ out)"], ["dir:in", "Flagged request (← in)"], ["trail:*.ru", "Trail wildcard"], ["sensor:r2d2", "By sensor"], ["class:malware", "Threat class"], ["family:interlock", "Campaign, all shards"], ["alias:lazarus", "Another name of the family"], ["tag:apt", "Your tag"], ["http:200", "Server answered (status)"], ["outcome:connected", "Outbound hit reached its target"],
     ["type:dns sev:high", "Both (AND)"], ["sev:high,med OR type:http", "OR / lists"], ["NOT type:dns", "Negate (or -)"], ["(sev:high OR sev:med) type:http", "Group ( )"], ['info:"cobalt strike"', "Quoted phrase"]].forEach(function (e) {
      var b = document.createElement("button"); b.type = "button"; b.className = "ctxitem qhelp-i";
      b.innerHTML = '<span class="qk">' + e[0] + '</span><span class="qd">' + e[1] + '</span>';
      b.onclick = function (ev) { ev.stopPropagation(); closeCtx(); var f = document.getElementById("filter"); if (f) { f.value = e[0]; state.input = e[0]; state.page = 0; refresh(); f.focus(); } };
      m.appendChild(b);
    });
    m.style.display = "block"; m.setAttribute("aria-hidden", "false");
    _placeBelow(m, btn, 5);
  }
  // far-left hamburger menu: the project links (docs/issues/github) that used to clutter the top bar. Inline SVGs
  // (no external assets — air-gap safe) matching the icons they replaced.
  // UI icons as inline SVG, never Unicode glyphs: a glyph's size and height come from whichever font has it.
  // In Firefox (measured, ink-level) the search glyph rendered small and low, the day arrows 2.5px below their
  // buttons' centre and the live dot / export arrow 1px off. An SVG is centred by layout in every browser.
  var ICON = {
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    prev: '<path d="m15 18-6-6 6-6"/>', next: '<path d="m9 18 6-6-6-6"/>',
    moon: '<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    close: '<path d="M18 6 6 18M6 6l12 12"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
    term: '<path d="m4 17 6-5-6-5"/><path d="M12 19h8"/>',
    restore: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
    down: '<path d="M12 4v13M6 11l6 6 6-6"/>',
    note: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="m5.7 5.7 12.6 12.6"/>',
    ext: '<path d="M14 4h6v6"/><path d="M20 4 10 14"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    swap: '<path d="M7 7h13l-3-3M17 17H4l3 3"/>',
    dot: 'F<circle cx="12" cy="12" r="6"/>',
    star: 'F<path d="M12 2.8l2.8 5.9 6.4.8-4.7 4.4 1.2 6.4L12 17.2l-5.7 3.1 1.2-6.4L2.8 9.5l6.4-.8z"/>'
  };
  function icon(name, px) {
    var p = ICON[name], f = p.charAt(0) === "F"; px = px || 14;
    return '<svg class="ico" viewBox="0 0 24 24" width="' + px + '" height="' + px + '" fill="' + (f ? "currentColor" : "none") + '" stroke="' + (f ? "none" : "currentColor") +
      '" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (f ? p.slice(1) : p) + '</svg>';
  }
  function _strokeIcon(p) { return '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + p + '</svg>'; }
  var NAV_LINKS = [
    ["https://github.com/stamparm/maltrail#readme", _strokeIcon('<path d="M12 7v14"/><path d="M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z"/>'), "Documentation"],
    ["https://github.com/stamparm/maltrail/issues", _strokeIcon('<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 4.24 4.24"/><path d="m14.86 14.86 4.24 4.24"/><path d="m14.86 9.14 4.24-4.24"/><path d="m4.9 19.1 4.24-4.24"/><circle cx="12" cy="12" r="4"/>'), "Report an issue"],
    ["https://github.com/stamparm/maltrail", '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true"><path d="M12 .3a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.3-1.8-1.3-1.8-1-.7.1-.7.1-.7 1.2 0 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 0-.8.4-1.3.7-1.6-2.7-.3-5.5-1.3-5.5-6 0-1.3.5-2.4 1.3-3.2-.2-.3-.6-1.6.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.7 1.6.2 2.9.1 3.2.8.8 1.3 1.9 1.3 3.2 0 4.7-2.8 5.7-5.5 6 .4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .3"/></svg>', "Source on GitHub"]
  ];
  function openNavMenu(btn) {
    var m = document.getElementById("ctxmenu"); if (!m) return; m.innerHTML = "";
    var sb = document.createElement("button"); sb.type = "button"; sb.className = "ctxitem navitem";
    sb.innerHTML = _strokeIcon('<rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h.01"/><path d="M10 12h8"/>') + '<span class="navlabel">Sensors</span>' + (_staleSensors ? '<span class="sens-badge">' + _staleSensors + ' offline</span>' : "");
    sb.onclick = function (e) { e.stopPropagation(); closeCtx(); openSensors(); };
    m.appendChild(sb);
    NAV_LINKS.forEach(function (e) {
      var a = document.createElement("a"); a.className = "ctxitem navitem";
      a.href = e[0]; a.target = "_blank"; a.rel = "noopener noreferrer";
      a.innerHTML = e[1] + '<span class="navlabel">' + e[2] + '</span>';
      m.appendChild(a);
    });
    m.style.display = "block"; m.setAttribute("aria-hidden", "false"); btn.setAttribute("aria-expanded", "true");
    _placeBelow(m, btn, 5);
  }



  function openExportMenu(btn) {
    var m = document.getElementById("ctxmenu"); if (!m) return;
    var n = viewList().length;
    m.innerHTML = "";
    if (state._hold) { m.innerHTML = '<div class="ctxnote">Nothing is loaded for this day</div>'; m.style.display = "block"; m.setAttribute("aria-hidden", "false"); _placeBelow(m, btn, 4); return; }
    [["Export CSV · " + n + " threats", "csv"], ["Export JSON", "json"], ["Export defanged IOCs", "ioc"]].concat(DEMO ? [] : [["Raw events (.log)", "raw"]]).forEach(function (it) {
      var b = document.createElement("button"); b.type = "button"; b.className = "ctxitem"; b.textContent = it[0];
      b.onclick = function (e) { e.stopPropagation(); closeCtx(); exportAs(it[1]); }; m.appendChild(b);
    });
    m.style.display = "block"; m.setAttribute("aria-hidden", "false");
    _placeBelow(m, btn, 4);
  }

  var _ctxBack = null;       // where the focus returns to from a menu
  function ctxOpen() { var m = document.getElementById("ctxmenu"); return !!m && m.style.display === "block"; }
  function focusCtx(back) { _ctxBack = back; var f = document.querySelector("#ctxmenu .ctxitem"); if (f) f.focus({ preventScroll: true }); }
  function closeCtx() { _ctxBack = null; var m = document.getElementById("ctxmenu"); if (m) { m.style.display = "none"; m.setAttribute("aria-hidden", "true"); m.innerHTML = ""; } var hb = document.getElementById("nav_menu"); if (hb) hb.setAttribute("aria-expanded", "false"); }
  function closeDrawer() {
    var d = document.getElementById("drawer"), sc = document.getElementById("drawer_scrim");
    var wasOpen = d && d.classList.contains("open");
    if (d) d.classList.remove("open"); if (sc) sc.classList.remove("open");
    if (wasOpen && state._drawerReturn && state._drawerReturn.focus) { try { state._drawerReturn.focus(); } catch (e) {} }   // restore focus to the trigger
    // A row click leaves <body> as the focus origin and body.focus() is a no-op, so the restore
    // above silently did nothing and focus stayed on the close button of a panel that is now
    // translated off-screen - the next Tab walked into a drawer the user cannot see. Blur when the
    // restore did not take, and make the closed panel untabbable regardless.
    if (wasOpen && d && d.contains(document.activeElement)) { try { document.activeElement.blur(); } catch (e) {} }
    if (d) { d.removeAttribute("aria-modal"); try { d.inert = true; } catch (e) {} }
    state._drawerReturn = null;
  }
  // ---- the threat drawer ----
  // It says what a threat MEANS before it lists what it is made of, and never spends a line on a list of one:
  // it used to open on four tiles reading "2 1 1 1" and six sections holding a value each, with the raw
  // events' trail (the one column that differed) cut off at the edge.

  // Did it work? true: a connection was made or a request answered; false: it is known not to have;
  // null: the sensor did not see how it ended. Read from the facts it logged (engine.js:addFact), never guessed.
  // The sensor logs an outcome (connected, NXDOMAIN...) only of what the source itself reached for, so a public
  // source with one is a server of ours with a public address, not a visitor.
  function fromOutside(t) { return !!t.src && !isPrivIP(t.src) && !/^(::1$|f[cd]|fe80:)/i.test(t.src) && !outcomes(t).length; }
  function spoke(t) { return facts(t).indexOf("spoke") > -1 && !fromOutside(t); }   // engine.js:spokeOf
  function landed(t) {
    var f = facts(t), codes = httpCodes(t);
    if (fromOutside(t)) {   // at your server: 2xx is the only answer that gives something away, 5xx says it got as far as breaking
      if (codes.some(function (c) { return c.charAt(0) === "2"; })) return true;
      return codes.length && f.indexOf("unseen") < 0 && !codes.some(function (c) { return c.charAt(0) === "5" && c !== "501"; }) ? false : null;
    }
    if (codes.length || f.indexOf("connected") > -1 || spoke(t)) return true;
    if (isResolver(t) && (f.indexOf("no-connection") > -1 || f.indexOf("resolved") > -1)) return (state._askedBy || {})[t.uidc] ? true : null;   // the client connects, not the resolver
    if (f.indexOf("resolved") > -1) return null;
    return f.length ? false : null;
  }
  // what to do about it, "" when there is nothing to say. Not in the verdict, whose words are the server's too (core/verdict.py)
  function adviceOf(t, v) {
    if (!isPrivIP(t.src) || isResolver(t) || falseAlarm(t) !== null) return "";
    if (/^potential infection/.test(t.info)) return "It tried many devices on a port that worms spread through. A scanner that you run yourself does the same. If it is not that, take it off the network.";
    return v[0] === "bad" && t.sev === 3 && !/^potential malware infection/.test(t.info) ? "Find out which program did that. Until you know, take the device off the network." : "";
  }
  // [tone, headline, one sentence], plain text: the drawer shows it, "copy report" pastes it.
  function verdictOf(t) {
    var codes = httpCodes(t), o = outcomes(t), src = t.src, who = aliasOf(src) || src, res = isResolver(t), hit = (state._askedBy || {})[t.uidc], at = "";
    var ask = res ? " Which device asked is in the resolver's query log (Pi-hole: Query Log, search the name)." : "";
    if (src === "-") return ["unk", "Seen here before it was listed", "No device of this network is known to have asked for it. It can also be a visitor from outside who asked your own server for that name. Retro-hunt searches the logs of that day."];
    if (/^potential malware infection/.test(t.info)) return ["bad", who + " looks infected", "These signs came from it within a day. Each alone can be harmless, together they rarely are. Take it off the network until you know what it runs."];
    if (fromOutside(t)) {
      if (codes.length) {
        var l = landed(t), c = codes.join(", ");
        return l ? ["bad", "Your server answered " + c, "Look at what it gave back. Many servers say 200 to anything, so this is a question, not a verdict."]
          : facts(t).indexOf("unseen") > -1 && !/\b5(?!01)/.test(c) ? ["unk", "Not every answer was seen", "Your server answered " + c + " to some of the requests. How the others ended is not on record, look in its access log."]
          : l === null ? ["unk", "Your server failed on it: " + c, "The request reached the application and broke something. Worth a look in its error log."]
          : ["ok", "Your server turned it away: " + c, /^3/.test(codes[codes.length - 1]) ? "It was sent elsewhere (a redirect), not served." : "What was asked for was not served."];
      }
      if (E.isNoise(t)) return ["unk", "A listed address came to you", "Its bad reputation is the whole finding. No request was flagged."];
      return ["unk", "How it ended was not seen", _answers[answerKey(t)] || "The sensor saw it come in, but no answer to it."];
    }
    if (hit && o.indexOf("connected") < 0) return ["bad", hit.src + " connected to it", "Your DNS resolver looked the name up, and that host opened " + hostText(hit.dst, hit.dport) + " " + hit.dt.toFixed(2) + " s later under the same name."];
    if (o.indexOf("connected") > -1) {
      t.events.some(function (r) { var m = / \(connected ([^)]+)\)$/.exec(r[8]); if (m) at = m[1]; return !!m; });
      return ["bad", "The connection was made", who + " reached " + (at || (t.type !== "DNS" && setList(t.dstS)[0]) || "it") + (askedFor(t) ? " and asked it for " + askedFor(t) : "") + "."];
    }
    if (/^sinkhole response/.test(t.info)) return ["unk", "Taken down: a sinkhole answered", "Nobody is at the other end any more, but what made " + who + " ask is probably still there."];
    if (!codes.length && spoke(t)) {
      t.events.some(function (r) { if (r[6] === "TCP" && r[5] !== "53" && r[3] !== "53") at = hostText(r[4], r[5]); return !!at; });
      return ["bad", "The connection was made", who + " opened " + (at || "a connection") + " and " + (t.type === "DNS" ? "named it there." : "sent this.")];
    }
    if (codes.length) return ["bad", "The other side answered HTTP " + codes.join(", "), who + " sent the request and got a reply."];
    if (o.indexOf("sinkholed") > -1) return ["unk", "Taken down: the name leads to a sinkhole", "Nobody is at the other end any more, but whatever asked is probably still there." + ask];
    if (o.indexOf("resolved") > -1 && !res) return ["unk", "Looked up, the rest was not seen", "The name resolved. The connections of " + who + " do not pass this sensor, so whether it went there is not known."];
    if (o.indexOf("no-connection") > -1 || o.indexOf("resolved") > -1) return res ? ["unk", "Looked up by your DNS resolver", "The name resolves. Whether the client went there was not seen." + ask]
      : ["ok", "Looked up, never contacted", "The name resolved, but " + who + " did not connect to it."];
    if (o.indexOf("blocked") > -1) return ["ok", "Blocked by a DNS filter", "The name was answered with 0.0.0.0, which leads nowhere. Whatever asked for it is still there." + ask];
    if (o.indexOf("refused") > -1) return ["ok", "Refused", "The other side answered with a reset. " + who + " tried."];
    if (o.indexOf("no-answer") > -1) return ["ok", "Nobody answered", who + " tried."];
    if (o.indexOf("nxdomain") > -1) return ["ok", "The name does not exist", "There was nothing to connect to, but something asked for it." + ask];
    if (o.length) return ["ok", "The name could not be resolved", "There was nothing to connect to." + ask];
    return ["unk", res ? "Looked up by your DNS resolver" : "How it ended was not seen", res ? "For a client on your network." + ask : "The sensor saw the traffic, but not what came of it."];
  }
  function hostText(ip, port) { return ip + (port === "" || port == null ? "" : ":" + port); }   // hostPort() for text, not HTML
  // One threat's day in 96 quarter hours, on the axis every lane shares, so the order of things can be read down the
  // column: scan, exploit, call home. From the raw rows while they are all here, the hourly counts otherwise.
  function laneSvg(t) {
    var b = new Array(96).fill(0), n = 0, i, max = 1, h = "";
    if (t.events.length < 500) t.events.forEach(function (r) { var m = / (\d\d):(\d\d)/.exec(r[0]); if (m) { b[+m[1] * 4 + Math.floor(m[2] / 15)] += E.rowWeight(r); n++; } });
    if (!n) for (i = 0; i < 96; i++) b[i] = t.hours[i >> 2] / 4;
    for (i = 0; i < 96; i++) if (b[i] > max) max = b[i];
    for (i = 0; i < 96; i++) if (b[i]) { var y = 4 + 12 * Math.sqrt(b[i] / max); h += '<rect x="' + i * 2.5 + '" y="' + (16 - y).toFixed(1) + '" width="2.5" height="' + y.toFixed(1) + '"/>'; }
    return '<svg class="lane-svg" viewBox="0 0 240 16" preserveAspectRatio="none" aria-hidden="true">' + h + '</svg>';
  }
  function laneHtml(t, uid, label) {
    return '<button class="lane ' + sevClass(t.sev) + (uid ? '' : ' me') + '"' + (uid ? ' data-uid="' + esc(uid) + '"' : ' disabled') + ' title="' + esc(hms(t.first) + " \u2192 " + hms(t.last) + "\n" + readableTrail(t.trail) + "\n" + t.info) + '">' +
      '<span class="lane-t">' + esc(hms(t.first).slice(0, 5)) + '</span>' + laneSvg(t) + '<span class="lane-l">' + esc(label) + '</span><span class="lane-n">' + fmtN(t.count) + '\u00d7</span></button>';
  }
  // The day around this threat: what else its source did, who else hit the same trail. Worst first when there are
  // more than fit, then in the order they happened.
  var LANES_MAX = 6;
  function lanesHtml(t) {
    var rel = relIndex(), nt = normTrail(t.trail), h = "";
    var plain = function (x) { return ("" + x.info).replace(RETRO_RX, "").replace(/\s*\((?:malware|malicious|suspicious)\)\s*$/i, ""); };
    var group = function (list, title, what, label) {
      list = (list || []).filter(function (x) { return x !== t; }); if (!list.length) return "";
      var top = list.slice().sort(function (a, b) { return riskOf(b) - riskOf(a); }).slice(0, LANES_MAX)
                    .sort(function (a, b) { return a.first < b.first ? -1 : 1; });
      return '<div class="lane-h">' + title + '</div>' + top.map(function (x) { return laneHtml(x, x.uidc, label(x)); }).join("") +
             (list.length > top.length ? '<button class="relbtn" data-rel="' + what + '">All ' + fmtN(list.length + 1) + ' in the table</button>' : '');
    };
    var bySrc = isResolver(t) || t.kind === "flood" || t.src === "-" ? "" : group(rel.src.get(t.src), "Also from " + esc(aliasOf(t.src) || t.src), "src", function (x) { return plain(x) + " \u00b7 " + readableTrail(x.trail); });
    // what a request from outside names is often your own server ("www.example.com(/.env)"): everybody who ever scanned it is not "related"
    var byTrail = nt.length < 3 || t.type === "PORT" || (/heuristic/i.test(t.ref) && fromOutside(t)) ? "" : group(rel.trail.get(nt), "Also on " + esc(nt), "trail", function (x) { return aliasOf(x.src) || x.src; });
    return laneHtml(t, "", "This threat") + '<div class="lane-ax" aria-hidden="true"><span></span><span><i>00</i><i>06</i><i>12</i><i>18</i><i>24</i></span></div>' + bySrc + byTrail;
  }
  // ---- history: the last 30 days in one row, a retro-hunt in miniature ----
  // /hunt counts the log lines that hold the indicator, per day. Bounded to 2 s of the server's time: a day it did
  // not get to is hatched, never shown as a day without hits.
  // Where 2 s do not even cover a week the strip is dropped for the session: the button is there for that.
  var HIST_DAYS = 30, _hist = {}, _histN = 0, _histSlow = false;
  function drawerHistory(d, q, id, label) {
    var el = d.querySelector("#" + id); if (!el || DEMO || _histSlow || !q || q.length < 3) return;
    var r = rangeParts(currentDate()), last = r ? r[1] : currentDate(), from = addDays(last, 1 - HIST_DAYS), key = q + "|" + last;
    var show = function (j) {
      if (!j || j.error || !el.isConnected) return;
      var n = 0, max = 1, h = "", days = [], i, day;
      for (i = 0; i < HIST_DAYS; i++) { day = addDays(from, i); days.push(day); if (j.counts[day]) { n++; max = Math.max(max, j.counts[day]); } }
      var part = j.partial && j.partial.date, cut = j.truncated ? part || Object.keys(j.counts).sort()[0] || last : "";
      days.forEach(function (day) {
        var c = j.counts[day] || 0, un = cut && day <= cut && !c;
        h += '<button class="hd' + (un ? ' un' : c ? '' : ' z') + (day === last ? ' cur' : '') + '" data-day="' + day + '"' + (c ? ' style="--a:' + (0.3 + 0.7 * Math.log(1 + c) / Math.log(1 + max)).toFixed(2) + '"' : '') +
             ' title="' + day + (un ? ": not checked (the search ran out of time)" : ": " + fmtN(c) + " log line" + (c === 1 ? "" : "s")) + '"></button>';
      });
      el.innerHTML = '<span class="hist-l">' + esc(label) + '</span><span class="hist-d">' + h + '</span><span class="hist-n">' + n + (cut ? "+" : "") + ' of ' + HIST_DAYS + ' days</span>';
      el.querySelectorAll("[data-day]").forEach(function (b) { b.onclick = function () { var day = b.getAttribute("data-day"); closeDrawer(); if (j.counts[day]) return huntGoto(null, day, q); setDate(day); navigate(day); }; });
    };
    if (_hist[key]) return show(_hist[key]);
    setTimeout(function () {   // stepping through threats with the arrow keys must not queue a scan for each
      if (!el.isConnected || !d.classList.contains("open")) return;
      fetch("/hunt" + E.quiet("samples=0&budget=2&from=" + from + "&to=" + last + "&q=" + encodeURIComponent(q)), { credentials: "same-origin" })
        .then(function (r) { if (r.status === 401) sessionOver(); return r.ok ? r.json() : null; })
        .then(function (j) { if (j && j.truncated && j.scanned < 7) _histSlow = true;
          if (j && !j.error && last !== todayStr()) { if (++_histN > 300) { _hist = {}; _histN = 0; } _hist[key] = j; } show(j); }).catch(function () {});
    }, 250);
  }
  // An unanswered request from outside: how the same one ended when its answer was seen, on any day. Asked only for
  // those (most carry their status), a second of the server's time at most, remembered for the page's life.
  var _answers = {};
  function answerKey(t) {   // the request without a bare address in front: that is the network's own, and it changes
    return t.trail.replace(HTTP_CODE_RE, "").replace(/^\(?\d+\.\d+\.\d+\.\d+\)?(?=\(?\/)/, "");
  }
  function answersText(t, j) {
    var bare = /^\(?\//.test(answerKey(t)), dst = setList(t.dstS), codes = {}, n = 0, days = [];
    j.samples.forEach(function (s) {
      var m = /\(HTTP (\d{3})\)"? /.exec(s.line.slice(-200)), f = /^"[^"]*" \S+ \S+ \S+ (\S+) \S+ \S+ \S+ "?\(?([^(\/ ]*)/.exec(s.line);
      if (!m || !f || dst.indexOf(f[1]) < 0 || (bare && f[2] && !/^[\d.]+\)?$/.test(f[2]))) return;   // another server, or another site on it
      codes[m[1]] = (codes[m[1]] || 0) + 1; n++; days.push(s.date);
    });
    if (!n) return "";
    var c = Object.keys(codes).sort(), more = j.capped_samples || j.truncated; days.sort();
    return "The same request was answered " + (c.length === 1 ? c[0] : c.map(function (x) { return x + " (" + codes[x] + "\u00d7)"; }).join(", ")) +
      (n === 1 ? " the one time its answer was seen, on " + days[0] : (more ? " at least " : " each of the ") + n + " times its answer was seen, " + (days[0] === days[n - 1] ? "on " + days[0] : days[0] + " to " + days[n - 1])) + ".";
  }
  function drawerAnswers(d, t) {
    var k = answerKey(t), el = d.querySelector(".dwr-verdict span");
    if (DEMO || !el || _answers[k] != null || t.type === "IP" || t.type === "IPORT" || !fromOutside(t) || httpCodes(t).length || setList(t.protoS).indexOf("TCP") < 0 || k.length < 5 || k.length > 1500) return;
    setTimeout(function () {   // not for every threat stepped over with the arrow keys
      if (!el.isConnected || !d.classList.contains("open")) return;
      fetch("/hunt" + E.quiet("budget=1&q=" + encodeURIComponent(k.replace(/"/g, '""') + " (HTTP")), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) { if (!j || j.error) return; _answers[k] = answersText(t, j); if (_answers[k] && el.isConnected) el.textContent = _answers[k]; }).catch(function () {});
    }, 250);
  }
  // The case as text, for a ticket or a chat: defanged, so nothing in it can be clicked.
  function caseText(t) {
    var v = verdictOf(t), ip = threatExtIP(t), g = ip && ripe[ip], l = [];
    l.push(sevName(t.sev).toUpperCase() + ": " + ("" + t.info).replace(RETRO_RX, "") + " " + t.ref);
    l.push("What:   " + (t.kind === "family" ? namesOf(t).join(", ") : readableTrail(t.trail) + (t.kind === "sweep" && moreNames(t) ? ", also tried " + namesOf(t).slice(1).join(", ") : "")) + " [" + t.type + "]");
    l.push("From:   " + setList(t.srcS).slice(0, 10).join(", "));
    l.push("To:     " + setList(t.dstS).slice(0, 10).join(", ") + "  port " + setList(t.dportS).slice(0, 10).join(", ") + " " + setList(t.protoS).join("/"));
    l.push("When:   " + zoned(("" + t.first).slice(0, 19)) + " to " + zoned(("" + t.last).slice(0, 19)) + ", " + t.count + " event" + (t.count === 1 ? "" : "s") + ", sensor " + setList(t.sensorS).join(", "));
    l.push("Result: " + v[1] + ". " + v[2]);
    if (g && g.cc) l.push("Where:  " + ip + ", " + countryName(g.cc) + (g.asn ? ", " + g.asn + (g.holder ? " " + g.holder : "") : ""));
    if (getNote(t.uidc)) l.push("Note:   " + getNote(t.uidc));
    l.push("Id:     " + t.uidc);
    return l.join("\n").replace(/http(?=s?:)/gi, "hxxp").replace(/\.(?=[\w-])/g, "[.]");
  }
  // previous / next threat of the table without closing the drawer; the table's page and selection follow
  function stepDrawer(by) {
    var list = viewList(), i = list.indexOf(state._drawerT) + by; if (i < 0 || i >= list.length) return;
    var page = Math.floor(i / state.limit); state.selIdx = i % state.limit;
    if (page !== state.page) gotoPage(page);
    highlightSel(true); openDrawer(list[i]);
  }
  // What else this source did, and who else hit this trail (the drawer's lanes), used to be answered by
  // walking EVERY threat on each drawer open - one Set probe and one normTrail call per threat, ~120k of
  // each on a busy day. One walk answers it for every threat at once, so it is
  // done once per aggregate and read in O(1) after that. Built on the first drawer open rather
  // than during load: an analyst who never opens a drawer never pays for it, and the walk is the
  // same one that was happening on that click anyway.
  var _dataVer = 0, _relIdx = null, _relIdxVer = -1;
  function relIndex() {
    if (_relIdx && _relIdxVer === _dataVer) return _relIdx;
    var bySrc = new Map(), byTrail = new Map(), all = state.all;
    var put = function (m, k, x) { var l = m.get(k); if (l) l.push(x); else m.set(k, [x]); };
    for (var i = 0; i < all.length; i++) {
      var x = all[i];
      E.trailsOf(x).forEach(function (one) { put(byTrail, one, x); });
      // the union the old walk tested: the threat's primary source plus every distinct source its
      // events carried (those differ only once the condensed set has hit its cap)
      var vals = x.srcS && x.srcS.vals;
      if (vals) {
        vals.forEach(function (ip) { put(bySrc, ip, x); });
        if (!vals.has(x.src)) put(bySrc, x.src, x);
      } else put(bySrc, x.src, x);
    }
    _relIdxVer = _dataVer;
    return (_relIdx = { src: bySrc, trail: byTrail });
  }
  // Build the index while the browser is idle, so even the FIRST drawer open is cheap - that click
  // is the one an analyst forms an impression from, and it would otherwise be the one that pays.
  // Deferred again while a load is still streaming, where the next chunk would throw the work away.
  function warmRelIndex() {
    var go = function () {
      if (_relIdxVer === _dataVer) return;              // already current
      if (state.streaming) { warmRelIndex(); return; }  // try again after the next chunk settles
      try { relIndex(); } catch (e) { /* a drawer open will just build it itself */ }
    };
    if (window.requestIdleCallback) requestIdleCallback(go, { timeout: 3000 }); else setTimeout(go, 400);
  }
  // a listed TLD ("(encode).su") groups on "su": what to look up and hunt is the name that was seen
  function obsOf(t) { var nt = normTrail(t.trail); return t.type === "DNS" && nt.indexOf(".") < 0 ? readableTrail(("" + t.trail).replace(HTTP_CODE_RE, "").replace(OUTCOME_TRAIL_RE, "")) : nt; }
  // every one of them: a malware on one device is one threat with all the names it tried (engine.js:isFamily)
  function namesOf(t) {
    if (t.kind !== "family" && t.kind !== "sweep") return [obsOf(t)];
    return Array.from(new Set([t.trail].concat(t.events.map(function (r) { return r[8]; })).map(function (x) { return obsOf({ type: t.type, trail: x }); })));
  }
  function moreNames(t) { var n = namesOf(t).length - 1; return n ? " +" + n : ""; }
  // The name that was on the wire, which is what network memory is keyed on. "(api).ipify.org" matched the entry ipify.org,
  // and asking for that one said "first seen yesterday, 2 contacts" of a name in use for two months
  function seenAs(t) { var s = t.type === "DNS" ? readableTrail(("" + t.trail).replace(HTTP_CODE_RE, "").replace(OUTCOME_TRAIL_RE, "")).replace(/[\s,].*$/, "") : "*"; return s.indexOf("*") < 0 ? s : obsOf(t); }
  // INFO in the table: the logged words, less the "(class)" the icon stands for. Never reworded: FAIL2BAN_REGEX, the
  // severities and a search all go by them, and "potential ..." cut short still claims too little, not too much.
  function infoShown(info) { return infoKey(info).replace(/\s*\((?:malware|malicious|suspicious)\)\s*$/i, ""); }
  // Can a whitelist rule name this trail? A heuristic on "(btmaq).com" groups on "com" and a list of paths on "*":
  // such a rule hid every detection of that kind, on every device.
  function wlTrailable(t) { var nt = normTrail(t.trail); return nt !== "*" && (nt.indexOf(".") > -1 || !/heuristic/i.test(t.ref)); }
  // the filter for one trail. "*" (a list of paths) as a pattern matches every threat, so the paths are asked for as they stand
  function trailTok(t) { var nt = normTrail(t.trail); return "trail:" + (nt === "*" || nt.indexOf(",") > -1 ? '"' + readableTrail(("" + t.trail).replace(HTTP_CODE_RE, "")) + '"' : nt); }
  // ---- reports by hand: tell the people behind Maltrail (js/community.js, core/community.py:subject) ----
  function reportable(t) { return !!state._reports && !/custom/i.test(t.ref) && (!/heuristic/i.test(t.ref) || !!threatExtIP(t) || seenAs(t).indexOf(".") > 0); }
  function eventOf(t) { return { raw: "" + t.trail, info: "" + t.info, ref: "" + t.ref, type: "" + t.type, src: "" + t.src, dst: setList(t.dstS)[0] || "" }; }
  function tellMaltrail(t, kind) {
    var c = document.getElementById("tell_card"); if (c) c.remove();
    MTCommunity.report(Object.assign(eventOf(t), { events: t.count, devices: setList(fromOutside(t) ? t.dstS : t.srcS).length }), kind || "false", function (told) { if (state._drawerT === t) paintTold(told); });
  }
  function paintTold(told) {
    var b = document.getElementById("dwr_report"); if (!b || !told) return;
    b.innerHTML = '<b>You reported this' + (told.kind === "false" ? " as a false alarm" : "") + ' on ' + esc(new Date(told.at * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "long" })) + '.</b> ' + esc(MTCommunity.answer(told));
  }
  // Marked as a false positive: that helps here only, so offer to have it corrected for everybody
  function offerReport(t) {
    var c = document.getElementById("tell_card"); if (c) c.remove();
    var tell = reportable(t) && falseAlarm(t) === null, names = namesOf(t), mute = state._admin && names.length === 1;
    if (!tell && !mute) return;
    c = document.createElement("section"); c.id = "tell_card"; c.className = "comm-ask upd-note"; c.setAttribute("role", "status");
    c.innerHTML = '<div class="modal-h">Marked as a false positive<button class="modal-x" type="button" aria-label="Close" title="Close" data-k="no">' + icon("close", 13) + '</button></div><p>It is out of your list now. The line above the table brings it back.' + (tell ? ' Report it, and it can be corrected for everybody.' : '') + '</p><div class="comm-actions">' +
      (tell ? '<button type="button" class="btn-primary" data-k="tell">Report to Maltrail…</button>' : '') + (mute ? '<button type="button" class="btn-ghost" data-k="mute">Mute its alerts…</button>' : '') + '</div>';
    c.querySelectorAll("button").forEach(function (b) { b.onclick = function () {
      var k = b.getAttribute("data-k"); if (k === "tell") return tellMaltrail(t, "false");
      c.remove(); if (k === "mute") location.href = "/settings#mute=" + encodeURIComponent(t.src + ";" + names[0]);
    }; });
    var foot = document.querySelector("#drawer.open .dwr-foot");      // the open threat lies over the corner of the page
    if (foot) { foot.insertBefore(c, foot.firstChild); return; }
    document.body.appendChild(c); clearTimeout(state._tellCard); state._tellCard = setTimeout(function () { if (!c.contains(document.activeElement)) c.remove(); }, 15000);
  }
  function openDrawer(t, byKeyboard) {
    state._drawerKbd = !!byKeyboard;   // focus ring on the close button only when opened from the keyboard
    var d = document.getElementById("drawer"), sc = document.getElementById("drawer_scrim"); if (!d || !t) return;
    var wasOpen = d.classList.contains("open"); state._drawerT = t;
    var hue = (murmur3(t.uidc, 7) >>> 0) % 360, trg = state.triage[t.uidc];
    var srcs = setList(t.srcS), dsts = setList(t.dstS), ports = setList(t.dportS), ev = t.events || [];
    var sports = setList(t.sportS), protos = setList(t.protoS).filter(function (p) { return p && p !== "-"; });
    var _nt = normTrail(t.trail), aka = akaOf(t.info), v = verdictOf(t), list = viewList(), pos = list.indexOf(t);
    var _obs = obsOf(t);
    function protoChips(arr) {
      return arr.map(function (p) { return '<span class="dchip dwr-f" data-f="proto:' + esc(p) + '" title="Filter: proto ' + esc(p) + '">' + esc(p) + '</span>'; }).join("");
    }
    // source/dest IPs: data-ip so they get the same RIPE flag + country/ASN tooltip as the table cells
    function ipChips(arr) {
      return arr.map(function (ip) {
        var a = aliasOf(ip);
        return '<span class="dchip ip" data-ip="' + esc(ip) + '">' + (isPrivIP(ip) ? '<span class="lan" title="Local / private network">' + LAN_ICON + '</span>' : '') + (a ? '<span class="ipcat" title="Alias">' + esc(a) + '</span>' : '') + esc(ip) + '</span>';
      }).join("");
    }
    // ports: highlight notable/high-risk ones in the drawer too (consistent with the table)
    function portChips(arr) {
      return arr.filter(function (p) { return p !== "-"; }).map(function (p) {
        var rk = riskyPort(p);
        return '<span class="dchip' + (rk ? ' risky" title="' + esc(rk) : '') + '">' + esc(portLabel(p)) + '</span>';
      }).join("");
    }
    // one end of the conversation: its (first) address, how many more, and where that is (dwrGeo fills it in)
    function end(l, own, cls) {
      return '<div class="fl-end ' + cls + '">' + (l.length ? ipChips(l.slice(0, 1)) : '<span class="dwr-none">None</span>') +
        (l.length > 1 ? '<button class="fl-more" data-more="1">+' + fmtN(l.length - 1) + ' more</button>' : '') +
        '<div class="fl-geo" data-geo="' + esc(l[0] || "") + '">' + esc(own) + '</div></div>';
    }
    // everything a field held, only where there was more than one of it: the flow above names the single ones
    function many(arr, icn, label, html) { return arr.length > 1 ? '<div class="dwr-sec"><h4>' + hdrIcon(icn) + label + (arr.indexOf("\u2026") > -1 ? fmtN(arr.length - 1) + "+" : fmtN(arr.length)) + '</h4><div class="dchips">' + html(arr) + '</div></div>' : ''; }
    var svc = setList(displayPortSet(t)).filter(function (p) { return p && p !== "-"; }), rk = svc.map(riskyPort).filter(Boolean), back = portDir(t) === "out";
    var role = function (ip) { return isResolver(t) && ip === t.src ? "Your DNS resolver" : isPrivIP(ip) ? "Your network" : ""; };
    // raw events: a column that says the same thing on every line is said above, not repeated on each
    var evShown = Math.min(200, ev.length), COLS = [["Sensor", 1], ["Source", 2], ["Source port", 3], ["Destination", 4], ["Destination port", 5], ["Protocol", 6]].filter(function (c) {
      return ev.some(function (r) { return r[c[1]] !== ev[0][c[1]]; });
    });
    var cell = function (v) {   // a throttled line holds a list: the first and how many more, all of them on hover
      var l = ("" + v).split(",");
      return '<td class="mono"' + (l.length > 1 ? ' title="' + esc(l.join(", ")) + '"' : '') + '>' + esc(l[0]) + (l.length > 1 ? ' <span class="dwr-ref">+' + (l.length - 1) + '</span>' : '') + '</td>';
    };
    var when = function (x) { return (isRange(currentDate()) ? ("" + x).slice(5, 11) : "") + hms(x); };
    var evRows = ev.slice(0, 200).map(function (r) {
      return '<tr><td class="mono">' + esc(when(r[0])) + '</td>' + COLS.map(function (c) { return cell(r[c[1]]); }).join("") + '<td class="dwr-evtrail" title="' + esc(r[8]) + '">' + esc(readableTrail(r[8])) + '</td></tr>';
    }).join("");
    var tcol = TYPE_COLORS[t.type] || "#8A97AD", _ext = threatExtIP(t), _dom = /^[a-z0-9._-]+\.[a-z]{2,}$/i.test(_obs) ? _obs : null;
    // reputation lookups: the domain itself for a domain trail, and the external address, never the LAN one
    var ext = [];
    if (_dom) ext.push(["vt-dom", _dom, "VirusTotal"]); else if (_ext) ext.push(["vt-ip", _ext, "VirusTotal"]);
    if (_ext) ext.push(["abuse", _ext, "AbuseIPDB"], ["shodan", _ext, "Shodan"]);
    d.innerHTML =
      '<div class="dwr-head ' + sevClass(t.sev) + '"><span class="sev-tag dwr-f" data-f="sev:' + sevName(t.sev) + '" title="Filter: ' + sevName(t.sev) + ' severity">' + sevName(t.sev) + '</span>' +
        '<span class="type dwr-f" data-f="type:' + esc(t.type) + '" style="background:' + tcol + ';color:#fff" title="Filter: type ' + esc(t.type) + '">' + esc(t.type) + '</span>' +
        '<span class="uid dwr-f ' + ltClass(hslText(hue, 0.60, 0.48)) + '" data-f="uid:' + t.uidc + '" style="background:hsl(' + hue + ',60%,48%);color:' + hslText(hue, 0.60, 0.48) + '" title="Filter: this threat id">' + t.uidc + '</span>' +
        '<div class="spacer"></div>' +
        (pos > -1 ? '<button class="dwr-close" data-step="-1" title="Previous threat (\u2191)" aria-label="Previous threat"' + (pos ? '' : ' disabled') + '>' + icon("prev", 14) + '</button>' +
          '<span class="dwr-pos">' + fmtN(pos + 1) + ' / ' + fmtN(list.length) + '</span>' +
          '<button class="dwr-close" data-step="1" title="Next threat (\u2193)" aria-label="Next threat"' + (pos < list.length - 1 ? '' : ' disabled') + '>' + icon("next", 14) + '</button>' : '') +
        '<button class="dwr-close" id="dwr_close" aria-label="Close detail">' + icon("close", 14) + '</button></div>' +
      '<div class="dwr-body">' +
        '<div class="dwr-trail' + (t.trail.length > 160 ? ' long' : '') + '" title="' + esc(t.trail) + '">' + segsHtml(trailSegs(viaResolver(t, t.trail).replace(HTTP_CODE_RE, "").replace(OUTCOME_TRAIL_RE, ""), t.ref, t.type)) + '</div>' +
        (moreNames(t) ? '<div class="dwr-aka">also ' + (t.type === "IP" ? "went to " : t.kind === "sweep" && /heuristic/i.test(t.ref) ? "tried on " : "tried ") + esc(namesOf(t).slice(1, 13).join(", ")) + (namesOf(t).length > 13 ? ' <span class="dwr-ref">+' + (namesOf(t).length - 13) + '</span>' : '') + '</div>' : '') +
        '<div class="dwr-info">' + esc(("" + t.info).replace(RETRO_RX, "")) + (t.ref ? '  <span class="dwr-ref">' + esc(t.ref) + '</span>' : '') + ' <span class="dwr-source" id="dwr_source"></span></div>' +
        (aka.length ? '<div class="dwr-aka" title="' + esc(aka.join(", ")) + '">also known as ' + esc(aka.slice(0, 8).join(", ")) + (aka.length > 8 ? ' <span class="dwr-ref">+' + (aka.length - 8) + '</span>' : '') + '</div>' : '') +
        attackChipsHTML(t.info) +
        (RETRO_RX.test(t.info) ? '<div class="dwr-retro"><b>RETRO detection.</b> ' + (t.src === "-" ? 'This was first seen on your network' : 'This device is known to have contacted it') + ' on <b>' + esc(RETRO_RX.exec(t.info)[1]) + '</b>, before the trail was listed' + (RETRO_RX.exec(t.info)[2] ? ', under ' + RETRO_RX.exec(t.info)[2] + ' names' : '') + '. The event time is when the trail update found it.' + (t.src === "-" ? '' : ' Every device that contacted it has an event of its own.') + '</div>' : '') +
        (falseAlarm(t) === null ? '' : '<div class="dwr-retro"><b>' + (falseAlarm(t) === RETIRED ? 'No longer on the list.</b> We took this trail off Maltrail\'s list, because it was wrong or too old. You get no alerts about it, and it goes with your next trail update.' : 'Known false alarm.</b> ' + esc(falseAlarm(t)) + '. The Maltrail community looked at this trail. You get no alerts about it, and it is being corrected in the list.') + '</div>') +
        '<div class="dwr-retro" id="dwr_confirmed" hidden></div>' +
        '<div class="dwr-verdict v-' + v[0] + '"><b>' + esc(v[1]) + '</b><span>' + esc(v[2]) + '</span>' + (adviceOf(t, v) ? '<em>' + esc(adviceOf(t, v)) + '</em>' : '') + '</div>' +
        '<div class="dwr-flow">' + end(srcs, role(srcs[0]), "") +
          '<div class="fl-mid' + (back ? ' back' : '') + '"' + (back ? ' title="' + REPLY_TIP + '"' : '') + '><b>' + fmtN(t.count) + '\u00d7</b><i></i><span' + (rk.length ? ' class="risky" title="' + esc(rk.join("; ")) + '"' : '') + '>' +
            esc((svc.length ? ":" + svc.slice(0, 2).join(",") + (svc.length > 2 ? "\u2026" : PORT_NAMES[svc[0]] && svc.length === 1 ? " " + PORT_NAMES[svc[0]] : "") + " " : "") + protos.join("/").toLowerCase()) + '</span></div>' +
          end(dsts, role(dsts[0]), "r") + '</div>' +
        (ext.length ? '<div class="dwr-look">Look up ' + ext.map(function (x, i) { return '<button data-x="' + i + '" title="' + esc(x[2] + " \u00b7 " + x[1]) + '">' + x[2] + ' \u2197</button>'; }).join("") + '</div>' : '') +
        (reportable(t) ? '<div class="dwr-look" id="dwr_report">Something wrong here? <button data-a="tell" title="Tell the people behind Maltrail that this is a false alarm, or ask them to have a look">Report to Maltrail…</button></div>' : '') +
        '<div class="dwr-sec dwr-lanes"><h4>' + hdrIcon("events") + (isRange(currentDate()) ? 'Time of day' : 'The day') + '<span class="h4r">' + esc(when(t.first)) + (t.first === t.last ? '' : ' \u2192 ' + esc(when(t.last)) + ' \u00b7 ' + durationStr(t.first, t.last)) + '</span></h4>' + lanesHtml(t) + '</div>' +
        (DEMO ? '' : '<div class="dwr-sec dwr-hist"><h4>' + hdrIcon("history") + 'History</h4><div class="hist" id="dwr_hist"></div><div class="hist" id="dwr_hist2"></div>' +
          '<div class="dwr-netfirst" id="dwr_community"></div><div class="dwr-netfirst" id="dwr_netfirst"></div><div class="dwr-netfirst" id="dwr_attacker"></div></div><div class="dwr-sec" id="dwr_devs" hidden></div>') +
        '<div class="dwr-sec"><h4>' + hdrIcon("events") + 'Raw events \u00b7 ' + ev.length + (ev.length >= 500 ? "+" : "") + (evShown < ev.length ? " (showing " + evShown + ")" : "") + '<span class="h4r">' + esc(setList(t.sensorS).slice(0, 4).join(", ")) + '</span></h4><div class="dwr-events"><table><thead><tr><th>Time</th>' + COLS.map(function (c) { return '<th>' + c[0] + '</th>'; }).join("") + '<th>Trail</th></tr></thead><tbody>' + evRows + '</tbody></table></div></div>' +
        many(srcs, "sources", 'Sources \u00b7 ', ipChips) +
        many(dsts, "destinations", 'Destinations \u00b7 ', ipChips) +
        many(ports, "ports", 'Destination ports \u00b7 ', portChips) +
        (ev.length === evShown && COLS.some(function (c) { return c[1] === 3; }) ? '' : many(sports, "ports", 'Source ports \u00b7 ', portChips)) +
        many(protos, "protocols", 'Protocols \u00b7 ', protoChips) +
        '<details class="dwr-fold"' + (getNote(t.uidc) || (state.tags[t.uidc] || []).length ? ' open' : '') + '><summary>Tags &amp; note</summary>' +
          '<div class="dwr-sec"><h4>' + hdrIcon("tags") + '<span id="dwr_tags_h">Tags</span></h4><div class="dchips" id="dwr_tags"></div>' +
            '<input class="taginput dwr-taginput" id="dwr_tagadd" maxlength="24" aria-label="Add a tag to this threat" placeholder="Add a tag\u2026"></div>' +
          '<div class="dwr-sec"><h4>' + hdrIcon("note") + 'Note</h4><textarea class="dwr-note" id="dwr_note" aria-label="Case note for this threat" placeholder="Add a case note\u2026">' + esc(getNote(t.uidc)) + '</textarea></div>' +
        '</details>' +
        (_sync.on ? '' : '<div class="dwr-local" role="note">⚠ Status, whitelist, hidden threats, tags and notes are saved in <b>this browser only</b>. Other users do not see them.</div>') +
      '</div>' +
      '<div class="dwr-foot">' +
          '<div class="dwr-status">' + ['investigating', 'resolved', 'fp'].map(function (k) { return '<button data-st="' + k + '" class="trbtn tr-' + k + (trg === k ? ' on' : '') + '" aria-pressed="' + (trg === k) + '">' + TRIAGE_LABEL[k] + '</button>'; }).join('') + '</div>' +
          '<div class="dwr-actions">' + (DEMO || _obs.length < 3 ? '' : '<button data-a="hunt" title="Every day this trail appears in the logs, plus when the network first saw it">\u27F2 Retro-hunt</button>') +
            '<span class="bgrp"><i>Copy</i><button data-a="copy" title="The whole case as text, for a ticket">Report</button><button data-a="ioc" title="The indicators, defanged">IOCs</button></span>' +
            '<span class="bgrp"><i>Whitelist</i>' + (oneSource(t) ? '<button data-a="wls" title="' + esc("Hide everything from " + t.src + " in this dashboard. It is still logged and alerted") + '">Source</button>' : '') + (wlTrailable(t) ? '<button data-a="wlt" title="' + esc("Hide " + namesOf(t).join(", ") + " from any device in this dashboard. It is still logged and alerted") + '">Trail</button>' : '') + '</span>' +
            '<button data-a="hide">' + (state.hidden[t.uidc] ? "Show" : "Hide") + '</button></div>' +
      '</div>';
    d.querySelector("#dwr_close").onclick = closeDrawer;
    d.querySelectorAll("[data-step]").forEach(function (b) { b.onclick = function () { stepDrawer(+b.getAttribute("data-step")); }; });
    d.querySelectorAll("[data-x]").forEach(function (b) { b.onclick = function () { var x = ext[+b.getAttribute("data-x")]; openLookup(x[0], x[1]); }; });
    d.querySelectorAll("[data-more]").forEach(function (b) { b.onclick = function () { var x = d.querySelector(".dchips"); if (x) x.scrollIntoView({ block: "center" }); }; });
    d.querySelectorAll("[data-uid]").forEach(function (b) { b.onclick = function () { var u = b.getAttribute("data-uid"), x = state.all.filter(function (y) { return y.uidc === u; })[0]; if (x) openDrawer(x); }; });
    if (!/heuristic/i.test(t.ref)) _drawerFirstSeen(d, seenAs(t), "dwr_netfirst", seenAs(t));   // "network memory" line from meta.sqlite (first-seen / observation count)
    // inbound (a public source hitting local hosts): the trail is a path on YOUR server, the attacker is what to know about
    if (isPubIP(t.src) && dsts.length && dsts.every(isPrivIP)) _drawerFirstSeen(d, t.src, "dwr_attacker", t.src);
    _drawerSource(d, _nt, t);      // on-demand source citation (the trail's static-pile '# Reference:')
    // clickable header chips: filter the table by this severity / threat-id / type, then close the drawer
    d.querySelectorAll(".dwr-f").forEach(function (el) {
      el.style.cursor = "pointer";
      el.onclick = function () { var tok = el.getAttribute("data-f"); closeDrawer(); addFilter(tok); };
    });
    var _hu = d.querySelector('[data-a="hunt"]'); if (_hu) _hu.onclick = function () { closeDrawer(); openHunt(_huntObservable(_obs) || _obs); };
    var _wls = d.querySelector('[data-a="wls"]'); if (_wls) _wls.onclick = function () { whitelistSrc(t.src); closeDrawer(); };
    var _wlt = d.querySelector('[data-a="wlt"]'); if (_wlt) _wlt.onclick = function () { whitelistTrail(t); closeDrawer(); };
    d.querySelector('[data-a="hide"]').onclick = function () { toggleHide(t.uidc); closeDrawer(); };
    d.querySelector('[data-a="copy"]').onclick = function () { copyText(caseText(t), this); };
    var _te = d.querySelector('[data-a="tell"]'); if (_te) _te.onclick = function () { tellMaltrail(t, state.triage[t.uidc] === "fp" || falseAlarm(t) !== null ? "false" : "look"); };
    d.querySelector('[data-a="ioc"]').onclick = function () { copyText(iocsOf(t).map(defang).join("\n"), this); };
    d.querySelectorAll('[data-st]').forEach(function (b) { b.onclick = function () { var k = b.getAttribute('data-st'); setTriage(t.uidc, state.triage[t.uidc] === k ? null : k);   // stays open: mark it, then on to the next
      d.querySelectorAll('[data-st]').forEach(function (x) { var on = state.triage[t.uidc] === x.getAttribute('data-st'); x.classList.toggle('on', on); x.setAttribute('aria-pressed', on); }); if (k === "fp" && state.triage[t.uidc] === k) offerReport(t); }; });
    var _na = d.querySelector('#dwr_note'); if (_na) _na.onblur = function () { setNote(t.uidc, _na.value); };
    drawerTags(d, t);
    var _ta = d.querySelector('#dwr_tagadd');
    if (_ta) _ta.onkeydown = function (e) {
      if (e.key !== "Enter") return;
      e.preventDefault();
      if (_ta.value.trim()) { addTag(t.uidc, _ta.value); _ta.value = ""; drawerTags(d, t); _ta.focus(); }
    };
    var _rs = d.querySelector('[data-rel="src"]'); if (_rs) _rs.onclick = function () { closeDrawer(); state.filters = [state._asked = 'src:' + ('' + t.src).toLowerCase()]; state.input = ''; state.sev = null; state.page = 0; var f = document.getElementById('filter'); if (f) f.value = ''; refresh(); };
    var _rt = d.querySelector('[data-rel="trail"]'); if (_rt) _rt.onclick = function () { closeDrawer(); state.filters = [state._asked = trailTok(t).toLowerCase()]; state.input = ''; state.sev = null; state.page = 0; var f = document.getElementById('filter'); if (f) f.value = ''; refresh(); };
    if (!wasOpen) state._drawerReturn = document.activeElement;                          // focus origin, captured before we move it
    d.setAttribute("aria-modal", "true");
    try { d.inert = false; } catch (e) {}
    // Start the slide HERE. Everything below is work the panel does not need in order to begin
    // moving, and doing it first put 80ms of dead air between the click and the first pixel of
    // travel - which reads as an unresponsive click no matter how smooth the rest of the motion is.
    // focus() alone was ~8ms because focusing inside the panel forces layout; the sparkline pulls
    // theme colours out of getComputedStyle; enrichDrawerIPs walks the new chips and starts fetches.
    d.classList.add("open"); if (sc) sc.classList.add("open");
    // ...and run the tail once the slide has FINISHED, not on the next frame. On the next frame it
    // landed the canvas draw, a layout-forcing focus() and the enrichment walk on the animation's
    // second frame and dropped it - the panel travelled 174px in a single step, which is the jolt
    // you see rather than a slide.
    var done = false;
    var tail = function () {
      if (done) return;
      done = true;
      d.removeEventListener("transitionend", tail);
      clearTimeout(state._dwrTail);
      if (!d.classList.contains("open")) return;   // closed again before the slide ended
      // a heuristic's trail is often your own host: its history is the source's, a listed trail's is its own
      var heur = /heuristic/i.test(t.ref), out = fromOutside(t);
      if (!heur && _nt !== t.src) drawerHistory(d, _huntObservable(_obs) || _obs, "dwr_hist", "This trail");
      drawerAnswers(d, t);
      // whoever else did the same is the first question after a hit. A name under a shared one (dynamic DNS) is only itself
      if (!heur) devicesOf(d.querySelector("#dwr_devs"), out ? t.src : /\(suspicious\)/i.test(t.info) ? seenAs(t) : _obs);
      if (heur || out) drawerHistory(d, t.src, "dwr_hist2", out ? "This source" : "This host");
      // move focus into the dialog; after a mouse click Firefox still drew the keyboard ring on it (programmatic
      // focus counted as :focus-visible), so say which one this is
      var _cl = d.querySelector("#dwr_close"); if (_cl) _cl.focus({ focusVisible: !!state._drawerKbd });
      enrichDrawerIPs();                                                     // country flags + ASN on source/dest chips
    };
    if (wasOpen || (window.matchMedia && matchMedia("(prefers-reduced-motion:reduce)").matches)) {
      requestAnimationFrame(tail);          // no transition to wait for, so do not make focus wait
    } else {
      d.addEventListener("transitionend", tail);
      clearTimeout(state._dwrTail);
      state._dwrTail = setTimeout(tail, 320);   // fallback: an interrupted transition fires nothing
    }
  }

  function oneSource(t) { return t.src !== "-" && t.srcS.vals.size === 1; }   // a rule for one of sixty hides nothing, and "-" is every retro one
  function openCtx(t, x, y) {
    var m = document.getElementById("ctxmenu"); if (!m || !t) return;
    var src = t.src, nt = normTrail(t.trail);
    var obs = obsOf(t), domish = (/^[a-z0-9._-]+\.[a-z]{2,}$/i.test(obs)) ? obs : null;   // looks like a hostname
    var short = function (x) { return x.length > 26 ? x.slice(0, 25) + "…" : x; }, ntShort = short(nt);
    var fam = familyOf(t.info), famShort = fam.length > 26 ? fam.slice(0, 25) + "…" : fam;
    // retro-hunt first: "was this ever here before, and who?" is the question a detection raises
    var items = (DEMO ? [] : [
      obs.length < 3 ? null : ["Retro-hunt trail  " + short(obs), function () { openHunt(_huntObservable(obs) || obs); }, "", "clock"],
      ["Retro-hunt source  " + src, function () { openHunt(src); }, "", "clock"],
      "sep"
    ]).concat([
      ["Hide this threat", function () { toggleHide(t.uidc); }, ""],
      "sep",
      ["Investigating", function () { setTriage(t.uidc, "investigating"); }, "tr-investigating", "clock"],
      ["Resolved", function () { setTriage(t.uidc, "resolved"); }, "tr-resolved", "check"],
      ["False positive", function () { setTriage(t.uidc, "fp"); offerReport(t); }, "tr-fp", "ban"],
      ["Clear status", function () { setTriage(t.uidc, null); }, ""],
      reportable(t) ? ["Report to Maltrail…", function () { tellMaltrail(t, state.triage[t.uidc] === "fp" ? "false" : "look"); }, "", "ext"] : null,
      "sep",
      oneSource(t) ? ["Whitelist source  " + src, function () { whitelistSrc(src); }, ""] : null,
      wlTrailable(t) ? ["Whitelist trail  " + short(obs) + (wlNames(t).length > 1 ? " +" + (wlNames(t).length - 1) : ""), function () { whitelistTrail(t); }, ""] : null,
      "sep",
      ["Filter → only this source", function () { addFilter("src:" + src); }, ""],
      ["Filter → exclude this source", function () { addFilter("-src:" + src); }, ""],
      ["Filter → only this trail", function () { addFilter(trailTok(t)); }, ""],
      ["Filter → only type " + t.type, function () { addFilter("type:" + t.type); }, ""],
      ["Filter → only " + sevName(t.sev) + " severity", function () { addFilter("sev:" + sevName(t.sev)); }, ""]
    ]).filter(Boolean);
    // the whole campaign, shards included - "interlock-2" alone hides two thirds of the incident
    if (fam) items.push(["Filter → this campaign \u201c" + famShort + "\u201d", function () { addFilter("family:" + fam); }, ""]);   // quoted: unquoted, "this campaign generic" read as a broken sentence
    items = items.concat([
      "sep",
      ["Name this device  " + src, function () { openAlias(src); }, "", "note"],
      ["Copy row", function () { copyText([t.uidc, src, setList(t.dstS).join("|"), setList(t.dportS).join("|"), t.type, t.trail, t.info].join("  "), null); }, ""]
    ]);
    // reputation lookups target the external malicious IP (trail-IP / public dst / public src), labelled with the
    // actual IP so it's unambiguous — never a pointless LAN-source lookup. Omitted for internal-only threats.
    var _ext = threatExtIP(t);
    if (_ext) {
      items.push("sep");
      items.push(["VirusTotal · " + _ext, function () { openLookup("vt-ip", _ext); }, "ext", "ext"]);
      items.push(["AbuseIPDB · " + _ext, function () { openLookup("abuse", _ext); }, "ext", "ext"]);
      items.push(["Shodan · " + _ext, function () { openLookup("shodan", _ext); }, "ext", "ext"]);
    }
    // reverse DNS through the server's resolver: the outside party, and the local host (its internal name)
    (DEMO ? [] : [_ext, src]).filter(function (ip, i, a) { return ip && /^[\d.]+$|:/.test(ip) && a.indexOf(ip) === i; }).forEach(function (ip, i) {
      if (!i) items.push("sep");
      items.push(["Reverse DNS · " + ip, function () { showPTR(ip); }, "", "swap"]);
    });
    if (domish) {
      items.push(["VirusTotal · trail", function () { openLookup("vt-dom", domish); }, "ext", "ext"]);
      items.push(["urlscan · trail", function () { openLookup("urlscan", domish); }, "ext", "ext"]);
    }
    m.innerHTML = "";
    items.forEach(function (it) {
      if (it === "sep") { var d = document.createElement("div"); d.className = "ctxsep"; m.appendChild(d); return; }
      var b = document.createElement("button"); b.type = "button"; b.className = "ctxitem" + (it[2] ? " " + it[2] : "") + (it[3] ? " hasico" : "");
      if (it[3]) b.innerHTML = icon(it[3], 13) + "<span>" + esc(it[0]) + "</span>"; else b.textContent = it[0];
      b.onclick = function (e) { e.stopPropagation(); closeCtx(); it[1](); };
      m.appendChild(b);
    });
    m.style.display = "block"; m.setAttribute("aria-hidden", "false");
    // zoom-safe placement (same as the hover tip): the A-/A+ CSS zoom on <html> would otherwise drift this
    // menu away from the cursor. Place at the cursor, then keep it inside the viewport via its measured rect.
    var vw = window.innerWidth, vh = window.innerHeight, put = _fixedPlacer(m);
    put(x, y);
    var f = m.getBoundingClientRect();
    if (f.right > vw - 6) put(Math.max(6, vw - 6 - f.width), y);
    f = m.getBoundingClientRect(); if (f.bottom > vh - 6) put(f.left, Math.max(6, vh - 6 - f.height));
  }
  function showPTR(ip) {
    var o = document.createElement("div"); o.className = "modal-overlay";
    o.innerHTML = '<div class="modal"><div class="modal-h">Reverse DNS · ' + esc(ip) + '</div><div class="wllist">Resolving…</div>' +
      '<div class="localwarn" role="note">A PTR name is set by whoever controls the address: a hint, not proof of who runs it.</div>' +
      '<div class="modal-actions"><button class="btn-ghost">Close</button></div></div>';
    document.body.appendChild(o);
    var close = function () { o.remove(); };
    o.onclick = function (e) { if (e.target === o) close(); };
    o.querySelector("button").onclick = close; o.querySelector("button").focus();
    var out = o.querySelector(".wllist");
    fetch("/ptr?address=" + encodeURIComponent(ip), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        out.innerHTML = !d ? '<div class="wlempty">Lookup failed</div>'
          : !d.names.length ? '<div class="wlempty">No PTR record</div>'
          : d.names.map(function (n) { return '<div class="wlrow"><span class="wlval">' + esc(n) + '</span></div>'; }).join("");
      })
      .catch(function () { out.innerHTML = '<div class="wlempty">Lookup failed</div>'; });
  }
  function showWLManage() {
    closeCtx();
    if (document.getElementById("wl_overlay")) return;
    var o = document.createElement("div"); o.id = "wl_overlay"; o.className = "modal-overlay";
    var rows = "";
    Object.keys(state.wl.src).forEach(function (ip) { rows += '<div class="wlrow"><span class="wltag">Source</span><span class="wlval">' + esc(ip) + '</span><button class="wlrm" data-k="src" data-v="' + esc(ip) + '">Remove</button></div>'; });
    Object.keys(state.wl.trail).forEach(function (tr) { rows += '<div class="wlrow"><span class="wltag">Trail</span><span class="wlval">' + esc(tr) + '</span><button class="wlrm" data-k="trail" data-v="' + esc(tr) + '">Remove</button></div>'; });
    if (!rows) rows = '<div class="wlempty">No whitelist rules yet. Right-click a threat to add one.</div>';
    o.innerHTML = '<div class="modal"><div class="modal-h">Whitelist rules</div>' +
      '<div class="localwarn" role="note">⚠ ' + (_sync.on ? '' : '<b>This browser only.</b> ') + 'These rules only hide threats in <b>your</b> view. Sensors still detect and log them. To stop that for everybody, use the whitelist in <a href="/settings#trails">Settings</a>.</div>' +
      '<div class="wllist">' + rows + '</div>' +
      '<div class="modal-actions"><button class="btn-ghost" id="wl_close">Close</button><button class="btn-primary" id="wl_clear">Clear all</button></div></div>';
    document.body.appendChild(o);
    o.onclick = function (e) { if (e.target === o) o.remove(); };
    o.querySelector("#wl_close").onclick = function () { o.remove(); }; o.querySelector("#wl_close").focus();
    o.querySelector("#wl_clear").onclick = function () { clearWL(); o.remove(); };
    o.querySelectorAll(".wlrm").forEach(function (b) { b.onclick = function () { unWL(b.getAttribute("data-k"), b.getAttribute("data-v")); o.remove(); showWLManage(); }; });
  }

  // per-threat tags (UID-keyed; value is a comma-joined string, same shape as the legacy jStorage tagData)
  var LS_TAGS = "mt_tags_v2";
  function loadTags() { var o = lsGet(LS_TAGS, {}); return (o && typeof o === "object") ? o : {}; }
  function saveTags() { lsSet(LS_TAGS, state.tags); }
  // ---- triage status (New / Investigating / Resolved / False positive) ----
  // "false-pos", not "false-positive": the full word wraps the drawer's status button onto two lines on a
  // phone and, as a row badge, widens the threat column by 29px on every row (measured 2026-11-20).
  // The right-click menu has the room and spells it out.
  var LS_TRIAGE = "mt_triage_v2", TRIAGE_LABEL = { investigating: "Investigating", resolved: "Resolved", fp: "False positive" };
  function loadTriage() { var o = lsGet(LS_TRIAGE, {}); return (o && typeof o === 'object') ? o : {}; }
  function saveTriage() { lsSet(LS_TRIAGE, state.triage); }
  function setTriage(uid, key) { if (!uid) return; if (key) state.triage[uid] = key; else delete state.triage[uid]; saveTriage(); refresh(); }
  // ---- per-threat notes ----
  var LS_NOTES = "mt_notes_v2";
  function loadNotes() { var o = lsGet(LS_NOTES, {}); return (o && typeof o === 'object') ? o : {}; }
  function saveNotes() { lsSet(LS_NOTES, state.notes); }
  function getNote(uid) { return state.notes[uid] || ''; }
  function setNote(uid, text) { text = ('' + text).trim(); if (text) state.notes[uid] = text.slice(0, 2000); else delete state.notes[uid]; saveNotes(); refresh(); }
  // user-defined IP aliases (localStorage). Merged with IP_ALIASES of the settings (user value wins).
  var LS_ALIAS = "mt_aliases_v2";
  function loadAliases() { var o = lsGet(LS_ALIAS, {}); return (o && typeof o === 'object') ? o : {}; }
  function saveAliases() { lsSet(LS_ALIAS, state.aliases); }
  function aliasOf(ip) { return (state.aliases && state.aliases[ip]) || IP_ALIASES[ip] || ''; }
  function setAlias(ip, name) { name = ('' + name).trim().slice(0, 40); if (name) state.aliases[ip] = name; else delete state.aliases[ip]; saveAliases(); refresh(); }
  function tagsOf(uid) { var s = state.tags[uid]; return s ? s.split(",").filter(Boolean) : []; }
  function addTag(uid, tag) {
    tag = ("" + tag).trim().replace(/[,|]/g, "").slice(0, 24);
    if (!uid || !tag) { refresh(); return; }
    var t = tagsOf(uid); if (t.indexOf(tag) < 0) { t.push(tag); state.tags[uid] = t.join(","); saveTags(); }
    refresh();
  }
  function removeTag(uid, tag) {
    var t = tagsOf(uid).filter(function (x) { return x !== tag; });
    if (t.length) state.tags[uid] = t.join(","); else delete state.tags[uid];
    saveTags(); refresh();
  }
  // One-time import of the legacy frontend's jStorage data (hidden threats + per-threat tags). Both are keyed by
  // threatUID, which is byte-identical to ours (verified), so an upgrading user keeps their hidden list and tags.
  function migrateLegacy() {
    try {
      if (localStorage.getItem("mt_migrated")) return;
      var raw = localStorage.getItem("jStorage");
      if (raw) {
        var js = JSON.parse(raw), uidRe = /^[0-9a-f]{8}$|^[0-9a-f]{6}(F0|D0|N0)$/;
        var hid = js["STORAGE_KEY_HIDDEN_THREATS"];
        if (hid && typeof hid === "object") { for (var h in hid) if (hid[h]) state.hidden[h] = 1; }
        for (var k in js) {
          if (k === "__jstorage_meta") continue;
          var v = js[k];
          if (uidRe.test(k) && v && typeof v === "object" && v.tagData != null) {
            var t = ("" + v.tagData).split(/[|,]/).filter(Boolean);
            if (t.length) state.tags[k] = t.join(",");
          }
        }
        saveHidden(); saveTags();
      }
      localStorage.setItem("mt_migrated", "1");
    } catch (e) { /* ignore malformed/absent legacy storage */ }
  }

  var state = { all: [], agg: null, chart: null, _openChart: "", filters: [], input: "", sev: null, sortKey: "sev", sortDir: -1, limit: 25, page: 0, hidden: loadHidden(), showHidden: false, denoise: lsGet("mt_denoise", true) !== false, _noiseN: 0, newOnly: lsGet("mt_newonly", false) === true, landedOnly: lsGet("mt_landed", false) === true, _seen: null, _seenFor: "", _seenErr: false, _oldN: 0, _hidN: 0, _wlN: 0, tags: loadTags(), streaming: false, _loadSeq: 0, selIdx: -1, _pageRows: [] };
  state.wl = loadWL(); state.triage = loadTriage(); state.notes = loadNotes(); state.aliases = loadAliases();
  state.live = false; state.knownUids = {}; state.newUids = {}; state.newCount = 0; state._seenInit = false; state._liveTimer = null; state._ac = null;
  state._liveBytes = null; state._liveDate = null;   // incremental-live baseline: byte offset + date (aggregate itself carries _byKey for merging)
  state._connected = true; state._serverReachable = null;   // null=unknown -> fall back to navigator.onLine; true/false set by fetches
  state._es = null; state._liveBuf = []; state._liveBufDate = null; state._liveFlush = null; state._sseOk = false;   // SSE push stream + dated line batch

  function hay(t) {
    // _hay (all distinct values across the threat's events) is built lazily here on first free-text search and
    // cached; mergeRows invalidates it (null) when new events fold in. Tags are appended live (cheap).
    if (t._hay == null) t._hay = threatHay(t);
    return t._hay + " " + (state.tags[t.uidc] || "").toLowerCase();
  }

  // ===== query syntax: field-scoped tokens (src: dst: port: proto: type: trail: info: family: tag: uid: sev: dir: status:) + * wildcards =====
  function _lc(x) { return ("" + x).toLowerCase(); }
  // The campaign behind an info field, with the class marker and the feed's shard suffix removed:
  // "interlock-1 (malware)" -> "interlock". Big dumps arrive split into interlock / interlock-1 /
  // interlock-2 (224k trails here, 13% of the set), which is one incident wearing three names, and
  // nothing in the UI could pull them back together. Only a 1-2 digit suffix is a shard - a name
  // like "cve-2021-44228" keeps its number.
  // Memoized like normTrail: a family: term runs this per threat per keystroke, and info fields
  // repeat across thousands of rows.
  var _famCache = Object.create(null), _famCacheN = 0;
  function familyOf(info) {
    var c = _famCache[info];
    if (c !== undefined) return c;
    if (_famCacheN > 20000) { _famCache = Object.create(null); _famCacheN = 0; }
    c = ("" + info).replace(/\s*\([^)]*\)\s*$/, "").replace(/-\d{1,2}$/, "").trim().toLowerCase();
    _famCache[info] = c; _famCacheN++;
    return c;
  }
  // memoized: _fieldMatch is called per-threat, so a wildcard term (trail:*.ru) would otherwise recompile this
  // regex once PER ROW per keystroke (120k× at the threat cap). The pattern is identical across the whole pass.
  var _globCache = Object.create(null), _globN = 0;
  function _glob(v) { var r = _globCache[v]; if (r) return r; if (_globN > 500) { _globCache = Object.create(null); _globN = 0; } r = new RegExp("^" + v.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$"); _globCache[v] = r; _globN++; return r; }
  // lowercased text values for a field. null => not a known text field (numeric/enum fields handled in matchPos).
  function _fieldVals(f, t) {
    switch (f) {
      case "src": return setList(t.srcS).map(_lc);
      case "dst": return setList(t.dstS).map(_lc);
      case "port": return setList(displayPortSet(t));
      case "proto": return setList(t.protoS).map(_lc);
      case "type": return [_lc(t.type)];
      case "trail":   // as logged, without its annotations, each annotation, and as the drawer reads it
        var tr = _lc(t.trail), b = tr.replace(TRAIL_NOTES_RE, ""), v = [tr];
        if (b !== tr) { v.push(b); tr.slice(b.length).replace(/\(([^()]*)\)/g, function (_, x) { v.push(x); }); }
        v = v.concat(otherTrails(t).map(_lc));
        return t.kind === "family" || t.kind === "sweep" ? v.concat(namesOf(t).map(_lc)) : v;
      case "info": return [_lc(t.info)];
      case "alias": return akaOf(t.info).map(_lc);
      case "family": return [familyOf(t.info)];
      case "tag": return tagsOf(t.uidc).map(_lc);
      case "note": return [_lc(getNote(t.uidc))];
      case "uid": return [_lc(t.uidc)];
      case "sensor": return setList(t.sensorS).map(_lc);
      case "class": var m = ("" + t.info).match(/\(([^)]+)\)\s*$/); return [m ? m[1].toLowerCase().trim() : ""];   // the malware/suspicious/heuristic/... class in the info field
      default: return null;
    }
  }
  function _ip2int(ip) { var p = ("" + ip).split("."); if (p.length !== 4) return null; var n = 0; for (var i = 0; i < 4; i++) { if (p[i] === "" || !/^\d+$/.test(p[i])) return null; var o = +p[i]; if (o > 255) return null; n = n * 256 + o; } return n >>> 0; }
  // CIDR subnet match (src:10.0.0.0/8). returns null when `part` isn't CIDR syntax -> caller falls back to substring.
  function _cidr(part, ips) {
    var m = part.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/); if (!m) return null;
    var base = _ip2int(m[1]), bits = +m[2]; if (base == null || bits > 32) return false;
    var mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0, net = (base & mask) >>> 0;
    return ips.some(function (ip) { var v = _ip2int(ip); return v != null && ((v & mask) >>> 0) === net; });
  }
  // numeric match for port/count/events: exact (443), range (1000-2000), compare (>1024,<=80,>=100,<5)
  function _cmpNum(part, nums) {
    var m;
    if (m = part.match(/^(>=|<=|>|<)(\d+)$/)) { var op = m[1], k = +m[2]; return nums.some(function (x) { return op === ">" ? x > k : op === "<" ? x < k : op === ">=" ? x >= k : x <= k; }); }
    if (m = part.match(/^(\d+)-(\d+)$/)) { var lo = +m[1], hi = +m[2]; return nums.some(function (x) { return x >= lo && x <= hi; }); }
    if (/^\d+$/.test(part)) { var n = +part; return nums.some(function (x) { return x === n; }); }
    return false;   // non-numeric part for a numeric field -> no match
  }
  function _matchText(f, part, vals) {
    if (part.indexOf("*") >= 0) { var re = _glob(part); return vals.some(function (x) { return re.test(x); }); }   // glob
    if (f === "src" || f === "dst") { var c = _cidr(part, vals); if (c !== null) return c; }                        // CIDR (else fall through)
    if ((f === "src" || f === "dst") && _ip2int(part) != null) return vals.indexOf(part) >= 0;
    return vals.some(function (x) { return x.indexOf(part) >= 0; });                                                // substring
  }
  // a field-scoped token field:value. value may be a comma-OR list (type:dns,http); each part may be exact /
  // substring / glob / numeric range or compare / CIDR. quoted=true (info:"a, b") => literal phrase: no splitting.
  function matchPos(t, tok, quoted) {
    if (!tok) return true;
    var ci = tok.indexOf(":");
    if (ci > 0) {
      var f = tok.slice(0, ci), v = tok.slice(ci + 1); if (!v) return true;
      if (f === "sev") return v.split(",").some(function (p) { var m = { high: 3, hi: 3, "3": 3, med: 2, medium: 2, "2": 2, low: 1, lo: 1, "1": 1 }; return m[p] === t.sev; });
      if (f === "country") return v.split(",").some(function (p) { return matchCC(t, p); });
      if (f === "outcome") { var oc = shownOutcomes(t); return v.split(",").some(function (c) { return oc.indexOf(c) > -1; }); }   // outcome:connected
      if (f === "http") { var hc = httpCodes(t); return v.split(",").some(function (c) { return hc.indexOf(c) > -1 || (/^\dxx$/.test(c) && hc.some(function (x) { return x.charAt(0) === c.charAt(0); })); }); }   // server answered (http:404, http:2xx)
      if (f === "dir") { var d = portDir(t); if (!d) return false; return v.split(",").some(function (p) { var m = { out: "out", outbound: "out", egress: "out", resp: "out", response: "out", reply: "out", "in": "in", inbound: "in", ingress: "in", req: "in", request: "in" }; return m[p] === d; }); }   // flagged-traffic direction of the port cell (→ out / ← in)
      if (f === "status") return v.split(",").some(function (p) { var st = state.triage[t.uidc] || "new"; if (p === "false-positive" || p === "false-pos") p = "fp"; if (p === "untriaged" || p === "open") p = "new"; return st === p; });
      if (f === "port" || f === "count" || f === "events") { var nums = f === "port" ? setList(displayPortSet(t)).map(Number) : [t.count]; return v.split(",").some(function (p) { return _cmpNum(p, nums); }); }
      var vals = _fieldVals(f, t);
      if (vals !== null) {
        if (quoted) return vals.some(function (x) { return x.indexOf(v) >= 0; });               // literal quoted phrase
        return v.split(",").some(function (p) { return p && _matchText(f, p, vals); });         // comma-OR list
      }
      // unknown field -> fall through to whole-token substring (e.g. a bare "1.2.3.4:443")
    }
    if (!quoted && tok.indexOf("/") > 0) { var net = _cidr(tok, []); if (net !== null) return _cidr(tok, hay(t).match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []); }
    return hay(t).indexOf(tok) >= 0;
  }
  function matchToken(t, raw, quoted) {
    var m = quoted ? null : /^(-?\w+:)"(.*)"$/.exec(raw); if (m) { raw = m[1] + m[2]; quoted = true; }   // a chip of ours (trailTok); typed quotes never reach here
    if (raw.charAt(0) === "-") { var r = raw.slice(1); return r ? !matchPos(t, r, quoted) : true; }
    return matchPos(t, raw, quoted);
  }

  // ---- boolean search language ----
  // precedence (loosest first): OR  <  AND  <  NOT  <  primary
  //   or      := and ( ("OR" | "||") and )*
  //   and     := not ( ("AND" | "&&" | <adjacent term>) not )*    // adjacency = implicit AND
  //   not     := ("NOT" | "!") not | primary
  //   primary := "(" or ")" | TERM
  // TERM is a matchToken token: field:val, bare substring, wildcard; a leading "-" still negates
  // (back-compat). Double quotes group a phrase incl. spaces/operators: info:"command and control".
  function lexQuery(s) {
    var toks = [], i = 0, n = s.length, c, d, buf;
    while (i < n) {
      c = s.charAt(i);
      if (c === " " || c === "\t") { i++; continue; }
      if (c === "(" || c === ")") { toks.push(c); i++; continue; }
      if (c === "&" && s.charAt(i + 1) === "&") { toks.push("AND"); i += 2; continue; }
      if (c === "|" && s.charAt(i + 1) === "|") { toks.push("OR"); i += 2; continue; }
      if (c === "!" && s.charAt(i + 1) !== "=") { toks.push("NOT"); i++; continue; }
      buf = ""; var hadQuote = false;
      while (i < n) {
        d = s.charAt(i);
        if (d === '"') { hadQuote = true; i++; while (i < n && s.charAt(i) !== '"') { buf += s.charAt(i); i++; } if (i < n) i++; continue; }
        if (d === " " || d === "\t" || d === "(" || d === ")") break;
        if ((d === "&" && s.charAt(i + 1) === "&") || (d === "|" && s.charAt(i + 1) === "|")) break;
        buf += d; i++;
      }
      var up = buf.toUpperCase();
      if (!hadQuote && (up === "AND" || up === "OR" || up === "NOT")) toks.push(up);   // a quoted "AND" is a literal term, not an operator
      else if (buf) toks.push({ v: buf, q: hadQuote });
    }
    return toks;
  }
  function termFn(tk) { var tok = tk.v.toLowerCase().replace(/^(-?)https?:\/\//, "$1"), q = tk.q; return function (t) { return matchToken(t, tok, q); }; }
  function andFn(a, b) { return !a ? b : !b ? a : function (t) { return a(t) && b(t); }; }
  function orFn(a, b)  { return !a ? b : !b ? a : function (t) { return a(t) || b(t); }; }
  function notFn(a)    { return !a ? null : function (t) { return !a(t); }; }
  // compile the query string into a single predicate t => bool (true-for-all when empty/blank)
  function compileQuery(str) {
    var toks = lexQuery(str || ""), pos = 0;
    function peek() { return toks[pos]; }
    function pOr() { var l = pAnd(); while (peek() === "OR") { pos++; l = orFn(l, pAnd()); } return l; }
    function pAnd() {
      var l = pNot();
      while (pos < toks.length && peek() !== "OR" && peek() !== ")") {
        if (peek() === "AND") pos++;
        l = andFn(l, pNot());
      }
      return l;
    }
    function pNot() { if (peek() === "NOT") { pos++; return notFn(pNot()); } return pPrimary(); }
    function pPrimary() {
      var tk = peek();
      if (tk === undefined) return null;
      if (tk === "(") { pos++; var e = pOr(); if (peek() === ")") pos++; return e; }
      if (tk === ")" || tk === "AND" || tk === "OR" || tk === "NOT") { pos++; return null; }
      pos++; return termFn(tk);
    }
    return pOr() || function () { return true; };
  }
  // The whole grid pipeline: filter every threat, then sort the survivors. refresh() calls this for
  // sorting and filtering - but ALSO for paging and for changing the page size, which change
  // neither. Moving to page 2 of an unchanged view was re-filtering ~70k threats and re-sorting
  // them just to slice out 25 rows.
  //
  // So both halves are memoized against exactly the state they read: the filter against the query,
  // chips, severity and _viewVer; the sort against that plus the sort key and direction. Changing
  // only the sort therefore keeps the filter pass, and paging keeps both.
  function viewList() {
    // The expensive half of the filter - the whitelist probe, the chip tokens and the compiled
    // query - is cached WITHOUT the severity buttons, because severity is a single integer compare
    // on a field that never changes after a threat is built. Clicking high/medium/low/all is one of
    // the most-used controls on the page and it was re-running the whole chain over every threat.
    var bsig = _viewVer + "\u0001" + (state.showHidden ? 1 : 0) + (state.showFp ? "f" : "") + (state.denoise ? "d" : "") + (state.newOnly ? "n" : "") + (state.landedOnly ? "l" : "") + (state._seen ? state._seenFor : "") +
               "\u0001" + state.input + "\u0001" + state.filters.join("\u0002");
    var base = state._vbList;
    if (state._vbSig !== bsig || !base) {
      var chips = state.filters, q = compileQuery(state.input);
      var hidden = state.hidden, showH = state.showHidden, dn = state.denoise, noiseN = 0, seen = state._seen, nOnly = state.newOnly, oldN = 0, lOnly = state.landedOnly, missN = 0, hidN = 0, wlN = 0, tri = state.triage, fpN = 0,
          showF = state.showFp || /(^|[\s-])status:/.test(chips.join(" ") + " " + state.input);      // a false positive is put away, unless somebody asks for it
      whoAsked();
      // what a hunt, the map or "All 31" in the drawer has just counted is shown, noise or not
      var asked = state.input !== "" && state.input === state._hunted || chips.indexOf(state._asked) > -1;
      base = state.all.filter(function (t) {
        for (var ci = 0; ci < chips.length; ci++) if (!matchToken(t, chips[ci])) return false;
        if (!q(t)) return false;
        if (hidden[t.uidc]) { hidN++; if (!showH) return false; }                                     // these too after the search: "3 hidden" are three that it found
        if (!showH && isWL(t)) { wlN++; return false; }
        if (!showF && tri[t.uidc] === "fp" && state.input !== t.uidc) { fpN++; return false; }
        if (!asked && state.input !== t.uidc && isNoise(t)) { noiseN++; if (dn) return false; }   // counted either way: the pill says how many it hides, or would
        if (seen && (t.trail === E.TOR ? setList(t.srcS) : E.trailsOf(t)).every(function (x) { return seen.has(x + "\u0001" + infoKey(t.info)); })) { oldN++; if (nOnly) return false; }   // logged on an earlier day (/seen)
        if (lOnly && !landed(t)) { missN++; return false; }
        return true;
      });
      state._noiseN = noiseN; state._oldN = oldN; state._missN = missN; state._hidN = hidN; state._wlN = wlN; state._fpN = fpN;
      var vs = { 1: 0, 2: 0, 3: 0 };
      for (var si = 0; si < base.length; si++) vs[base[si].sev]++;
      state._vbSev = vs;   // the severity pills count what the switches and filters leave
      state._vbSig = bsig; state._vbList = base; state._vlSig = null; state._vsSig = null;
    }
    var fsig = bsig + "\u0001" + state.sev;
    var filtered = state._vlList;
    if (state._vlSig !== fsig || !filtered) {
      var sv = state.sev;
      filtered = sv == null ? base : base.filter(function (t) { return sv.indexOf(t.sev) > -1; });
      state._vlSig = fsig; state._vlList = filtered; state._vsSig = null;
    }
    var ssig = fsig + "\u0001" + state.sortKey + "\u0001" + state.sortDir;
    if (state._vsSig === ssig && state._vsList) return state._vsList;
    var k = state.sortKey, dir = state.sortDir;
    // Decorate, sort a permutation, undecorate. The comparator used to DERIVE each row's key on
    // every comparison - about two million of them per sort of a busy day - so sorting by source
    // ran a memoised ipKey lookup four million times, and the string columns rebuilt a coerced
    // string per comparison. Each key is computed once here instead, and only the permutation is
    // sorted; the comparator then reads two array slots.
    //
    // Identical ordering: the same key expressions, the same count tiebreak, the same direction,
    // and the index array starts ascending so V8's stable sort leaves full ties in their original
    // relative order - exactly what sorting the rows directly did.
    var n = filtered.length, i;
    var numeric = (k === "sev" || k === "count" || k === "dport");
    var keys = numeric ? new Float64Array(n) : new Array(n);
    if (k === "sev") for (i = 0; i < n; i++) keys[i] = riskOf(filtered[i]);   // "severity" column = risk-ranked (severity-dominant, then compromise signal / volume within a band)
    else if (k === "count") for (i = 0; i < n; i++) keys[i] = filtered[i].count;
    else if (k === "dport") for (i = 0; i < n; i++) keys[i] = parseInt(filtered[i].dport, 10) || 0;
    else if (k === "src" || k === "dst") for (i = 0; i < n; i++) keys[i] = ipKey(filtered[i][k]);
    else for (i = 0; i < n; i++) keys[i] = (filtered[i][k] || "") + "";
    var cnt = new Float64Array(n);
    for (i = 0; i < n; i++) cnt[i] = filtered[i].count;
    var idx = new Array(n);
    for (i = 0; i < n; i++) idx[i] = i;
    idx.sort(numeric
      ? function (a, b) { var c = keys[a] - keys[b]; if (c === 0) c = cnt[b] - cnt[a]; return c * dir; }
      : function (a, b) { var x = keys[a], y = keys[b], c = x < y ? -1 : x > y ? 1 : 0; if (c === 0) c = cnt[b] - cnt[a]; return c * dir; });
    var list = new Array(n);
    for (i = 0; i < n; i++) list[i] = filtered[idx[i]];
    state._vsSig = ssig; state._vsList = list;
    return list;
  }
  // Which threats were logged before the day on screen (core/httpd.py:_seen), fetched once per
  // date and only once 'novel' is on. Until it arrives nothing is hidden: the pill shows '…'.
  function loadSeen() {
    var date = currentDate();
    state._seenFor = date; state._seen = null; state._seenErr = false;
    fetch("/seen?date=" + encodeURIComponent(date), { credentials: "same-origin" })
      .then(function (r) { if (!r.ok) throw r.status; return r.json(); })
      // a failed lookup hides nothing and says so (renderHiddenInfo) - an empty list would claim every threat is novel
      .then(function (list) { if (state._seenFor !== date) return; state._seen = new Set(Array.isArray(list) ? list : []); refresh(); },
            function () { if (state._seenFor !== date) return; state._seenErr = true; refresh(); });
  }
  // Two kinds of control share this row, and they must not look alike. The severity pills pick ONE
  // view and their number is what that view shows - counted over the rows the switches leave, so
  // clicking "low 23" shows 23 rows. denoise and novel are independent on/off switches: a dot says
  // which, and what they hide is counted on the count line (renderHiddenInfo), never on the switch -
  // a number there read as "shown" beside the severity counts, and flipped sign when clicked.
  function renderSevFilter() {
    var el = document.getElementById("sevfilter"); if (!el || !state.agg) return;
    var sc = state._vbSev || state.agg.sevCount, defs = [[3, "high"], [2, "medium"], [1, "low"]];
    var h = '<button class="sevpill' + (state.sev == null ? " on" : "") + '" data-sev="all">all</button>';
    defs.forEach(function (d) {
      h += '<button class="sevpill s' + d[0] + (state.sev && state.sev.indexOf(d[0]) > -1 ? " on" : "") + '" data-sev="' + d[0] + '" title="Shift+click to combine">' +
        d[1] + ' <b>' + (sc[d[0]] || 0) + '</b></button>';
    });
    h += '<span class="sevsep" aria-hidden="true"></span>';
    h += '<button class="sevpill tgl' + (state.denoise ? " on" : "") + (state._busy === "dn" ? " busy" : "") + '" data-dn="1" role="switch" aria-checked="' + state.denoise + '" title="' +
      'Hide what nobody has to act on: strangers who knocked and got nothing, lookups of what-is-my-IP services and of unusual domain endings, ' +
      'known false alarms of the Maltrail community, and rows that only repeat another one. What got through always stays">' + '<i class="tgdot"></i>denoise</button>';
    h += '<button class="sevpill tgl' + (state.newOnly ? " on" : "") + (state._busy === "nw" || (state.newOnly && !state._seen && !state._seenErr) ? " busy" : "") + '" data-nw="1" role="switch" aria-checked="' + state.newOnly + '" title="' +
      'Show only threats not logged on any of the 30 days before this one - same indicator, same verdict, from any host. ' +
      'Something that has been there for weeks counts as old, so this is a triage view, not a verdict">' + '<i class="tgdot"></i>novel</button>';
    h += '<button class="sevpill tgl' + (state.landedOnly ? " on" : "") + (state._busy === "ld" ? " busy" : "") + '" data-ld="1" role="switch" aria-checked="' + state.landedOnly + '" title="' +
      'Show only what got through: a listed address or name that was reached, a server outside that answered, a request your own server answered with 2xx. ' +
      'The rest failed, or how it ended was not seen">' + '<i class="tgdot"></i>landed</button>';
    el.innerHTML = h;
    var nwb = el.querySelector("[data-nw]");
    if (nwb) nwb.onclick = function () { setNovel(!state.newOnly); };
    var ldb = el.querySelector("[data-ld]");
    if (ldb) ldb.onclick = function () { setLanded(!state.landedOnly); };
    var dnb = el.querySelector("[data-dn]");
    if (dnb) dnb.onclick = function () { setDenoise(!state.denoise); };
    el.querySelectorAll("[data-sev]").forEach(function (b) {
      b.onclick = function (e) {
        var v = b.getAttribute("data-sev"), cur = state.sev || [3, 2, 1];
        // click = only this one; shift/ctrl/cmd+click adds or removes it (the Grafana/Kibana legend convention).
        // From "all" every level is in, so shift+click low REMOVES low: "medium and up" in one click.
        if (v === "all") state.sev = null;
        else if (e.shiftKey || e.ctrlKey || e.metaKey) state.sev = normSev(cur.indexOf(+v) > -1 ? cur.filter(function (x) { return x !== +v; }) : cur.concat(+v));
        else state.sev = [+v];
        state.page = 0; refresh();
      };
    });
  }
  // The severity selection: null = all, else the chosen levels, high first. Saved views and links
  // from before it was a set carry one number; "3,2" is what a link carries now.
  function normSev(v) {
    var l = Array.isArray(v) ? v : (v == null ? [] : ("" + v).split(","));
    l = [3, 2, 1].filter(function (x) { return l.some(function (y) { return +y === x; }); });
    return l.length && l.length < 3 ? l : null;
  }
  function setDenoise(on) { state.denoise = on; lsSet("mt_denoise", on); toggled("dn"); }
  function setLanded(on) { state.landedOnly = on; lsSet("mt_landed", on); toggled("ld"); }
  function setNovel(on) { state.newOnly = on; lsSet("mt_newonly", on); if (on && state._seenErr) state._seenFor = ""; toggled("nw"); }   // switching on again retries a failed lookup
  // A switch answers the click at once - the pill flips and its dot spins - and the filtering runs after
  // the browser has painted that, so a slow machine never shows a click that seemingly did nothing. Clicks
  // landing before then only flip the state, and the one refresh that follows uses the last of them.
  function toggled(which) {
    state.page = 0; state._busy = which; renderSevFilter();
    if (state._toggleRAF) return;
    state._toggleRAF = requestAnimationFrame(function () {
      setTimeout(function () { state._toggleRAF = null; state._busy = null; refresh(); }, 0);
    });
  }
  function renderChips() {
    var c = document.getElementById("chips"); if (!c) return; c.innerHTML = "";
    state.filters.forEach(function (f, i) {
      var ex = f.charAt(0) === "-";
      var s = document.createElement("span"); s.className = "chip" + (ex ? " exclude" : "");
      s.innerHTML = (ex ? '≠ ' + esc(f.slice(1)) : esc(f)) + ' <span class="x">' + icon("close", 11) + '</span>';
      s.querySelector(".x").onclick = function () { state.filters.splice(i, 1); state.page = 0; refresh(); };
      c.appendChild(s);
    });
    if (state.filters.length + (state.sev != null ? 1 : 0) >= 2 || (state.filters.length && state.input.trim())) {
      var clr = document.createElement("button"); clr.className = "clearall"; clr.type = "button"; clr.textContent = "Clear all";
      clr.onclick = function () {
        state.filters = []; state.input = ""; state.sev = null; state.page = 0;
        var f = document.getElementById("filter"); if (f) f.value = ""; refresh();
      };
      c.appendChild(clr);
    }
  }
  // A table wider than its frame scrolls sideways, but overlay scrollbars (Linux, macOS) take no space and
  // show only on hover: at 1280px ~350px of columns sat hidden with nothing saying so. A fade on the right
  // edge marks that more is there, and goes once scrolled to the end.
  function scrollHint() {
    var g = document.querySelector(".grid-wrap"), f = document.querySelector(".grid-frame"); if (!g || !f) return;
    if (!g._hint) { g._hint = 1; g.addEventListener("scroll", scrollHint, { passive: true }); window.addEventListener("resize", scrollHint); }
    f.classList.toggle("more-r", g.scrollLeft + g.clientWidth < g.scrollWidth - 2);
  }
  // a column that says the same thing on every row of the day is not shown: SENSOR with one sensor,
  // TAGS with no tag anywhere (add one from the drawer, and the column comes back)
  function sensorsN() {
    var all = state.all || [], seen = null;
    for (var i = 0; i < all.length; i++) {
      var l = setList(all[i].sensorS);
      for (var j = 0; j < l.length; j++) { if (seen === null) seen = l[j]; else if (l[j] !== seen) return 2; }
    }
    return seen === null ? 0 : 1;
  }
  function renderRows(list) {
    var tb = document.getElementById("rows"); tb.innerHTML = "";
    var n = list.length, frag = document.createDocumentFragment();
    if (!n) {
      // the severity buttons are a filter too: without them here, "low" on a day with no low threats said the
      // DAY was empty. No check mark on an empty day - it read as "all clear", not "nothing recorded".
      var active = state.filters.length || state.input.trim() || state.sev != null;
      // ...and so are the switches and the hidden/whitelisted lists: a day they empty is not an empty day
      var why = [];
      if (state.denoise && state._noiseN) why.push(state._noiseN + " noise (denoise)");
      if (state.newOnly && state._oldN) why.push(state._oldN + " seen before (novel)");
      if (state.landedOnly && state._missN) why.push(state._missN + " not known to have got through (landed)");
      if (state._hidN && !state.showHidden) why.push(state._hidN + " hidden");
      if (state._wlN) why.push(state._wlN + " whitelisted");
      if (state._fpN) why.push(state._fpN + " false positive" + (state._fpN === 1 ? "" : "s"));
      tb.innerHTML = '<tr><td colspan="11" class="emptystate">' +
        (active ? 'No threats match the current filter' + (why.length ? ', but some that do are hidden: ' + why.join(", ") + '. <a href="#" data-all="1">Show them</a> or <a' : '. <a') + ' href="#" data-clear="1">' + (why.length ? 'clear' : 'Clear') + ' the filters</a>'
                : why.length ? 'All of this day\'s threats are hidden: ' + why.join(", ") + ' - see the count line above.'
                : state._building ? 'The trails are being downloaded, so nothing is detected yet. This takes a few minutes.'
                : state._blind && currentDate() === todayStr() ? esc(state._blind) + ' <a href="#" data-sens="1">See the sensors</a>'
                : 'No threats recorded for this day.' + (DEMO ? '' : ' <a href="#" data-prev="1">Previous day</a>')) + '</td></tr>';
      var cl = tb.querySelector("[data-clear]");
      if (cl) cl.onclick = function (e) { e.preventDefault(); state.filters = []; state.input = ""; state.sev = null; var f = document.getElementById("filter"); if (f) f.value = ""; state.page = 0; refresh(); };
      var al = tb.querySelector("[data-all]");
      if (al) al.onclick = function (e) { e.preventDefault(); state.showHidden = true; state.denoise = state.newOnly = state.landedOnly = false; if (state._fpN) state.showFp = true; refresh(); };
      var sn = tb.querySelector("[data-sens]");
      if (sn) sn.onclick = function (e) { e.preventDefault(); openSensors(); };
      var pv = tb.querySelector("[data-prev]");
      if (pv) pv.onclick = function (e) { e.preventDefault(); shiftDay(-1); };
      return;
    }
    var grid = document.getElementById("grid");
    grid.classList.toggle("one-sensor", sensorsN() <= 1);
    grid.classList.toggle("no-tags", !Object.keys(state.tags).some(function (k) { return state.tags[k]; }));
    whoAsked();
    for (var i = 0; i < n; i++) {
      var t = list[i], tc = TYPE_COLORS[t.type] || "#8A97AD", isH = !!state.hidden[t.uidc];
      var cls = sevClass(t.sev) + (isH || state.triage[t.uidc] === "fp" ? " ishidden" : state.triage[t.uidc] === "resolved" ? " isdone" : "") + (state.newUids[t.uidc] ? " isnew" : "");
      var hue = (murmur3(t.uidc, 7) >>> 0) % 360; var trg = state.triage[t.uidc];                                 // deterministic per-threat color
      // condense only REAL grouping parens; escaped \\( \\) are literal chars (legacy main.js:634) — never condensed
      // escaped \( \) are literal chars (legacy main.js:634); placeholders keep them out of grouping-paren detection
      var ftrailPH = ("" + t.trail).replace(HTTP_CODE_RE, "").replace(/\\\(/g, "\uE000").replace(/\\\)/g, "\uE001");   // the status is its own chip
      var ftrail = ftrailPH.replace(/\uE000/g, "(").replace(/\uE001/g, ")");   // full value (tooltip + copy)
      var allTags = tagsOf(t.uidc), tagHtml = allTags.slice(0, 2).map(function (tg) {
        return '<span class="tag" data-f="tag:' + esc(tg) + '">' + esc(tg) +
          '<span class="tx" data-untag="' + t.uidc + '|' + esc(tg) + '" title="Remove tag">×</span></span>';
      }).join("");
      if (allTags.length > 2) tagHtml += '<span class="tagmore" title="' + esc(allTags.join(", ")) + '\u2003open the detail panel to edit all of them">+' + (allTags.length - 2) + '</span>';
      var tr = document.createElement("tr"); tr.className = cls; tr.dataset.ri = i;
      tr.innerHTML =
        // severity leads: the threat id (a hash nobody reads) lives in the drawer; status, note and
        // hide ride along here instead of holding a column of their own
        '<td class="sev" data-l="severity"><div class="threatline"><span class="sev-bar"></span><span class="sev-tag">' + sevName(t.sev) + '</span>' +
          (TRIAGE_LABEL[trg] ? '<span class="trbadge tr-' + trg + '">' + TRIAGE_LABEL[trg] + '</span>' : '') +
          (getNote(t.uidc) ? '<span class="noteind" title="Has a note">' + icon("note", 12) + '</span>' : '') +
          '<button class="rowhide" data-hide="' + t.uidc + '" title="' + (isH ? "Show this threat again" : "Hide this threat") +
          '" aria-label="' + (isH ? "Show this threat again" : "Hide this threat") + '">' + icon(isH ? "restore" : "close", 12) + '</button>' +
          '</div></td>' +
        '<td class="mono muted" data-l="sensor">' + sensorCellSet(t.sensorS) + '</td>' +
        '<td data-l="events"><span class="count">' + t.count + '×</span></td>' +
        '<td class="sparkcol" data-l="sparkline">' + rowSpark(t.hours) + '</td>' +
        (function () { var rp = portDir(t) === "out";   // see svcPortHtml: the service port sits on the server's address
          // .ipport keeps an address and its port one unit: the phone layout spaces a cell's children apart
          var via = viaChip(t);
          return '<td data-l="source"' + (via ? ' class="has-via"' : '') + '><span class="ipport">' + ipCellSet(t.srcS, rp ? svcPortHtml(t, true) : '') + '</span>' + via + resolverChip(t) + '</td>' +
                 '<td data-l="destination"><span class="ipport">' + ipCellSet(t.dstS, (rp ? '' : svcPortHtml(t, false)) + protoSuffix(t.protoS)) + '</span></td>'; })() +
        '<td data-l="type"><span class="type" style="background:' + tc + ';color:#fff">' + esc(t.type) + '</span></td>' +
        '<td data-l="trail"><div class="cellflex">' + originGlyph(t.ref) + trailShown(t, ftrail) + httpChip(t) + outcomeChip(t) + '</div></td>' +
        '<td class="mono muted" data-l="info"><div class="cellflex">' +
          (function () { var ic = classOf(t.info, t.ref), desc = infoShown(("" + t.info).replace(RETRO_RX, "")), rm = RETRO_RX.exec(t.info);
            return (rm ? '<span class="retro-chip" data-hunt="' + esc(normTrail(t.trail)) + '" title="RETRO: seen on this network on ' + esc(rm[1]) + ', BEFORE this trail was listed. Found when the trail arrived. Click to hunt all history.">RETRO</span>' : '') +
                   (ic && ic !== "suspicious" ? '<span class="cls cls-' + ic + '" data-tip="' + ic + '" aria-label="' + ic + '">' + CLASS_ICON[ic] + '</span>' : '') +
                   '<span class="clip" data-tip="' + esc(t.info) + '">' + esc(desc) + '</span>'; })() + '</div></td>' +
        '<td class="mono muted" data-l="first seen" data-tip="first ' + esc(t.first.slice(0, 19)) + ' → last ' + esc(t.last.slice(0, 19)) +
          '  ·  span ' + durationStr(t.first, t.last) + '  ·  ' + t.count + ' events"><span class="reltime" data-ts="' + esc(t.first) + '">' + esc(firstShown(t.first)) + '</span></td>' +
        '<td class="tagcol" data-l="tags"><div class="tagcell">' + tagHtml +
          '<button class="tagadd" data-tag="' + t.uidc + '" title="Add tag">+tag</button></div></td>';
      frag.appendChild(tr);
    }
    tb.appendChild(frag);
    // One click, one action: anywhere on a row opens the drawer. The chips in it used to filter on a click,
    // so the TYPE column filtered and its neighbours opened, under the same pointer. Filtering is on the
    // right-click menu and on the drawer's own chips.
    tb.querySelectorAll("[data-hunt]").forEach(function (el) {
      el.onclick = function (e) { e.stopPropagation(); openHunt(_huntObservable(el.getAttribute("data-hunt")) || el.getAttribute("data-hunt")); };
    });
    // per-row hide / restore
    tb.querySelectorAll("[data-hide]").forEach(function (el) {
      el.onclick = function (e) { e.stopPropagation(); toggleHide(el.getAttribute("data-hide")); };
    });
    enrichIPs(); enrichFlags();
    // tags: remove (×) and add (+tag)
    tb.querySelectorAll("[data-untag]").forEach(function (el) {
      el.onclick = function (e) { e.stopPropagation(); var p = el.getAttribute("data-untag").split("|"); removeTag(p[0], p.slice(1).join("|")); };
    });
    tb.querySelectorAll("[data-tag]").forEach(function (btn) {
      btn.onclick = function (e) { e.stopPropagation(); openTagInput(btn); };
    });
  }
  function copyText(txt, el) {
    if (el) { el.classList.add("copied"); setTimeout(function () { el.classList.remove("copied"); }, 850); }  // instant feedback
    function execCopy() { try { var ta = document.createElement("textarea"); ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); ta.focus(); ta.select(); document.execCommand("copy"); ta.remove(); } catch (e) { } }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(txt).catch(execCopy); return; }
    } catch (e) { }
    execCopy();
  }
  // The row shows at most two tags and collapses the rest into "+N", so a threat with four tags had
  // two that could not be removed from anywhere in the UI (#19568). The detail panel edits the
  // whole set.
  function drawerTags(d, t) {
    var box = d.querySelector("#dwr_tags"); if (!box) return;
    var tags = tagsOf(t.uidc);
    var h4 = d.querySelector("#dwr_tags_h"); if (h4) h4.textContent = "Tags \u00b7 " + tags.length;
    box.innerHTML = tags.length
      ? tags.map(function (tg) {
          return '<span class="tag">' + esc(tg) + '<span class="tx" data-rm="' + esc(tg) + '" role="button" tabindex="0" title="Remove tag">' + icon("close", 9) + '</span></span>';
        }).join("")
      : '<span class="dwr-none">None</span>';
    box.querySelectorAll("[data-rm]").forEach(function (el) {
      el.onclick = function () { removeTag(t.uidc, el.getAttribute("data-rm")); drawerTags(d, t); };
    });
  }
  function openTagInput(btn) {
    var uid = btn.getAttribute("data-tag");
    var inp = document.createElement("input");
    inp.className = "taginput"; inp.maxLength = 24; inp.placeholder = "Tag…";
    btn.parentNode.replaceChild(inp, btn); inp.focus();
    function done(commit) { if (inp._done) return; inp._done = true; if (commit && inp.value.trim()) addTag(uid, inp.value); else refresh(); }
    inp.onkeydown = function (e) {
      if (e.key === "Enter") { e.preventDefault(); done(true); }
      else if (e.key === "Escape") { done(false); }
    };
    inp.onblur = function () { done(!!inp.value.trim()); };
  }
  // Someone is typing a tag into a row or has text of the table selected: a live event must not take it away.
  // For a minute after the last sign of it, so a selection left behind cannot stop the table.
  // And between a press and its release: a row replaced in between never got the click (one in six, on a live day).
  var _rowsUse = 0, _rowsPress = -5000;
  function rowsBusy() {
    var tb = document.getElementById("rows"), s = window.getSelection && getSelection(), ae = document.activeElement;
    if (tb && _now() - _rowsPress < 5000) return true;
    return !!tb && _now() - _rowsUse < 60000 && ((!!ae && ae.classList.contains("taginput") && tb.contains(ae)) || !!(s && !s.isCollapsed && tb.contains(s.anchorNode)));
  }
  function rowsLate() { if (state._late && !rowsBusy()) refresh(); }   // the repaint a busy table put off
  function highlightSel(scroll) {
    var tb = document.getElementById('rows'); if (!tb) return;
    var rows = state._pageRows || [];
    if (state.selIdx >= rows.length) state.selIdx = rows.length - 1;
    var rs = tb.querySelectorAll('tr');
    for (var i = 0; i < rs.length; i++) rs[i].classList.toggle('selrow', i === state.selIdx);
    var sel = rs[state.selIdx]; if (scroll && sel && sel.scrollIntoView) sel.scrollIntoView({ block: 'nearest' });
  }
  // One day change is one repaint. The day on screen stays (inert, dimmed if it lasts) until the new one can be
  // shown as it will remain: every event in, and what 'novel' hides known. Painting each step showed four screens
  // in 250 ms: a wiped table, the day without 'novel', its cards, then most of the rows gone again. Past HOLD_MS a
  // big day streams in as it arrives, but never before the history answers.
  var HOLD_MS = 400;
  function holdView(msg) {
    var h = state._hold = { data: false, slow: !state._painted };   // nothing on screen yet: nothing to hold on to
    if (h.slow) { setStatus(msg); return; }
    document.body.classList.add("dayload");
    setTimeout(function () { if (state._hold !== h) return; h.slow = true; if (state._rowsOf !== currentDate()) dropDay(); setStatus(msg); refresh(); }, HOLD_MS);
  }
  // nothing of the day before stays under the new date while it is waited for
  function dropDay() {
    state.all = []; state._pageRows = []; state._rowsOf = null; state.chart = null; _viewVer++; _dataVer++;
    ["stats", "chart_area", "pager", "hiddeninfo", "count"].forEach(function (id) { var e = document.getElementById(id); if (e) e.innerHTML = ""; });
    document.querySelectorAll("#sevfilter b").forEach(function (e) { e.textContent = ""; });
    document.title = "Maltrail";
  }
  function held() {
    var h = state._hold; if (!h) return false;
    var wait = state.newOnly && !state._seen && !state._seenErr;
    if (!h.data || wait || (state._partial && !h.slow)) {
      if (h.data && wait && h.slow) setStatus("Checking the 30 days before…");
      return true;
    }
    if (!h.slow && namesPending()) return true;
    state._hold = null; document.body.classList.remove("dayload");
    return false;
  }
  // The network names on the page about to show ("cloudflare"): arriving after it, they pushed its columns around.
  function namesPending() {
    var at = state.page * state.limit, ips = [];
    viewList().slice(at, at + state.limit).forEach(function (t) { ips.push(setList(t.srcS)[0], setList(t.dstS)[0]); });
    ips = ips.filter(function (ip) { return ip && isPubIP(ip); });
    enrichIPs(ips);
    return ips.some(function (ip) { return ipInfo[ip] === "pending"; });
  }
  function refresh(live) {   // live: new events on the day already shown, nobody asked for another view
    if (state.newOnly && state._seenFor !== currentDate()) loadSeen();
    var _was = state._hold;
    if (held()) return;
    state._painted = true;
    renderChips(); renderNewPill();
    var _sc = document.getElementById("search_clear"); if (_sc) _sc.style.display = state.input ? "" : "none";
    if (/country:/i.test(state.input + " " + state.filters.join(" "))) loadCC();
    var list = viewList();
    renderSevFilter();   // after viewList(): the denoise pill shows the count it just took
    // Cards + open chart follow the FILTERED set (filters only ever remove, so list < all == filtered). Rebuild the
    // aggregate from the filtered threats; skip the redraw when the filter set is unchanged (pagination / sort).
    var _filtered = list.length !== state.all.length;
    state.viewAgg = _filtered ? buildViewAgg(list) : state.agg;
    var _ssig = _filtered ? ("f" + statsFilterSig()) : ("all:" + (state.agg ? state.agg.threats.length : 0));
    // While a day streams in, keep the cards already shown (dimmed) instead of painting partial counts:
    // a 41k-event day read 1 -> 12,024 -> 41,000 within 0.6 s in Firefox, a wrong number for 0.3 s.
    var _st = document.getElementById("stats"), _hold = !!(state._partial && _st && _st.children.length);
    if (_st) _st.classList.toggle("loading", !!state._partial);   // first load: nothing to hold, so the partial shows, dimmed
    if (!_hold && _ssig !== state._statsSig) {
      state._statsSig = _ssig;
      if (_st && _st.children.length) _st.classList.remove("intro");   // the intro is for the first cards: replacements re-ran it (a second fade from 0 on first load)
      if (state.viewAgg) renderStats(state.viewAgg);
      if (state.chart) { var _oc = state.chart; state.chart = null; showChart(_oc); }   // redraw the open chart on the new set
    }
    var total = list.length, size = state.limit;
    var pages = Math.max(1, Math.ceil(total / size));
    if (state.page >= pages && !state._partial) state.page = pages - 1;   // half a day has fewer pages than the link asks for
    if (state.page < 0) state.page = 0;
    var startIdx = Math.min(state.page, pages - 1) * size;
    var pageRows = list.slice(startIdx, startIdx + size);
    var cnt = document.getElementById("count");
    var _dropped = state.agg && state.agg._dropped;
    if (cnt) cnt.textContent = (total === state.all.length ? state.all.length + (state.all.length === 1 ? " threat" : " threats")
                                                           : total + " of " + state.all.length + " threats, " + fmtN(state.viewAgg.events) + " of " + fmtN(state.agg.events) + " events")
                               + (state.streaming ? " · streaming…" : "")
                               + (_dropped ? " · +" + fmtK(_dropped) + " ungrouped (threat limit)" : "");
    var _tbase = "Maltrail" + (DEMO ? " (demo)" : "");
    document.title = state.all.length ? _tbase + " \u00b7 " + (total === state.all.length ? state.all.length + (state.all.length === 1 ? " threat" : " threats") : total + "/" + state.all.length) : _tbase;
    renderHiddenInfo(cnt);
    state._late = !!live && state._rowsDay === currentDate() && rowsBusy();   // the rows of another day are never kept: with a name selected, the 29th stood under the date of the 30th
    if (!state._late) {
      var selT = (state._pageRows || [])[state.selIdx], selAt = selT ? pageRows.indexOf(selT) : -1;
      if (selAt > -1) state.selIdx = selAt;   // the selection is a threat, not a line number
      state._pageRows = pageRows;
      renderRows(pageRows); scrollHint(); state._rowsDay = currentDate();
      renderPager(total, pages, startIdx);
      highlightSel();
    }
    document.querySelectorAll("thead th[data-key]").forEach(function (th) {
      var on = th.dataset.key === state.sortKey;
      th.classList.toggle("sort-asc", on && state.sortDir > 0);
      th.classList.toggle("sort-desc", on && state.sortDir < 0);
      th.setAttribute("aria-sort", on ? (state.sortDir > 0 ? "ascending" : "descending") : "none");
    });
    syncHash();
    if (_was && state._openChart && !state.chart) showChart(state._openChart);
    state.newUids = {};   // flash is one-time; the 'N new' pill (newCount) persists until cleared
  }
  function pageSeq(cur, pages) {  // 1-based page numbers with "…" gaps around the current page + ends
    var set = {}, out = [], prev = 0;
    [1, 2, pages - 1, pages, cur, cur + 1, cur + 2].forEach(function (p) { if (p >= 1 && p <= pages) set[p] = 1; });
    Object.keys(set).map(Number).sort(function (a, b) { return a - b; }).forEach(function (p) {
      if (p - prev > 1) out.push("…"); out.push(p); prev = p;
    });
    return out;
  }
  // scroll: only when invoked from the pager buttons (which sit at the bottom of the table) — and only if the
  // table top isn't already visible. Keyboard ←/→ paging passes scroll=false so it never yanks the viewport.
  function gotoPage(p, scroll) {
    state.page = p; refresh();
    if (!scroll) return;
    var g = document.querySelector(".grid-wrap"); if (!g) return;
    var r = g.getBoundingClientRect();
    if (r.top < 0 || r.top > window.innerHeight) g.scrollIntoView({ block: "start" });
  }
  function renderPager(total, pages, startIdx) {
    var pg = document.getElementById("pager"); if (!pg) return;
    if (total <= state.limit) { pg.innerHTML = ""; pg.style.display = "none"; return; }
    pg.style.display = "";
    var cur = Math.min(state.page, pages - 1), end = Math.min(total, startIdx + state.limit);
    var h = '<span class="pginfo">' + (startIdx + 1) + '–' + end + ' of ' + total + ' threats</span><span class="pgbtns">';
    h += '<button class="pgbtn" data-pg="prev"' + (cur <= 0 ? ' disabled' : '') + ' aria-label="Previous page">' + icon("prev", 14) + '</button>';
    pageSeq(cur + 1, pages).forEach(function (p) {
      h += p === "…" ? '<span class="pgdots">…</span>'
                     : '<button class="pgbtn pgnum' + (p - 1 === cur ? ' on' : '') + '" data-pg="' + (p - 1) + '">' + p + '</button>';
    });
    h += '<button class="pgbtn" data-pg="next"' + (cur >= pages - 1 ? ' disabled' : '') + ' aria-label="Next page">' + icon("next", 14) + '</button></span>';
    pg.innerHTML = h;
    pg.querySelectorAll("[data-pg]").forEach(function (b) {
      b.onclick = function () { var v = b.getAttribute("data-pg"); gotoPage(v === "prev" ? cur - 1 : v === "next" ? cur + 1 : +v, true); };
    });
  }
  // ---- IP enrichment via same-origin /check_ip (real mode only) ----
  // /check_ip returns {ipcat: "<provider/category>", worst_asns: "true|false", drop: "true|false"}; we tag each public IP cell with a
  // small category label + a malicious-ASN dot. Lazy + cached per IP so re-renders don't refetch.
  var ipInfo = {};   // ip -> {cat, worst} | "pending"
  function ipSpan(ip) {
    var a = aliasOf(ip);
    return '<span class="ip" data-ip="' + esc(ip) + '">' + (isPrivIP(ip) ? '<span class="lan" title="Local / private network">' + LAN_ICON + '</span>' : '') + (a ? '<span class="ipcat">' + esc(a) + '</span>' : '') + esc(ip) + '</span>';
  }
  // a threat compacts many events -> multi-value columns collapse to an ellipsis with the full list on hover + copy
  var PORT_NAMES = { "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns", "80": "http", "110": "pop3",
    "123": "ntp", "135": "rpc", "137": "netbios", "139": "netbios", "143": "imap", "161": "snmp", "389": "ldap",
    "443": "https", "445": "smb", "465": "smtps", "514": "syslog", "587": "smtp", "636": "ldaps", "993": "imaps",
    "995": "pop3s", "1080": "socks", "1433": "mssql", "1521": "oracle", "2049": "nfs", "3306": "mysql", "3389": "rdp",
    "4444": "metasploit", "5432": "postgres", "5900": "vnc", "6379": "redis", "8080": "http-alt", "8443": "https-alt",
    "9200": "elastic", "27017": "mongo" };
  function portLabel(p) { return PORT_NAMES[p] ? p + " (" + PORT_NAMES[p] + ")" : p; }
  // notable destination ports worth an eyeball in a threat alert: C2/RAT defaults + remote-access + cleartext
  var RISKY_PORTS = { "23": "Telnet, cleartext remote access", "445": "SMB, lateral movement", "1337": "Common backdoor",
    "3389": "RDP, remote access", "4444": "Metasploit / Meterpreter default", "5900": "VNC, remote access",
    "6666": "IRC botnet", "6667": "IRC C2", "9001": "Tor", "12345": "NetBus backdoor", "31337": "\"elite\" backdoor" };
  function riskyPort(p) { return RISKY_PORTS[p] || ""; }
  // A trail as the thing it names, for reading in the threat drawer: brackets GLUED to a trail mark which part
  // of one string matched - "1.2.3.4(/foo.bar)" is the URL 1.2.3.4/foo.bar, "(api).ipify.org" the name
  // api.ipify.org - and go; brackets after a SPACE at the end are annotations ("(HTTP 404)", a beacon's
  // resolved name, a CNAME's queried name, a user agent's detail) and stay; \( \) are literal and become ( ).
  // The stored trail stays in the tooltip.
  function readableTrail(trail) {
    var s = ("" + trail).replace(/\\\(/g, "\uE000").replace(/\\\)/g, "\uE001"), notes = "", m;
    while ((m = / \([^()]*\)$/.exec(s))) { notes = m[0] + notes; s = s.slice(0, m.index); }
    var lit = function (x) { return x.replace(/\uE000/g, "(").replace(/\uE001/g, ")"); };
    return lit(s.replace(/[()]/g, "")) + lit(notes);
  }
  // What the TRAIL column means. The sensor brackets the part of a value that VARIES and leaves bare the
  // common denominator a threat is grouped on (engine.js:normTrail drops the brackets to make the key).
  // Which of the two is the finding depends on who wrote it:
  //   a list hit (static, feed, custom): bare = the listed entry. "(api).ipify.org" is ipify.org seen as
  //     api.ipify.org, "(misc.example.com/admin.php)/ass.php" the web shell /ass.php (process.rs:bracket_around)
  //   a heuristic: bare = the host it happened on, bracketed = what was flagged. "203.0.113.9(/.env)" is
  //     a request for /.env, "(a8f3kq).com" a generated label; except a user agent, whose matched word is
  //     bare: "r00ts3c(-owned-you)", "virus (Mozilla/5.0 ...)" (process.rs:ua_trail)
  // The finding is shown in full colour, the rest dimmed. Annotations after a space at the end ("(HTTP 404)",
  // "(repo.mongodb.org)", a user agent's detail) are always the rest. Joined, the pieces are
  // readableTrail(trail): [[text, isRest], ...]
  function trailSegs(trail, ref, type) {
    var flip = /heuristic/i.test(ref || "") && type !== "UA" ? 1 : 0;   // a heuristic's finding is the bracketed part
    var s = ("" + trail).replace(/\\\(/g, "\uE000").replace(/\\\)/g, "\uE001"), notes = "", m, out = [], last = 0, re = /\(([^()]*)\)/g;
    var lit = function (x) { return x.replace(/\uE000/g, "(").replace(/\uE001/g, ")"); };
    while ((m = / \([^()]*\)$/.exec(s))) { notes = m[0] + notes; s = s.slice(0, m.index); }
    if (!/\([^()]*\)/.test(s)) flip = 0;   // nothing bracketed: the whole value is the finding
    var bare = function (x) { x = x.replace(/[()]/g, ""); if (x) out.push([lit(x), flip]); };
    while ((m = re.exec(s))) { bare(s.slice(last, m.index)); if (m[1]) out.push([lit(m[1]), 1 - flip]); last = re.lastIndex; }
    bare(s.slice(last));
    if (notes) out.push([lit(notes), 1]);
    return out;
  }
  function segsHtml(segs) {
    return segs.map(function (g) { return g[1] ? '<span class="tr-x">' + esc(g[0]) + '</span>' : esc(g[0]); }).join("");
  }
  var OUTCOME_TRAIL_RE = / \((?:connected|refused|no answer|NXDOMAIN|SERVFAIL|REFUSED|sinkholed|resolved)\b[^()]*\)$/;   // engine.js:OUTCOME_RE
  var ASKED_RE = / \(connected, asked for ([^()]+)\)$/;   // the server name in the client's TLS greeting (process.rs:asked_for)
  function askedFor(t) { var m = null; t.events.some(function (r) { return (m = ASKED_RE.exec(r[8])); }); return m ? m[1] : ""; }
  function trailShown(t, ftrail) {
    // parsed from t.trail, never ftrail: ftrail has the literal \( turned into a real bracket
    var strip = function (x) { return ("" + x).replace(HTTP_CODE_RE, "").replace(ASKED_RE, " ($1)").replace(OUTCOME_TRAIL_RE, ""); };   // both are chips of their own
    // the name searched for stands in the row, also when the threat is named after another one of its names
    var trail = t.trail, q = state.input.trim().toLowerCase(), has = function (x) { return readableTrail(x).toLowerCase().indexOf(q) > -1; };
    if (q && !has(trail)) { var hit = t.events.find(function (r) { return has(r[8]); }); if (hit) { trail = hit[8]; ftrail = strip(trail); } }
    var segs = trailSegs(strip(trail), t.ref, t.type), shown = readableTrail(strip(trail)), seen = {}, n = 0, more = [];
    for (var i = 0; i < t.events.length; i++) {
      var r = readableTrail(strip(t.events[i][8]));
      if (!seen[r]) { seen[r] = 1; n++; if (r !== shown && more.length < 20) more.push(r); }
    }
    // Every piece is its own flex item, and in a narrow column they give way in this order: a HOST in
    // front of a path ("w…/.git/config": the host is what twelve scans of one server share), then the
    // rest of the context ("mi…/ass.php"), the matched part last
    var sl = shown.indexOf("/"), host = sl > 0 && shown.slice(0, sl).indexOf(" ") < 0 ? sl : 0, at = 0, parts = [];
    // ...unless what follows is cut anyway (a whole exploit body): "1… / (POST ---" gave up the address for nothing
    var g1 = shown.length - host > 48 ? "tr-g0" : "tr-g1";
    segs.forEach(function (g) {
      var cut = Math.max(0, Math.min(g[0].length, host - at));
      if (cut) parts.push([g[0].slice(0, cut), g[1], g1]);
      if (cut < g[0].length) parts.push([g[0].slice(cut), g[1], g[1] ? "tr-g2" : "tr-g3"]);
      at += g[0].length;
    });
    return '<span class="trail" data-tip="' + esc(ftrail) + '">' + parts.map(function (g) {
        return '<span class="' + g[2] + (g[1] ? ' tr-x' : '') + (g[0].length > 2 && g[2] !== "tr-g3" ? ' tr-min' : '') + '">' + esc(g[0]) + '</span>'; }).join("") + '</span>' +
      (n > 1 ? '<span class="morechip" data-tip="' + esc((n - 1) + " more:\n" + more.join("\n") + (n - 1 > more.length ? "\n…" : "")) + '">+' + (n - 1) + '</span>' : '');
  }
  // behind a CDN or reverse proxy: the source shown is the client (engine.js:fwdClient), the edge it came through is said here
  function viaChip(t) {
    var edges = {}, n = 0;
    for (var i = 0; i < t.events.length; i++) {
      var s0 = "" + t.events[i][2], c = s0.indexOf(",");
      if (c > 0 && !edges[s0.slice(0, c)]) { edges[s0.slice(0, c)] = 1; n++; }
    }
    if (!n) return "";
    var l = Object.keys(edges);
    return '<span class="via" data-tip="' + esc("Came through a CDN or proxy (" + n + (n === 1 ? " edge" : " edges") + "): " + l.slice(0, 8).join(", ") + (n > 8 ? ", …" : "") +
           "\nthe source shown is the client its forwarded-for header named") + '">via proxy</span>';
  }
  function protoSuffix(s) {
    var l = setList(s).filter(function (p) { return p && p !== "-"; }); if (!l.length) return "";
    if (l.length > 1) return "";   // several protocols: the drawer lists them
    return '<span class="proto-suf">/' + esc(l[0].toLowerCase()) + '</span>';   // a label, not a target: a click on it opens the drawer like the rest of the row
  }
  // The network's own DNS resolver (a Pi-hole, the router): every DNS threat then names IT as the source, and the
  // host that asked is only in the resolver's query log. Recognised as the one private source that sends most of
  // the day's DNS threats to port 53 upstream, and that another device asks. Without the second, the infected
  // workstation behind a day's 89 lookups was "your DNS resolver", and its own lookups were hidden. Less than most will
  // do for one that asks the internet: a Pi-hole's one lookup beside a phone's four read "no connection".
  function dnsResolver() {
    var all = state.all || [], n = 0, by = {}, asked = {}, up = {};
    for (var i = 0; i < all.length; i++) {
      var t = all[i]; if (t.type !== "DNS" || !isPrivIP(t.src) || setList(t.dportS).indexOf("53") < 0) continue;
      n++; by[t.src] = (by[t.src] || 0) + 1;
      setList(t.dstS).forEach(function (ip) { if (ip !== t.src) asked[ip] = 1; if (isPubIP(ip)) up[t.src] = 1; });
    }
    // one that is asked and asks the internet itself is a resolver, however few its threats
    var best = null;
    for (var k in by) if (asked[k] && (up[k] || by[k] >= 2 && by[k] * 3 >= n * 2) && (!best || by[k] > best.n || by[k] === best.n && k < best.ip)) best = { ip: k, n: by[k], all: n };
    return best;
  }
  function resolverChip(t) {
    var r = state._resolver; if (!r || t.src !== r.ip) return "";
    return '<span class="via" data-tip="' + esc("Looks like your network's DNS resolver (" + r.n + " of " + r.all + " DNS threats come from it)\n" +
           "the device that asked is in the resolver's query log (e.g. Pi-hole: Query Log, search the domain)") + '">DNS resolver</span>';
  }
  function ellSpan(list, titleList) {
    var n = list.length;
    var title = n + (n === 1 ? " value:\n" : " values:\n") + (titleList || list).join(", ");   // hover lists them; the drawer has them to copy
    return '<span class="ell" data-tip="' + esc(title) + '">' + (n > 1 ? '+' + (n - 1) : '…') + '</span>';   // shown after the first value: how many MORE
  }
  // several values: the first one, then how many in all (hover lists them)
  // (port: goes right after the address, before the count: "8.8.8.8 +1:53" read as a port of the +1)
  function ipCellSet(s, port) { var l = setList(s); return !l.length ? port || "" : ipSpan(l[0]) + (port || "") + (l.length > 1 ? ellSpan(l) : ""); }
  function sensorCellSet(s) { var l = setList(s); return !l.length ? "" : l.length === 1 ? '<span class="mono sensor">' + esc(l[0]) + '</span>' : '<span class="mono sensor">' + esc(l[0]) + '</span>' + ellSpan(l); }
  // Which port to SHOW/FILTER for a threat + the direction the FLAGGED traffic flowed relative to it. The chosen
  // port is the SERVICE (triggering) side; the arrow is then FACTUAL — it just reports whether that port is the
  // dst of the logged packet (traffic went INTO it: a request/attack, "in", glyph ←) or the src (traffic came
  // OUT of it: a reply, "out", glyph ↩). Service side is decided, in order of soundness:
  //   1) an IP:port trail names the exact triggering port + endpoint -> compare its IP to src/dst (any port size)
  //   2) a recognised well-known service port (53/80/443/8080/…) -> that side is the service
  //   3) the side that is not an ephemeral port; else the destination (a request, portInfo step 4)
  // Examples: SQL-inj request to 200:8080 -> "8080 ←"; sinkhole DNS *reply* from :53 -> "53 ↩"; malware-domain
  // DNS *query* to :53 -> "53 ←"; connection to C2 bad:54321 (IPORT trail) -> "54321 ←".
  var WELLKNOWN = { "20": 1, "21": 1, "22": 1, "23": 1, "25": 1, "53": 1, "67": 1, "68": 1, "69": 1, "80": 1, "110": 1, "123": 1, "135": 1, "137": 1, "138": 1, "139": 1, "143": 1, "161": 1, "162": 1, "389": 1, "443": 1, "445": 1, "465": 1, "514": 1, "587": 1, "636": 1, "993": 1, "995": 1, "1080": 1, "1433": 1, "1521": 1, "3128": 1, "3306": 1, "3389": 1, "5060": 1, "5432": 1, "5900": 1, "6379": 1, "6667": 1, "8000": 1, "8080": 1, "8118": 1, "8443": 1, "8888": 1, "9200": 1, "27017": 1 };
  var EPHEMERAL_MIN = 32768;   // OS-assigned client ports live here (Linux 32768-60999, IANA 49152+); a service port is below it
  // Who is the server, as a decision table: the first rule that answers decides. A rule sees both ports and
  // where the trail's own address sits, and says "in" (a request: the destination is the server) or "out" (a
  // reply: the source is). STRONG rules read evidence that flips with the packet's direction, so a packet
  // and its mirror image (endpoints swapped) always get opposite answers from them; the two defaults cannot
  // tell a packet from its reverse and say "request". tests/test_frontend.py holds the table to that, to
  // every rule being reachable, and to the rows tripice showed wrong before it existed (2026-11-30):
  // scanners sending from :800/:8000 into a torrent client's :13081, a listed QUIC server answering from
  // :443 to 26 ephemeral ports, a peer connecting from :2911 that "lower port = service" called a reply.
  var PORT_RULES = [
    { name: "the trail names the server (ip:port)", strong: true,
      fn: function (c) { return c.tp === "dst" ? "in" : c.tp === "src" ? "out" : null; } },
    { name: "a privileged port and an ephemeral one", strong: true,
      fn: function (c) { return c.sp < 1024 && c.dp >= EPHEMERAL_MIN ? "out" : c.dp < 1024 && c.sp >= EPHEMERAL_MIN ? "in" : null; } },
    { name: "a listed host: a request", strong: false,   // its own port says nothing (scanners send from :800)
      fn: function (c) { return c.listed ? "in" : null; } },
    { name: "a known service port on one side", strong: true,
      fn: function (c) { return c.dSvc && !c.sSvc ? "in" : c.sSvc && !c.dSvc ? "out" : null; } },
    { name: "an ephemeral port on one side", strong: true,
      fn: function (c) { return c.sEph && !c.dEph ? "in" : c.dEph && !c.sEph ? "out" : null; } },
    { name: "nothing to go on: a request", strong: false,
      fn: function () { return "in"; } }
  ];
  var TRAIL_NOTES_RE = /(?: \([^()]*\))+$/;   // the annotations at a trail's end: " (cdn.example.com) (HTTP 404)"
  function portRule(src, sport, dst, dport, trail) {
    var sp = parseInt(sport, 10), dp = parseInt(dport, 10);
    if (!(sp > 0 && dp > 0)) return null;   // a portless side (ICMP etc.): no server port to name
    trail = ("" + trail).replace(TRAIL_NOTES_RE, "");   // "1.2.3.4:443 (c2.example)" names 1.2.3.4:443 all the same
    var m = trail.match(/^\[?(.*?)\]?:(\d+)$/);
    var c = { sp: sp, dp: dp, tp: m ? (m[1] === dst ? "dst" : m[1] === src ? "src" : "") : "",
              listed: !m && (trail === src || trail === dst),
              sSvc: sp < 1024 || !!WELLKNOWN[sport], dSvc: dp < 1024 || !!WELLKNOWN[dport],
              sEph: sp >= EPHEMERAL_MIN, dEph: dp >= EPHEMERAL_MIN };
    for (var i = 0; i < PORT_RULES.length; i++) {
      var d = PORT_RULES[i].fn(c);
      if (d) return { dir: d, rule: PORT_RULES[i] };
    }
  }
  function portInfo(t) {
    var r = portRule(t.src, t.sport, t.dst, t.dport, t.trail);
    if (!r) { var haveS = parseInt(t.sport, 10) > 0; return { set: haveS ? t.sportS : t.dportS, dir: "", rule: "" }; }
    return { set: r.dir === "in" ? t.dportS : t.sportS, dir: r.dir, rule: r.rule.name };
  }
  function displayPortSet(t) { return portInfo(t).set; }
  function portDir(t) { return portInfo(t).dir; }
  // Risk score for the DEFAULT ("severity" column) ordering. Severity dominates (a band each 1000 wide) so a high
  // never sorts below a medium; WITHIN a band, active-compromise language lifts a quiet threat above loud ambient
  // noise (a scanner hammering a port shouldn't bury one C2 beacon). Volume is a log-scaled, capped tiebreak only.
  var RISK_HOT = /\b(c2|cnc|cobalt|beacon|trojan|ransom|sinkhole|dga|malware|infect(?:ed|ion)?|exfil|backdoor|rat|apt|stealer|botnet|loader|dropper|phish)\b/;
  var RISK_NOISE = /\b(scan|scanner|reputation|attacker|crawler|bruteforce|brute[-\s]?force|mass|spam|probe|honeypot)\b/;
  // Memoized, because this is called from INSIDE the sort comparator - twice per comparison. On a
  // busy day that is ~150k calls per sort, each building a concatenated lowercased string and
  // running two regexes over it, and "severity" is the DEFAULT column, so every page-flip, sort and
  // keystroke paid for it. The text half (sev/type/info/trail) is written once when the threat is
  // created and never again; only `count` moves, and only when live merges new events in - so
  // keying the memo on count is not an approximation, it is exact, and it invalidates itself.
  // Same arithmetic in the same order as before: identical scores, identical ordering.
  function riskOf(t) {
    if (t._riskN === t.count) return t._risk;
    var s = t._riskT;
    if (s === undefined) {
      s = (t.sev || 1) * 1000;
      var hay = (("" + (t.type || "")) + " " + (t.info || "") + " " + (t.trail || "")).toLowerCase();
      if (RISK_HOT.test(hay)) s += 400;
      if (RISK_NOISE.test(hay)) s -= 250;
      t._riskT = s;
    }
    t._riskN = t.count;
    return (t._risk = s + Math.min(90, Math.log(1 + (t.count || 1)) * 15));
  }
  // inline SVG arrows (not Unicode glyphs, whose vertical position is font-dependent — Firefox rendered → / ← below
  // the text's middle). An SVG is centered by construction, so vertical-align:middle aligns it on the port text in
  // every browser. ← = the traffic INTO this port was flagged; → = the traffic OUT of this port was flagged.
  function _arrowSVG(paths) { return '<svg class="dir-arrow" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + '</svg>'; }
  // Who is the server: the service port (portInfo) sits on the address that owns it - "64.110.80.170 |
  // 192.168.0.200:80" is a client and a server:port, "9.9.9.9:53 ↩ | 10.66.66.66" the server's reply.
  // Source and destination stay as logged; only where the port lands and the reply mark come from the
  // port heuristics, and the client's port is in the tooltip, so a wrong guess leaves the evidence one
  // hover away. Chosen over six alternatives prototyped and rated on tripice rows (2026-11-30); the old
  // free PORT column was read backwards on the one row that mattered most. (A "→" leading every
  // destination was tried and dropped: an arrow that points the same way on every row says nothing.)
  var REPLY_SVG = _arrowSVG('<polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/>');
  var REPLY_TIP = "reply: this packet is the server answering";
  function svcPortHtml(t, reply) {
    var all = setList(displayPortSet(t)), l = all.filter(function (p) { return p && p !== "…" && p !== "-"; });      // "-" is a retro hit
    if (!l.length) return "";
    var client = setList(reply ? t.dportS : t.sportS), rk = l.map(riskyPort).filter(Boolean);
    var tip = ["server port" + (l.length > 1 ? "s " : " ") + l.map(portLabel).join(", ")];
    if (client.length) tip.push("client port" + (client.length > 1 ? "s " : " ") + client.join(", "));
    if (reply) tip.push(REPLY_TIP);
    tip.push("how: " + portInfo(t).rule);
    if (rk.length) tip.push(rk.join("; "));
    return '<span class="svcport' + (rk.length ? ' risky' : '') + '" data-f="port:' + esc(l[0]) + '" data-tip="' + esc(tip.join("\n")) + '">:' +
           esc(l.slice(0, 2).join(",")) + (l.length > 2 || all.length > l.length ? "…" : "") + '</span>' +
           (reply ? '<span class="reply-mark" data-f="dir:out" title="' + REPLY_TIP + '">' + REPLY_SVG + '</span>' : '');
  }
  // The server's HTTP status for a flagged request, where the sensor saw the answer on that connection: the
  // trail ends " (HTTP 404)" (sensor process.rs:http_response). Shown as a plain chip, deliberately not
  // coloured or rated: plenty of servers answer 200 to anything, so the code is a fact to read, not a verdict.
  var HTTP_CODE_RE = / \(HTTP (\d{3})\)$/;
  function facts(t) { return t.facts ? t.facts.split(",") : []; }   // engine.js:addFact, over every event
  function httpCodes(t) { return facts(t).filter(function (f) { return /^\d{3}$/.test(f); }).sort(); }
  // What came of an outbound hit, the most telling first: one lookup that connected outweighs a day of NXDOMAINs.
  var OUTCOMES = ["connected", "resolved", "no-connection", "blocked", "sinkholed", "refused", "no-answer", "nxdomain", "servfail", "dns-refused"];
  var OUTCOME_TIP = { "connected": "The host reached the listed address (or an address the listed name resolved to)",
                      "no-connection": "The name resolved, but the host did not contact the address within 10 s",
                      "blocked": "The name was answered with 0.0.0.0, as a DNS filter (Pi-hole) does",
                      "sinkholed": "The name resolves to a sinkhole: the infrastructure was taken down",
                      "refused": "The listed address answered with a reset", "no-answer": "The listed address never answered",
                      "nxdomain": "The name does not exist", "servfail": "The resolver failed to answer", "dns-refused": "The DNS server refused to answer",
                      "via-resolver": "Your DNS resolver looked the name up for a client. The client connects, not the resolver, so whether it did is not known here: the resolver's query log names the client" };
  function outcomes(t) { var f = facts(t); return OUTCOMES.filter(function (o) { return f.indexOf(o) > -1; }); }
  function shownOutcomes(t) {
    var l = outcomes(t);
    if (l[0] !== "connected" && !httpCodes(t).length && spoke(t)) l = ["connected"].concat(l.filter(function (o) { return o !== "no-connection"; }));
    // the network's resolver asked on a client's behalf: the client connects, never the resolver, so its
    // "no connection" is no evidence either way (it read "DNS resolver · no connection" on every lookup)
    if (!isResolver(t)) return l.filter(function (o) { return o !== "resolved"; });     // no chip: nothing is known
    var hit = (state._askedBy || {})[t.uidc];
    return l.map(function (o) { return o !== "no-connection" && o !== "resolved" ? o : hit ? "connected" : "via-resolver"; })
            .filter(function (o, i, a) { return a.indexOf(o) === i; });
  }
  // Who the resolver asked for. A lookup through the network's resolver is followed, when the client goes
  // ahead, by that client's own flagged event for the same name (its TLS SNI or HTTP Host) to the address
  // it was given: the Pi-hole looked up a name and another host opened TLS to the answer
  // 0.14 s later, while the lookup's trail said "no connection" (the sensor waits for the RESOLVER to
  // connect, which it never does). Same name, another local host, within the sensor's 10 s wait.
  var ASK_WAIT_SECS = 10;   // state.rs:CONNECT_WAIT_SECS
  function evSec(ts) {
    var m = /(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d(?:\.\d+)?)/.exec(ts);
    return m ? Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5]) / 1000 + parseFloat(m[6]) : NaN;
  }
  function askedBy() {
    var r = state._resolver, all = state.all || [], out = {}; if (!r) return out;
    var same = new Map();
    all.forEach(function (t) { E.trailsOf(t).forEach(function (nt) { var l = same.get(nt); if (l) l.push(t); else same.set(nt, [t]); }); });
    var name = function (x) { return readableTrail(("" + x).replace(HTTP_CODE_RE, "").replace(OUTCOME_TRAIL_RE, "")).toLowerCase(); };
    all.forEach(function (t) {
      if (t.src !== r.ip || t.type !== "DNS") return;
      var looks = [], met = new Set();
      t.events.forEach(function (e) { if (/^(no-connection|resolved)$/.test(E.factOf(e[8]))) looks.push([evSec(e[0]), name(e[8])]); });
      if (!looks.length) return;
      E.trailsOf(t).forEach(function (nt) { (same.get(nt) || []).forEach(function (u) { met.add(u); }); });
      met.forEach(function (u) {   // not all: 3,000 lookups on a day of 23,000 threats froze the page for 5 s
        if (u === t || u.src === r.ip || !isPrivIP(u.src)) return;
        u.events.forEach(function (e) {
          if (/\b53\b/.test(e[3] + "," + e[5])) return;   // it asked for the name too, which is no connection
          var at = evSec(e[0]), n = name(e[8]);
          looks.forEach(function (l) {
            var dt = at - l[0];
            if (dt >= 0 && dt <= ASK_WAIT_SECS && n === l[1] && !(out[t.uidc] && out[t.uidc].dt <= dt))
              out[t.uidc] = { src: e[2], dst: e[4], dport: e[5], dt: dt, name: n };
          });
        });
      });
    });
    return out;
  }
  // both walk the whole day: once per change of the data, not on every page, sort and filter
  function whoAsked() {
    if (state._askVer === _dataVer && state._askN === (state.all || []).length) return;
    state._askVer = _dataVer; state._askN = (state.all || []).length; state._resolver = dnsResolver(); state._askedBy = askedBy(); state._echo = echoes(); state._mine = E.visited(state.all || []);
  }
  // Rows that only repeat another one, noise for denoise: the resolver looking up what a device has a row of its own
  // for (its question, or the connection that followed), and the user agent of a request whose URL was flagged as well.
  function echoes() {
    var r = state._resolver, all = state.all || [], out = {}, asks = new Map(), urls = new Set();
    var name = function (x) { return readableTrail(("" + x).replace(HTTP_CODE_RE, "").replace(OUTCOME_TRAIL_RE, "")).toLowerCase(); };
    var conn = function (e) { return [E.fwdClient(e[2]), e[3], e[4], e[5]].join(); };
    var whole = function (t) { return t.events.length && t.events.length < 500; };   // past that the rest is not here
    all.forEach(function (t) {
      if (t.type === "URL") t.events.forEach(function (e) { urls.add(conn(e)); });
      if (r && t.src !== r.ip && isPrivIP(t.src)) t.events.forEach(function (e) {
        var n = name(e[8]), l = asks.get(n); if (l) l.push(evSec(e[0])); else asks.set(n, [evSec(e[0])]);
      });
    });
    all.forEach(function (t) {
      if (t.type === "UA" && whole(t) && t.events.every(function (e) { return urls.has(conn(e)); })) out[t.uidc] = 1;
      if (r && t.type === "DNS" && t.src === r.ip && whole(t) && t.events.every(function (e) {
        var at = evSec(e[0]); return (asks.get(name(e[8])) || []).some(function (x) { return x - at >= -3 && x - at <= ASK_WAIT_SECS; });
      })) out[t.uidc] = 1;
    });
    return out;
  }
  function isResolver(t) { var r = state._resolver; return !!(r && t.src === r.ip); }
  function askedTxt(h) {
    return "your DNS resolver looked " + h.name + " up for " + h.src + ", which connected to " + h.dst + (h.dport ? ":" + h.dport : "") +
           " " + (h.dt < 1 ? h.dt.toFixed(2) : h.dt.toFixed(1)) + " s later (its own event for the same name)";
  }
  function viaResolver(t, trail) { return isResolver(t) ? ("" + trail).replace(/, no connection\)$/, ")") : trail; }
  function outcomeChip(t) {
    var l = shownOutcomes(t); if (!l.length) return "";
    var hit = isResolver(t) && (state._askedBy || {})[t.uidc];
    return '<span class="httpcode outcome" data-f="outcome:' + esc(l[0]) + '" title="' + esc(l.map(function (o) {
             return o.replace("-", " ") + ": " + (o === "connected" && hit ? askedTxt(hit) : OUTCOME_TIP[o]); }).join("\n")) +
           '">' + esc(l[0] === "via-resolver" ? "resolved" : l[0].replace("-", " ")) + (l.length > 1 ? " +" + (l.length - 1) : "") + '</span>';
  }
  function httpChip(t) {
    var l = httpCodes(t); if (!l.length) return "";
    return '<span class="httpcode" data-f="http:' + esc(l[0]) + '" title="The server answered HTTP ' + esc(l.join(", ")) +
           ' - what it said, not whether the attack worked (many servers answer 200 to anything)">' + esc(l.join("\u00b7")) + '</span>';
  }
  function isPubIP(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;          // IPv4 only (dst domains live in the trail col)
    if (/^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|255\.)/.test(ip)) return false;
    return true;
  }
  function applyIPInfo(ip) {
    var info = ipInfo[ip]; if (!info || info === "pending") return;
    var sel = document.querySelectorAll('#rows .ip[data-ip="' + cssEsc(ip) + '"]');
    for (var i = 0; i < sel.length; i++) {
      var c = sel[i]; if (c._enriched) continue; c._enriched = true;
      if (info.cat && !c.querySelector(".ipcat")) { var s = document.createElement("span"); s.className = "ipcat auto"; s.textContent = info.cat; var ic = c.querySelector(".flag,.lan"); c.insertBefore(s, ic ? ic.nextSibling : c.firstChild); }   // after the flag, whichever lookup answers first
      if (info.worst) { var w = document.createElement("span"); w.className = "worstasn"; w.title = "Malicious ASN"; c.appendChild(w); }
      // A second, independent verdict: Spamhaus lists the NETBLOCK, worst_asns the ASN. Two dots
      // rather than one merged badge, so an address in both shows both (#19598).
      if (info.drop) { var d = document.createElement("span"); d.className = "droplist"; d.title = "Rogue network (Spamhaus)"; c.appendChild(d); }
    }
  }
  function enrichIPs(ips) {   // the addresses given, else those in the table
    if (DEMO) return;
    var want = {};
    (ips || Array.prototype.map.call(document.querySelectorAll("#rows .ip[data-ip]"), function (c) { return c.getAttribute("data-ip"); }))
      .forEach(function (ip) { if (isPubIP(ip)) want[ip] = 1; });
    Object.keys(want).forEach(function (ip) {
      if (ipInfo[ip] !== undefined) { applyIPInfo(ip); return; }
      ipInfo[ip] = "pending";
      fetch("/check_ip?address=" + encodeURIComponent(ip), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          ipInfo[ip] = j ? { cat: (j.ipcat || ""), worst: j.worst_asns === "true", drop: j.drop === "true" } : { cat: "", worst: false, drop: false };
          // offline GeoIP fallback: if RIPE hasn't supplied a country (air-gapped -> /ripe answers 204), use the
          // country from our local RIR table so the flag still shows. /check_ip needs no internet at all.
          if (j && j.country && !(ripe[ip] && ripe[ip].cc)) { ripe[ip] = ripe[ip] || { t: +new Date() }; ripe[ip].cc = j.country.toLowerCase(); applyRipe(ip); }
          applyIPInfo(ip); refreshTipFor(ip);
        })
        .catch(function () { ipInfo[ip] = { cat: "", worst: false, drop: false }; })
        .then(function () { if (state._hold) refresh(); });   // the page is waiting for its names
    });
  }

  // ---- RIPE geolocation + ASN enrichment: country flags + hover tooltip (like the legacy UI) ----
  // Queried through the server's /ripe endpoint (same-origin fetch), NOT from the browser. This used to inject a
  // JSONP <script> per IP at stat.ripe.net, which is why the shipped CSP had to allow script-src from that origin --
  // third-party code executing in the page that shows the alerts, for a flag and a tooltip. The server proxies and
  // caches the lookup instead, so script-src is 'self' again. Air-gapped installs: /ripe answers 204 -> no flag,
  // everything else keeps working. Results still cached in localStorage for 7 days, so a reload asks for nothing.
  var RIPE_TTL = 7 * 864e5;
  var ripe = (function () {
    var o = lsGet("mt_ripe", {}); if (!o || typeof o !== "object") return {};
    var now = +new Date(), out = {};
    for (var k in o) if (o[k] && o[k].t && (now - o[k].t) < RIPE_TTL) out[k] = o[k];
    return out;
  })();
  function saveRipe() { lsSet("mt_ripe", ripe); }
  function flagEmoji(cc) {   // 2-letter country code -> regional-indicator emoji (zero assets, offline-friendly)
    if (!cc || !/^[a-z]{2}$/i.test(cc)) return "";
    cc = cc.toUpperCase();
    return String.fromCodePoint(0x1F1E6 + cc.charCodeAt(0) - 65) + String.fromCodePoint(0x1F1E6 + cc.charCodeAt(1) - 65);
  }
  var _regionNames;
  function countryName(cc) {
    if (!cc) return "";
    try {
      if (_regionNames === undefined) _regionNames = (typeof Intl !== "undefined" && Intl.DisplayNames) ? new Intl.DisplayNames(["en"], { type: "region" }) : null;
      if (_regionNames) return _regionNames.of(cc.toUpperCase()) || cc.toUpperCase();
    } catch (e) {}
    return cc.toUpperCase();
  }
  // capped queue: a dense page can want hundreds of distinct IPs, and firing every lookup at once is a request storm
  // against our own server (which then serialises them at RIPEstat anyway). Queue + run RIPE_MAX at a time.
  var _ripeQ = [], _ripeActive = 0, RIPE_MAX = 6;
  // Air-gap circuit breaker: /ripe answers 204 when the server cannot reach RIPEstat (or when the operator set
  // DISABLE_RIPE_LOOKUPS), and failures are NOT cached client-side (only country codes are) -> without this, every
  // reload would re-ask for every visible IP. After a few consecutive non-answers we conclude "no enrichment here"
  // and stop asking for the session; a single success resets it. The server keeps its own short negative cache, so
  // even the requests we do make are cheap.
  var _ripeFails = 0, _ripeDead = false, RIPE_FAIL_LIMIT = 3;
  function ripeQuery(kind, ip, cb) { if (_ripeDead) { try { cb(null); } catch (e) {} return; } _ripeQ.push([kind, ip, cb]); _ripePump(); }
  function _ripePump() { while (!_ripeDead && _ripeActive < RIPE_MAX && _ripeQ.length) { var it = _ripeQ.shift(); _ripeActive++; _ripeRun(it[0], it[1], it[2]); } }
  function _ripeRun(kind, ip, cb) {
    var done = false;
    function finish(data) {
      if (done) return; done = true;
      if (data) _ripeFails = 0;                                                        // success -> reset the breaker
      else if (++_ripeFails >= RIPE_FAIL_LIMIT) { _ripeDead = true; _ripeQ.length = 0; }   // give up for this session
      try { cb(data); } catch (e) {}
      _ripeActive--; _ripePump();
    }
    var to = setTimeout(function () { finish(null); }, 8000);   // a hung lookup must not stall the queue
    fetch("/ripe?kind=" + encodeURIComponent(kind) + "&address=" + encodeURIComponent(ip), { credentials: "same-origin" })
      .then(function (r) { return (r.ok && r.status !== 204) ? r.json() : null; })      // 204 = server could not answer
      .then(function (j) { clearTimeout(to); finish(j); })
      .catch(function () { clearTimeout(to); finish(null); });
  }
  // Real countries for the demo's addresses, generated by sensor/tools/gen_demo_js.py from the same
  // RIR tables the server geolocates with. This replaced hashing the address into a 20-country list,
  // which published 8.8.8.8 as Sweden and 8.8.4.4 as Iran. An address absent from the table has no
  // country - RFC 1918 and RFC 5737 space belongs to nowhere - and gets no flag rather than a made-up one.
  var DEMO_GEO = (function () { try { return (typeof window.getDemoGeo === "function") ? window.getDemoGeo() : {}; } catch (e) { return {}; } })();
  var _geoInflight = {}, _asnInflight = {};
  // proactive: country flag only (1 request per IP, cached). Demo fabricates so flags show offline/in the artifact.
  function ripeGeo(ip) {
    var r = ripe[ip]; if (r && r.cc != null) { applyRipe(ip); return; }
    if (_geoInflight[ip]) return; _geoInflight[ip] = 1;
    if (DEMO) { ripe[ip] = ripe[ip] || { t: +new Date() }; ripe[ip].cc = DEMO_GEO[ip] || ""; applyRipe(ip); refreshTipFor(ip); return; }
    ripeQuery("geo", ip, function (j) {   // /ripe does the RIPEstat call and the parsing; "" when it could not
      var cc = ""; try { cc = (j.cc || "").toLowerCase(); } catch (e) {}
      ripe[ip] = ripe[ip] || {}; ripe[ip].cc = cc || ripe[ip].cc || "";   // RIPE has no country for an anycast address: keep the registry's, or the flag went at the next redraw
      ripe[ip].t = +new Date(); saveRipe(); applyRipe(ip); refreshTipFor(ip);
    });
  }
  // lazy: ASN + holder, fetched only when a tooltip opens for the IP (cached)
  function ripeAsn(ip) {
    var r = ripe[ip]; if (r && r.asn != null) return;
    if (_asnInflight[ip]) return; _asnInflight[ip] = 1;
    if (DEMO) return;   // no ASN table ships with the demo, and inventing one for a real address is how 8.8.8.8 ended up Swedish
    ripeQuery("asn", ip, function (j) {
      var asn = "", holder = ""; try { asn = j.asn || ""; holder = j.holder || ""; } catch (e) {}
      ripe[ip] = ripe[ip] || {}; ripe[ip].asn = asn; if (holder) ripe[ip].holder = holder; ripe[ip].t = +new Date(); saveRipe(); refreshTipFor(ip); applyRipe(ip);
    });
  }
  // reverse DNS for a public address, once its tooltip has stayed open a moment: a mouse crossing the
  // table must not resolve every address it touches, because each lookup is a query to the DNS of
  // whoever owns the address. Cached a day here (with geo/ASN) and for hours on the server.
  var PTR_TTL = 864e5, PTR_DWELL = 350, _ptrInflight = {}, _ptrTimer = 0;
  function ptrFresh(r) { return !!(r && r.ptr && (+new Date() - (r.tp || 0)) < PTR_TTL); }
  function ripePtr(ip) {
    clearTimeout(_ptrTimer);
    if (DEMO || ptrFresh(ripe[ip]) || _ptrInflight[ip]) return;
    _ptrTimer = setTimeout(function () {
      if (_tipIP !== ip) return;
      _ptrInflight[ip] = 1;
      fetch("/ptr?address=" + encodeURIComponent(ip), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          delete _ptrInflight[ip]; if (!d || !d.names) return;
          var rec = ripe[ip] = ripe[ip] || {}; rec.ptr = d.names; rec.tp = +new Date(); if (!rec.t) rec.t = rec.tp;
          saveRipe(); refreshTipFor(ip);
        })
        .catch(function () { delete _ptrInflight[ip]; });
    }, PTR_DWELL);
  }
  function applyRipe(ip) {
    var rec = ripe[ip]; if (!rec || !rec.cc) return;
    var fe = flagEmoji(rec.cc); if (!fe) return;
    var cn = countryName(rec.cc);
    var sel = document.querySelectorAll('#rows .ip[data-ip="' + cssEsc(ip) + '"], #drawer .dchip[data-ip="' + cssEsc(ip) + '"]');
    for (var i = 0; i < sel.length; i++) {
      var c = sel[i], isChip = c.className.indexOf("dchip") >= 0;
      if (isChip) c.title = cn + (rec.asn ? " · " + rec.asn + (rec.holder ? " " + rec.holder : "") : "");   // drawer chip: flag + country/ASN tooltip
      var had = c.querySelector(".flag");
      if (had) { had.textContent = fe; continue; }   // RIPE corrects the registry's country (91.92.40.12: BG there, NL here)
      var f = document.createElement("span"); f.className = "flag"; f.textContent = fe;   // country shown in the styled tooltip; no native title (would overlap it)
      c.insertBefore(f, c.firstChild);
    }
  }
  function enrichFlags() {   // fire RIPE lookups for visible public IPs (both modes; demo fabricates)
    var cells = document.querySelectorAll("#rows .ip[data-ip]"), want = {};
    for (var i = 0; i < cells.length; i++) { var ip = cells[i].getAttribute("data-ip"); if (isPubIP(ip)) want[ip] = 1; }
    Object.keys(want).forEach(function (ip) { applyRipe(ip); ripeGeo(ip); });
  }
  function enrichDrawerIPs() {   // flags + country/ASN tooltip on the drawer's source/dest chips
    var cells = document.querySelectorAll("#drawer .dchip[data-ip]"), want = {};
    for (var i = 0; i < cells.length; i++) { var ip = cells[i].getAttribute("data-ip"); if (isPubIP(ip)) want[ip] = 1; }
    Object.keys(want).forEach(function (ip) { applyRipe(ip); ripeGeo(ip); ripeAsn(ip); dwrGeo(ip); });
  }
  function dwrGeo(ip) {   // the line under an address in the drawer: country, network, and what lists it is on
    var el = document.querySelector('#drawer .fl-geo[data-geo="' + cssEsc(ip) + '"]'); if (!el) return;
    var g = ripe[ip] || {}, i = ipInfo[ip] && ipInfo[ip] !== "pending" ? ipInfo[ip] : {};
    el.innerHTML = [g.cc ? esc(countryName(g.cc)) : "", g.asn ? esc(g.asn + (g.holder ? " " + g.holder : "")) : "", i.cat ? esc(i.cat) : "",
      i.worst ? '<b class="nf-bad">bad ASN</b>' : "", i.drop ? '<b class="nf-bad">rogue network (Spamhaus)</b>' : ""].filter(Boolean).join(" \u00b7 ");
  }

  // ---- hover tooltip for IP cells: flag + country + ASN/holder + category ----
  var _tipEl, _tipIP = null;
  function tipEl() { if (!_tipEl) { _tipEl = document.createElement("div"); _tipEl.className = "hovertip"; _tipEl.style.display = "none"; document.body.appendChild(_tipEl); } return _tipEl; }
  function hideTip() { if (_tipEl) _tipEl.style.display = "none"; _tipIP = null; }
  function ctxIsOpen() { var m = document.getElementById("ctxmenu"); return !!(m && m.style.display === "block"); }
  // Anchor the tip to the hovered CELL. The accessibility A-/A+ control sets CSS `zoom` on <html>, and how that
  // zoom maps a fixed element's style left/top to painted pixels (vs what getBoundingClientRect reports) differs
  // across engines -> the tip used to drift far off at any zoom != 1. So don't assume: MEASURE the style->paint
  // mapping with two probes (paint = a + style*s, where s is effectively the zoom), then solve for the style that
  // lands the tip at the cell. Engine-agnostic, correct at any zoom.
  // Position a body-appended popup so its top-left PAINTS at visual (vx,vy). The accessibility A-/A+ control
  // sets CSS `zoom` on <html>; how that offsets a fixed/absolute element vs what getBoundingClientRect reports
  // differs across engines, so we MEASURE the style->paint mapping (paint = a + style*s) and invert it rather
  // than assume. Returns put() for re-placement (viewport clamping against the element's measured rect).
  function _fixedPlacer(el) {
    el.style.left = "0px"; el.style.top = "0px";
    var a = el.getBoundingClientRect();
    el.style.left = "200px"; el.style.top = "200px";
    var b = el.getBoundingClientRect();
    var sx = (b.left - a.left) / 200 || 1, sy = (b.top - a.top) / 200 || 1;
    return function (vx, vy) { el.style.left = Math.round((vx - a.left) / sx) + "px"; el.style.top = Math.round((vy - a.top) / sy) + "px"; };
  }
  // drop a body-appended menu below a button (left-aligned), zoom-safe, kept inside the viewport
  function _placeBelow(m, btn, gap) {
    var r = btn.getBoundingClientRect(), vw = window.innerWidth, vh = window.innerHeight, put = _fixedPlacer(m);
    gap = gap || 4;
    put(r.left, r.bottom + gap);
    var f = m.getBoundingClientRect();
    if (f.right > vw - 6) put(Math.max(6, vw - 6 - f.width), r.bottom + gap);
    f = m.getBoundingClientRect(); if (f.bottom > vh - 6) put(f.left, Math.max(6, r.top - gap - f.height));   // lift above the button
    if (m.id === "ctxmenu") focusCtx(btn);
  }
  function placeTipAt(el) {
    if (!el) return;
    var t = tipEl(), cr = el.getBoundingClientRect(), vw = window.innerWidth, vh = window.innerHeight;
    var put = _fixedPlacer(t);
    put(cr.left, cr.bottom + 6);                             // desired: just below the cell, left-aligned
    var f = t.getBoundingClientRect();                       // clamp against the tip's MEASURED rect (all visual coords)
    if (f.right > vw - 6) put(Math.max(6, vw - 6 - f.width), cr.bottom + 6);
    f = t.getBoundingClientRect(); if (f.left < 6) put(6, cr.bottom + 6);
    f = t.getBoundingClientRect(); if (f.bottom > vh - 6) put(f.left, Math.max(6, cr.top - 6 - f.height));   // flip above the cell
  }
  function ipTipHTML(ip) {
    var rec = ripe[ip], ci = ipInfo[ip], a = IP_ALIASES[ip], pub = isPubIP(ip), L = [];
    var geo = (rec && rec.cc) ? '<span class="tt-flag">' + flagEmoji(rec.cc) + "</span>" + esc(countryName(rec.cc))
            : ((pub && !DEMO) ? '<span class="tt-dim">Locating…</span>' : "");
    L.push('<div class="tt-ip">' + esc(ip) + (geo ? ' <span class="tt-geo">' + geo + "</span>" : "") + "</div>");
    if (a) L.push('<div class="tt-row"><span>Name</span>' + esc(a) + "</div>");
    if (rec && rec.asn) L.push('<div class="tt-row"><span>ASN</span>' + esc(rec.asn) + (rec.holder ? " · " + esc(rec.holder) : "") + "</div>");
    if (pub && !DEMO) L.push('<div class="tt-row"><span>rDNS</span>' + (!ptrFresh(rec) ? '<span class="tt-dim">Resolving…</span>'
      : rec.ptr.length ? '<span class="tt-ptr">' + esc(rec.ptr[0]) + "</span>" + (rec.ptr.length > 1 ? ' <span class="tt-dim">+' + (rec.ptr.length - 1) + "</span>" : "")
      : '<span class="tt-dim">No PTR record</span>') + "</div>");
    if (ci && ci !== "pending" && ci.cat) L.push('<div class="tt-row"><span>Category</span>' + esc(ci.cat) + "</div>");
    if (ci && ci !== "pending" && ci.worst) L.push('<div class="tt-row tt-warn">⚠ Malicious ASN</div>');
    if (ci && ci !== "pending" && ci.drop) L.push('<div class="tt-row tt-warn">⚠ Rogue network (Spamhaus)</div>');
    if (!pub) L.push('<div class="tt-row tt-dim">Private address, no location</div>');
    return L.join("");
  }
  function refreshTipFor(ip) { dwrGeo(ip); if (_tipIP === ip && _tipEl && _tipEl.style.display !== "none") _tipEl.innerHTML = ipTipHTML(ip); }
  // styled tooltip for the collapsed "…" cells (same look as the IP tooltip, not the native browser hint)
  function ellTipHTML(text) {
    var parts = ("" + text).split("\n");
    if (parts.length > 1) {   // ellSpan form: "N values:\nv, v, v" -> header + value list
      var vals = parts.slice(1).join("\n").split(", ");
      return '<div class="tt-ip">' + esc(parts[0]) + '</div><div class="tt-vals">' + vals.map(function (v) { return esc(v); }).join("<br>") + "</div>";
    }
    return '<div class="tt-vals">' + esc(text) + "</div>";   // single value (trail/info/etc.) — just the value, no header
  }
  function renderHiddenInfo(cnt) {
    var hc = state._hidN || 0;   // of this day, as the other numbers of the line
    var wc = wlCount();
    var hi = document.getElementById("hiddeninfo");
    if (!hi && cnt && cnt.parentNode) {
      hi = document.createElement("span"); hi.id = "hiddeninfo"; hi.className = "hiddeninfo";
      cnt.parentNode.insertBefore(hi, cnt.nextSibling);
    }
    if (!hi) return;
    var parts = [];
    if (state.denoise && state._noiseN) parts.push('<a href="#" data-act="dn" title="Hidden by denoise. Click to show them">' + state._noiseN + ' noise</a>');
    if (state.newOnly) parts.push(state._seenErr ? 'history not available, nothing hidden by novel \u00b7 <a href="#" data-act="nwretry">retry</a>' : !state._seen ? 'checking history\u2026' : state._oldN ? '<a href="#" data-act="nw" title="Hidden by novel: logged on an earlier day. Click to show them">' + state._oldN + ' seen before</a>' : '');
    if (state.landedOnly && state._missN) parts.push('<a href="#" data-act="ld" title="Hidden by landed: it failed, or how it ended was not seen. Click to show them">' + state._missN + ' did not land</a>');
    parts = parts.filter(Boolean);
    if (state._fpN || state.showFp) parts.push((state.showFp ? 'false positives' : state._fpN + ' false positive' + (state._fpN === 1 ? '' : 's')) + ' \u00b7 <a href="#" data-act="fp">' + (state.showFp ? "hide" : "show") + '</a>');
    if (!hc && !wc && !parts.length) { hi.style.display = "none"; hi.innerHTML = ""; return; }
    hi.style.display = "";
    if (state._hidN || state.showHidden && hc) parts.push((state.showHidden ? '' : state._hidN + ' ') + 'hidden · <a href="#" data-act="toggle">' + (state.showHidden ? "hide" : "show") + '</a> · <a href="#" data-act="clear">clear</a>');
    if (wc) parts.push('<a href="#" data-act="wl" title="See and edit the whitelist">' + (state._wlN ? state._wlN + ' whitelisted' : 'whitelist') + '</a>');   // threats, as the rest of the line
    hi.innerHTML = '· ' + parts.join(' · ');
    var _tg = hi.querySelector('[data-act="toggle"]'); if (_tg) _tg.onclick = function (e) { e.preventDefault(); state.showHidden = !state.showHidden; refresh(); };
    var _fp = hi.querySelector('[data-act="fp"]'); if (_fp) _fp.onclick = function (e) { e.preventDefault(); state.showFp = !state.showFp; refresh(); };
    var _cl = hi.querySelector('[data-act="clear"]'); if (_cl) _cl.onclick = function (e) { e.preventDefault(); unhideAll(); };
    var _dn = hi.querySelector('[data-act="dn"]'); if (_dn) _dn.onclick = function (e) { e.preventDefault(); setDenoise(false); };
    var _nw = hi.querySelector('[data-act="nw"]'); if (_nw) _nw.onclick = function (e) { e.preventDefault(); setNovel(false); };
    var _ld = hi.querySelector('[data-act="ld"]'); if (_ld) _ld.onclick = function (e) { e.preventDefault(); setLanded(false); };
    var _nr = hi.querySelector('[data-act="nwretry"]'); if (_nr) _nr.onclick = function (e) { e.preventDefault(); state._seenFor = ""; refresh(); };
    var _wm = hi.querySelector('[data-act="wl"]'); if (_wm) _wm.onclick = function (e) { e.preventDefault(); showWLManage(); };
  }
  function addFilter(tok) {
    tok = ("" + tok).toLowerCase();
    if (tok && state.filters.indexOf(tok) < 0) { state.filters.push(tok); state.page = 0; refresh(); }
  }
  // ---- light / dark theme (persisted) ----
  function getTheme() { try { return localStorage.getItem("mt_theme") || "dark"; } catch (e) { return "dark"; } }
  function applyTheme(t) {
    document.body.classList.toggle("light", t === "light");
    var b = document.getElementById("theme_toggle"); if (b) b.innerHTML = icon(t === "light" ? "moon" : "sun", 15);   // what a click brings, as on the Settings page
  }
  function setTheme(t) {
    try { localStorage.setItem("mt_theme", t); } catch (e) { }
    applyTheme(t);
    // canvases bake in theme colors at draw time -> redraw the stat minis + any open chart so they match the new theme
    if (state.agg) { renderStats(state.viewAgg || state.agg); var oc = state.chart; if (oc) { state.chart = null; showChart(oc); } }
  }
  // ---- text size (accessibility): zoom the whole UI in discrete steps, persisted ----
  var FZ_STEPS = [0.9, 1, 1.1, 1.25, 1.4];
  function getScaleIdx() { var v = parseInt((function () { try { return localStorage.getItem("mt_scale"); } catch (e) { return null; } })(), 10); return (v >= 0 && v < FZ_STEPS.length) ? v : 1; }
  // CSS zoom enlarges the page but not what the style sheet measures it with: at 140% a laptop kept its
  // full-width table, whose trail column was then 43px. So the width rules are moved by the same factor.
  var _media = null;
  function applyScale(idx) {
    var z = FZ_STEPS[idx], root = document.documentElement;
    root.style.zoom = z; root.style.setProperty("--z", z);
    try {
      if (!_media) {
        _media = [];
        Array.prototype.forEach.call(document.styleSheets, function (s) {
          Array.prototype.forEach.call(s.cssRules, function (r) { if (r.media && /\dpx/.test(r.media.mediaText)) _media.push([r, r.media.mediaText]); });
        });
      }
      _media.forEach(function (m) { m[0].media.mediaText = m[1].replace(/([\d.]+)px/g, function (_, n) { return n * z + "px"; }); });
    } catch (e) { }
  }
  function setScale(idx) { idx = Math.max(0, Math.min(FZ_STEPS.length - 1, idx)); try { localStorage.setItem("mt_scale", idx); } catch (e) { } applyScale(idx); }
  // ONE block above the table holds either the dashboard (cards + drill-down charts) OR the attack map. Two separate,
  // one-click intents: the VIEW toggle flips dashboard <-> map (mutually exclusive, always one of them), and the
  // COLLAPSE chevron hides/shows the whole block (full-height table when hidden). Persisted: mt_panel + mt_collapsed.
  function getView() { try { return localStorage.getItem("mt_panel") === "map" ? "map" : "dash"; } catch (e) { return "dash"; } }
  function getCollapsed() {
    try {
      var c = localStorage.getItem("mt_collapsed");
      if (c === "0" || c === "1") return c === "1";
      return localStorage.getItem("mt_cards") === "1";   // migrate the old "hide dashboard" flag
    } catch (e) { return false; }
  }
  function applyView() {
    var view = getView(), collapsed = getCollapsed();
    var dashShown = !collapsed && view === "dash", mapShown = !collapsed && view === "map";
    document.body.classList.toggle("cards-collapsed", !dashShown);   // hides .stats + #chart_area unless the dashboard is the shown view
    var wm = document.getElementById("worldmap"); if (wm) wm.hidden = !mapShown;   // .worldmap[hidden] actually hides it
    var vt = document.getElementById("view_toggle");
    if (vt) {
      var icD = vt.querySelector(".ic-dash"), icM = vt.querySelector(".ic-map"), toMap = (view !== "map");   // icon = the view you'll switch TO
      if (icD) icD.style.display = toMap ? "none" : "block";
      if (icM) icM.style.display = toMap ? "block" : "none";
      vt.title = toMap ? "Show the attack map" : "Show the statistics"; vt.setAttribute("aria-label", vt.title);
    }
    var ct = document.getElementById("collapse_toggle");
    if (ct) { ct.setAttribute("aria-expanded", collapsed ? "false" : "true"); ct.title = collapsed ? "Show this panel" : "Hide this panel"; ct.setAttribute("aria-label", ct.title); }
    if (mapShown) renderWorldMap();
  }
  function setView(v) { try { localStorage.setItem("mt_panel", v); } catch (e) { } }
  function setCollapsed(c) { try { localStorage.setItem("mt_collapsed", c ? "1" : "0"); } catch (e) { } }
  function toggleView() { setView(getView() === "map" ? "dash" : "map"); setCollapsed(false); applyView(); }   // switching view always shows it
  function toggleCollapsed() { setCollapsed(!getCollapsed()); applyView(); }

  // ---- attack-origin world map (fed by /geo: trail IPs only, so mapped/unmapped is honest) ----
  var WM_BASE = ["#ffd24c", "#ffab2e", "#fd7a1e", "#f0431f", "#d1102e"];   // 5-step warm heat, few -> many (theme-independent, like the calendar)
  function wmBucket(n) { return !n ? 0 : n < 50 ? 1 : n < 500 ? 2 : n < 5000 ? 3 : n < 50000 ? 4 : 5; }
  function wmColor(n) { return WM_BASE[Math.max(0, wmBucket(n) - 1)]; }
  var _wmBuilt = false, _wmReqDate = null;
  function buildWmShell() {
    var host = document.getElementById("worldmap"); if (!host || _wmBuilt) return;
    host.innerHTML =
      '<div class="wm-map"><div class="wm-hd">Outside addresses by country <small class="wm-sub"></small></div>' + (window.WORLD_SVG || "") +
      '<div class="wm-leg"><span>events</span><i style="width:5px;height:5px"></i><i style="width:9px;height:9px"></i><i style="width:14px;height:14px"></i></div></div>' +
      '<div class="wm-side"><h4>Threat countries</h4><div class="wm-list"></div></div>';
    var svg = host.querySelector("#wm");
    if (svg) svg.insertAdjacentHTML("afterbegin", '<defs><filter id="wmglow" x="-70%" y="-70%" width="240%" height="240%"><feGaussianBlur stdDeviation="3.2"/></filter></defs>');
    host.addEventListener("click", function (e) { var c = e.target.closest && e.target.closest("[data-cc]"); if (c) { state._asked = "country:" + c.getAttribute("data-cc").toLowerCase(); addFilter(state._asked); } });
    _wmBuilt = true;
  }
  function paintWm(data) {
    var host = document.getElementById("worldmap"); if (!host) return;
    var svg = host.querySelector("#wm"), C = window.WORLD_CENT || {}, counts = (data && data.counts) || {};
    var items = Object.keys(counts).filter(function (cc) { return C[cc]; }).map(function (cc) { return [cc, counts[cc]]; });
    items.sort(function (a, b) { return a[1] - b[1]; });   // small first so the big/hot dots paint on top
    if (svg) {
      var halos = "", cores = "", arcs = "", home = "";
      items.forEach(function (it) {
        var xy = C[it[0]], b = wmBucket(it[1]), r = 3 + b * 2, col = WM_BASE[Math.max(0, b - 1)];
        halos += '<circle cx="' + xy[0] + '" cy="' + xy[1] + '" r="' + (r * 1.8).toFixed(1) + '" fill="' + col + '"/>';
        cores += '<circle data-cc="' + esc(it[0]) + '" cx="' + xy[0] + '" cy="' + xy[1] + '" r="' + r + '" fill="' + col + '" stroke="#fff" stroke-opacity=".4" stroke-width=".6"><title>' + esc(it[0]) + ': ≈ ' + fmtN(it[1]) + ' events</title></circle>';
      });
      var hm = data && data.home;   // arcs + home only when HOME_LAT/LON is configured (air-gap can't auto-locate)
      if (hm && window.WORLD_LL2XY) {
        var hp = window.WORLD_LL2XY(hm.lon, hm.lat), hx = +hp[0].toFixed(1), hy = +hp[1].toFixed(1);
        items.forEach(function (it) {
          var xy = C[it[0]], mx = ((xy[0] + hx) / 2).toFixed(1), my = ((xy[1] + hy) / 2 - Math.hypot(hx - xy[0], hy - xy[1]) * 0.32).toFixed(1);
          arcs += '<path class="wm-arc" d="M' + xy[0] + ' ' + xy[1] + ' Q' + mx + ' ' + my + ' ' + hx + ' ' + hy + '" stroke-width="1" stroke-opacity=".5" stroke-linecap="round" stroke-dasharray="2 8"><animate attributeName="stroke-dashoffset" values="30;0" dur="1.4s" repeatCount="indefinite"/></path>';
        });
        home = '<g><circle cx="' + hx + '" cy="' + hy + '" r="4" fill="none" stroke="#34d399" stroke-width="1.4"><animate attributeName="r" values="4;13" dur="2.2s" repeatCount="indefinite"/><animate attributeName="opacity" values=".8;0" dur="2.2s" repeatCount="indefinite"/></circle><circle cx="' + hx + '" cy="' + hy + '" r="3.4" fill="#eafff5" stroke="#34d399" stroke-width="1.3"><title>Your network</title></circle></g>';
      }
      var olds = svg.querySelectorAll(".wm-dotlayer"); for (var i = 0; i < olds.length; i++) olds[i].parentNode.removeChild(olds[i]);
      svg.insertAdjacentHTML("beforeend", '<g class="wm-dotlayer">' + arcs + '</g><g class="wm-dotlayer" filter="url(#wmglow)" opacity=".5">' + halos + '</g><g class="wm-dotlayer">' + cores + home + '</g>');
    }
    // list every country that's on the map (sorted desc), not an arbitrary top-8 — the panel scrolls if they overflow
    var top = items.slice().sort(function (a, b) { return b[1] - a[1]; }).slice(0, 100), max = top.length ? top[0][1] : 1;
    var list = host.querySelector(".wm-list");
    if (list) list.innerHTML = top.length
      ? top.map(function (it) { return '<button type="button" class="wm-row" data-cc="' + esc(it[0]) + '" title="Show the threats of ' + esc(it[0]) + '"><span class="wm-cc">' + esc(it[0]) + '</span><span class="wm-bar" style="width:' + (10 + Math.round(86 * it[1] / max)) + '%;background:' + wmColor(it[1]) + '"></span><span class="wm-vn">' + fmtN(it[1]) + '</span></button>'; }).join("")
      : '<div class="wm-empty">No geolocatable sources for this day.</div>';
    var sub = host.querySelector(".wm-sub");
    if (sub) sub.textContent = "· " + fmtN((data && data.mapped) || 0) + " events of the day · " + fmtN((data && data.unmapped) || 0) + " local or unknown";
  }
  function demoCC(ip) { var cc = DEMO_GEO[ip]; return cc ? cc.toUpperCase() : ""; }   // same real table as the flags -> map matches
  function demoGeo() {
    // build the showcase map from the demo events, geolocated with the SAME fabrication as the flags, so the map's
    // countries line up with the table's flags. a demo "home" is set so the arcs are visible in the public demo.
    //
    // Which end to plot is core/geo.py:event_country's decision, and this mirrors it rather than inventing a
    // second rule. Plotting the SOURCE - what this did before - is only right for an inbound attack; it appeared
    // to work merely because the demo capture was taken ISP-side, where the monitored hosts were themselves
    // public. On any normal capture every source is private and the map came out empty.
    var counts = {}, mapped = 0, unmapped = 0, d = state.agg;
    if (d && d.threats) for (var i = 0; i < d.threats.length; i++) {
      var t = d.threats[i], ip = plottedIPs(t)[0];
      var cc = ip ? demoCC(ip) : "";
      if (cc) { counts[cc] = (counts[cc] || 0) + t.count; mapped += t.count; } else { unmapped += t.count; }
    }
    return { counts: counts, mapped: mapped, unmapped: unmapped, home: { lat: 45.815, lon: 15.9819 } };
  }
  function renderWorldMap() {
    buildWmShell();
    var date = currentDate(), host = document.getElementById("worldmap");
    if (_wmReqDate !== date) { host.querySelectorAll(".wm-dotlayer").forEach(function (e) { e.remove(); }); host.querySelector(".wm-list").innerHTML = ""; host.querySelector(".wm-sub").textContent = ""; }
    _wmReqDate = date;
    if (DEMO) { paintWm(demoGeo()); return; }   // static build has no server -> fabricate from the demo events
    fetch("/geo?date=" + encodeURIComponent(date), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (o) { if (!o) throw 0; if (_wmReqDate === date) paintWm(o); })
      .catch(function () { if (_wmReqDate === date) host.querySelector(".wm-list").innerHTML = '<div class="wm-empty">The map did not load.</div>'; });
  }
  // Keep the map current on live/new data like the dashboard does. /geo is incremental server-side (only new bytes
  // scanned), so a light 2s throttle gives a near-real-time feel without a fetch per SSE batch. No-op unless shown.
  var _wmLast = 0, _wmTimer = null;
  function scheduleMapRefresh() {
    if (getView() !== "map" || getCollapsed()) return;
    var wait = 2000, now = +new Date(), since = now - _wmLast;
    if (since >= wait) { _wmLast = now; renderWorldMap(); }
    else if (!_wmTimer) _wmTimer = setTimeout(function () { _wmTimer = null; _wmLast = +new Date(); renderWorldMap(); }, wait - since);
  }
  // ---- mute the live new-threat beep (persisted) ----
  var _VOL_ON = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 5 6 9H2v6h4l5 4z"/><path d="M15.5 8.5a5 5 0 0 1 0 7"/><path d="M19 5a9 9 0 0 1 0 14"/></svg>';
  var _VOL_OFF = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 5 6 9H2v6h4l5 4z"/><line x1="22" y1="9" x2="16" y2="15"/><line x1="16" y1="9" x2="22" y2="15"/></svg>';
  function getMuted() { try { return localStorage.getItem("mt_mute") === "1"; } catch (e) { return false; } }
  function applyMuted(m) {
    var b = document.getElementById("mute_btn");
    if (b) { b.innerHTML = m ? _VOL_OFF : _VOL_ON; b.setAttribute("aria-pressed", m ? "true" : "false"); var lbl = (m ? "Unmute" : "Mute") + " the beep for new threats"; b.title = lbl; b.setAttribute("aria-label", lbl); }
  }
  function setMuted(m) { try { localStorage.setItem("mt_mute", m ? "1" : "0"); } catch (e) { } applyMuted(m); }
  function wire() {
    var _rows = document.getElementById('rows');
    if (_rows) _rows.addEventListener('contextmenu', function (e) {
      var tr = e.target.closest ? e.target.closest('tr') : null; if (!tr || tr.dataset.ri == null) return;
      var t = (state._pageRows || [])[+tr.dataset.ri]; if (!t) return;
      e.preventDefault(); hideTip(); openCtx(t, e.clientX, e.clientY);
    });
    if (_rows) _rows.addEventListener("pointerdown", function () { _rowsPress = _now(); });
    ["pointerup", "pointercancel"].forEach(function (n) { document.addEventListener(n, function () { var p = _rowsPress; setTimeout(function () { if (_rowsPress === p) _rowsPress = -5000; rowsLate(); }, 60); }); });   // after the click
    window.addEventListener("pagehide", function () { var a = document.activeElement; if (a && a.blur) a.blur(); });   // a note is saved when it loses the focus, Chromium does not do that on F5
    ["selectionchange", "input", "focusout"].forEach(function (n) { document.addEventListener(n, function () { if (n !== "focusout") _rowsUse = _now(); if (state._late) setTimeout(rowsLate, 0); }); });
    document.addEventListener('click', function () { closeCtx(); closeDatePicker(); });   // datepop stops propagation on internal clicks, so this only fires for outside clicks
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (document.querySelector('.modal-overlay')) { e.preventDefault(); e.stopPropagation(); closeTopDialog(); return; }     // the top dialog alone, by its own click-outside
      var back = ctxOpen() && _ctxBack; closeCtx(); if (back) { e.stopPropagation(); back.focus(); return; }
      closeDrawer(); closeDatePicker();
    }, true);
    // a menu is walked with the arrows, and a row's own opens with the Menu key or Shift+F10
    document.addEventListener('keydown', function (e) {
      if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) {
        var row = document.querySelectorAll('#rows tr[data-ri]')[state.selIdx], ct = (state._pageRows || [])[state.selIdx], a = document.activeElement;
        if (!row || !ct || (a && /^(INPUT|TEXTAREA)$/.test(a.tagName)) || document.querySelector('.modal-overlay')) return;
        var rr = row.getBoundingClientRect(); e.preventDefault(); openCtx(ct, rr.left + 60, rr.top + rr.height); focusCtx(a); return;
      }
      if ((e.key !== 'ArrowDown' && e.key !== 'ArrowUp') || !ctxOpen()) return;
      var it = Array.prototype.slice.call(document.querySelectorAll('#ctxmenu .ctxitem')), at = it.indexOf(document.activeElement);
      if (!it.length) return;
      e.preventDefault(); e.stopPropagation(); it[(at + (e.key === 'ArrowDown' ? 1 : at < 0 ? 0 : -1) + it.length) % it.length].focus();
    }, true);
    window.addEventListener('scroll', function (e) { if (e.target.closest && e.target.closest('#datepop,#ctxmenu')) return; closeCtx(); closeDatePicker(); }, true);   // but not by their own
    window.addEventListener('resize', function () { if (state._dpOpen) positionDatePop(); });
    if (_rows) _rows.addEventListener('click', function (e) {
      if (e.target.closest && e.target.closest('button, a, input, [data-hunt], [data-untag], .tx, .rowhide, .tagadd')) return;   // the real buttons; everything else in a row opens it
      if (String(window.getSelection ? getSelection() : "")) return;   // selecting text to copy is not a click
      var tr = e.target.closest ? e.target.closest('tr') : null; if (!tr || tr.dataset.ri == null) return;
      var t = (state._pageRows || [])[+tr.dataset.ri]; if (t) openDrawer(t);
    });
    // hover an IP cell -> flag + country + ASN/holder + category tooltip (RIPE-enriched, lazy)
    if (_rows) {
      // ONE styled tooltip for all in-row hover info: IP cells (flag/country/ASN) + any [data-tip] (trail/info/ports/first-seen).
      // .ip wins over an ancestor [data-tip] so nested content shows the richer IP card, never a doubled native hint.
      var hoverSel = '.ip[data-ip], [data-tip]';
      _rows.addEventListener('mouseover', function (e) {
        if (!e.target.closest || ctxIsOpen()) return;   // don't stack a tooltip under an open right-click menu
        var ipc = e.target.closest('.ip[data-ip]'), tc = e.target.closest('[data-tip]');
        var t = tipEl();
        var anchor = null;
        if (ipc && (!tc || ipc.contains(tc))) { var ip = ipc.getAttribute('data-ip'); _tipIP = ip; if (isPubIP(ip)) { ripeGeo(ip); ripeAsn(ip); ripePtr(ip); } t.innerHTML = ipTipHTML(ip); anchor = ipc; }
        else if (tc) { _tipIP = null; t.innerHTML = ellTipHTML(tc.getAttribute('data-tip')); anchor = tc; }
        else return;
        t.style.display = 'block'; placeTipAt(anchor);
      });
      _rows.addEventListener('mousemove', function () {
        if (ctxIsOpen()) hideTip();   // tip is cell-anchored, so no per-move repositioning; just clear it under an open menu
      });
      _rows.addEventListener('mouseout', function (e) {
        var to = e.relatedTarget;
        if (!(to && to.closest && to.closest(hoverSel))) hideTip();
      });
    }
    var _scrim = document.getElementById('drawer_scrim'); if (_scrim) _scrim.addEventListener('click', closeDrawer);
    var _exp = document.getElementById('export_btn'); if (_exp) _exp.onclick = function (e) { e.stopPropagation(); openExportMenu(_exp); };
    var _vw = document.getElementById('views_btn'); if (_vw) _vw.onclick = function (e) { e.stopPropagation(); openViewsMenu(_vw); };
    var _lv = document.getElementById('live_btn'); if (_lv) _lv.onclick = function (e) {
      e.stopPropagation(); var on = !liveNow(); lsSet("mt_live", on);   // the click is the preference; going offline is not
      if (on && currentDate() !== todayStr()) { state.live = true; setDate(todayStr()); navigate(todayStr()); } else setLive(on);
      try { if (state.live && "Notification" in window && Notification.permission === "default") Notification.requestPermission(); } catch (e2) { }   // needs a gesture
    };
    var _mt = document.getElementById('mute_btn'); if (_mt) _mt.onclick = function (e) { e.stopPropagation(); setMuted(!getMuted()); };
    var _qh = document.getElementById('qhelp'); if (_qh) _qh.onclick = function (e) { e.stopPropagation(); openQueryHelp(_qh); };
    var _hb = document.getElementById('hunt_btn'); if (_hb) _hb.onclick = function (e) { e.stopPropagation(); openHunt(); };
    var _nm = document.getElementById('nav_menu'); if (_nm) _nm.onclick = function (e) { e.stopPropagation(); if (_nm.getAttribute('aria-expanded') === 'true') closeCtx(); else openNavMenu(_nm); };
    var tt = document.getElementById("theme_toggle");
    if (tt) tt.onclick = function () { setTheme(getTheme() === "light" ? "dark" : "light"); };
    var _fzd = document.getElementById("fz_dec"); if (_fzd) _fzd.onclick = function () { setScale(getScaleIdx() - 1); };
    var _fzi = document.getElementById("fz_inc"); if (_fzi) _fzi.onclick = function () { setScale(getScaleIdx() + 1); };
    var _vt = document.getElementById("view_toggle"); if (_vt) _vt.onclick = toggleView;        // flip dashboard <-> attack map
    var _ct = document.getElementById("collapse_toggle"); if (_ct) _ct.onclick = toggleCollapsed;  // hide/show the whole block
    var f = document.getElementById("filter");
    if (f) {
      // Search re-filters every threat, so on a busy day one keystroke can block the main thread
      // for ~80ms - longer than the gap between keystrokes, which leaves the browser busy for most
      // of the time you are typing a word. So coalesce, but only when there is something to
      // coalesce: while a refresh is cheap (a quiet day, a narrow filter - the common case) it
      // still runs on the keystroke and search stays instant. The delay is only paid once the
      // alternative is a UI that stutters for the whole word.
      var _searchT = null, _lastRefreshMs = 0, _lastInput = 0;
      var searchRefresh = function () {
        _searchT = null;
        var t0 = _now();
        refresh();
        _lastRefreshMs = _now() - t0;
      };
      f.oninput = function () {
        state.input = f.value; state.page = 0;
        if (_searchT) { clearTimeout(_searchT); _searchT = null; }
        var now = _now(), typing = (now - _lastInput) < 250;   // still mid-word, vs. paused for an answer
        _lastInput = now;
        // Refresh immediately unless BOTH are true: the user is still typing, and a refresh is
        // expensive enough that doing it per keystroke would block the main thread for most of the
        // word. A single edit, or the first keystroke after a pause, is never made to wait - and on
        // a quiet day (the common case) nothing is ever deferred at all.
        if (_lastRefreshMs < 30 || !typing) { searchRefresh(); return; }
        _searchT = setTimeout(searchRefresh, 140);
      };
      f.onkeydown = function (e) {
        // Only Enter and Escape drop a pending refresh - both refresh themselves, so the coalesced
        // one would be redundant. Cancelling on ANY keydown would strand the grid: an arrow key or
        // a modifier pressed mid-word would kill the scheduled refresh with nothing to reschedule
        // it, leaving rows that no longer match what the box says.
        if (e.key === "Enter" && f.value.trim()) {
          if (_searchT) { clearTimeout(_searchT); _searchT = null; }
          // A chip is ONE term (matchToken), and chips are ANDed. The whole text used to become a single
          // chip, so "type:dns sev:high" - 66 threats while typed - matched nothing once Enter made it a
          // chip. Now a query of plain terms becomes one chip per term; one using OR / NOT / parentheses /
          // quotes cannot be said with ANDed chips, so it stays the live query (which already filters).
          var toks = lexQuery(f.value.trim()), terms = toks.filter(function (t) { return typeof t !== "string"; });
          if (terms.length && toks.every(function (t) { return t === "AND" || (typeof t !== "string" && !t.q); })) {
            terms.forEach(function (t) { var tok = t.v.toLowerCase(); if (state.filters.indexOf(tok) < 0) state.filters.push(tok); });
            f.value = ""; state.input = ""; state.page = 0;
          }
          refresh();
        } else if (e.key === "Escape" && f.value) {
          if (_searchT) { clearTimeout(_searchT); _searchT = null; }
          e.preventDefault(); f.value = ""; state.input = ""; state.page = 0; refresh();
        }
      };
    }
    var sclr = document.getElementById("search_clear");
    if (sclr) sclr.onclick = function () { var fi = document.getElementById("filter"); if (fi) { fi.value = ""; fi.focus(); } state.input = ""; state.page = 0; refresh(); };
    document.querySelectorAll("thead th[data-key]").forEach(function (th) {
      th.setAttribute("tabindex", "0"); th.setAttribute("role", "button");
      th.setAttribute("aria-label", "Sort by " + (th.textContent || th.dataset.key).trim());
      function sortBy() {
        var k = th.dataset.key;
        if (state.sortKey === k) state.sortDir *= -1;
        else { state.sortKey = k; state.sortDir = (k === "sev" || k === "count" || k === "last" || k === "first") ? -1 : 1; }
        state.page = 0; refresh();
      }
      th.onclick = sortBy;
      th.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sortBy(); } };
    });
    var ss = document.getElementById("seg-size");
    if (ss) ss.querySelectorAll("button").forEach(function (b) {
      b.onclick = function () { state.limit = +b.dataset.size; state.page = 0; ss.querySelectorAll("button").forEach(function (x) { x.classList.remove("on"); }); b.classList.add("on"); savePrefs(); refresh(); };
    });
    var di = document.getElementById("date_input");
    if (di) {
      di.onchange = function () {
        // arrow-key nudging on the focused input still fires this; guard against an empty value just in case
        if (!di.value) { di.value = di.dataset.day || todayStr(); renderDateFace(); return; }
        di.dataset.day = di.value; renderDateFace(); navigate(di.value);
      };
      // click the readout -> our own themed calendar (not the OS popup, which renders a white box + a "Clear" on
      // some browsers). preventDefault + stopPropagation so the field doesn't open the native picker and the
      // outside-click closer doesn't immediately dismiss ours. Arrow keys still nudge the day natively.
      di.onclick = function (e) { e.preventDefault(); e.stopPropagation(); openDatePicker(); };
      di.onkeydown = function (e) {
        if (e.key === "Enter" || e.key === " " || (e.altKey && e.key === "ArrowDown")) { e.preventDefault(); openDatePicker(); }
      };
    }
    var pv = document.getElementById("prev_day"); if (pv) pv.onclick = function () { shiftDay(-1); };
    var nx = document.getElementById("next_day"); if (nx) nx.onclick = function () { shiftDay(1); };
    // keyboard nav (ignored while typing in a field):
    //   ←/→        previous/next TABLE PAGE (the frequent move)
    //   PageUp/Dn  previous/next DAY (real mode; the bigger jump)
    //   ↑/↓        move row selection   ·   Enter open drawer   ·   "/" focus search
    // focus trap: an open dialog (drawer / modal) has aria-modal="true"; keep Tab inside it (Esc + focus-restore already wired)
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Tab") return;
      var dlg = null, ovs = document.querySelectorAll(".modal-overlay"); if (ovs.length) dlg = ovs[ovs.length - 1];   // topmost modal wins
      if (!dlg) { var dw = document.getElementById("drawer"); if (dw && dw.classList.contains("open")) dlg = dw; }
      if (!dlg) return;
      var nodes = dlg.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),textarea:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])'), f = [];
      for (var i = 0; i < nodes.length; i++) if (nodes[i].getClientRects().length) f.push(nodes[i]);
      if (!f.length) return;
      var first = f[0], last = f[f.length - 1], ae = document.activeElement;
      if (f.indexOf(ae) < 0 && !dlg.contains(ae)) { e.preventDefault(); first.focus(); }   // (Firefox also stops at a box that scrolls) focus escaped the dialog -> pull back in
      else if (e.shiftKey && ae === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && ae === last) { e.preventDefault(); first.focus(); }
    });
    document.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      var ae = document.activeElement, tag = ae && ae.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (ae && ae.isContentEditable)) return;
      if (document.querySelector(".modal-overlay")) return;   // a dialog has the keyboard
      if (e.key === "Enter" && ae && ae.closest && ae.closest("button, a, summary, th")) return;   // Enter presses what has the focus, not the selected row
      var con = document.body.classList.contains("console-on");   // the grid is hidden: Home/End/arrows move the console, "/" is grep; PgUp/PgDn still page days
      if (e.key === "`") { if (window.MT_CONSOLE) { e.preventDefault(); window.MT_CONSOLE.toggle(); } }
      else if (con && e.key === "/") { var cq = document.getElementById("con_q"); if (cq) { e.preventDefault(); cq.focus(); } }
      else if (con && /^(Home|End|Arrow(Up|Down))$/.test(e.key)) { e.preventDefault(); window.MT_CONSOLE.scroll(e.key); }
      else if (con && /^(Arrow|Enter)/.test(e.key)) return;
      else if (e.key === "ArrowLeft") { e.preventDefault(); if (state.page > 0) gotoPage(state.page - 1); }
      else if (e.key === "ArrowRight") { e.preventDefault(); gotoPage(state.page + 1); }   // refresh() clamps to the last page
      else if (e.key === "PageUp") { if (!DEMO) { e.preventDefault(); shiftDay(-1); } }
      else if (e.key === "PageDown") { if (!DEMO) { e.preventDefault(); shiftDay(1); } }
      else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && (document.getElementById("drawer") || {}).inert === false) { e.preventDefault(); stepDrawer(e.key === "ArrowDown" ? 1 : -1); }
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        var rows = state._pageRows || []; if (!rows.length) return; e.preventDefault();
        state.selIdx = e.key === "ArrowDown" ? Math.min(rows.length - 1, state.selIdx + 1) : Math.max(0, state.selIdx - 1);
        highlightSel(true);
      } else if (e.key === "Enter") {
        var r = (state._pageRows || [])[state.selIdx]; if (r) { e.preventDefault(); openDrawer(r, true); }   // match mouse-click affordance
      } else if (e.key === "/") {
        var fi = document.getElementById("filter"); if (fi) { e.preventDefault(); fi.focus(); }
      } else if (e.key === "h" && !DEMO) {
        e.preventDefault(); openHunt("");
      } else if (e.key === "?") {   // Shift+/ -> keyboard shortcuts overlay
        e.preventDefault(); openShortcuts();
      }
    });
    var _sc = document.getElementById("shortcuts_link"); if (_sc) _sc.onclick = function (e) { e.preventDefault(); openShortcuts(); };
  }
  function openShortcuts() {
    if (document.getElementById("kbd_overlay")) return;
    var KEYS = [
      ["←  →", "Previous / next page"],
      ["PgUp  PgDn", "Previous / next day"],
      ["Home  End", "Raw: top / bottom"],   // keys are split on spaces: "Page Up / Down" drew four keys, "/" among them (also "focus search")
      ["↑  ↓", "Select a row, or the next threat while one is open"],
      ["Enter", "Open selected threat"],
      ["/", "Focus search (grep in the raw view)"],
      ["h", "Retro-hunt: search all history for an IOC"],
      ["`", "Raw view on / off"],
      ["?", "This shortcut list"],
      ["Esc", "Close panel / clear search"]
    ];
    var rows = KEYS.map(function (k) {
      var keys = k[0].split(/\s+/).map(function (kk) { return '<kbd>' + esc(kk) + '</kbd>'; }).join(" ");
      return '<div class="kbd-row"><span class="kbd-keys">' + keys + '</span><span class="kbd-desc">' + esc(k[1]) + '</span></div>';
    }).join("");
    var o = document.createElement("div"); o.id = "kbd_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal kbd-modal" role="dialog" aria-label="Keyboard shortcuts" aria-modal="true">' +
      '<div class="modal-h">Keyboard shortcuts</div><div class="kbd-list">' + rows + '</div>' +
      '<div class="modal-actions"><button class="btn-primary" id="kbd_close">Close</button></div></div>';
    document.body.appendChild(o);
    var ret = document.activeElement;
    function close() { o.remove(); if (ret && ret.focus) { try { ret.focus(); } catch (e) {} } }
    o.onclick = function (e) { if (e.target === o) close(); };
    var btn = o.querySelector("#kbd_close"); btn.focus();
    btn.onclick = close;
  }
  // ---- sensor liveness: which sensors are still checking in (server /sensors) ----
  // The event log cannot answer this. A sensor that died and a sensor watching a quiet link both
  // produce no events, which is how a broken sensor stayed broken for weeks in issue #19627.
  function openSensors() {
    if (document.getElementById("sensors_overlay")) return;
    var o = document.createElement("div"); o.id = "sensors_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal hunt-modal" role="dialog" aria-label="Sensors" aria-modal="true">' +
      '<div class="modal-h">Sensors <small>Every sensor that reports to this server</small><button class="modal-x" id="sens_x" type="button" aria-label="Close" title="Close (Esc)">' + icon("close", 13) + '</button></div>' +
      '<div class="hunt-results" id="sensors_results"><div class="hunt-empty">Loading…</div></div>' +
      (DEMO ? '' : '<div class="sens-test"><button class="btn-ghost" id="sens_test" type="button">Test detection</button><div id="sens_said" role="status">Asks for a harmless name on the list of trails, and waits for the event.</div></div>') + '</div>';
    document.body.appendChild(o);
    var ret = document.activeElement;
    function close() { o.remove(); if (ret && ret.focus) { try { ret.focus(); } catch (e) {} } }
    o.onclick = function (e) { if (e.target === o) close(); };
    o.tabIndex = -1; o.focus(); o.querySelector("#sens_x").onclick = close;
    if (!DEMO) o.querySelector("#sens_test").onclick = function () { testDetection(o); };
    var res = o.querySelector("#sensors_results");
    if (DEMO) { res.innerHTML = '<div class="hunt-empty">Sensor status needs a running server, so it is not available in the demo.</div>'; return; }
    fetch("/sensors", { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (d) markSensors(d);
        if (!document.body.contains(o)) return;
        if (!d) { res.innerHTML = '<div class="hunt-empty">Cannot load the sensors.</div>'; return; }
        paintSensors(res, d);
      })
      .catch(function () { res.innerHTML = '<div class="hunt-empty">Cannot reach the server.</div>'; });
  }
  // "Test detection": the server asks for a harmless name that is on the list, and its event has to arrive in the log
  // (core/detection.py). Until then it says what it waits for, and after a while what is wrong.
  function testDetection(o) {
    var b = o.querySelector("#sens_test"), said = o.querySelector("#sens_said");
    function show(html, cls) { if (said.innerHTML !== html) { said.className = cls || ""; said.innerHTML = html; } }
    function ask(method) {
      fetch("/test", { method: method, credentials: "same-origin" })
        .then(function (r) { if (r.status === 403) throw "You see only a part of the network, so you cannot run this test."; if (!r.ok) throw "The test could not be started."; return r.json(); })
        .then(function (t) {
          if (!o.isConnected) return;
          b.disabled = !t.found && !t.over;
          if (t.found) { show("<b>Detected</b> after " + t.found.seconds + " second" + (t.found.seconds === 1 ? "" : "s") + ", by sensor " + esc(t.found.sensor) + ".", "good"); return; }
          if (!t.late) show("Asked for <code>" + esc(t.name) + "</code>, waiting for the event\u2026 This takes up to half a minute.");
          else show((t.why.length ? "<b>Nothing was detected.</b><ul>" + t.why.map(function (w) { return "<li>" + esc(w) + "</li>"; }).join("") + "</ul>" : "<b>No sensor sees the traffic of this server.</b> That is normal when they watch another part of the network, for example a mirror port.") +
            "<div>" + (t.over ? "The test is over." : "Still listening.") + " " + (t.why.length ? "To test a sensor somewhere else" : "For a full test") + ", run this on a device a sensor watches:</div><code>nslookup " + esc(t.name) + "</code>", "bad");
          if (!t.over) setTimeout(function () { if (o.isConnected) ask("GET"); }, 1000);
        }).catch(function (e) { b.disabled = false; show(esc(typeof e === "string" ? e : "Cannot reach the server."), "bad"); });
    }
    b.disabled = true; ask("POST");
  }
  // Without opening anything: a dot on the menu button and a count on its Sensors entry while any
  // sensor is past the server's stale threshold. Read at load and on the 30 s relative-time tick.
  var _staleSensors = 0;
  function _isStale(d, s) { return typeof s.stale === "boolean" ? s.stale : (d.now || Math.floor(Date.now() / 1000)) - (s.last_seen || 0) > d.stale_after; }
  function markSensors(d) {
    // an empty day of a Maltrail that cannot detect anything must not look like a clean one
    var up = (d.sensors || []).filter(function (s) { return !_isStale(d, s); }), sick = up.filter(function (s) { return s.problem; });
    var none = !(d.sensors || []).length, blind = none ? "No sensor has reported yet, so nothing is detected." : !up.length ? "No sensor is running, so nothing is detected."
              : sick.length === up.length ? (up.length === 1 ? "The sensor has a problem: " : "All sensors have a problem: ") + sick[0].problem + "." : "";
    if (!!d.building !== !!state._building || blind !== (state._blind || "")) { state._building = !!d.building; state._blind = blind; refresh(); }
    _staleSensors = (d.sensors || []).filter(function (s) { return _isStale(d, s); }).length;
    var off = _staleSensors, bad = (d.sensors || []).filter(function (s) { return !_isStale(d, s) && s.problem; }).length; _staleSensors += bad;
    var nm = document.getElementById("nav_menu"); if (!nm) return;
    nm.classList.toggle("has-stale", _staleSensors > 0);
    nm.title = off ? off + (off === 1 ? " sensor is" : " sensors are") + " offline" + (bad ? ", " + bad + " with a problem" : "") + ", see Sensors" : bad ? bad + (bad === 1 ? " sensor has a problem" : " sensors have a problem") + ", see Sensors" : "Menu";
  }
  function checkSensors() {
    if (DEMO) return;
    fetch("/sensors", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (!d) return; if (typeof d.tz === "number") _srvTz = d.tz; markSensors(d); }).catch(function () { });   // tz: a page open across a DST change
  }
  // the words of the Settings page (settings.js ago())
  function _sensorAgo(sec) {
    return sec < 90 ? "just now" : sec < 7200 ? Math.floor(sec / 60) + " minutes ago" : sec < 172800 ? Math.floor(sec / 3600) + " hours ago" : Math.floor(sec / 86400) + " days ago";
  }
  function paintSensors(res, d) {
    var list = d.sensors || [];
    var now = d.now || Math.floor(Date.now() / 1000);
    // Refused senders first, and whether or not anything checked in: a sensor whose secret or
    // clock is wrong has every datagram refused, its heartbeats too, so it is in this list only.
    var refused = "";
    (d.rejected || []).slice().reverse().forEach(function (r) {
      refused += '<div class="sens-row say is-stale"><span class="sens-addr">' + esc(r.address || "") + '</span>' +
                 '<span class="sens-name">' + fmtN(r.count || 0) + ' datagram(s) refused: ' + esc(r.reason || "") + '</span>' +
                 '<span class="sens-ago">' + _sensorAgo(Math.max(0, now - (r.last_seen || 0))) + '</span></div>';
    });
    if (refused) refused = '<div class="hunt-sum">Refused senders</div><div class="sens-rows">' + refused + '</div>';
    // Accepted, but dated outside the skew window: filed under another day, so absent from today's
    // view and from alerting. "clock" = its heartbeat is off too, i.e. a wrong clock, not a replay.
    var names = {}, skew = "";
    list.forEach(function (s) { if (s.address) names[s.address] = s.sensor; });
    (d.skewed || []).slice().reverse().forEach(function (r) {
      skew += '<div class="sens-row say is-stale"><span class="sens-addr">' + esc((names[r.address] ? names[r.address] + " " : "") + (r.address || "")) + '</span>' +
              '<span class="sens-name">' + fmtN(r.count || 0) + ' datagram(s) dated ' + ((r.offset || 0) / 3600).toFixed(1) + ' h off the server clock' + (r.clock ? ', heartbeats too (wrong clock)' : '') + '; filed under those days</span>' +
              '<span class="sens-ago">' + _sensorAgo(Math.max(0, now - (r.last_seen || 0))) + '</span></div>';
    });
    if (skew) refused += '<div class="hunt-sum">Senders off the server clock</div><div class="sens-rows">' + skew + '</div>';
    var a = d.alert || {};
    if (a.dropped || a.failures) refused = '<div class="hunt-sum">Alerts</div><div class="sens-rows"><div class="sens-row say is-stale">' +
                                          '<span class="sens-name">' + fmtN(a.dropped || 0) + ' alert(s) dropped, ' + fmtN(a.queued || 0) + ' waiting' + (a.failures ? ': ' + esc(a.last_error || "") : '') + '</span></div></div>' + refused;
    // Events that arrived but could not be written (LOG_DIR unwritable, disk full): lost, while
    // every sensor below still looks healthy. Above everything else for that reason.
    var w = d.write || {};
    if (w.dropped) refused = '<div class="hunt-sum">Event log</div><div class="sens-rows"><div class="sens-row say is-stale">' +
                             '<span class="sens-name">' + fmtN(w.dropped) + ' event(s) dropped, not written: ' + esc(w.last_error || "") + '</span>' +
                             '<span class="sens-ago">' + _sensorAgo(Math.max(0, now - (w.last_failed || 0))) + '</span></div></div>' + refused;
    if (!list.length) {
      // Say what to do about it: an empty list is the normal state of every deployment that has
      // not turned heartbeats on yet, and "no sensors" alone reads as an outage.
      res.innerHTML = refused + '<div class="hunt-empty">No sensors yet.<br><br>A sensor on this machine appears here within a few minutes of its start. One on another machine needs <b>LOG_SERVER</b> set to this server. Both need <b>HEARTBEAT_PERIOD</b> above 0.</div>';
      return;
    }
    // Sort by the freshest first, so whatever is wrong is at the bottom where it stands out
    // against the healthy rows above it.
    list = list.slice().sort(function (a, b) { return (b.last_seen || 0) - (a.last_seen || 0); });
    var h = refused + '<div class="hunt-sum">' + fmtN(list.length) + (list.length === 1 ? ' sensor' : ' sensors') + '</div><div class="sens-rows">';
    list.forEach(function (s) {
      var age = Math.max(0, now - (s.last_seen || 0));
      // stale_after is the server's SENSOR_STALE_AFTER, the same threshold its silence alert uses.
      var cls = _isStale(d, s) ? " is-stale" : "";
      h += '<div class="sens-row' + cls + '"><span class="sens-name">' + esc(s.sensor) + '</span><span class="badge ' + (cls ? 'bad">Offline' : s.problem ? 'warn">Problem' : 'ok">Online') + '</span>' +
           '<span class="sens-ver">' + (s.version ? esc(s.version) : "&mdash;") + '</span>' +
           '<span class="sens-addr">' + esc(s.address || "") + '</span>' +
           '<span class="sens-ago">' + _sensorAgo(age) +
           // Packets the capture dropped since the sensor started (heartbeat counters, newer sensors).
           (s.captured > 0 && s.dropped > 0 ? ' &middot; ' + (100 * s.dropped / s.captured).toFixed(1) + '% dropped' : '') +
           '</span>' + (s.problem ? '<span class="sens-why">' + esc(s.problem.charAt(0).toUpperCase() + s.problem.slice(1)) + '</span>' : '') +
           (s.older ? '<span class="sens-why">Older than the server. On that machine, run: ' + cmdHtml(s.older) + '</span>' : '') + '</div>';
    });
    res.innerHTML = h + "</div>";
  }

  // ---- retro-hunt: sweep ALL historical daily logs for an IOC (server /hunt, bounded + scope-filtered) ----
  function openHunt(q) {
    if (document.getElementById("hunt_overlay")) return;
    var pre = (q || (document.getElementById("filter") || {}).value || "").trim();
    var o = document.createElement("div"); o.id = "hunt_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal hunt-modal" role="dialog" aria-label="Retro-hunt" aria-modal="true">' +
      '<div class="modal-h">Retro-hunt <small>Search all logged days for a domain or an address</small><button class="modal-x" id="hunt_x" type="button" aria-label="Close" title="Close (Esc)">' + icon("close", 13) + '</button></div>' +
      '<div class="hunt-in"><textarea id="hunt_q" rows="1" placeholder="Domain, IP address or network, or a pasted list of them" autocomplete="off" spellcheck="false"></textarea><button class="btn-primary" id="hunt_go">Hunt</button></div>' +
      (DEMO ? '' : '<button class="hunt-newdom" id="hunt_new" type="button" title="Registered domains this network had never seen a name under before that day">New domains on ' + esc(currentDate() || todayStr()) + '</button>') +
      '<div class="modal-err" id="hunt_err"></div><div class="hunt-results" id="hunt_results"></div></div>';
    document.body.appendChild(o);
    var ret = document.activeElement;
    function close() { o.remove(); if (ret && ret.focus) { try { ret.focus(); } catch (e) {} } }
    o.onclick = function (e) { if (e.target === o) close(); };
    o.querySelector("#hunt_x").onclick = close;
    var inp = o.querySelector("#hunt_q"); inp.value = pre; inp.focus(); inp.select();
    // a textarea, so a pasted IOC list keeps its line breaks (an <input> strips them); Enter still hunts
    function grow() { inp.rows = Math.min(8, Math.max(1, inp.value.split("\n").length)); }
    inp.oninput = grow;
    o.querySelector("#hunt_go").onclick = function () { runHunt(o); };
    var nd = o.querySelector("#hunt_new"); if (nd) nd.onclick = function () { newDomains(o, currentDate() || todayStr()); };
    inp.onkeydown = function (e) { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); runHunt(o); } };
    if (pre) runHunt(o);   // a search is already active -> hunt it immediately
  }
  // What an analyst pastes -> the key network memory holds, or null. Mirrors core/meta.py:normalize():
  // IOC lists arrive defanged (evil[.]com, hxxps://...), as URLs, mixed case, with ports.
  function iocKey(v) {
    v = ("" + (v || "")).trim().replace(/^[<>"'`,;]+|[<>"'`,;]+$/g, "");
    v = v.replace(/\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}/gi, ".").replace(/\[(:|:\/\/)\]/g, "$1").replace(/^h(?:xx|\*\*|00)p(s?)(?=\[?:)/i, "http$1");
    if (v.indexOf("://") >= 0) { v = v.split("://")[1].split(/[\/?#]/)[0]; v = v.slice(v.lastIndexOf("@") + 1); }
    v = v.trim().replace(/\.+$/, "").toLowerCase();
    if (v.charAt(0) === "[" && v.indexOf("]") > 0) v = v.slice(1, v.indexOf("]"));
    else if (v.split(":").length === 2) v = v.split(":")[0];
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return v.split(".").every(function (x) { return +x < 256; }) ? v.split(".").map(Number).join(".") : null;
    if (v.indexOf(":") >= 0) { if (!/^[0-9a-f:.]+$/.test(v) || v.split("::").length > 2) return null; try { return v.indexOf(".") > 0 ? v : new URL("http://[" + v + "]").hostname.slice(1, -1); } catch (e) { return v; } }
    return /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/.test(v) && !/^[\d.]+$/.test(v) ? v : null;
  }
  function runHunt(o) {
    var q = (o.querySelector("#hunt_q").value || "").trim();
    var err = o.querySelector("#hunt_err"), res = o.querySelector("#hunt_results");
    err.textContent = ""; var ask = o._ask = (o._ask || 0) + 1;
    if (DEMO) { err.textContent = "Retro-hunt needs a running server, so it is not available in the demo."; res.innerHTML = ""; return; }
    // A pasted list (more than one line), or several tokens that are all IOCs, is checked against network
    // memory in one request; anything else - one IOC, a CIDR, a search with operators - is a log hunt.
    var lines = q.split("\n").filter(function (l) { return l.trim() && l.trim().charAt(0) !== "#"; });
    var tokens = lines.join(" ").split(/[\s,;]+/).filter(Boolean), keys = tokens.map(iocKey);
    if (tokens.length > 1 && (lines.length > 1 || keys.every(Boolean))) { runBatch(o, tokens, keys); return; }
    if (tokens.length === 1 && keys[0]) q = keys[0];
    if (q.length < 3) { err.textContent = "Enter at least 3 characters."; res.innerHTML = ""; return; }
    res.innerHTML = '<div class="hunt-empty">Hunting…</div>';
    fetch("/hunt" + E.quiet("q=" + encodeURIComponent(q)), { credentials: "same-origin" }).then(function (r) { if (r.status === 401) { closeTopDialog(); sessionOver(); } return r; })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (o._ask !== ask) return;
        if (!d) { err.textContent = "The search failed."; res.innerHTML = ""; return; }
        if (d.error) { err.textContent = d.error; res.innerHTML = ""; return; }
        paintHunt(o, q, d);
      })
      .catch(function () { if (o._ask !== ask) return; err.textContent = "Cannot reach the server."; res.innerHTML = ""; });
  }
  function _huntObservable(q) {
    // a single domain / IP is a valid /meta key; search operators / wildcards / CIDR / grouping are not
    if (/[\s()*]/.test(q) || /^[\d.:a-f]+\/\d+$/i.test(q)) return null;
    return iocKey(q);
  }
  function runBatch(o, tokens, keys) {
    var err = o.querySelector("#hunt_err"), res = o.querySelector("#hunt_results"), ask = o._ask;
    var wanted = [], seenKey = {}, skipped = [];
    keys.forEach(function (k, i) { if (!k) skipped.push(tokens[i]); else if (!seenKey[k]) { seenKey[k] = 1; wanted.push(k); } });
    if (!wanted.length) { err.textContent = "Nothing in the list is a domain or an IP address."; res.innerHTML = ""; return; }
    if (wanted.length > 1000) { err.textContent = "Only the first 1000 indicators are checked."; wanted = wanted.slice(0, 1000); }
    res.innerHTML = '<div class="hunt-empty">Checking ' + fmtN(wanted.length) + ' indicator(s) against network memory…</div>';
    fetch("/meta", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" },
                     body: "observables=" + encodeURIComponent(wanted.join("\n")) })
      .then(function (r) { if (r.status === 403) throw 403; return r.ok ? r.json() : null; })
      .then(function (d) {
        if (o._ask !== ask) return;
        if (!d || d.error) { err.textContent = (d && d.error) || "The search failed."; res.innerHTML = ""; return; }
        var hits = (d.results || []).filter(function (r) { return r.row; }).sort(function (a, b) { return b.row.last_seen - a.row.last_seen; });
        var misses = (d.results || []).filter(function (r) { return !r.row; });
        var now = Date.now() / 1000, h = "";
        if (!d.available) { res.innerHTML = '<div class="hunt-trunc">⚠ this server has no network memory (meta.sqlite) to check against: is USE_CONDENSED_STORAGE on, and does the sensor run on this host?</div>'; return; }   // no answer is not "not seen"
        h += '<div class="hunt-sum"><b>' + fmtN(hits.length) + '</b> of ' + fmtN(wanted.length) + ' seen on this network' +
             (skipped.length ? ' &middot; ' + fmtN(skipped.length) + ' skipped' : '') + '</div>';
        if (hits.length) {
          h += '<div class="hunt-samples ioc-rows">' + hits.map(function (r) {
            var m = r.row;
            return '<button class="hunt-samp ioc-row" data-k="' + esc(r.key) + '" title="Hunt the full log history for ' + esc(r.key) + (m.names ? '\nSeen as ' + esc(m.names.join(", ")) : '') + '">' +
              '<span class="hs-line ioc-key">' + esc(r.key) + _namesTxt(m) + '</span>' +
              '<span class="hs-date">first ' + _agoTxt(_daysAgo(m.first_seen)) + ' &middot; last ' + _agoTxt(_daysAgo(m.last_seen)) +
              ' &middot; ' + fmtN(m.count) + ' packet(s)' + (m.days ? ' on ' + fmtN(m.days) + ' day(s)' : '') + (m.peer ? ' &middot; last by ' + esc(m.peer) : '') + '</span></button>';
          }).join("") + '</div>';
        }
        if (misses.length) h += '<div class="hunt-meta"><span class="hm-tag">Not seen</span>' + misses.map(function (r) { return esc(r.key || r.observable); }).join(", ") + '</div>';
        if (skipped.length) h += '<div class="hunt-meta"><span class="hm-tag">Skipped</span>' + skipped.slice(0, 50).map(esc).join(", ") + (skipped.length > 50 ? " and " + fmtN(skipped.length - 50) + " more" : "") +
          '. Only domains and IP addresses are checked here, a network can be searched on its own.</div>';
        res.innerHTML = h;
        res.querySelectorAll(".ioc-row").forEach(function (b) {
          b.onclick = function () { var inp = o.querySelector("#hunt_q"); inp.value = b.getAttribute("data-k"); inp.rows = 1; runHunt(o); };
        });
      })
      .catch(function (e) { if (o._ask !== ask) return; err.textContent = e === 403 ? "Network memory covers the whole network, so it is not available to a user who sees only a part of it." : "Cannot reach the server."; res.innerHTML = ""; });
  }
  function newDomains(o, date) {
    var err = o.querySelector("#hunt_err"), res = o.querySelector("#hunt_results"), ask = o._ask = (o._ask || 0) + 1;
    err.textContent = ""; res.innerHTML = '<div class="hunt-empty">Reading network memory…</div>';
    fetch("/meta?new=" + encodeURIComponent(date), { credentials: "same-origin" })
      .then(function (r) { if (r.status === 403) throw 403; return r.ok ? r.json() : null; })
      .then(function (d) {
        if (o._ask !== ask) return;
        if (d && d.error) { err.textContent = d.error; res.innerHTML = ""; return; }
        if (!d || !d.available) { err.textContent = "This server has no network memory (meta.sqlite) to read."; res.innerHTML = ""; return; }
        var h = '<div class="hunt-sum"><b>' + fmtN(d.total || 0) + '</b> domain(s) first seen on this network on ' + esc(date) +
                (d.subdomains ? ' &middot; plus ' + fmtN(d.subdomains) + ' new name(s) under known domains' : '') + '</div>';
        if ((d.domains || []).length) h += '<div class="hunt-samples ioc-rows">' + d.domains.map(function (g) {
          return '<button class="hunt-samp ioc-row" data-k="' + esc(g.domain) + '" title="Hunt the logs for ' + esc(g.domain) + '">' +
            '<span class="hs-line ioc-key">' + esc(g.domain) + '</span><span class="hs-date">' + esc(g.names.slice(0, 3).join(", ")) +
            (g.names.length > 3 ? " +" + (g.names.length - 3) : "") + ' &middot; ' + srvDateTime(g.first_seen).slice(11, 16) + '</span></button>';
        }).join("") + '</div>';
        if (d.total > (d.domains || []).length) h += '<div class="hunt-trunc">showing the first ' + fmtN(d.domains.length) + '</div>';
        res.innerHTML = h;
        res.querySelectorAll(".ioc-row").forEach(function (b) {
          b.onclick = function () { var inp = o.querySelector("#hunt_q"); inp.value = b.getAttribute("data-k"); inp.rows = 1; runHunt(o); };
        });
      })
      .catch(function (e) { if (o._ask !== ask) return; err.textContent = e === 403 ? "Network memory covers the whole network, so it is not available to a user who sees only a part of it." : "Cannot reach the server."; res.innerHTML = ""; });
  }
  function _namesTxt(m) { return m.names ? ' <i>as ' + esc(m.names[0]) + (m.names_total > 1 ? ' +' + fmtN(m.names_total - 1) : '') + '</i>' : ''; }   // core/meta.py: a domain seen through the names below it
  function _memoryTxt(m) {
    // the schema-2 extras of a /meta row: by which local host, resolved to / from what. Not `days`: a store from
    // before that column started every row over at 1 or 2, and nothing tells those rows from the rest
    var s = "";
    if (m.peer) s += " &middot; last by " + esc(m.peer);
    var rel = m.resolved || m.resolved_from;
    if (rel && rel.length) {
      s += " &middot; " + (m.resolved ? "resolved to " : "served ") + rel.slice(0, 3).map(function (r) { return esc(r.observable); }).join(", ") +
           (rel.length > 3 ? " +" + (rel.length - 3) : "");
    }
    return s;
  }
  // calendar days on the server's clock: 21 hours ago is "yesterday" when it was yesterday
  function _daysAgo(sec) { return Math.max(0, daySpan(srvDateTime(sec).slice(0, 10), todayStr()) - 1); }
  function _agoTxt(d) { return d <= 0 ? "today" : (d === 1 ? "yesterday" : d + " days ago"); }
  function _metaEnrich(m) {   // optional auto-enrichment fields from /meta (IP observables): country / category / bad-ASN
    var s = "";
    if (m.country) s += " &middot; " + esc(m.country);
    if (m.category) s += " &middot; " + esc(m.category);
    if (m.reputation === "bad") s += ' <span class="nf-bad">⚠ Malicious ASN</span>';
    return s;
  }
  function _drawerFirstSeen(d, obs, id, label) {
    // "network memory" for the threat's trail: when it was first seen anywhere on the wire + how often (meta.sqlite)
    if (DEMO) return;
    var key = _huntObservable(obs); if (!key) return;
    var el = d.querySelector("#" + (id || "dwr_netfirst")); if (!el) return;
    fetch("/meta" + E.quiet("observable=" + encodeURIComponent(key)), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (m) {
        if (!m || !m.first_seen || !d.classList.contains("open")) return;
        var row = state._drawerT, at = row && obs === row.src ? parseTs(row.first) / 1000 : 0, end = at ? parseTs(row.last) / 1000 : 0;
        if (at && at < m.first_seen) m.first_seen = at;
        if (end > m.last_seen) m.last_seen = end;
        var isNew = _daysAgo(m.first_seen) === 0, rel = m.resolved || m.resolved_from;
        el.className = "dwr-netfirst" + (isNew ? " is-new" : "");
        // the store counts every contact, event or not: how long this network has known it, and how well
        el.innerHTML = esc(key) + " was first seen on this network <b>" + _agoTxt(_daysAgo(m.first_seen)) + "</b>, " + srvDateTime(m.first_seen).slice(0, 16) +
          (m.last_seen && m.last_seen !== m.first_seen ? ", last " + _agoTxt(_daysAgo(m.last_seen)) + " at " + srvDateTime(m.last_seen).slice(11, 16) : "") +
          ". " + fmtN(m.count) + " packet" + (m.count === 1 ? "" : "s") +
          (rel && rel.length ? (m.resolved ? ", resolved to " : ", served ") + rel.slice(0, 3).map(function (r) { return esc(r.observable); }).join(", ") + (rel.length > 3 ? " +" + (rel.length - 3) : "") : "") +
          "." + (isNew ? ' <span class="nf-new">NEW</span>' : "");
      }).catch(function () {});
  }
  function _drawerSource(d, trail, t) {
    // on-demand source citation: the '# Reference:' of the static-trails pile this trail came from (scanned server-side)
    if (DEMO || !trail) return;
    var el = d.querySelector("#dwr_source"); if (!el) return;
    var ev = reportable(t) ? eventOf(t) : {};
    fetch("/reference" + E.quiet("trail=" + encodeURIComponent(trail) + Object.keys(ev).map(function (k) { return "&" + k + "=" + encodeURIComponent(ev[k]); }).join("")), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (m) {
        if (!m || !d.classList.contains("open") || state._drawerT !== t) return;
        var others = d.querySelector("#dwr_community");
        if (state._drawerT === t) paintTold(m.told);
        var sure = d.querySelector("#dwr_confirmed");
        if (sure && typeof m.confirmed === "string" && !/custom|heuristic/.test(t.ref) && falseAlarm(t) === null) { sure.hidden = false; sure.innerHTML = "<b>Checked by Maltrail.</b> Somebody looked at this trail, and it is rightly on the list" + (m.confirmed ? ": " + esc(m.confirmed) : "") + "."; }
        if (m.community && others) others.innerHTML = "Also seen on " + (m.community.others ? "<b>" + fmtN(m.community.others) + "</b> other networks" : "<b>at least one</b> other network") + " this month <span class=\"tt-dim\">(of " + fmtN(m.community.networks) + " in the Maltrail community)</span>";
        if (!m.reference && !m.source) return;
        var ref = m.reference || "";
        // which maltrail list it came from (prettified filename) - kept for the tooltip, not shouted inline
        var list = (m.source || "").split("/").pop().replace(/\.[^.]+$/, "").replace(/_/g, " ");
        var tip = (ref ? ref : "") + (ref && m.source ? "  ·  " : "") + (m.source || "");
        // how strongly the sources agree (trails.confidence): 100 = curated/static or your own
        // entry, 40+15/extra feed up to 4. Absent -> say nothing rather than guess.
        var conf = "";
        if (typeof m.confidence === "number") {
          if (m.confidence >= 100) conf = ' · <span class="tt-dim" title="Curated/static source, or one of your own trails">100% confidence</span>';
          else {
            var extra = Math.min(4, Math.max(0, Math.round((m.confidence - 40) / 15)));
            conf = ' · <span class="' + (extra >= 2 ? "tt-dim" : "nf-new") + '" title="' +
                   (extra >= 2 ? extra + " feeds beyond the first agree" : "Listed by one source only, verify before acting") +
                   '">' + m.confidence + "% confidence</span>";
          }
        }
        var body;
        if (/^https?:\/\//i.test(ref)) {                       // URL citation -> show just the authority host + ↗
          var host = ref.replace(/^https?:\/\//i, "").split("/")[0].replace(/^www\./, "");
          body = '<a href="' + esc(ref) + '" target="_blank" rel="noopener noreferrer" title="' + esc(tip) + '">' + esc(host || ref) + " ↗</a>";
        } else if (ref) {                                      // non-URL note (dork/fingerprint/etc.) -> short text, full in tooltip
          body = '<span title="' + esc(tip) + '">' + esc(ref.length > 52 ? ref.slice(0, 51) + "…" : ref) + "</span>";
        } else if (/^\(/.test(m.source || "")) {              // the server's note on why there is nothing to cite: a setup hint, not a list name
          body = '<span class="tt-dim" title="' + esc(m.source.replace(/^\(|\)$/g, "")) + '">not recorded</span>';
        } else {                                               // no reference header -> just name the list
          body = '<span class="tt-dim" title="' + esc(m.source) + '">' + esc(list) + "</span>";
        }
        el.innerHTML = "Source: " + body + conf;
      }).catch(function () {});
  }
  // Every device that contacted a name or an address (or was contacted by it), from the logs and network memory.
  function devicesOf(el, q) {
    var key = _huntObservable(q || ""); if (DEMO || !el || !key) return;
    setTimeout(function () {   // not for every threat stepped over with the arrow keys
      if (!el.isConnected) return;
      fetch("/contacts" + E.quiet("observable=" + encodeURIComponent(key)), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          if (!j || !j.hosts || !j.hosts.length || !el.isConnected) return;
          var inbound = j.hosts.every(function (h) { return h.inbound; }), when = function (s) { return srvDateTime(s).replace(" 00:00:00", "").slice(0, 16); };   // some retro events know only the day
          el.innerHTML = '<h4>' + hdrIcon("sources") + (inbound ? "Devices it contacted" : "Devices that contacted it") + ' \u00b7 ' + fmtN(j.total) + '<span class="h4r">' + esc(key) + '</span></h4>' +
            '<div class="dwr-events"><table><thead><tr><th>Device</th><th>First</th><th>Last</th></tr></thead><tbody>' + j.hosts.map(function (h) {
              var a = aliasOf(h.host);
              return '<tr><td title="' + esc(h.host) + '">' + esc(a || h.host) + (a ? ' <i>' + esc(h.host) + '</i>' : '') + (h.inbound && !inbound ? ' <i>contacted by it</i>' : state._resolver && state._resolver.ip === h.host ? ' <i title="It looks names up for other devices. Its query log says for which">DNS resolver</i>' : '') + '</td><td>' +
                (h.first ? when(h.first) : '<i title="Network memory knew only the last device of a name before version 4.0">not known</i>') + '</td><td>' + (h.last ? when(h.last) : "") + '</td></tr>';
            }).join("") + '</tbody></table></div>' +
            (j.total > j.hosts.length ? '<div class="devs-n">The first ' + j.hosts.length + ' of ' + fmtN(j.total) + ' devices.</div>' : '') +
            (j.truncated ? '<div class="devs-n">Only the latest logs were searched, all of them would take too long. Older devices and times may be missing.</div>' : '');
          el.hidden = false;
        }).catch(function () {});
    }, 250);
  }
  function _huntFirstSeen(o, q) {
    // novelty / first-contact banner from the condensed observable store (meta.sqlite): answers "have I EVER
    // seen this, since when, how often" — including traffic that was never an event (so it can show even with 0 hits)
    if (DEMO) return;
    var obs = _huntObservable(q), ask = o._ask; if (!obs) return;
    var devs = document.createElement("div"); devs.className = "dwr-sec hunt-devs"; devs.hidden = true;
    o.querySelector("#hunt_results").insertBefore(devs, o.querySelector("#hunt_results").firstChild); devicesOf(devs, q);
    fetch("/meta" + E.quiet("under=1&observable=" + encodeURIComponent(obs)), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (m) {
        if (!m || !m.first_seen || o._ask !== ask) return;
        var res = o.querySelector("#hunt_results"); if (!res) return;
        var ageD = _daysAgo(m.first_seen), lastD = _daysAgo(m.last_seen);
        var isNew = ageD === 0;
        if (res.querySelector(".hunt-meta")) return;   // already appended for this render
        var div = document.createElement("div");
        // the answer to "since when, and who": first, above the per-day hits, as a key/value grid
        div.className = "hunt-meta hm-top" + (isNew ? " is-new" : "");
        div.innerHTML = '<span class="hm-tag">' + (isNew ? "New to this network" : "Network memory") + '</span>' +
          '<div class="hm-grid"><span>First seen</span><span><b>' + srvDateTime(m.first_seen) + '</b> <i>' + _agoTxt(ageD) + '</i></span>' +
          '<span>Last seen</span><span><b>' + srvDateTime(m.last_seen) + '</b> <i>' + _agoTxt(lastD) + '</i></span>' +
          '<span>Seen</span><span>' + fmtN(m.count) + " packet(s)" + _namesTxt(m) + _memoryTxt(m) + (m.scope ? " · " + esc(m.scope) : "") + _metaEnrich(m) + '</span></div>';
        res.insertBefore(div, res.firstChild);
      }).catch(function () {});
  }
  function paintHunt(o, q, d) {
    var res = o.querySelector("#hunt_results"), counts = d.counts || {};
    var days = Object.keys(counts).sort().reverse(), total = 0, max = 1;
    days.forEach(function (k) { total += counts[k]; if (counts[k] > max) max = counts[k]; });
    // d.partial is the one day the server's time budget cut short. Its count is NOT that day's
    // total, so it is deliberately kept out of d.counts (and therefore out of the timeline and the
    // sum) and called out on its own - an undercount shown as a normal bar is the one thing a
    // retro-hunt must not do.
    var partial = d.partial && d.partial.date ? d.partial : null;
    var partialHtml = partial
      ? '<div class="hunt-trunc">⚠ ' + esc(partial.date) + ' was searched only in part, because the time ran out. At least '
        + fmtN(partial.hits) + ' hit(s) there, but that is not the day\'s total.</div>'
      : "";
    if (d.selected > (d.scanned || 0) + (partial ? 1 : 0)) partialHtml = '<div class="hunt-trunc">⚠ Only the newest ' + fmtN(d.scanned || 0) + ' of ' + fmtN(d.selected)
      + ' day(s) were searched, because a limit was reached. An admin can allow more time in Settings (Retro-hunt time limit).</div>' + partialHtml;
    if (!days.length) {
      res.innerHTML = partialHtml + '<div class="hunt-empty">No hits for &ldquo;' + esc(q) + '&rdquo; in ' + (d.scanned || 0) + ' fully scanned day(s) of history.</div>';
      _huntFirstSeen(o, q); return;
    }
    var html = '<div class="hunt-sum">' + fmtN(total) + ' log line' + (total === 1 ? '' : 's') + ' across ' + days.length + ' day(s) &middot; scanned ' + (d.scanned || 0)
             + (d.selected && d.selected > d.scanned ? ' of ' + fmtN(d.selected) : '') + ' day(s)</div>';
    if (d.truncated && !partialHtml) html += '<div class="hunt-trunc">⚠ These are partial results, because a limit was reached. Search for something narrower.</div>';
    html += partialHtml;
    html += '<div class="hunt-timeline">' + days.map(function (k) {
      return '<button class="hunt-day" data-d="' + esc(k) + '"><span class="hd-date">' + esc(k) + '</span><span class="hd-track"><span class="hd-bar" style="width:' + (6 + Math.round(94 * counts[k] / max)) + '%"></span></span><span class="hd-n">' + fmtN(counts[k]) + '</span></button>';
    }).join("") + '</div>';
    if (d.samples && d.samples.length) {
      html += '<div class="hunt-samples">' + d.samples.map(function (s) {
        var dated = ("" + s.line).slice(0, 12).indexOf(s.date) >= 0;   // a plain log line opens with its own date: do not say it twice
        return '<div class="hunt-samp">' + (dated ? '' : '<span class="hs-date">' + esc(s.date) + '</span>') + '<span class="hs-line" title="' + esc(s.line) + '">' + esc(s.line) + '</span></div>';
      }).join("") + (d.capped_samples ? '<div class="hunt-empty">…sample list capped at the server limit</div>' : "") + '</div>';
    }
    res.innerHTML = html;
    res.querySelectorAll(".hunt-day").forEach(function (b) { b.onclick = function () { huntGoto(o, b.getAttribute("data-d"), q); }; });
    _huntFirstSeen(o, q);   // network memory (since when, by whom), put above the detection results
  }
  function huntGoto(o, date, q) {
    if (o) o.remove();
    state.filters = []; state.sev = null; state.page = 0;
    // land on the day, filtered to the IOC. a bare IP/domain works as free-text; a CIDR must use the search's CIDR
    // operators (src:/dst: support it, plain text doesn't) so the day view actually filters to the hunted netblock.
    // The hunt takes the text as it is, so brackets, quotes and a leading "-" must not work as operators here
    var plain = q.replace(/[()"]/g, ""); state.input = /^[-!]|&&|\|\|/.test(plain) ? '"' + plain + '"' : plain;
    var f = document.getElementById("filter"); if (f) f.value = state.input;
    state._hunted = state.input;   // what was hunted is shown, noise or not
    setDate(date); navigate(date);
  }
  // reflect the current view in the URL (shareable/bookmarkable; neither pushState nor replaceState fires hashchange => no loops)
  function syncHash() {
    var p = [];
    if (currentDate() !== todayStr()) p.push('date=' + currentDate());   // without it a reload or a shared link landed on today
    if (state.filters.length) p.push('filter=' + encodeURIComponent(state.filters.map(function (f) { return f.replace(/[%,]/g, encodeURIComponent); }).join(',')));   // "port:443,8080" is one chip
    if (state.filters.indexOf(state._asked) > -1) p.push('asked=' + encodeURIComponent(state._asked));
    if (state.input.trim()) p.push('q=' + encodeURIComponent(state.input.trim()) + (state.input === state._hunted ? '&hunted=1' : ''));
    if (state.sev != null) p.push('sev=' + state.sev);
    if (state.sortKey !== 'sev') p.push('sort=' + encodeURIComponent(state.sortKey));
    if (state.sortDir > 0) p.push('dir=asc');
    if (state.limit !== 25) p.push('limit=' + state.limit);
    if (state.page > 0) p.push('page=' + (state.page + 1));
    if (state._openChart) p.push('chart=' + encodeURIComponent(state._openChart));
    var h = p.join('&');
    // each day is a step of its own for the browser's Back (which reloads, see hashchange)
    var step = state._hashDay && state._hashDay !== currentDate(); state._hashDay = currentDate();
    try { history[step ? 'pushState' : 'replaceState'](null, '', h ? ('#' + h) : (location.pathname + location.search)); }
    catch (e) { try { if (h) location.hash = h; } catch (e2) { } }
  }
  function parseHash() {
    var h = location.hash.replace(/^#/, ""); if (!h) return;
    h.split("&").forEach(function (p) {
      var kv = p.split("="), k, v;
      try { k = decodeURIComponent(kv[0] || ""); v = decodeURIComponent(kv[1] || ""); }
      catch (e) { return; }   // a malformed %-escape (e.g. "#q=%") makes decodeURIComponent throw URIError; unguarded it propagates out of parseHash() and aborts boot() before wire()/applyPrefsUI() -> dead UI from a crafted/shared link. Skip just the bad pair.
      if (k === "date" && (isRange(v) || /^\d{4}-\d{2}-\d{2}$/.test(v))) state._startDate = v;
      else if (k === "filter" && v) v.split(",").forEach(function (x) { if (x) state.filters.push(x.replace(/%2C|%25/gi, decodeURIComponent).toLowerCase()); });
      else if (k === "sort" && v) state.sortKey = v;
      else if (k === "dir" && v) state.sortDir = v === "asc" ? 1 : -1;
      else if (k === "limit" && v) state.limit = +v || 25;
      else if (k === "chart" && v) state._openChart = v;
      else if (k === "sev" && v) state.sev = normSev(v);
      else if (k === "q" && v) state.input = v;
      else if (k === "asked") state._asked = v;
      else if (k === "hunted") state._hunted = state.input;
      else if (k === "page" && v) state.page = Math.max(0, (+v || 1) - 1);
    });
  }
  // DEMO when demo.js is present (file://, the github.io demo, the published artifact). The real server strips the
  // demo.js <script>, so getDemoCSV is undefined there -> live /events path.
  var DEMO = (typeof window.getDemoCSV === "function");
  if (DEMO && document.getElementById("settings_link")) document.getElementById("settings_link").remove();   // no server, nothing to set
  var RETRO_RX = /\s*\(retro, seen since ([^),]+)(?:, (\d+) names)?\)/;   // core/listing.py:_event() writes it
  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  function srvDateTime(sec) {
    var tz = tzAt(sec), d = new Date(sec * 1000 + (tz == null ? 0 : tz * 60000)), u = tz != null;
    return (u ? d.getUTCFullYear() : d.getFullYear()) + "-" + pad2((u ? d.getUTCMonth() : d.getMonth()) + 1) + "-" + pad2(u ? d.getUTCDate() : d.getDate()) + " " +
           pad2(u ? d.getUTCHours() : d.getHours()) + ":" + pad2(u ? d.getUTCMinutes() : d.getMinutes()) + ":" + pad2(u ? d.getUTCSeconds() : d.getSeconds());
  }
  // "Today" is the SENSOR's day (log files are named by it), not the viewer's: a viewer a day ahead
  // used to open on a day the server had no events for yet (#67).
  function todayStr() {
    var tz = srvTz();
    if (tz == null) { var d = new Date(); return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()); }
    var u = new Date(Date.now() + tz * 60000);
    return u.getUTCFullYear() + "-" + pad2(u.getUTCMonth() + 1) + "-" + pad2(u.getUTCDate());
  }
  // Last hour the Events lines run to: 23 for a finished day, the sensor's current hour for today.
  // Ending at the last hour WITH data drew a past day with one event at 18:00 as a spike that never
  // came back down (the hours after it were zero, not unknown).
  function endHour(lastData) {
    if (currentDate() !== todayStr()) return 23;
    var tz = srvTz(), h = tz == null ? new Date().getHours() : new Date(Date.now() + tz * 60000).getUTCHours();
    return Math.max(h, lastData);
  }
  // Issue #4 (open since 2015): a selection can be one day or a range, spelled "START_END" - the
  // form /events has always understood. `date_input` is a native <input type="date"> and cannot
  // hold that string, so a range lives in its dataset and the input keeps the range's LAST day
  // (which is what the native control should show, and what prev/next step from).
  var RANGE_RE = /^(\d{4}-\d{2}-\d{2})_(\d{4}-\d{2}-\d{2})$/;
  function rangeParts(s) { var m = RANGE_RE.exec(s || ""); return m ? [m[1], m[2]] : null; }
  function isRange(s) { return !!rangeParts(s); }
  function daySpan(a, b) { return Math.round((new Date(b + "T00:00:00") - new Date(a + "T00:00:00")) / 86400000) + 1; }
  function addDays(ds, n) {
    var dt = new Date(ds + "T00:00:00"); dt.setDate(dt.getDate() + n);
    return dt.getFullYear() + "-" + pad2(dt.getMonth() + 1) + "-" + pad2(dt.getDate());
  }
  function currentDate() {
    var d = document.getElementById("date_input");
    if (d && d.dataset && isRange(d.dataset.day)) return d.dataset.day;
    return d && d.value ? d.value : todayStr();
  }
  var MON_ABBR = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];
  // keep the condensed two-row readout (MON DD / YYYY) in sync with the hidden native date input
  function renderDateFace() {
    var cur = currentDate(), top = document.getElementById("df_top"), bot = document.getElementById("df_bot"),
        face = document.getElementById("dateface"), r = rangeParts(cur), m;
    if (r) {
      var a = /^(\d{4})-(\d{2})-(\d{2})$/.exec(r[0]), b = /^(\d{4})-(\d{2})-(\d{2})$/.exec(r[1]);
      if (!a || !b) return;
      // same month reads "JAN 01–07"; across months the second month is named too
      if (top) top.textContent = a[2] === b[2] && a[1] === b[1]
        ? MON_ABBR[(+a[2] - 1) % 12] + " " + a[3] + "–" + b[3]
        : MON_ABBR[(+a[2] - 1) % 12] + " " + a[3] + " – " + MON_ABBR[(+b[2] - 1) % 12] + " " + b[3];
      if (bot) bot.textContent = daySpan(r[0], r[1]) + " DAYS";
      if (face) face.title = r[0] + " to " + r[1] + ". Shift+click a day to change the range, click one day to see only that day";
      return;
    }
    m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(cur); if (!m) return;
    if (top) top.textContent = MON_ABBR[(+m[2] - 1) % 12] + " " + m[3];
    if (bot) bot.textContent = m[1];
    if (face) face.title = "Pick a day, or Shift+click a second one for a range";
  }
  function setDate(s) {
    var d = document.getElementById("date_input"), r = rangeParts(s);
    if (d) { d.value = r ? r[1] : s; d.dataset.day = s; }
    renderDateFace();
  }

  // ---- day picker: a cal-heatmap–style event-density grid (GitHub-contributions look), rendered natively (no d3) ----
  // Shows the last few months as a grid of day-squares colored by that day's event volume (from /counts): an empty
  // day is a flat cell, a flooded day a bright one, so you see WHERE the noise was and click straight to it. Also
  // replaces the native OS date popup (white box + confusing "Clear" on some browsers).
  var MON_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var _counts = {};          // "YYYY-MM-DD" -> approx events that day
  var _countsSpans = {};     // "from..to" -> its fetch promise, so each span is fetched at most once
  var HM_MONTHS = 4;         // months shown side by side
  function fmtYMD(d) { return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()); }
  function heatBucket(n) { return !n ? 0 : n < 500 ? 1 : n < 1000 ? 2 : n < 5000 ? 3 : n < 10000 ? 4 : 5; }   // cal-heatmap-style thresholds
  function fetchCounts(fromStr, toStr) {
    if (DEMO) return;   // /counts is a server capability; the demo holds one day and must not invent densities for the rest
    var key = fromStr + ".." + toStr; if (_countsSpans[key]) return _countsSpans[key];
    return (_countsSpans[key] = fetch("/counts?from=" + fromStr + "&to=" + toStr, { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (o) { if (!o) { _countsSpans[key] = null; return false; } for (var k in o) _counts[k] = o[k]; if (state._dpOpen) buildHeatmap(); return true; })   // repaint once densities arrive
      .catch(function () { _countsSpans[key] = null; return false; }));   // let a transient failure retry on next open
  }
  function ensureDatePop() {
    var pop = document.getElementById("datepop"); if (pop) return pop;
    pop = document.createElement("div");
    pop.id = "datepop"; pop.className = "datepop"; pop.hidden = true;
    pop.setAttribute("role", "dialog"); pop.setAttribute("aria-label", "Pick a day");
    var leg = ""; for (var q = 0; q <= 5; q++) leg += '<i class="ch-q' + q + '"></i>';
    pop.innerHTML =
      '<div class="dp-head"><button class="dp-nav" type="button" data-d="-1" aria-label="Earlier months">' + icon("prev", 13) + '</button>' +
      '<span class="dp-title"></span>' +
      '<button class="dp-nav" type="button" data-d="1" aria-label="Later months">' + icon("next", 13) + '</button></div>' +
      '<div class="ch-months"></div>' +
      '<div class="dp-range"><button type="button" data-n="7">Last 7 days</button><button type="button" data-n="30">Last 30 days</button><span class="dp-shift">or Shift+click a second day</span></div>' +
      '<div class="dp-foot"><span>Fewer</span><span class="ch-legend">' + leg + '</span><span>more events</span></div>';
    document.body.appendChild(pop);
    pop.addEventListener("click", function (e) { e.stopPropagation(); });   // internal clicks never reach the outside-close handler
    pop.querySelectorAll(".dp-nav").forEach(function (b) { b.onclick = function () { shiftMonths(+b.dataset.d); }; });
    pop.querySelectorAll("[data-n]").forEach(function (b) { b.onclick = function () { var d = new Date(todayStr() + "T12:00"); d.setDate(d.getDate() - b.dataset.n + 1); pickDay(fmtYMD(d) + "_" + todayStr()); }; });
    pop.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeDatePicker(); var a = document.getElementById("date_input"); if (a) a.focus(); } });
    return pop;
  }
  function monthGrid(y, m, todayS, sel) {   // one month: 7 weekday rows × week columns of day-squares (Monday-start)
    var wrap = document.createElement("div"); wrap.className = "ch-month";
    var grid = document.createElement("div"); grid.className = "ch-grid";
    var lead = (new Date(y, m, 1).getDay() + 6) % 7, i;   // blank cells before the 1st so weekdays line up in rows
    for (i = 0; i < lead; i++) { var pad = document.createElement("span"); pad.className = "ch-d ch-pad"; grid.appendChild(pad); }
    var days = new Date(y, m + 1, 0).getDate();
    for (i = 1; i <= days; i++) {
      var ds = fmtYMD(new Date(y, m, i)), future = ds > todayS, n = future ? 0 : (_counts[ds] || 0);
      var c = document.createElement("span");
      c.className = "ch-d ch-q" + heatBucket(n) + (future ? " ch-fut" : "") + (ds === sel ? " ch-sel" : "");
      c.dataset.date = ds;
      c.title = MON_SHORT[m] + " " + i + " " + y + (future ? "" : " · " + (n ? fmtN(n) + " events" : "No events"));
      if (!future) c.onclick = function (ev) { pickDay(this.dataset.date, ev && ev.shiftKey); };
      grid.appendChild(c);
    }
    wrap.appendChild(grid);
    var lab = document.createElement("div"); lab.className = "ch-mlabel"; lab.textContent = MON_SHORT[m] + " '" + ("" + y).slice(2);
    wrap.appendChild(lab);
    return wrap;
  }
  function buildHeatmap() {
    var pop = ensureDatePop();
    var todayS = todayStr(), t = new Date(todayS + "T00:00:00"), sel = currentDate();
    var months = [], yy = state._dpY, mm = state._dpM, k;   // window ENDS at (_dpY,_dpM); walk HM_MONTHS back
    for (k = 0; k < HM_MONTHS; k++) { months.unshift([yy, mm]); mm--; if (mm < 0) { mm = 11; yy--; } }
    var a = months[0], b = months[HM_MONTHS - 1];
    pop.querySelector(".dp-title").textContent = MON_SHORT[a[1]] + " – " + MON_SHORT[b[1]] + " " + b[0];
    pop.querySelector('.dp-nav[data-d="1"]').disabled = (state._dpY > t.getFullYear()) || (state._dpY === t.getFullYear() && state._dpM >= t.getMonth());   // window can't end past this month
    fetchCounts(fmtYMD(new Date(a[0], a[1], 1)), fmtYMD(new Date(b[0], b[1] + 1, 0)));   // one request spans all visible months
    var host = pop.querySelector(".ch-months"); host.innerHTML = "";
    months.forEach(function (ym) { host.appendChild(monthGrid(ym[0], ym[1], todayS, sel)); });
  }
  function positionDatePop() {
    var pop = document.getElementById("datepop"), anchor = document.getElementById("dateface"); if (!pop || !anchor) return;
    var months = pop.querySelector('.ch-months'); if (months) months.scrollLeft = 9999;         // narrower than its four months: the latest are the ones to see
    _placeBelow(pop, anchor, 6);   // zoom-safe (A-/A+ CSS zoom on <html>), flips above / clamps to viewport as needed
  }
  function openDatePicker() {
    if (DEMO) return;   // one day of data and no /counts to build the heat grid from
    var di = document.getElementById("date_input"); if (di && di.disabled) return;   // offline -> navigation unavailable
    closeCtx();
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(currentDate()), now = new Date(todayStr() + "T00:00:00"), t = now;
    _countsSpans = {};   // days grow, and new ones begin, while the page stays open
    state._dpOpen = true;
    state._dpY = m ? +m[1] : now.getFullYear();
    state._dpM = m ? (+m[2] - 1) : now.getMonth();   // 0-based; window ends at the selected day's month
    if (state._dpY > t.getFullYear() || (state._dpY === t.getFullYear() && state._dpM > t.getMonth())) { state._dpY = t.getFullYear(); state._dpM = t.getMonth(); }
    buildHeatmap();
    var pop = document.getElementById("datepop"); pop.hidden = false; positionDatePop();
  }
  function closeDatePicker() { var pop = document.getElementById("datepop"); if (pop && !pop.hidden) { pop.hidden = true; state._dpOpen = false; } }
  function shiftMonths(delta) {
    var t = new Date(todayStr() + "T00:00:00"), y = state._dpY, m = state._dpM + delta;
    while (m < 0) { m += 12; y--; } while (m > 11) { m -= 12; y++; }
    if (y > t.getFullYear() || (y === t.getFullYear() && m > t.getMonth())) return;   // window can't end past the current month
    state._dpY = y; state._dpM = m; buildHeatmap(); positionDatePop();
  }
  function pickDay(ds, extend) {
    if (DEMO) return;
    var di = document.getElementById("date_input"); if (di && di.disabled) return;
    var sel = ds;
    if (extend) {
      // extend from whichever end of the current selection is furthest away, so shift-clicking
      // either side of a range grows it rather than silently replacing it
      var cur = currentDate(), r = rangeParts(cur), anchor = r ? (ds < r[0] ? r[1] : r[0]) : cur;
      if (/^\d{4}-\d{2}-\d{2}$/.test(anchor) && anchor !== ds) sel = anchor < ds ? anchor + "_" + ds : ds + "_" + anchor;
    }
    setDate(sel); closeDatePicker(); navigate(sel); if (di) di.focus();
  }
  var _demoCSVc;
  // Re-date the demo's events to today at load, so the dashboard never shows a stale absolute date
  // in the drawer or an export. The day is DERIVED from the data, not hardcoded: it used to be a
  // literal "2024-01-11" coupled to whatever demo.js happened to hold, so regenerating demo.js on
  // any other day made this replace silently do nothing and froze the demo at that old date.
  // Every distinct day shifts by the same number of days, so a multi-day demo keeps its span.
  function demoCSV() {
    if (_demoCSVc) return _demoCSVc;
    var raw = "" + window.getDemoCSV(), days = {}, m, rx = /"(\d{4}-\d{2}-\d{2}) /g;
    while ((m = rx.exec(raw)) !== null) days[m[1]] = 1;
    var list = Object.keys(days).sort();
    if (!list.length) return (_demoCSVc = raw);
    var newest = new Date(list[list.length - 1] + "T00:00:00"), today = new Date(todayStr() + "T00:00:00");
    var shift = Math.round((today - newest) / 86400000);
    if (shift) {
      for (var i = 0; i < list.length; i++) {
        var d = new Date(list[i] + "T00:00:00"); d.setDate(d.getDate() + shift);
        raw = raw.split('"' + list[i] + ' ').join('"' + fmtYMD(d) + ' ');
      }
    }
    return (_demoCSVc = raw);
  }
  function navigate(date) {
    if (window.MT_CONSOLE) window.MT_CONSOLE.day();   // the event console follows the day too
    if (getView() === "map" && !getCollapsed()) renderWorldMap();   // keep the attack map on the viewed day
    if (DEMO) { render(aggregate(demoCSV())); return; }
    stopLive();         // the stream for the old day; autoLive() opens the new one from the bytes this load read
    paintLive();
    loadEvents(date);
  }
  function shiftDay(delta) {
    var cur = currentDate(), r = rangeParts(cur), ns;
    if (r) {
      // step a whole window at a time: "the previous 7 days" is what the arrows should mean once
      // a 7-day range is on screen, not "the same range shifted by one day"
      var span = daySpan(r[0], r[1]);
      if (delta > 0 && r[1] >= todayStr()) return;
      ns = addDays(r[0], delta * span) + "_" + addDays(r[1], delta * span);
    } else if (!DEMO) {
      // Step to the nearest day that HAS events (#19614): an empty day shows nothing, so landing on one is a
      // wasted click. Today is always a stop (live). Without counts it is a plain one-day step, as before.
      var today = todayStr(), next = addDays(cur, delta);
      if (delta > 0 && next > today) return;   // nothing is logged tomorrow, and leaving today stops the live view
      if (shiftDay.more) { shiftDay.more.push(delta); return; }   // clicked again while the counts are fetched: one more day
      if (_counts[next] > 0 && next <= today) { setDate(next); navigate(next); return; }   // known to have events: no need to ask
      var lo = delta < 0 ? addDays(cur, -366) : addDays(cur, 1), hi = delta < 0 ? addDays(cur, -1) : today;
      shiftDay.more = [];
      Promise.resolve(fetchCounts(lo, hi)).then(function (ok) {
        var more = shiftDay.more; shiftDay.more = null;
        if (currentDate() !== cur) return;   // another day was picked meanwhile
        var d = addDays(cur, delta);
        if (ok) for (var x = d; x >= lo && x <= hi; x = addDays(x, delta)) if (_counts[x] > 0 || x === today) { d = x; break; }
        setDate(d); navigate(d); more.forEach(shiftDay);
      });
      return;
    } else {
      ns = addDays(cur, delta);
    }
    setDate(ns); navigate(ns);
  }

  function render(d) {
    state.all = d.threats; state.agg = d; state._partial = !!state.streaming; _viewVer++; _dataVer++;   // new/merged data: drop the cached grid view and the related-threat index
    warmRelIndex();
    if (DEMO) { var mx = 0; for (var di = 0; di < d.threats.length; di++) { var p = parseTs(d.threats[di].last); if (p > mx) mx = p; } state._demoNow = mx || null; }   // anchor demo "now" to its latest event so relative times demo correctly
    if (!state.streaming) {   // new-threat detection only on a COMPLETE load (not progressive partials)
      var newOnes = markNew(d.threats, currentDate());
      var newHigh = newOnes.filter(function (t) { return t.sev === 3 && falseAlarm(t) === null && state.triage[t.uidc] !== "fp"; });
      if (state.live && newHigh.length) alertNew(newHigh);
    }
    if (state._hold) state._hold.data = true;
    var same = state._rowsOf === currentDate() && !state.streaming; state._rowsOf = currentDate();
    state._statsSig = null; refresh(same);   // refresh() owns stats rendering now (full or filtered); null forces a redraw on new data
    if (!state._intro) {   // one orchestrated reveal on first paint; removed so later renders/refreshes don't replay
      state._intro = true;
      var st = document.getElementById("stats"), gw = document.querySelector(".grid-wrap");
      if (st) st.classList.add("intro"); if (gw) gw.classList.add("intro");
      setTimeout(function () { if (st) st.classList.remove("intro"); if (gw) gw.classList.remove("intro"); }, 1000);
    }
    if (state._openChart && !state._hold && !state.chart) showChart(state._openChart);   // refresh() may have drawn it already, and showChart() closes the open one
    scheduleMapRefresh();   // attack map follows live/new data too (throttled; no-op unless the map view is open)
    window.__MT = d;
  }
  function setStatus(msg) {
    document.body.classList.remove("dayload"); state._rowsDay = null;
    var tb = document.getElementById("rows");
    if (tb) tb.innerHTML = '<tr><td colspan="11" style="padding:48px;text-align:center;color:var(--muted);font-family:var(--mono)">' + esc(msg) + '</td></tr>';
  }
  // Connectivity → enables/disables Live + the day calendar. A DEMO build (demo.js present → opened via file://
  // or hosted statically) has NO backend at all, so Live can never stream and the day calendar can never load
  // another day: hard-disable both regardless of navigator.onLine (Firefox reports onLine=true for file:// when
  // the machine has internet, even though there is no server). In a real (server-served) build demo.js is stripped,
  // so the authoritative signal is whether a server fetch SUCCEEDED (covers air-gapped installs: server reachable
  // with no internet); fall back to navigator.onLine only until the first fetch result arrives.
  function setConnected(ok) { state._serverReachable = !!ok; applyConn(); }   // called from fetch success/failure
  function applyConn() {
    var ok = DEMO ? false                                    // static/demo build -> no server -> Live + calendar off
           : state._serverReachable === true ? true
           : state._serverReachable === false ? false
           : (navigator.onLine !== false);   // unknown (no fetch yet) -> trust the browser's online flag
    if (state._connected === ok) return;
    state._connected = ok;
    var lb = document.getElementById("live_btn");
    if (lb) lb.disabled = !ok;
    ["prev_day", "next_day", "date_input"].forEach(function (id) { var e = document.getElementById(id); if (e) e.disabled = !ok; });
    document.body.classList.toggle("offline", !ok);
    paintLive();   // the stream itself is left alone: it, or the poll, reconnects when the server is back
  }
  function checkAuth() {
    fetch("/whoami", { credentials: "same-origin" })
      .then(function (r) { return r.status === 200 ? r.text() : ""; })
      .then(function (u) {
        var link = document.getElementById("login_link"); if (!link) return;
        if (u) { _sync.account = u; syncState(); loadAka(); loadNames(); loadFalseAlarms(); if (!DEMO) askThings(); }   // logged in, or no auth configured ("?")
        if (u && u !== "?") { link.textContent = "Log out (" + u + ")"; link.onclick = function () { location.href = "logout"; }; }
        else if (u === "?") { link.style.display = "none"; }              // no auth configured
        else { link.textContent = "Log in"; link.onclick = showLogin; }   // anonymous, auth required
      }).catch(function () { });
  }

  function askThings() {    // one card at a time: the question about the community, only an admin and only once, or a new version
    fetch("/config/me", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (m) { state._reports = !!(m && m.reports); state._admin = !!(m && m.admin); if (m && m.ask_community) MTCommunity.ask(); else if (m && m.update) newVersion(m.update); }).catch(function () { });
  }
  // a command to run, copied with a click
  function cmdHtml(c) { return '<button class="cmd" type="button" data-cmd="' + esc(c) + '" title="Copy"><code>' + esc(c) + '</code>' + icon("copy", 13) + '</button>'; }
  document.addEventListener("click", function (e) { var b = e.target.closest && e.target.closest(".cmd"); if (b) copyText(b.getAttribute("data-cmd"), b); });
  function newVersion(u) {
    var seen = []; try { seen = (localStorage.getItem("mt_update_seen") || "").split(" "); } catch (e) { }
    if (seen[0] === u.version && Date.now() - seen[1] < 14 * 864e5) return;      // closed: again in two weeks, or with the version after it
    var c = document.createElement("section"); c.className = "comm-ask upd-note"; c.id = "update_note"; c.setAttribute("aria-label", "New version");
    c.innerHTML = '<div class="modal-h">Maltrail ' + esc(u.version) + ' is available<button class="modal-x" type="button" aria-label="Close" title="Close. It comes back in two weeks">' + icon("close", 13) + '</button></div>' +
      '<p>You have ' + esc(u.now) + '. Settings, users, own trails and events stay as they are.</p><p>' + esc(u.text) + '</p>' + (u.command ? cmdHtml(u.command) : '') + '<a href="' + esc(u.url) + '" target="_blank" rel="noopener noreferrer">What is new</a>';
    c.querySelector(".modal-x").onclick = function () { try { localStorage.setItem("mt_update_seen", u.version + " " + Date.now()); } catch (e) { } c.remove(); };
    document.body.appendChild(c);
  }

  function closeTopDialog() { var o = document.querySelectorAll(".modal-overlay"); if (o.length) o[o.length - 1].click(); }
  function sessionOver() { closeDrawer(); showLogin(); }
  function showLogin() {
    if (document.getElementById("login_overlay")) return;
    var o = document.createElement("div"); o.id = "login_overlay"; o.className = "modal-overlay";
    o.innerHTML = '<div class="modal"><div class="modal-h">Log in to Maltrail</div>' +
      '<label for="li_user">Username</label><input id="li_user" autocomplete="username">' +
      '<label for="li_pass">Password</label><input id="li_pass" type="password" autocomplete="current-password">' +
      '<div id="li_err" class="modal-err"></div>' +
      '<div class="modal-actions"><button class="btn-ghost" id="li_cancel">Cancel</button><button class="btn-primary" id="li_go">Log in</button></div></div>';
    document.body.appendChild(o);
    var pass = o.querySelector("#li_pass"), go = o.querySelector("#li_go"), err = o.querySelector("#li_err");
    o.querySelector("#li_cancel").onclick = function () { o.remove(); };
    o.onclick = function (e) { if (e.target === o) o.remove(); };
    function submit() {
      var u = o.querySelector("#li_user").value, p = pass.value;
      if (!u || !p) { err.textContent = "Enter your username and password."; return; }
      go.disabled = true; err.textContent = "";
      MTAuth.login(u, p).then(function (problem) {
        if (!problem) { if (location.hash.length > 1 && location.hash !== "#login") location.reload(); else location.href = "/"; } else { err.textContent = problem; go.disabled = false; }   // an alert's link opens what it points at
      }).catch(function () { err.textContent = "Cannot reach the server."; go.disabled = false; });
    }
    go.onclick = submit; pass.onkeydown = function (e) { if (e.key === "Enter") submit(); };
    o.querySelector("#li_user").focus();
  }
  // Progressive load: stream /events and fold each chunk INCREMENTALLY into a running aggregate (mergeRows),
  // so a 100MB/850k-row day is O(n) total — NOT O(n²) (the old code re-aggregated all rows every chunk) —
  // and memory stays bounded (we never retain the full parsed-rows array, only the aggregate).
  var RENDER_EVERY = 12000; // rows between progressive repaints
  // ...and a floor on how OFTEN one can happen. The row gate alone gave ~16 repaints for a busy
  // day, and each one re-filters and re-sorts every threat: on a fast (or local) connection they
  // landed tens of milliseconds apart, which is far quicker than anyone can read a table, so the
  // work bought nothing. On a slow connection chunks are already further apart than this and the
  // gate never binds - progressive feedback is unchanged where it actually matters.
  var RENDER_MIN_MS = 220;
  // ...and a ceiling on the share of the load a repaint may take. Each progressive paint
  // re-filters, re-sorts and re-counts everything so far, so on a slow CPU the paints were the
  // load: at 4x throttle, 20% of a 200k-event day's load was viewList and topN. The interval
  // between paints is at least RENDER_DUTY times the last paint's cost, so painting stays under
  // a fifth of the time wherever the page runs, without touching the first paint.
  var RENDER_DUTY = 4;
  function parseRows(text) { return parseEvents(text); }
  // the message stays until a load succeeds: a late history answer must not put the old day's rows under the new date
  function loadFailed(msg) {
    if (state._rowsOf !== currentDate()) {      // nor may its numbers, or an export of it
      state._hold = null; state.streaming = false; render(aggregateRows([])); state._rowsOf = state._knownDate = null;
      var c = document.querySelector(".count"); if (c) c.textContent = "";
    }
    state._hold = { data: false, slow: true }; setStatus(msg);
  }
  function loadEvents(date, again) {
    if (!again) holdView("Loading events…");
    if (state.newOnly && state._seenFor !== date) loadSeen();   // beside the events, not after them
    var seq = ++state._loadSeq;
    if (state._wload) state._wload.cancel();
    state._wload = null;
    function fail() { if (seq !== state._loadSeq) return; state.streaming = false; state._wload = null; setConnected(false); loadFailed("Cannot reach the server, trying again…"); retryLoad(date, seq); }
    fetch("/events?date=" + encodeURIComponent(date), { credentials: "same-origin" })
      .then(function (r) {
        setConnected(r.status < 500);                                // server responded -> reachable (a proxy's 502 is not the server)
        if (seq !== state._loadSeq) return;                         // superseded by a newer navigation
        if (r.status >= 500) { loadFailed("Cannot load the events (HTTP " + r.status + "), trying again…"); retryLoad(date, seq); return; }
        if (r.status === 401) { loadFailed("Log in to see the events"); showLogin(); return; }
        if (!r.ok) { loadFailed("Cannot load the events (HTTP " + r.status + ")"); return; }
        if (!r.body || !r.body.getReader) {                         // no streaming support -> one-shot
          return r.text().then(function (t) {
            if (seq !== state._loadSeq) return;
            var rows = parseEvents(t);
            state._liveBytes = byteLenFull(t, r); state._liveDate = date;   // byte baseline for incremental live
            render(aggregateRows(rows));   // agg retains _byKey so live deltas merge incrementally (rows array is freed)
            autoLive();
          });
        }
        var reader = r.body.getReader(), seen = 0, lastRender = 0, lastRenderT = 0, bytes = 0, paintMs = 0;
        state.streaming = true;
        // The FIRST progressive paint is exempt from the rate floor: it is the one the user is
        // waiting on, and making it wait moved time-to-first-rows from 544ms to 800ms - a
        // regression in exactly the thing that reads as responsive. Only the repaints AFTER it
        // are throttled, which is where the wasted work actually was.
        function maybePaint(agg) {
          if (agg && seen - lastRender >= RENDER_EVERY &&
              (lastRenderT === 0 || _now() - lastRenderT >= Math.max(RENDER_MIN_MS, paintMs * RENDER_DUTY))) {
            lastRender = seen; var _pt = _now(); render(agg); lastRenderT = _now(); paintMs = lastRenderT - _pt;
          }
        }
        var w = newWorker();
        window.__MT_WORKER = !!w;
        if (w) {
          // The bytes go to the worker as they arrive and its deltas patch state._wagg (see
          // applyDelta); this thread only paints, at the same pace as before. At most IN_FLIGHT
          // bytes are unacknowledged, so a slow worker slows the download instead of the whole
          // file piling up in its queue; the window is wide enough that a paint here (hundreds
          // of ms on a huge day) does not leave the worker idle, and narrow enough that what the
          // page posts back (the paint costs) is not read a second later.
          var IN_FLIGHT = 8 << 20, inflight = 0, stalled = false, wagg = (state._wagg = workerAgg());
          state._wload = { seq: seq,
            ack: function (m) { inflight -= m.len; if (stalled && inflight < IN_FLIGHT) { stalled = false; wpump(); } },
            // a stalled pump has no read outstanding, so nothing would notice that this load was
            // superseded or its worker lost: the response would stay open, holding one of the
            // server's request threads, until the browser gave up on it
            cancel: function () { if (stalled) { stalled = false; try { reader.cancel(); } catch (e) { } } },
            delta: function (m, t0) {
              // the worker paced this delta by what the last one cost here; the paint itself is
              // still gated, so deltas that queued up behind a slow paint are applied, not painted
              seen = m.events;
              if (lastRenderT === 0 || _now() - lastRenderT >= Math.max(RENDER_MIN_MS, paintMs * RENDER_DUTY)) {
                lastRender = seen; render(wagg); lastRenderT = _now(); paintMs = lastRenderT - t0;   // apply + paint
                w.postMessage({ op: "paint", seq: seq, ms: paintMs });
              }
            },
            done: function (m) {
              state._wload = null; state.streaming = false;
              state._liveBytes = bytes - m.tail; state._liveDate = date;   // baseline = end of last COMPLETE line
              window.__MT_WSTATS = m.stats;   // where the worker's time went (diagnostics)
              render(wagg);
              autoLive();
            } };
          function wpump() {
            return reader.read().then(function (res) {
              if (seq !== state._loadSeq) { try { reader.cancel(); } catch (e) { } return; }
              if (res.done) { w.postMessage({ op: "end", seq: seq }); return; }
              var v = res.value, len = v.byteLength; bytes += len;              // raw bytes, matches the server's file offsets
              w.postMessage({ op: "chunk", seq: seq, buf: v.buffer, off: v.byteOffset, len: len }, [v.buffer]);
              inflight += len;   // read before the post: the transfer detaches the buffer and the view then reads as empty
              if (inflight < IN_FLIGHT) return wpump();
              stalled = true;
            }).catch(fail);
          }
          return wpump();
        }
        var dec = new TextDecoder(), buf = "", agg = null;
        function pump() {
          return reader.read().then(function (res) {
            if (seq !== state._loadSeq) { try { reader.cancel(); } catch (e) { } return; }
            if (res.done) {
              buf += dec.decode();
              state.streaming = false;
              // maltrail always terminates event lines with "\n", so a non-empty `buf` here is an
              // INCOMPLETE final line (EOF caught mid-append). Do NOT parse it and do NOT count it in
              // the live baseline: otherwise _liveBytes jumps past a half-written line and its
              // completion is never re-read on the next tick (a silently lost/corrupted live event).
              var tail = 0; try { tail = new TextEncoder().encode(buf).length; } catch (e) { tail = buf.length; }
              state._liveBytes = bytes - tail; state._liveDate = date;   // baseline = end of last COMPLETE line
              render(agg || aggregateRows([]));
              autoLive();
              return;
            }
            bytes += res.value.byteLength;                          // raw bytes, matches the server's file offsets
            buf += dec.decode(res.value, { stream: true });
            var nl = buf.lastIndexOf("\n");
            if (nl >= 0) {
              var chunk = parseRows(buf.slice(0, nl)); buf = buf.slice(nl + 1);
              if (chunk.length) { agg = mergeRows(agg, chunk); seen += chunk.length; }   // fold chunk in; chunk array is then freed (bounded memory)
            }
            maybePaint(agg);
            return pump();
          });
        }
        return pump();
      })
      .catch(fail);
  }
  // ---- the worker: parsing and aggregation off the main thread (js/worker.js) ----
  // The page keeps its own copy of the threats, patched from the worker's deltas, so everything
  // that reads state.all / state.agg is untouched. One worker holds one day: a new load
  // terminates the previous worker, which hands that day's memory back at once (V8 would keep a
  // worker's heap for a minute after its last allocation), and leaves nothing of it to confuse
  // the next. A browser without workers, a policy that blocks them, a script that fails to load
  // and a crash inside one all land on the in-thread path above (the engine is the same code
  // either way); `localStorage.mt_worker = "0"` forces that path for a session where a worker
  // misbehaves.
  var _W = null, _workerDead = false;
  var ASSETVER = (function () { try { var s = document.querySelector('script[src*="js/main.js"]'), m = s && /[?&]v=([^&]+)/.exec(s.getAttribute("src") || ""); return m ? m[1] : ""; } catch (e) { return ""; } })();
  function newWorker() {
    if (_W) { try { _W.terminate(); } catch (e) { } _W = null; }
    if (_workerDead || DEMO) return null;
    if (typeof Worker === "undefined" || typeof TextDecoder === "undefined" || lsGet("mt_worker", 1) === 0) { _workerDead = true; return null; }
    try { _W = new Worker("js/worker.js" + (ASSETVER ? "?v=" + encodeURIComponent(ASSETVER) : "")); }
    catch (e) { _W = null; _workerDead = true; return null; }
    var me = _W;
    me.onmessage = onWorkerMessage;
    me.onerror = function () { if (me === _W) workerFailed(); };   // the browser has logged it; the page just stops relying on it (a late error from a worker already replaced is not this one's)
    _W.postMessage({ op: "init", sev: SEV_RAW, pace: { every: RENDER_EVERY, minMs: RENDER_MIN_MS, duty: RENDER_DUTY } });
    return _W;
  }
  function workerFailed() {
    var w = _W; _W = null; _workerDead = true;
    try { if (w) w.terminate(); } catch (e) { }
    if (!DEMO) loadEvents(currentDate());   // whatever was in flight or on screen came from it: rebuild here (it cancels a stalled pump first)
  }
  function onWorkerMessage(e) {
    var m = e.data; if (!m || m.seq !== state._loadSeq) return;   // a reply to a superseded navigation, like a late fetch
    var L = state._wload; if (L && L.seq !== m.seq) L = null;
    if (m.op === "delta") { var t0 = _now(); applyDelta(m); if (L) L.delta(m, t0); }
    else if (m.op === "ack") { if (L) L.ack(m); }
    else if (m.op === "done") { if (L) L.done(m); }
    else if (m.op === "merged") { if (state._tick === m.seq) state._tick = null; if (!L) render(state._wagg); }   // a live merge; during a load the paced paints cover it
  }
  // The page's copy of a worker-built day: the engine's aggregate minus its merge-only maps
  // (_trailSrcs, _flood), and with srcCounts / trailCounts holding only the top entries (topN).
  function workerAgg() {
    var z = function () { return new Array(24).fill(0); };
    return { threats: [], events: 0, sources: 0, trailsN: 0, hours: z(), sevHours: { 3: z(), 2: z(), 1: z() }, sevCount: { 3: 0, 2: 0, 1: 0 },
             typeCounts: {}, srcCounts: new Map(), trailCounts: new Map(), typeHours: {}, _byKey: null, _dropped: 0, _worker: true };
  }
  // The six collected sets of a threat from their flat form (js/worker.js:sets). Filled with
  // add(): `new Set(array)` takes the iterator protocol and was a quarter of the page's time.
  var SET_FIELDS = ["srcS", "sportS", "dstS", "dportS", "protoS", "sensorS"];
  function setSets(t, v, n, cap) {
    for (var i = 0, o = 0; i < 6; i++) {
      var vals = new Set(), end = o + n[i], capped = !!(cap & (1 << i));
      while (o < end) vals.add(v[o++]);
      t[SET_FIELDS[i]] = { n: capped ? (i ? MAX_CONDENSED : E.MAX_SOURCES) : n[i], capped: capped, vals: vals };
    }
  }
  // ...and the values they gained since the last delta, appended: n[i] of `v` go to set i. The
  // engine's n counts real values, so a capped set (its "…" is among the values) stays at the cap.
  function growSets(t, v, n, cap) {
    for (var i = 0, o = 0; i < 6; i++) {
      var s = t[SET_FIELDS[i]], end = o + n[i];
      while (o < end) s.vals.add(v[o++]);
      s.capped = !!(cap & (1 << i)); s.n = s.capped ? (i ? MAX_CONDENSED : E.MAX_SOURCES) : s.vals.size;
    }
  }
  // A delta (js/worker.js:delta): threats seen for the first time as whole records, appended in
  // the aggregate's own order, then updates to earlier ones by position, then the totals. Threat
  // objects keep their identity across deltas (the drawer, the selection and the memoised views
  // hold references), and a new one is built with the engine's literal, field for field.
  function applyDelta(m) {
    var a = state._wagg || (state._wagg = workerAgg()), order = a.threats, recs = m.recs, H = m.hours, n = recs.length, i, j, r, t, ev, o;
    (m.gone || []).forEach(function (l) { E.drop(order, new Set(l.map(function (x) { return order[x]; }))); });   // folded into a flood
    for (i = 0; i < n; i++) {
      r = recs[i];
      t = { key: r[0], kind: r[1], sensor: r[2], src: r[3], sport: r[4], dst: r[5], dport: r[6], proto: r[7],
            type: r[8], trail: r[9], info: r[10], ref: r[11], count: r[12], first: r[13], last: r[14],
            hours: new Array(24), sev: r[15],
            uidc: r[16], _hay: null, _riskT: undefined, _riskN: -1, _risk: 0, facts: r[21] || "",
            srcS: null, sportS: null, dstS: null, dportS: null, protoS: null, sensorS: null, events: r[20] };
      for (j = 0, o = i * 24; j < 24; j++) t.hours[j] = H[o + j];
      setSets(t, r[17], r[18], r[19]);
      order.push(t);
    }
    var idx = m.uidx, cnt = m.ucount, first = m.ufirst, last = m.ulast, k = idx.length;
    for (i = 0; i < k; i++) {
      t = order[idx[i]]; if (!t) continue;
      t.count = cnt[i]; t._hay = null;
      if (first[i] != null) t.first = first[i];
      if (last[i] != null) t.last = last[i];
      for (j = 0, o = (n + i) * 24; j < 24; j++) t.hours[j] = H[o + j];
    }
    for (i = 0; i < m.uev.length; i++) { r = m.uev[i]; t = order[idx[r[0]]]; ev = r[1]; if (t) for (j = 0; j < ev.length; j++) t.events.push(ev[j]); }
    for (i = 0; i < m.usets.length; i++) { r = m.usets[i]; t = order[idx[r[0]]]; if (t) growSets(t, r[1], r[2], r[3]); }
    for (i = 0; i < (m.ufacts || []).length; i++) { r = m.ufacts[i]; t = order[idx[r[0]]]; if (t) t.facts = r[1]; }
    a.events = m.events; a.sources = m.sources; a.trailsN = m.trailsN; a._dropped = m.dropped;
    a.hours = m.hoursAll; a.sevHours = m.sevHours; a.sevCount = m.sevCount; a.typeCounts = m.typeCounts; a.typeHours = m.typeHours;
    a.srcCounts = new Map(m.srcTop); a.trailCounts = new Map(m.trailTop);
    return a;
  }
  // Whether new lines can be folded into the day on screen without reloading it: a baseline
  // exists - the engine's merge maps here, or the worker that holds them still running.
  function mergeable() { var a = state.agg; return !!(a && (a._worker ? _W : a._byKey)); }
  // Lines to fold into the day: through the worker when it owns the aggregate (answered with a
  // delta and `merged`, which renders), else right here. `full` replaces the day with the text.
  function mergeText(text, full, seq) {
    var w = full ? newWorker() : (state.agg && state.agg._worker ? _W : null);
    if (w) {
      if (full) state._wagg = workerAgg();
      w.postMessage({ op: "text", seq: seq, text: text });
      return true;      // still to come: a tick before "merged" is back would throw it away, and its events with it
    }
    if (!full && state.agg && state.agg._worker) { loadEvents(currentDate()); return; }   // the worker that built this day is gone, and the page's copy cannot be merged into (mergeRows would replace the day with these lines)
    var rows = parseEvents(text);
    render(full ? aggregateRows(rows) : mergeRows(state.agg, rows));
  }
  function autoLive() { state._retryMs = 0; if (state._autoLive) { state._autoLive = false; state.live = true; } if (state.live && !state._es && !state._liveTimer) follow(); }
  function byteLenFull(text, r) {
    var cl = r.headers && r.headers.get && r.headers.get("Content-Length");
    if (cl != null && cl !== "") { var n = parseInt(cl, 10); if (!isNaN(n)) return n; }
    try { return new TextEncoder().encode(text).length; } catch (e) { return text.length; }
  }
  // incremental live update: fetch ONLY the bytes appended since the last load (HTTP Range),
  // merge them into the retained row set, and re-aggregate in memory — never re-downloads the whole log.
  function liveTick(date) {
    if (DEMO) { render(aggregate(demoCSV())); return; }   // demo has no server; just repaint
    // need a byte baseline + a mergeable aggregate for THIS date; otherwise fall back to a normal full load
    if (state._liveBytes == null || state._liveBytes < 0 || state._liveDate !== date || !mergeable()) { loadEvents(date); return; }
    // The last question is not answered yet: asked again its answer was thrown away, every time, and the page stood still.
    if (state._tick === state._loadSeq && Date.now() - state._tickAt < 60000) return;
    var start = state._liveBytes, seq = state._tick = ++state._loadSeq, waits = false; state._tickAt = Date.now();
    fetch("/events?date=" + encodeURIComponent(date), { credentials: "same-origin", headers: { "Range": "bytes=" + start + "-" + LIVE_MAX_END } })
      .then(function (r) {
        setConnected(r.status < 500);
        if (seq !== state._loadSeq || r.status >= 500) return;   // busy or restarting: the table stays, the next tick asks again
        if (r.status === 401) { stopLive(); setStatus("Log in to see the events"); showLogin(); return; }
        if (r.status === 416) { state._liveBytes = -1; loadEvents(date); return; }   // range past EOF => log rotated/shrank => rebuild
        if (r.status === 200) {                                                       // server ignored Range (e.g. filtered session) => full reload
          return r.text().then(function (t) {
            if (seq !== state._loadSeq) return;
            state._liveBytes = byteLenFull(t, r); state._liveDate = date;
            waits = mergeText(t, true, seq);
          });
        }
        if (r.status !== 206) return;
        return r.arrayBuffer().then(function (ab) {                                    // raw bytes => exact offset accounting
          if (seq !== state._loadSeq) return;
          if (ab.byteLength > 0) {
            var u8 = new Uint8Array(ab), nl = -1, i;
            for (i = u8.length - 1; i >= 0; i--) { if (u8[i] === 10) { nl = i; break; } }   // last '\n' in the raw delta
            if (nl >= 0) {                                                              // consume ONLY complete lines
              state._liveBytes = start + nl + 1; state._liveDate = date;                // advance past complete lines only; a partial tail is re-fetched next tick (no dropped/split event)
              waits = mergeText(new TextDecoder().decode(ab.slice(0, nl + 1)), false, seq);     // O(new rows) merge — no full re-parse/re-aggregate
            }
            // else: only a partial line appended so far => consume nothing, retry from `start` next tick
          }
          // empty delta => nothing changed; leave the table untouched (never overwrite it with a status line)
        });
      })
      .catch(function () { setConnected(false); /* transient live poll failure: keep showing current data, try again next tick */ })
      .then(function () { if (!waits && state._tick === seq) state._tick = null; });
  }
  // persist view preferences (page size) across reloads
  function savePrefs() { lsSet('mt_prefs', { limit: state.limit }); }
  function loadPrefs() {
    var p = lsGet('mt_prefs', null); if (!p || typeof p !== 'object') return;
    if ([25, 50, 100].indexOf(p.limit) >= 0) state.limit = p.limit;
  }
  function applyPrefsUI() {
    var ss = document.getElementById('seg-size'); if (ss) ss.querySelectorAll('button').forEach(function (b) { b.classList.toggle('on', +b.dataset.size === state.limit); });
  }
  function boot() {
    [].forEach.call(document.querySelectorAll("[data-ico]"), function (e) { e.insertAdjacentHTML("afterbegin", icon(e.getAttribute("data-ico"), +e.getAttribute("data-px") || 14)); });
    // <!LOGO!> is server-substituted to config.HEADER_LOGO, or to nothing. Empty (or unsubstituted: demo / file://
    // / artifact, where the token is a bogus comment) -> inject the default: the glyph plus the JetBrains Mono Bold
    // wordmark as inline paths in currentColor (an <img> or CSS mask could not follow the theme / load from file://).
    var _bl = document.querySelector(".brandlogo"); if (_bl && !_bl.children.length && !_bl.textContent.trim()) _bl.innerHTML = '<img src="images/mlogo.png" alt="">' + '<svg class="wordmark" viewBox="5.8 -78.6 410.1 79.6" aria-hidden="true"><path fill="currentColor" d="M23.9 1Q15.5 1 10.7 -3.8Q5.8 -8.5 5.8 -16.2Q5.8 -24.2 11.3 -29Q16.8 -33.7 26.4 -33.7H39.8V-37.6Q39.8 -45.9 30.1 -45.9Q25.7 -45.9 23.1 -44.2Q20.5 -42.5 20.2 -39.4H8.2Q8.6 -46.8 14.4 -51.4Q20.3 -56 30.2 -56Q40.7 -56 46.5 -51.1Q52.3 -46.2 52.3 -37.3V0H40.1V-10.3Q39.4 -5 35.1 -2Q30.8 1 23.9 1ZM27.9 -9.2Q33.4 -9.2 36.6 -11.9Q39.8 -14.6 39.8 -19.1V-25.6H27Q22.9 -25.6 20.5 -23.3Q18.1 -21 18.1 -17.4Q18.1 -13.7 20.7 -11.5Q23.2 -9.2 27.9 -9.2ZM98.9 0Q90.7 0 85.8 -4.9Q80.8 -9.8 80.8 -17.8V-61.7H62.7V-73H93.3V-18.1Q93.3 -15 95.1 -13.2Q96.8 -11.3 99.8 -11.3H115.9V0ZM155.5 0Q147.8 0 143.2 -4.5Q138.7 -8.9 138.7 -16.5V-43.7H123.5V-55H138.7V-70.5H151.3V-55H173.2V-43.7H151.3V-16.8Q151.3 -14.4 152.7 -12.9Q154 -11.3 156.4 -11.3H172.7V0ZM189.7 0V-55H201.9V-44.3Q202.9 -49.7 206.9 -52.9Q210.8 -56 217.1 -56Q225.5 -56 230.2 -50.6Q234.9 -45.2 234.9 -35.5V-30.3H222.4V-34.9Q222.4 -39.9 219.8 -42.6Q217.2 -45.2 212.4 -45.2Q207.4 -45.2 204.8 -42.2Q202.2 -39.2 202.2 -33.7V0ZM263.9 1Q255.5 1 250.7 -3.8Q245.8 -8.5 245.8 -16.2Q245.8 -24.2 251.3 -29Q256.8 -33.7 266.4 -33.7H279.8V-37.6Q279.8 -45.9 270.1 -45.9Q265.7 -45.9 263.1 -44.2Q260.5 -42.5 260.2 -39.4H248.2Q248.6 -46.8 254.4 -51.4Q260.3 -56 270.2 -56Q280.7 -56 286.5 -51.1Q292.3 -46.2 292.3 -37.3V0H280.1V-10.3Q279.4 -5 275.1 -2Q270.8 1 263.9 1ZM267.9 -9.2Q273.4 -9.2 276.6 -11.9Q279.8 -14.6 279.8 -19.1V-25.6H267Q262.9 -25.6 260.5 -23.3Q258.1 -21 258.1 -17.4Q258.1 -13.7 260.6 -11.5Q263.2 -9.2 267.9 -9.2ZM307.6 0V-11.3H326.4V-43.7H309.6V-55H338.9V-11.3H355.8V0ZM331.8 -64.2Q328 -64.2 325.8 -66.2Q323.6 -68.1 323.6 -71.4Q323.6 -74.7 325.8 -76.7Q328 -78.6 331.8 -78.6Q335.6 -78.6 337.8 -76.7Q340 -74.7 340 -71.4Q340 -68.1 337.8 -66.2Q335.6 -64.2 331.8 -64.2ZM398.9 0Q390.7 0 385.8 -4.9Q380.8 -9.8 380.8 -17.8V-61.7H362.7V-73H393.3V-18.1Q393.3 -15 395.1 -13.2Q396.8 -11.3 399.8 -11.3H415.9V0Z"/></svg>';
    loadPrefs(); applyTheme(getTheme()); applyScale(getScaleIdx()); applyView(); applyMuted(getMuted()); migrateLegacy(); parseHash(); wire(); applyPrefsUI();
    checkSensors();
    setInterval(function () { followToday(); rowsLate(); refreshRelTimes(); checkSensors(); }, 30000);   // keep "Xm ago" labels current between renders, and the silent-sensor marker
    window.addEventListener("online", applyConn); window.addEventListener("offline", applyConn);
    applyConn();   // initial: an offline-opened page starts with Live + calendar disabled
    var _fi = document.getElementById('filter'); if (_fi && state.input) _fi.value = state.input;
    // The server fills <!VERSION!> per request. A static copy has it substituted at build time
    // (maltraildemo's build.sh); opened raw from disk it is not, and the parser drops `<!...!>`
    // as a bogus comment, leaving the span empty - which is the ONLY case that needs a label.
    // Overriding unconditionally is how the published demo came to announce itself as a
    // "redesign prototype" long after the redesign shipped.
    var ve = document.querySelector(".ver");
    if (ve && DEMO && !ve.textContent.trim()) ve.textContent = "Demo";
    if (DEMO) {
      document.title = "Maltrail (demo)";
      // No server, so nothing can be signed in to: the button would open a password prompt that
      // posts nowhere. Hidden here rather than in checkAuth(), which only runs on the server path.
      var dl = document.getElementById("login_link"); if (dl) dl.style.display = "none";
      setDate(todayStr());   // paging/sort/search stay live; the day picker does not - it needs /counts
      render(aggregate(demoCSV()));
      if (getView() === "map" && !getCollapsed()) renderWorldMap();   // demo loaded straight into map view: state.agg is ready now
    } else {
      setDate(state._startDate || todayStr());
      state._today = todayStr();
      document.addEventListener("visibilitychange", followToday);   // a laptop woken the next morning need not wait for the timer
      checkAuth();
      // A threat monitor follows new events unless told not to. Live used to start off and forget
      // being switched on, so every session opened on a table that stayed still until someone
      // noticed. Armed once the first load completes (see loadEvents) so the stream resumes from
      // exactly the bytes the table holds.
      state._autoLive = lsGet("mt_live", true) === true;
      var start = function () {
        loadEvents(currentDate());
        // ?refresh=N -> auto-reload the current day's events every N seconds (min 5; keeps filters/sort/hidden/tags)
        var rm = location.search.match(/[?&]refresh=(\d+)/);
        if (rm) { var n = Math.max(5, parseInt(rm[1], 10) || 0); if (n) setInterval(function () { liveTick(currentDate()); }, n * 1000); }
      };
      // Chrome renders a page it predicts you will open (address bar, bookmarks) invisibly ahead of time
      // unless "Preload pages" is off. Measured: that hidden copy fetched the whole day's /events - a full
      // file scan on the server - and could not parse it anyway (its worker only starts once shown), so
      // the day is loaded when the page is actually shown. Other browsers never set the flag.
      if (document.prerendering) document.addEventListener("prerenderingchange", start, { once: true }); else start();
    }
    window.addEventListener("hashchange", function () { if (location.hash.length > 1 || state._hashDay !== todayStr()) location.reload(); });   // a link pasted into the open tab; syncHash() itself never fires this
    if (!DEMO && location.hash === "#login") showLogin();   // test/deep-link hook (no server to sign in to in a demo)
  }
  // What js/console.js needs from the page; everything else stays private to this file.
  window.MT_UI = {
    DEMO: DEMO, currentDate: currentDate, todayStr: todayStr, TYPE_COLORS: TYPE_COLORS, icon: icon, showLogin: showLogin,
    demoLines: function () { return demoCSV().split("\n").filter(Boolean); },
    // A raw line's threat, for the drawer: same source and indicator, else (flood, DGA and
    // DNS-exhaustion groups are keyed without the source) the same indicator. False when the day
    // on screen does not hold it (filtered out of the table, or not loaded yet).
    openThreatFor: function (row) {
      var all = state.all || [], src = E.fwdClient("" + row[2]), nt = normTrail(row[8]), tor = E.torVisit(row[8], row[9], src), i, t, alt = null, key = row.join("\u0001");
      for (i = 0; i < all.length; i++) if (all[i].events.some(function (r) { return r[0] === row[0] && r.join("\u0001") === key; })) { openDrawer(all[i]); return true; }
      for (i = 0; i < all.length; i++) {
        t = all[i]; if (E.trailsOf(t).indexOf(nt) < 0 && !(tor && t.trail === E.TOR)) continue;
        if (t.src === src) { openDrawer(t); return true; }   // a CDN row's threat is its client's
        if (!alt && t.kind) alt = t;
      }
      if (alt) { openDrawer(alt); return true; }
      return false;
    }
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
