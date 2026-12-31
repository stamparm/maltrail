// The maintainers' page. One table for everything, always one page of it, sorted and searched by the server. Where one is
// stands in the address (#/trails/attackers?q=x&page=2), so Back, reload and bookmarks work.
// Text goes in with textContent only: every name in here was sent by a stranger.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); }, SVG = "http://www.w3.org/2000/svg";
  function el(tag, attributes) {      // el("a", {class: "x", href: "#"}, "text", node, ...)
    var e = document.createElement(tag), i, a = attributes || {};
    Object.keys(a).forEach(function (k) { if (typeof a[k] === "function") e[k] = a[k]; else if (a[k] !== undefined && a[k] !== null && a[k] !== false) e.setAttribute(k, a[k]); });
    for (i = 2; i < arguments.length; i++) if (arguments[i] || arguments[i] === 0) e.appendChild(arguments[i].nodeType ? arguments[i] : document.createTextNode(arguments[i]));
    return e;
  }
  function put(id) { var box = $(id), i; box.textContent = ""; for (i = 1; i < arguments.length; i++) if (arguments[i]) box.appendChild(arguments[i]); }
  function button(text, act, cls, label) { return el("button", { type: "button", "class": cls, onclick: act, "aria-label": label }, text); }
  function tag(text, cls, title) { return el("span", { "class": "tag " + (cls || ""), title: title }, text); }
  function n(x) { return Number(x || 0).toLocaleString("en"); }
  function many(x, one, more) { return n(x) + " " + (x === 1 ? one : more || one + "s"); }
  function when(s) { return new Date(s * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); }
  function date(s) { return s ? new Date(s + "T12:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short" }) : "-"; }
  function daysBack(i) { return new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); }
  function toast(text, bad) { var t = $("toast"); t.textContent = text; t.className = bad ? "bad" : ""; clearTimeout(t._t); t._t = setTimeout(function () { t.textContent = ""; }, 5000); }
  function failed(e) { document.body.classList.remove("wait"); toast(e.message, true); }
  function call(path, body) {
    return fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { cache: "no-store" })
      .then(function (r) { return r.json().then(function (a) { if (!r.ok) throw new Error(a.error || "HTTP " + r.status); return a; }); });
  }
  var store = { get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { } } };

  // ---- what there is ----

  // section: views, each [name, what it is, columns, what an empty one says, which number of the overview]
  var FOUND = ["pick", "find", "evidence", "where", "first", "choose"], SENT = ["trail", "type", "why", "did", "days", "last", "elsewhere", "flags"];
  var HOSTS = ["network", "country", "size", "runs", "saw", "first", "last", "flags"];
  var SECTIONS = {
    overview: { views: { findings: ["", ""] } },
    decide: { views: {
      told: ["reported by people", "Somebody pressed a button for each of these and waits for an answer. They see your decision, and the reason.", ["tip", "note", "where", "at", "choose"], "Nobody has reported anything that is not answered yet.", function (o) { return o.told; }],
      inside: ["malware, or our mistake?", "A device inside contacted it. Is the device infected, or is our list wrong? Ignore what you cannot tell.", ["pick", "trail", "threat", "did", "where", "act"], "Everything is looked at.", function (o) { return o.inside; }],
      fresh: ["not on our list yet", "Seen by several networks, or together with something bad. Ignore what you cannot tell, it comes back when many more networks see it.", FOUND, "Everything is looked at.", function (o) { return o["new"]; }],
      maybe: ["seen once", "Nothing speaks against these, so nobody has to look. When more networks see one, it moves up by itself.", FOUND, "Nothing."]
    } },
    trails: { views: {
      threats: ["by threat", "Click one to see its trails.", ["threat", "kinds", "did", "where", "last"], "Nothing like that was reported in the last 30 days."],
      every: ["one by one", "Click one to see who reported it and why it is on our list.", ["trail", "type", "threat", "did", "where", "spark", "verdict"], "Nothing like that was reported in the last 30 days."]
    } },
    networks: { views: {
      networks: ["all", "Click one to see what it sent.", HOSTS, "Nobody has reported yet.", function (o) { return o.active + o.waiting + o.held + o.ignored; }],
      trusted: ["trusted", "Reported on 3 different days or more.", HOSTS, "None yet."],
      "new": ["new", "They count after reports on 3 different days.", HOSTS, "None.", function (o) { return o.waiting; }],
      held: ["suspicious", "Much of what they send is not on our list, which a real server hardly does. Left out until you decide.", HOSTS, "None.", function (o) { return o.held; }],
      ignored: ["ignored", "Left out. They are not told.", HOSTS, "None.", function (o) { return o.ignored; }]
    } },
    decided: { views: {
      add: ["to add to our list", "Found by the community. A line goes by itself when it is on the published list.", ["trail", "at", "act"], "Nothing yet.", function (o) { return o.add; }],
      fine: ["harmless", "Not on our list, and it stays off it. One that is still contacted is asked about again after half a year.", ["trail", "at", "act"], "Nothing yet.", function (o) { return o.fine; }],
      "false": ["false alarms", "Members get no alerts about these. A line goes by itself 14 days after the trail is gone from our list.", ["trail", "type", "reason", "at", "listed", "act"], "No false alarms yet.", function (o) { return o["false"]; }],
      real: ["kept", "Looked at, and they stay on the list. Members see in the opened threat that somebody checked it, and why it stays. One that is still contacted is asked about again after half a year, as names get new owners.", ["trail", "type", "reason", "at", "act"], "Nothing yet.", function (o) { return o.real; }],
      skip: ["ignored", "Nobody could tell. One comes back by itself when many more networks see it, or when somebody reports it by hand.", ["trail", "type", "at", "act"], "Nothing is ignored.", function (o) { return o.skip; }],
      journal: ["journal", "Everything that was decided here.", ["at", "what"], "Nothing yet."]
    } },
    trail: { of: "trails", views: { reporters: ["", "", ["network", "country", "runs", "asked_names", "days", "last", "events", "devices", "flags"], "No network reported it in the last 30 days."] } },
    network: { of: "networks", views: {
      sent: ["all", "What it sent in the last 30 days.", SENT, "Nothing that is on a list."],
      "sent-inside": ["contacted from inside", "A device in this network contacted it.", SENT, "Nothing."],
      "sent-outside": ["attackers", "It contacted this network from outside.", SENT, "Nothing."]
    } }
  };
  // the kinds of trails (community/server.py:meaning)
  var KINDS = { malware: ["malware", "Listed as malware"], malicious: ["malicious", "Tools of attackers, hacked sites and bad scripts"], suspicious: ["suspicious", "Normal software uses these too: address lookups, dynamic DNS, cheap domains"], scanner: ["attackers and scanners", "Addresses that try everybody, and what they look for on a web server"], tor: ["Tor", "Tor nodes"], gone: ["no longer listed", "It was on our list when it was reported"] };
  // column: [title, width, sort key, classes, what a mouse and a screen reader are told more]
  var DECIDED = { "false": ["false alarm", "good"], real: ["kept", ""], add: ["to add", "good"], fine: ["harmless", "good"], skip: ["ignored", ""] };
  var COLUMNS = {
    tip: ["What", "28%", "what", "wide two"], note: ["What they say", "", "", "says"],
    find: ["What", "26%", "what", "wide two"], evidence: ["Why it is here", "", "events", "says"], choose: ["", "336px", "", "act"],
    threat: ["What it is", "", "what", "two"], kinds: ["Trails", "74px", "trails", "n", "Different names and addresses"], did: ["What happened", "", "events", "says"], where: ["Where", "186px", "networks", "", "Countries of the networks that reported it"], verdict: ["", "226px", "", "act"], saw: ["What it saw", "", "", "says"],
    pick: ["", "36px", "", "pick"], trail: ["Trail", "22%", "trail", "wide"], type: ["Type", "68px", "type"], why: ["What it is", "19%", "", ""],
    spark: ["30 days", "116px", "", "opt"], devices: ["Devices", "84px", "devices", "n", "The most in one network. Many look like normal software, a single one like an infection"], act: ["", "306px", "", "act"],
    events: ["Events", "96px", "events", "n"],
    size: ["Devices", "84px", "", "n", "How many devices its sensors saw in a day. With a +, its version does not count them, and that many contacted one trail"],
    network: ["Contributor", "112px", "name", "wide"], country: ["Country", "158px", "country"], runs: ["Runs on", "19%", "", "says"], 
    first: ["First", "76px", "first"], last: ["Last", "76px", "last"], days: ["Days", "66px", "days", "n", "Days with a report"], asked_names: ["Asked for", "24%", "", "says"],
    flags: ["", "212px", ""], reason: ["Why", "", "reason", "wide"], at: ["When", "124px", "at"], listed: ["In our list", "104px", ""], what: ["What", "", "", "wide"], elsewhere: ["Networks", "92px", "inside", "n", "Trusted networks where a device contacted it"]
  };
  var NOT_SORTED = { journal: 1 };
  var facts = null, at = {}, rows = [], asked = 0, scrolled = {}, cameFrom = {};

  // ---- the address ----

  var FILTERS = ["kind", "from", "cc", "many", "threat"];
  function filtered(change) { return to({ filters: Object.assign({}, at.filters, change) }); }
  function trails(view, filters) { return "#/trails/" + view + "?" + new URLSearchParams(filters); }       // from elsewhere on the page
  function read() {
    var filters = {}, parts = location.hash.replace(/^#\/?/, "").split("?"), path = parts[0].split("/"), p = new URLSearchParams(parts[1] || ""), s = SECTIONS[path[0]] ? path[0] : "overview", one = SECTIONS[s].of, v = one ? path[2] : path[1];
    if (s === "trails") FILTERS.forEach(function (f) { filters[f] = p.get(f) || ""; });
    return { section: s, filters: filters, id: one ? parseInt(path[1], 10) || 0 : 0, view: SECTIONS[s].views[v] ? v : Object.keys(SECTIONS[s].views)[0], q: p.get("q") || "", sort: p.get("sort") || "", page: Math.max(0, (parseInt(p.get("page"), 10) || 1) - 1),
      size: [25, 50, 100].indexOf(+p.get("size")) > -1 ? +p.get("size") : +store.get("size") || 50 };
  }
  function to(change) {       // the address with something changed
    var a = Object.assign({}, at, change), p = new URLSearchParams();
    if (!("page" in change)) a.page = 0;
    if (a.section === "trails") FILTERS.forEach(function (f) { if (a.filters[f]) p.set(f, a.filters[f]); });
    if (a.q) p.set("q", a.q); if (a.sort) p.set("sort", a.sort); if (a.page) p.set("page", a.page + 1); if (a.size !== 50 || store.get("size")) p.set("size", a.size);
    return "#/" + a.section + (SECTIONS[a.section].of ? "/" + a.id : "") + "/" + a.view + (p.toString() ? "?" + p : "");
  }
  function link(section, view, id) { return "#/" + section + (id ? "/" + id : "") + (view ? "/" + view : ""); }

  // ---- words about a row ----

  var regions; try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { }
  function countryName(cc) { try { return regions && regions.of(cc) || cc; } catch (e) { return cc; } }
  function flag(cc) { return String.fromCodePoint(127397 + cc.charCodeAt(0), 127397 + cc.charCodeAt(1)); }
  function size(r) { var said = (r.sizes || []).reduce(function (a, b) { return a + b; }, 0); return said && said >= (r.least || 0) ? n(said) : r.least ? n(r.least) + "+" : ""; }
  function country(cc) { return cc ? flag(cc) + " " + countryName(cc) : "not known"; }
  function called(q) { q = q.toLowerCase(); return q.length < 2 ? [] : facts.contributors.countries.map(function (c) { return c[0]; }).filter(function (cc) { return cc && (cc.toLowerCase() === q || q.length > 2 && countryName(cc).toLowerCase().indexOf(q) === 0); }); }

  function why(r) { return r.why ? r.why[0] : r.list && r.list !== "static" && r.list !== "?" ? "feed " + r.list : ""; }
  var MEANS = { "domain (suspicious)": "cheap top-level domain", "ipinfo (suspicious)": "looks up its own address", "dynamic domain (suspicious)": "free subdomain" };      // what the short names do not say
  // What happened, in words. The numbers of a trail or a threat are one sentence here, everywhere on the page
  function sentence(r, threat) {
    var t = [], verb = r.type === "DNS" && !threat ? "looked up" : "contacted";
    if (r.asked) t.push((r.inside > 1 ? verb + " " + times(r.asked) + ", " + (r.devices > 1 ? "by up to " + r.devices + " devices in one network" : "by one device in each network")
      : many(Math.max(1, r.devices), "device") + " " + (verb === "contacted" ? verb + (threat && r.trails > 1 ? " these" : " it") : "looked it up") + " " + times(r.asked)) + (r.connected > 0 ? ", and got through" : ""));
    if (r.came) t.push((threat && r.trails > 1 ? "knocked " : "it knocked ") + times(r.came) + (r.outside > 1 ? " on " + many(r.outside, "network") : ""));
    if ((r.what || r.kind) === "malware" && r.asked && r.devices >= 10) t.push("so many devices at once often means a false alarm");
    return t.join(", ") || "-";
  }
  function times(x) { return x === 1 ? "once" : x === 2 ? "twice" : n(x) + " times"; }
  function saw(r) {        // one contributor's report
    var t = [], top = (r.most || [])[0];
    if (!r.most) return ["Not counted yet. That takes some minutes."];
    // the first report goes out when somebody joins and is about the day before, when Maltrail was often not there yet
    if (!top && !r.malwares && !r.attackers) return [r.first === r.last ? "Joined on " + date(r.first) + ", and the first report is about the day before. The next one says more." : "Nothing on our lists was seen, neither from inside nor from outside."];
    if (r.malwares) t.push(el("b", { "class": "hot" }, "Malware: " + r.malware.join(", ") + (r.malwares > r.malware.length ? " and " + n(r.malwares - r.malware.length) + " more" : "") + ". "));
    if (top && r.contacted > 1) t.push("Mostly ", el("span", { "class": "name" }, shown(top)), ", " + times(top.asked) + ", " + Math.round(100 * top.asked / r.asked) + "% of what went out. ");
    else if (top) t.push(many(Math.max(1, top.devices), "device") + (top.type === "DNS" ? " looked up " : " contacted "), el("span", { "class": "name" }, shown(top)), " " + times(top.asked) + ". Nothing else went out. ");
    else t.push("Nothing went out. ");
    if (top && top.names && top.names.length) t.push("That was ", el("span", { "class": "name" }, sayNames(top.names)), ". ");
    t.push(r.attackers ? many(r.attackers, "address", "addresses") + " knocked from outside." : "Nobody knocked from outside.");
    return t;
  }
  var HOW = { server: "malware is fetched from here", sinkhole: "leads to a sinkhole of researchers", attack: "attacks", name: "name", beacon: "contacted at regular intervals", download: "a program was downloaded from here", generated: "machine-made name", tunnel: "data smuggled out through DNS" };
  function evidence(r) {        // why somebody should look at something that is not on our list
    var on = r.networks > 1 ? "on " + n(r.networks) + " networks" : "on one network", days = r.days > 1 ? ", " + r.days + " days" : "";
    if (r.how === "server") return (r.sources > 1 ? "Up to " + n(r.sources) + " attackers a day" : "An attacker") + " told the victim to fetch a program from it, " + on + days + (r.info ? ": " + r.info : "");
    if (r.how === "attack") return "Tried " + (r.info || "to break in").replace(/potential /g, "") + ", " + times(r.events) + " " + on + days;
    if (r.how === "name") return "Looked up " + times(r.events) + " " + on + days + (r.trail ? ", under " + (r.trail.indexOf(".") < 0 ? "." : "") + r.trail : "");
    return (HOW[r.how] || r.how).replace(/^./, function (x) { return x.toUpperCase(); }) + ", " + times(r.events) + " " + on + days;
  }
  function earlier(r) { return r.was && !r.kind && el("div", { "class": "sub" }, (r.was === "real" ? "Kept" : "Called harmless") + " on " + new Date(r.at * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) + (r.reason ? ": " + r.reason : "") + ". Still true?"); }
  function beside(r) { return (r.infected ? many(r.infected, "device") + " that contacted it " + (r.infected > 1 ? "look" : "looks") + " infected. " : "") + (r.beside ? "The same device also contacted " + r.beside.split(",").slice(0, 3).join(", ") : ""); }
  function hosts(r) { return (r.hosts || "").split(",").filter(function (h) { return /^\d+:[0-9a-f]{10}:/.test(h); }).map(function (h) { h = h.split(":"); return { id: +h[0], name: h[1], cc: /^[A-Z]{2}$/.test(h[2]) ? h[2] : "" }; }); }
  function sayNames(names) { return names.map(function (x) { return x.name + (x.known ? " (" + plain(x.known) + ")" : ""); }).join(", "); }        // what it was, under .cc
  function virustotal(name) { return out("VirusTotal", "https://www.virustotal.com/gui/search/" + encodeURIComponent(encodeURIComponent(name))); }
  function flagsOf(countries) { return (countries || "").split(",").filter(Boolean); }
  function dot(kind) { return el("i", { "class": "dot " + kind, title: (KINDS[kind] || [""])[0] }); }
  function shown(r) { return r.type === "DNS" && r.trail.indexOf(".") < 0 ? "." + r.trail : r.trail; }        // cc is .cc, all of it
  function and(some) { return some.length > 1 ? some.slice(0, -1).join(", ") + " and " + some[some.length - 1] : some.join(""); }
  function runs(r) { return [(r.hardware || "").replace(/^(Computer|Virtual machine), /, "$1 with "), r.system === "Container" ? "in a container" : r.system].filter(Boolean).join(", "); }
  function plain(info) { return (info || "").replace(/ \((malware|suspicious|malicious)\)$/, ""); }

  function more(info) { return MEANS[info] && el("span", { "class": "sub" }, ", " + MEANS[info]); }
  function listed(r) { return !!r.why || !!r.list && r.list !== "static"; }
  function flags(r) {
    var t = [];
    if (r.ignored) t.push(tag("ignored", "bad", r.ignored > 1 ? "With its whole address range" : ""));
    else if (r.held === 1) t.push(tag("suspicious", "warn"));
    else if (r.held === 2) t.push(tag("trusted by hand", "warn"));
    else if ((r.reports || r.days) < facts.trust_days && r.neighbours) t.push(tag("new, day " + Math.max(r.reports || r.days, 1) + " of " + facts.trust_days));
    if (r.unknown > 20 && r.unknown * 5 > r.trails) t.push(tag(n(r.unknown) + " not on our list", "warn", "Of the " + n(r.trails) + " trails in its last report"));
    if (r.neighbours > 1) t.push(tag(r.neighbours + " from one range", r.neighbours > 4 ? "warn" : "", "Networks from the same address range. Together they count as one"));
    if (r.inbound === 1) t.push(tag("from outside"));
    if (r.connected === 1) t.push(tag("connected", "", "The connection was made, it was more than an attempt"));
    if (r.marked === 1) t.push(tag("marked false", "warn", "A user there marked it as a false positive"));
    if (DECIDED[r.kind]) t.push(tag(DECIDED[r.kind][0], DECIDED[r.kind][1]));
    if (r.note) t.push(el("span", { "class": "sub", title: r.note }, r.note));
    return t;
  }

  // ---- deciding ----

  function ask(title, text, yes, act, label, needed, other, act2) {
    var box = $("box"), input = label && el("input", { id: "box-in", maxlength: 200, autocomplete: "off" }), go = button(yes, enter, "go");
    function enter() { if (go.disabled) return; box.close(); act(input ? input.value.trim() : ""); }
    if (input) {
      go.disabled = !!needed; input.oninput = function () { go.disabled = needed && !input.value.trim(); };
      input.onkeydown = function (e) { if (e.key === "Enter") { e.preventDefault(); enter(); } };       // or the button behind gets the key too, and asks again
    }
    put("box", el("h2", { id: "box-title" }, title), el("p", { "class": "sub" }, text), input && el("label", { "for": "box-in" }, label), input,
      el("div", { "class": "end" }, button("Cancel", function () { box.close(); }), other && button(other, function () { box.close(); act2(input ? input.value.trim() : ""); }), go));
    box.showModal(); (input || go).focus();
  }
  function decide(some, kind, reason) {
    some.forEach(function (r) { if (r.cell) r.cell.querySelectorAll("button").forEach(function (b) { b.disabled = true; }); });
    call("/api/decide", { trail: some.map(function (r) { return r.trail; }), kind: kind, reason: reason || "" }).then(function () {
      var what = some.length === 1 ? some[0].trail : many(some.length, "trail");
      toast(what + (kind === "false" ? ": no alerts from the next half hour on" : kind === "add" ? (some.length === 1 ? " is" : " are") + " among those to add" : kind === "fine" ? (some.length === 1 ? " is" : " are") + " harmless" : kind === "skip" ? (some.length === 1 ? " is" : " are") + " ignored" : kind ? (some.length === 1 ? " stays" : " stay") + " on the list" : (some.length === 1 ? " is" : " are") + " undecided again"));
      some.forEach(function (r) {
        r.kind = kind; r.reason = reason; if (!r.cell) return;
        choices(r); if (r.box) { r.box.checked = false; r.box.disabled = !!kind; }
        // the row stays where it is, and for a moment there is nothing to click: a double click would hit what comes next
        r.cell.querySelectorAll("button").forEach(function (b) { b.disabled = true; setTimeout(function () { b.disabled = false; }, 600); });
      });
      picked(); overview();
    }, function (e) { failed(e); some.forEach(function (r) { if (r.cell) choices(r); }); });
  }
  function askFalse(some) {
    var r = some[0], more = some.length > 1;
    ask(more ? "Call " + n(some.length) + " trails false alarms?" : "Is " + r.trail + " a false alarm?",
      (more ? some.slice(0, 8).map(function (x) { return x.trail; }).join(", ") + (some.length > 8 ? " and " + n(some.length - 8) + " more" : "") : (why(r) || "Not on our list any more") + (r.inside ? ", contacted in " + n(r.inside) + " of " + many(facts.active, "network") : "") + (r.marked ? ", marked false in " + n(r.marked) : ""))
      + ". Within half an hour no member is alerted on " + (more ? "them" : "it") + " any more. It can be undone. Our list does not change by this: correct it too, for everybody who is not a member.",
      "Call it a false alarm", function (why) { decide(some, "false", why); }, "Why? Members see this", true);
  }
  function choices(r) {
    var c = r.cell, row = c.closest("tr"); c.textContent = "";
    if (row) row.classList.toggle("done", !!r.kind && at.section !== "decided");
    function add() { for (var i = 0; i < arguments.length; i++) if (arguments[i]) c.appendChild(arguments[i]); }
    function skip() { return button("ignore", function () { decide([r], "skip"); }, "", "Ignore " + r.trail); }
    if ((r.people || at.view === "inside") && !r.kind) add(virustotal(r.trail));
    if ((r.how || r.people && (!r.list || r.list === "heuristic")) && !r.kind) return add(r.how && virustotal(r.what), r.how !== "attack" && button("add to our list", function () { decide([r], "add"); }, "go", "Add " + r.what + " to our list"), button("harmless", function () { decide([r], "fine"); }, "", r.what + " is harmless"), skip());
    if (!r.kind) return add(button("keep", function () { decide([r], "real"); }, "", "Keep " + r.trail + " on the list"), button("false alarm", function () { askFalse([r]); }, "bad", "Call " + r.trail + " a false alarm"), skip());
    add(at.section !== "decided" && tag({ "false": "false alarm", add: "to add", fine: "harmless", skip: "ignored" }[r.kind] || "kept", /real|skip/.test(r.kind) ? "" : "good", r.reason), r.kind === "real" && button("why", function () {
      ask("Why does " + r.trail + " stay?", (r.reason ? "So far: " + r.reason + ". " : "") + "Everybody whose device contacted it sees this in the opened threat.", "Save", function (why) { decide([r], "real", why); }, "Why? The members see this", true);
    }, "", "Say why " + r.trail + " stays"), button("undo", function () { decide([r], null); }, "", "Undo the decision about " + r.trail));
  }
  function picked() {
    var some = rows.filter(function (r) { return r.box && r.box.checked; }), all = $("pick-all"), can = rows.filter(function (r) { return r.box && !r.box.disabled; });
    if (all) { all.checked = some.length > 0 && some.length === can.length; all.indeterminate = some.length > 0 && some.length < can.length; }
    var box = $("picked"); if (!box) return; box.textContent = "";
    if (some.length) [el("b", {}, many(some.length, "trail")), ].concat(at.view === "inside" ? [button("keep", function () { decide(some, "real"); }), button("false alarm", function () { askFalse(some); }, "bad")]
      : [!some.some(function (r) { return r.how === "attack"; }) && button("add to our list", function () { decide(some, "add"); }, "go"), button("harmless", function () { decide(some, "fine"); })], button("ignore", function () { decide(some, "skip"); })).filter(Boolean).forEach(function (x) { box.appendChild(x); });
  }
  function ignore(r, ignored, note, place, hold) {
    document.querySelectorAll(".facts .act button").forEach(function (b) { b.disabled = true; }); toast("Counting everything again…");
    call("/api/ignore", { network: r.id, ignored: ignored, note: note || "", place: !!place, hold: !!hold }).then(function () { toast(ignored ? "Ignored. The numbers are without it now" : r.ignored ? "No longer ignored" : hold ? "Left out again" : "It is trusted now"); overview(); show(); }, function (e) { show(); failed(e); });
  }
  function hostActions(r) {
    var range = r.neighbours > 1;
    if (r.ignored) return [button("stop ignoring", function () {
      ask("Stop ignoring " + (r.ignored > 1 && range ? "this whole address range?" : r.name + "?"), (r.note ? "It was ignored because: " + r.note + ". " : "") + "Its reports count again, unless it was left out before.", "Stop ignoring", function () { ignore(r, false); });
    })];
    return [r.held === 1 && button("trust", function () { ask("Trust " + r.name + "?", n(r.unknown) + " of the " + n(r.trails) + " trails it sent last are on no list of ours. A real server hardly sends any, so most likely this is none. It can be undone.", "Trust it", function () { ignore(r, false); }); }),
      r.held === 2 && button("stop trusting", function () { ignore(r, false, "", false, true); }),
      button("ignore", function () {
        ask("Ignore " + r.name + "?", "Its reports stop counting, old ones too. It is not told, and it can be undone." + (range ? " There are " + r.neighbours + " networks from the same address range. Ignoring all of them includes whoever comes from there later." : ""), range ? "Ignore all " + r.neighbours : "Ignore it",
          function (why) { ignore(r, true, why, range); }, "Why? Only shown on this page", false, range && "Only this one", function (why) { ignore(r, true, why); });
      }, "bad")];
  }

  // ---- the table ----

  function cell(key, r) {
    var c = el("td", { "class": COLUMNS[key][3] }), d = r[key];
    function add() { for (var i = 0; i < arguments.length; i++) if (arguments[i] || arguments[i] === 0) c.appendChild(arguments[i].nodeType ? arguments[i] : document.createTextNode(arguments[i])); return c; }
    function number(x) { return add(el("span", { "class": "num" }, x === null || x === undefined ? "-" : n(x))); }
    switch (key) {
      case "pick": r.box = el("input", { type: "checkbox", "aria-label": "Select " + (r.how ? r.what : r.trail), onchange: picked }); r.box.disabled = !!r.kind; return add(r.box);
      case "trail": c.title = r.trail; return add(r.id ? el("a", { "class": "name", href: link("trail", "", r.id) }, shown(r)) : el("span", { "class": "name" }, shown(r)));
      case "size": d = size(r); if (r.sizes && r.sizes.length > 1) c.title = "By sensor: " + r.sizes.map(n).join(", "); return add(el("span", { "class": "num" }, d || "-"));
      case "network": return add(el("a", { "class": "name", href: link("network", "", r.id) }, r.name));
      case "find": c.title = r.what; return add(el("span", { "class": "name" }, r.what), r.how !== "name" && el("div", { "class": "sub" }, HOW[r.how] || r.how));
      case "evidence": c.title = evidence(r); return add(evidence(r), beside(r) && el("div", { "class": "hot" }, beside(r)), earlier(r));
      case "tip": c.title = r.trail; return add(r.id ? el("a", { "class": "name", href: link("trail", "", r.id) }, shown(r)) : el("span", { "class": "name" }, shown(r)), el("div", { "class": "sub" }, (r.why || r.list && r.list !== "heuristic" && !r.info ? why(r) : r.info || "on no list") + (r.name ? ", asked for " + r.name : "") + (!r.why && r.list === "heuristic" ? ", found by a heuristic" : "")));
      case "note": return add(el("b", {}, r.wrong === r.people ? "A false alarm" : r.wrong ? n(r.wrong) + " say a false alarm, " + n(r.people - r.wrong) + " ask for a look" : "Please have a look"), r.events ? ", seen " + times(r.events) + (r.devices > 1 ? " by " + n(r.devices) + " devices" : "") : null, r.notes && el("div", { "class": "sub quote" }, r.notes));
      case "choose": r.what = r.what || r.trail; r.trail = r.what; r.cell = c; choices(r); return c;
      case "threat": c.title = r.info + (MEANS[r.info] ? ": " + MEANS[r.info] : ""); return add(dot(r.what || r.kind), el("a", { "class": "what", href: r.trail ? filtered({ threat: r.info }) : trails("every", Object.assign({}, at.filters, { threat: r.info })) }, plain(r.info)), more(r.info), source(r));
      case "kinds": return number(r.trails);
      case "did": d = sentence(at.section === "network" ? Object.assign({ networks: 1, asked: r.inbound ? 0 : r.events, came: r.inbound ? r.events : 0 }, r, { inside: 1 }) : r, !r.trail); c.title = d; add(d, at.view === "inside" && earlier(r)); if (r.sort === 1) add(" ", tag("probably false", "warn", "On half of the networks, on many devices at once, or marked false in two or more")); if (r.sort === 2) add(" ", tag(n(r.before) + " → " + n(r.week) + " networks in a week", "bad")); if (r.names && r.names.length && (r.trail || at.view === "reporters")) add(el("div", { "class": "sub" }, sayNames(r.names, r.trail))); return c;
      case "where": d = flagsOf(r.countries); var who = hosts(r); c.title = many(r.networks, "network") + (who.length ? ":\n" + who.map(function (h) { return h.name + "  " + (h.cc ? countryName(h.cc) : "country not known"); }).join("\n") + (who.length < r.networks ? "\nand more" : "") : "");
        if (r.networks < 3 && who.length) { who.forEach(function (h) { add(el("div", {}, (h.cc ? flag(h.cc) : "?") + " ", el("a", { "class": "name", href: link("network", "", h.id) }, h.name))); }); if (r.trusted === 0 && at.section !== "decide") c.lastChild.append(" ", tag("new", "", "Only seen on networks that reported on fewer than " + facts.trust_days + " days so far")); return c; }
        return add(el("span", { "class": "num" }, n(r.networks) + " "), d.slice(0, 4).map(flag).join(" ") + (d.length > 4 ? " +" + (d.length - 4) : ""), r.trusted === 0 && at.section !== "decide" && tag("new", "", "Only seen on networks that reported on fewer than " + facts.trust_days + " days so far"));
      case "verdict": r.cell = c; r.kind = r.decided; if (r.asked || r.kind) choices(r); return c;
      case "saw": saw(r).forEach(function (x) { add(x); }); c.title = c.textContent; return c;
      case "type": return r.type ? add(el("span", { "class": "type " + r.type }, r.type)) : c;
      case "why": d = why(r); c.title = d + (r.why ? " " + r.why[1] : ""); return add(d ? d : el("span", { "class": "sub" }, "gone from our list"));
      case "spark": c.id = "spark-" + r.id; return c;
      case "act": r.cell = c; choices(r); return c;
      case "elsewhere": return number(r.inside);
      case "first": case "last": return add(date(d));
      case "country": c.title = d ? country(d) : ""; return add(d ? country(d) : el("span", { "class": "sub" }, "not known"));
      case "runs": d = runs(r); c.title = d; return add(d || el("span", { "class": "sub" }, "not said"));
      case "flags": flags(r).forEach(function (t) { add(t); }); return c;
      case "at": return add(el("span", { "class": "sub" }, when(d)));
      case "asked_names": return r.names.length ? add(el("span", { "class": "name" }, sayNames(r.names))) : add(el("span", { "class": "sub" }, r.says_names ? "-" : "not sent by " + (/^[\d.]+/.exec(r.version) ? "this version" : "it")));
      case "listed": return add(tag(listed(r) ? "still there" : "removed", listed(r) ? "warn" : "good"));
      case "reason": case "what": c.title = d || ""; return add(d || el("span", { "class": "sub" }, "-"));
    }
    number(d); if (key === "devices" && size(r)) add(el("span", { "class": "sub" }, " of " + size(r))); return c;
  }
  function table(a) {
    var view = SECTIONS[at.section].views[at.view], columns = view[2], head = el("tr"), body = el("tbody"), sorted = at.sort.replace("-", "");
    columns = columns.filter(function (k) { return k === "flags" ? a.rows.some(function (r) { return flags(r).length; }) : k !== "asked_names" || at.broad; });
    columns.forEach(function (key) {
      var c = COLUMNS[key], on = c[2] && sorted === c[2], down = at.sort.charAt(0) === "-", th = el("th", { scope: "col", "class": (c[3] || "").replace(/^(act|wide)$/, ""), title: c[4], "aria-sort": on ? down ? "descending" : "ascending" : null });
      if (c[1]) th.style.width = c[1];
      if (key === "pick") th.appendChild(el("input", { type: "checkbox", id: "pick-all", "aria-label": "Select all on this page", onchange: function () { var v = this.checked; rows.forEach(function (r) { if (r.box && !r.box.disabled) r.box.checked = v; }); picked(); } }));
      else if (c[2] && !NOT_SORTED[at.view]) th.appendChild(el("a", { href: to({ sort: (on ? down : /^(trail|type|name|reason|country|what)$/.test(c[2])) ? c[2] : "-" + c[2] }) }, c[0] + (on ? down ? " ▾" : " ▴" : "")));
      else th.appendChild(c[0] ? document.createTextNode(c[0]) : el("span", { "class": "vh" }, key === "act" ? "Decide" : "Remarks"));
      head.appendChild(th);
    });
    rows = a.rows;
    rows.forEach(function (r) {
      var tr = el("tr", { "class": at.section === "decide" ? "e" + r.sort : r.held === 1 && !r.ignored ? "e1" : "" });
      columns.forEach(function (key) { var c = cell(key, r); if (COLUMNS[key][0] && !/^(trail|network|country|type|why|says|runs|what|reason|flags|threat|did|saw|where|verdict|find|evidence|choose)$/.test(key)) c.setAttribute("data-l", COLUMNS[key][0]); tr.appendChild(c); });
      if (r.kind && at.section === "decide") tr.className += " done";
      var goes = r.id ? link(r.name ? "network" : "trail", "", r.id) : at.view === "threats" ? trails("every", Object.assign({}, at.filters, { threat: r.info })) : "";
      if (goes) { tr.setAttribute("data-to", ""); tr.onclick = function (e) { if (!e.target.closest("a,button,input") && !String(getSelection())) location.hash = goes; }; }
      body.appendChild(tr);
    });
    if (!rows.length) return el("div", { "class": "wrap empty" }, el("p", {}, at.q ? "Nothing with “" + at.q + "” here." : view[3]), at.q && at.section === "decide" ? el("a", { href: trails("every", { q: at.q }) }, "Search all trails") : null);
    return el("div", { "class": "wrap" }, el("table", {}, el("caption", { "class": "vh" }, (view[0] || "Networks that reported it") + ", page " + (a.page + 1) + " of " + a.pages), el("thead", {}, head), body));
  }
  function pager(a) {
    var from = a.page * a.size + 1, box = el("nav", { "class": "pager", "aria-label": "Pages" }, el("span", {}, n(from) + " to " + n(from + a.rows.length - 1) + " of " + n(a.total) + (a.more ? " or more" : "")), el("span", { "class": "grow" }));
    if (a.pages < 2) return box;
    function step(text, page, label) { box.appendChild(page < 0 || page >= a.pages || page === a.page ? button(text, null, "", label) : el("a", { "class": "pill", href: to({ page: page }), "aria-label": label }, text)); if (box.lastChild.tagName === "BUTTON") box.lastChild.disabled = true; }
    step("«", 0, "First page"); step("‹ back", a.page - 1, "Previous page");
    box.appendChild(el("label", {}, "page ", el("input", { value: a.page + 1, inputmode: "numeric", "aria-label": "Go to page", onchange: function () { location.hash = to({ page: Math.min(a.pages, Math.max(1, parseInt(this.value, 10) || 1)) - 1 }); } }), " of " + n(a.pages)));
    step("next ›", a.page + 1, "Next page"); step("»", a.pages - 1, "Last page");
    return box;
  }
  function tools() {
    var views = SECTIONS[at.section].views, line = el("div"), keys = Object.keys(views);
    if (keys.length > 1) keys.forEach(function (v) { var count = views[v][4] && facts && !at.q ? views[v][4](facts) : null; line.appendChild(el("a", { "class": "pill", href: to({ view: v, sort: "" }), "aria-current": v === at.view ? "true" : null }, views[v][0], count === null || count === undefined && !views[v][4] ? null : el("b", {}, n(count)))); });
    else line.appendChild(el("b", {}, "Networks that reported it"));
    line.appendChild(el("span", { "class": "about" }, views[at.view][1]));
    if (at.section === "trails" && (at.q || FILTERS.some(function (f) { return at.filters[f]; }))) line.appendChild(el("a", { "class": "clear", href: "#/trails/" + at.view, onclick: function () { $("q").value = ""; } }, "clear the filters"));
    line.appendChild(el("span", { "class": "grow" }));
    if (at.section === "decide") line.appendChild(el("span", { id: "picked", "aria-live": "polite", "class": "act" }));
    if (at.view === "add") line.appendChild(button("copy all of this page", copy));
    if (at.view === "false") line.appendChild(button("copy those to remove", copy));
    var seg = el("div", { "class": "seg", role: "group", "aria-label": "Rows on a page" });
    [25, 50, 100].forEach(function (s) { seg.appendChild(el("a", { href: to({ size: s }), "aria-current": s === at.size ? "true" : null, "aria-label": s + " rows on a page", onclick: function () { store.set("size", s); } }, s)); });
    line.appendChild(seg);
    return at.section === "trails" ? el("section", {}, filterBar(), line) : line;
  }
  function filterBar() {
    var f = at.filters, all = 0, kinds = facts.now || facts.kinds, box = el("div", { "class": "filters", role: "group", "aria-label": "Filters" });
    Object.keys(KINDS).forEach(function (k) { all += kinds[k] || 0; });
    function pill(kind, name, count, title) { box.appendChild(el("a", { "class": "pill", title: title, href: filtered({ kind: kind }), "aria-current": f.kind === kind ? "true" : null }, kind && dot(kind), name, el("b", {}, n(count)))); }
    pill("", "everything", all);
    Object.keys(KINDS).forEach(function (k) { if (facts.kinds[k]) pill(k, KINDS[k][0], kinds[k] || 0, KINDS[k][1]); });
    function choose(key, label, options) {
      var select = el("select", { "aria-label": label, "class": f[key] ? "on" : "", onchange: function () { var change = {}; change[key] = this.value; location.hash = filtered(change); } });
      options.forEach(function (o) { select.appendChild(el("option", { value: o[0], selected: f[key] === o[0] ? "" : null }, o[1])); });
      box.appendChild(select);
    }
    choose("from", "Who started it", [["", "in and out"], ["inside", "a device inside contacted it"], ["outside", "it came from outside"]]);
    choose("cc", "Country", [["", "all countries"]].concat(facts.contributors.countries.filter(function (c) { return c[0]; }).map(function (c) { return [c[0], country(c[0])]; })));
    choose("many", "How many networks", [["", "on any number of networks"], ["1", "on 2 networks or more"]]);
    if (f.threat) box.appendChild(el("a", { "class": "pill", href: filtered({ threat: "" }), "aria-current": "true", title: "Show the others too" }, plain(f.threat) + " ✕"));
    return box;
  }
  function copy() {
    var some = rows.filter(function (r) { return at.view === "add" || r.kind === "false" && listed(r); }), t = el("textarea", {}), ok = false;
    t.value = some.map(function (r) { return at.view === "add" && /^\d+(\.\d+){3}$/.test(r.trail) ? "http://" + r.trail : r.trail; }).join("\n");        // malware is fetched from it, so it is that address on the web, not the bare one
    document.body.appendChild(t); t.select();
    try { ok = document.execCommand("copy"); } catch (e) { } t.remove(); toast(ok ? many(some.length, "name") + " of this page copied" : "Copying did not work", !ok);
  }

  // ---- charts ----

  function bars(cls, width, height, sets, gap) {       // sets: [[class, [31 numbers]]], one on top of the other
    var svg = document.createElementNS(SVG, "svg"), count = sets[0][1].length, step = width / count, most = 1, i;
    for (i = 0; i < count; i++) most = Math.max(most, sets.reduce(function (x, s) { return x + s[1][i]; }, 0));
    svg.setAttribute("class", cls); svg.setAttribute("viewBox", "0 0 " + width + " " + height); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
    function rect(x, y, h, c) { var r = document.createElementNS(SVG, "rect"); r.setAttribute("x", x); r.setAttribute("y", y); r.setAttribute("width", step - gap); r.setAttribute("height", h); if (c) r.setAttribute("class", c); svg.appendChild(r); }
    for (i = 0; i < count; i++) { var y = height; sets.forEach(function (s) { var h = s[1][i] ? Math.max(1, (height - 1) * s[1][i] / most) : 0; if (h) rect(i * step, y -= h, h, s[0]); }); if (y === height && cls === "days") rect(i * step, height - 1, 1, "z"); }
    return svg;
  }
  function chart(title, days, sets) {     // days: [{day, ...}], sets: [[class, name of the number, what it is]]
    var by = {}, i, filled = [];
    days.forEach(function (d) { by[d.day] = d; });
    for (i = 30; i >= 0; i--) filled.push(by[daysBack(i)] || {});
    var numbers = sets.map(function (s) { return [s[0], filled.map(function (d) { return d[s[1]] || 0; })]; }), totals = numbers[0][1].map(function (_, i) { return numbers.reduce(function (x, s) { return x + s[1][i]; }, 0); });
    return el("figure", {}, el("figcaption", {}, title + ", at most " + n(Math.max.apply(null, totals))), bars("days", 620, 92, numbers, 3), el("div", { "class": "axis" }, el("span", {}, date(daysBack(30))), el("span", {}, "today")));
  }
  function sparks() {
    var ids = rows.filter(function (r) { return r.id && $("spark-" + r.id); }).map(function (r) { return r.id; }), mine = asked;
    if (ids.length && matchMedia("(min-width:1181px)").matches) call("/api/sparks?ids=" + ids).then(function (a) { if (mine === asked) Object.keys(a).forEach(function (id) { var c = $("spark-" + id); if (c) { c.appendChild(bars("spark", 93, 20, [["", a[id]]], 1)); c.title = "Networks per day: " + a[id].join(" "); } }); }, function () { });
  }

  // ---- one trail, one network ----

  function list(pairs) { var d = el("dl"); pairs.forEach(function (p) { if (p && p[1]) { d.appendChild(el("dt", {}, p[0])); d.appendChild(p[1].nodeType ? el("dd", {}, p[1]) : el("dd", {}, p[1])); } }); return d; }
  function source(r) {        // which of our files it is in, and what that file says it is from
    var s = r.source, web = s && /^https?:\/\/([^\/ ]+)\S*/.exec(s.report || "");
    return s && s.file ? el("div", { "class": "sub" }, out(s.file, fileOf(s.file)), web && ", from ", web && out(web[1].replace(/^www\./, "").replace("raw.githubusercontent", "github"), web[0])) : null;
  }
  function fileOf(file) { return "https://github.com/stamparm/trails/blob/main/" + file.split("/").map(encodeURIComponent).join("/"); }
  function out(text, url) { return el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text); }
  function sayAll(r) {
    var s = Object.assign({ type: r.type }, r.seen), places = flagsOf(s.countries).map(countryName), text = sentence(s);
    return text.charAt(0).toUpperCase() + text.slice(1) + ". Seen on " + many(s.networks, "network") + (places.length ? " in " + and(places) : "") + ", last on " + date(s.last) + "." + (r.summary ? "" : " Only by new contributors so far, so members are not told yet.");
  }
  function trailFacts(r) {
    var s = r.source || {}, sum = r.summary || {}, report = (s.report || "").split(" "), web = /^https?:\/\//.test(report[0]), waits = r.days.some(function (d) { return d.waiting; });
    Object.assign(r, { inside: sum.inside, marked: sum.marked }); r.cell = el("span", { "class": "act" }); choices(r);
    var broad = at.broad = r.type === "DNS" && s.file && s.file.indexOf("suspicious/") === 0 || r.names.length > 0;
    return el("section", { "class": "wrap facts" }, el("h1", {}, shown(r), el("span", { "class": "type " + r.type }, r.type), r.cell),
      r.seen && el("p", { "class": "lead" }, sayAll(r)),
      list([["Listed as", why(r) || "gone from our list"], ["Also called", s.names], ["In the file", s.file && out(s.file, fileOf(s.file))],
        ["Because of", web ? el("span", {}, out(report[0], report[0]), " " + report.slice(1).join(" ").replace(/^\(#\s*/, "(")) : s.report || (s.file && "the file names no report")],
        ["This week", r.summary && many(sum.week, "network") + ", the week before " + n(sum.before)], ["Marked false", sum.marked && "in " + many(sum.marked, "network")], ["Decided", r.kind && DECIDED[r.kind][0] + (r.reason ? ": " + r.reason : "")],
        ["Look it up", el("span", {}, out("our trails", "https://github.com/search?type=code&q=" + encodeURIComponent("repo:stamparm/trails \"" + r.trail + "\"")), ", ", virustotal(r.trail))]]),
      chart("Networks per day" + (waits ? ", grey: not trusted" : ""), r.days, [["a", "networks"], ["b", "waiting"]]), broad && namesOf(r));
  }
  function namesOf(r) {
    var ul = el("ul"); r.names.forEach(function (x) { ul.appendChild(el("li", {}, el("span", { "class": "name" }, x.name), x.known ? el("b", { "class": "hot" }, " " + plain(x.known)) : el("span", { "class": "sub" }, " not on our list"), el("span", { "class": "sub" }, ", " + times(x.asked) + (x.networks > 1 ? " on " + many(x.networks, "network") : "") + ", since " + date(x.first) + " "),
      hosts(x).slice(0, 5).map(function (h) { return el("a", { "class": "name who-is", href: link("network", "", h.id) }, (h.cc ? flag(h.cc) : "") + h.name + " "); }).reduce(function (s, a) { s.appendChild(a); return s; }, el("span")), virustotal(x.name))); });
    return el("div", { "class": "names" }, el("h2", {}, "What was really asked for"), r.names.length ? ul : el("p", { "class": "sub" }, "Not known. The contributors that reported it run a version that only says " + shown(r) + ". From 4.0 on the name is in the report."));
  }
  function networkFacts(r) {
    var act = el("span", { "class": "act" }); hostActions(r).forEach(function (b) { if (b) act.appendChild(b); });
    var h = el("h1", {}, r.name); flags(Object.assign({}, r, { note: "" })).forEach(function (t) { h.appendChild(t); }); h.appendChild(act);
    r.sent.forEach(function (d) { d.outside = d.trails - d.inside; });
    return el("section", { "class": "wrap facts" }, h, el.apply(null, ["p", { "class": "lead" }].concat(saw(r))),
      list([["Country", country(r.country)], ["Runs on", [runs(r), "Maltrail " + r.version].filter(Boolean).join(", ")], ["Not understood", r.strange], ["Names", !r.says_names && "its version does not say which names were asked for under trails like .cc"], ["Sensors", r.sensors && n(r.sensors)], ["Devices", size(r) && size(r) + (r.sizes && r.sizes.length > 1 ? ", by sensor: " + r.sizes.map(n).join(", ") : "")], ["Traffic", r.packets !== null && r.packets !== undefined && n(r.packets) + " packets/s" + (r.lost !== null && r.lost !== undefined ? ", " + r.lost + "% lost" : "")],
        ["Reports", "on " + many(r.days, "day") + ", from " + date(r.first) + " to " + date(r.last)], ["Last report", many(r.trails, "trail") + (r.unknown ? ", " + n(r.unknown) + " of them on no list of ours, and dropped" : ", all on our lists")], ["Ignored because", r.ignored && r.note]]),
      chart("Trails per day, grey: attackers from outside", r.sent, [["a", "inside"], ["b", "outside"]]));
  }

  // ---- the page ----

  function show() {
    var now = read(), mine = ++asked, one = SECTIONS[now.section].of, same = one && at.section === now.section && at.id === now.id, key = location.hash;
    if (at.key && at.key !== key) scrolled[at.key] = scrollY;
    now.key = key; at = now;
    if (!one) cameFrom = {}, cameFrom[at.section === "networks" ? "networks" : "trails"] = key || null;       // "back" is the list one came from, on its page
    if (!facts) return;
    document.body.classList.add("wait");
    cards(); notes(); if (document.activeElement !== $("q")) $("q").value = at.q;
    $("q").placeholder = at.section === "networks" || at.section === "trail" ? "Search a country, hardware or system" : at.view === "journal" ? "Search the journal" : at.section === "network" ? "Search what it sent" : "Search a name, an address or malware";
    if (at.section === "overview") {
      if (!facts.ready) { put("top", el("div", { "class": "wrap empty" }, el("p", {}, "Counting the reports. This page opens by itself."))); put("bar"); put("list"); document.body.classList.remove("wait"); return; }
      call("/api/findings").then(function (a) { if (mine !== asked) return; put("top", findings(a)); put("bar"); put("list"); document.title = "Maltrail community"; document.body.classList.remove("wait"); scrollTo(0, scrolled[key] || 0); }).catch(function (e) { if (mine === asked) failed(e); });
      return;
    }
    Promise.all([call("/api/rows?view=" + at.view + "&id=" + at.id + "&page=" + at.page + "&size=" + at.size + "&sort=" + encodeURIComponent(at.sort) + "&countries=" + called(at.q) + "&q=" + encodeURIComponent(at.q) + "&" + new URLSearchParams(at.filters)), one ? call("/api/" + at.section + "?id=" + at.id) : null]).then(function (a) {
      if (mine !== asked) return;
      facts.active = a[0].active; facts.now = a[0].kinds; at.page = a[0].page;
      if (one) put("top", el("a", { "class": "back", href: cameFrom[one] || link(one) }, "‹ " + (one === "networks" ? "contributors" : one)), (at.section === "trail" ? trailFacts : networkFacts)(a[1]));
      else put("top", at.view === "networks" && !at.q && !at.page && facts.contributors.count ? who() : null);
      put("bar", tools()); put("list", table(a[0]), a[0].rows.length ? pager(a[0]) : null);
      document.title = (one ? a[1].trail || a[1].name : at.section === "networks" ? "contributors" : at.section) + " - Maltrail community";
      document.body.classList.remove("wait"); sparks();
      if (!same || !one) scrollTo(0, scrolled[key] || 0);
    }).catch(function (e) {
      if (mine !== asked) return;
      failed(e);
      if (one) { put("top", el("a", { "class": "back", href: cameFrom[one] || link(one) }, "‹ " + (one === "networks" ? "contributors" : one))); put("bar"); put("list", el("div", { "class": "wrap empty" }, e.message)); }
    });
  }
  function share(title, counts, name, search) {        // the most common ones, each a link to who that is
    var box = el("section", {}, el("h2", {}, title)), all = counts.reduce(function (x, c) { return x + c[1]; }, 0), ul = el("ul"), rest = 0;
    counts.forEach(function (c, i) {
      if (i > 7 && counts.length > 9) { rest += c[1]; return; }
      var bar = el("i"), text = name(c[0]); bar.style.width = 100 * c[1] / counts[0][1] + "%";
      ul.appendChild(el("li", {}, c[0] ? el("a", { href: to({ q: search(c[0]) }) }, text) : el("span", {}, text), el("b", {}, n(c[1])), el("span", { "class": "sub" }, Math.round(100 * c[1] / all) + "%"), el("span", { "class": "meter" }, bar)));
    });
    if (rest) ul.appendChild(el("li", { "class": "sub" }, el("span", {}, "others"), el("b", {}, n(rest))));
    box.appendChild(ul); return box;
  }
  // ---- the first page ----

  function findings(a) {
    var c = facts.contributors, places = c.countries.map(function (x) { return x[0]; }).filter(Boolean), names = places.slice(0, 3).map(countryName);
    if (!c.count) return el("div", { "class": "wrap empty" }, el("p", {}, "Nobody has reported yet."));
    function box(title, text, items, more, cls) {
      var ul = el("ul"); items.forEach(function (i) { ul.appendChild(i); });
      return el("section", { "class": "wrap box " + (cls || "") }, el("h2", {}, title), el("p", {}, text), ul, more);
    }
    function all(text, url) { return el("a", { "class": "more", href: url }, text + " ›"); }
    function item(r, right) { return el("li", {}, el("div", { "class": "at" }, flagsOf(r.countries).slice(0, 5).map(flag).join(" ")), el("div", {}, el("a", { "class": "name", href: link("trail", "", r.id) }, shown(r)), el("span", { "class": "sub" }, " " + plain(r.info)), more(r.info), DECIDED[r.decided] && tag(DECIDED[r.decided][0], DECIDED[r.decided][1])), el("div", { "class": "sub" }, right || sentence(r)), r.names && r.names.length ? el("div", {}, el("span", { "class": "name" }, sayNames(r.names))) : null); }
    function share(r) { var part = a.asked ? 100 * r.asked / a.asked : 0, bar = el("i"); bar.style.width = part + "%"; return el("span", {}, el("span", { "class": "meter" }, bar), (part >= 1 ? Math.round(part) : "<1") + "%, " + sentence(r)); }
    var top = a.loud[0], part = top && a.asked ? Math.round(100 * top.asked / a.asked) : 0;
    var bad, loud, people, fresh, said = el("p", { "class": "lead" }, el("b", {}, many(c.count, "contributor")), names.length ? " from " + (places.length > 3 ? names.join(", ") + " and " + many(places.length - 3, "more country", "more countries") : and(names)) : "", " saw ", el("b", {}, many(facts.trails, "trail")), " of ours in the last 30 days. Their devices contacted " + n(a.contacted) + " of them, and " + n(a.came) + " came from outside."),
      bad = box("Malware contacted from inside", a.malwares ? "A device in somebody's network contacted something we list as malware. " + (facts.inside ? "Either it is infected, or our list is wrong." : "All of it was looked at.") : "None. No contributor has a device that contacted something we list as malware.", a.malware.map(function (r) { return item(r); }), facts.inside ? all("decide about " + n(facts.inside), link("decide", "inside")) : null, a.malwares ? "" : "calm"),
      loud = box("What makes the most noise", top ? part >= 40 ? shown(top) + " alone makes " + part + "% of the events that start inside. Ask whether it belongs on the list." : "The events that start inside, by trail. What is at the top bothers people the most." : "Nothing yet.", a.loud.map(function (r) { return item(r, share(r)); }), top ? all("all " + n(a.contacted), trails("every", { from: "inside" })) : null),
      people = box("Who contributes", facts.today ? many(facts.today, "report") + " today so far." : "No report today yet.", a.people.map(function (r) {
        return el("li", {}, el("div", {}, el("a", { "class": "who-is", href: link("network", "", r.id) }, country(r.country)), el("span", { "class": "sub" }, " since " + date(r.first) + ", " + (size(r) ? size(r) + " devices, " : "") + (runs(r) || "system not said"))), el.apply(null, ["div", { "class": "sub" }].concat(saw(r))));
      }), all("all " + n(c.count), link("networks"))),
      fresh = box("Not on our list yet", a["new"].length ? "What several networks saw, or what attackers gave away themselves. This is where new trails come from." : "Nothing waits here. What is new shows up as the reports come in.", a["new"].map(function (x) {
        return el("li", {}, el("div", { "class": "at" }, flagsOf(x.countries).slice(0, 5).map(flag).join(" ")), el("div", {}, el("span", { "class": "name" }, x.what), " ", virustotal(x.what)), el("div", { "class": "sub" }, evidence(x)), beside(x) && el("div", { "class": "hot" }, beside(x)));
      }), a["new"].length ? all("decide about all " + n(facts["new"]), link("decide", "fresh")) : null, a["new"].length ? "hot" : "");
    return el("div", { "class": "found" }, said, el("div", {}, fresh, people), el("div", {}, bad, loud));
  }

  function who() {        // who contributes: how many, from where, on what
    var c = facts.contributors, places = c.countries.filter(function (x) { return x[0]; }).length, by = {}, sum = 0, days = [], week = 0, i, tiles = el("div", { "class": "tiles" });
    facts.joined.forEach(function (d) { by[d[0]] = d[1]; if (d[0] > daysBack(7)) week += d[1]; });
    for (i = 30; i >= 0; i--) { sum += by[daysBack(i)] || 0; days.push({ day: daysBack(i), networks: sum }); }
    [[c.count, c.count === 1 ? "contributor" : "contributors"], [places, places === 1 ? "country" : "countries"], [week, "new this week"], [facts.today, "reported today"], [c.sensors, c.sensors === 1 ? "sensor" : "sensors"], [c.devices, c.exact ? "devices watched" : "devices at least"], [c.packets, "packets/s watched"], [facts.reported, "trails reported"]].forEach(function (t) { tiles.appendChild(el("div", {}, el("b", {}, n(t[0])), el("span", {}, t[1]))); });
    return el("section", { "class": "wrap who" }, tiles, el("div", { "class": "shares" }, share("Countries", c.countries, country, function (x) { return countryName(x); }), share("Hardware", c.hardware, function (x) { return x || "not said"; }, function (x) { return x; }), share("Systems", c.systems, function (x) { return x || "not said"; }, function (x) { return x; }), chart("Contributors over time", days, [["a", "networks"]])));
  }
  function cards() {
    var o = facts, c = o.contributors, here = SECTIONS[at.section].of || at.section, places = c.countries.filter(function (x) { return x[0]; }), decide = o.told + o.inside + o["new"], done = o["false"] + o.real + o.add + o.skip + o.fine;
    function card(section, name, number, text, warn, view) { return el("a", { href: link(section, view), "aria-current": here === section ? "page" : null }, el("strong", {}, name), number === null ? null : el("b", {}, n(number)), el("span", {}, text), warn && el("span", { "class": "warn" }, warn)); }
    put("cards", card("overview", "Overview", null, "what the reports say"), card("networks", "Contributors", c.count, places.length === 1 ? "from " + country(places[0][0]) : places.length ? "from " + places.length + " countries" : "", o.held ? n(o.held) + " suspicious" : ""),
      card("trails", "Trails", o.trails, o.threats ? "of " + many(o.threats, "threat") : ""),
      card("decide", "To decide", decide, decide ? [o.told && n(o.told) + " reported by people", o.inside && n(o.inside) + " malware", o["new"] && n(o["new"]) + " new"].filter(Boolean).join(", ") : "all done", null, o.told ? "told" : o.inside ? "inside" : "fresh"),
      card("decided", "Decided", done || null, done ? [o.add && n(o.add) + " to add", n(o["false"]) + " false alarms", n(o.real) + " kept", o.fine && n(o.fine) + " harmless", o.skip && n(o.skip) + " ignored"].filter(Boolean).join(", ") : "nothing yet", null, ["add", "fine", "false", "real", "skip"].filter(function (v) { return o[v]; })[0]));   // the first that has something
  }
  function note(cls, title, text) { return el("div", { "class": "note " + cls }, el("p", {}, el("b", {}, title + " "), text)); }
  function notes() {
    var o = facts, all = ["notes"];
    if (!o.ready) all.push(note("warn", "Still counting.", "The server has just started. Until it is done, numbers are missing here."));
    if (o.full) all.push(note("bad", "The database is full.", "New networks are turned away until old days are cleaned up."));
    if (!o.published) all.push(note("warn", "The list of trails is not here yet.", "Reports are turned away until it is, and the servers send them again later."));
    else if (Date.now() / 1000 - o.published_at > 3 * 86400) all.push(note("warn", "The list of trails is old.", "The last update that worked was on " + when(o.published_at) + "."));
    if (o.strange && o.strange.length) all.push(note("warn", "Some reports say more than this server understands.", "Not understood: " + o.strange.map(function (x) { return x[0] + " (" + many(x[1], "contributor") + ", Maltrail " + x[2] + ")"; }).join(", ") + ". Everything else in them counts. These reports are kept for 30 days, and are read again after an update of this server."));
    if (o.held_back) all.push(note("warn", many(o.held_back, "trail") + " left our list at once.", "That looks like a damaged list, so members still get alerts about them. Call them false alarms by hand if they were removed on purpose."));
    put.apply(null, all);
  }
  function overview() {
    return call("/api/overview").then(function (o) {
      var first = !facts || o.ready && !facts.ready;
      o.now = facts && facts.now; facts = o;
      if (!o.ready) setTimeout(overview, 3000);
      if (first) show(); else { cards(); notes(); if ($("bar").firstChild) { put("bar", tools()); picked(); } }
    }, failed);
  }

  function theme(light) { document.documentElement.classList.toggle("light", light); }
  theme(store.get("theme") ? store.get("theme") === "light" : matchMedia("(prefers-color-scheme:light)").matches);
  $("theme").onclick = function () { var light = !document.documentElement.classList.contains("light"); theme(light); store.set("theme", light ? "light" : "dark"); };
  var typing;
  function search() { clearTimeout(typing); var q = $("q").value.trim(); if (q !== at.q) history.replaceState(null, "", to({ q: q })), show(); }
  $("q").oninput = function () { clearTimeout(typing); typing = setTimeout(search, 300); };
  $("find").onsubmit = function (e) { e.preventDefault(); search(); };
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey || $("box").open) return;
    if (e.key === "/" && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $("q").focus(); $("q").select(); }
    if (e.key === "Escape" && document.activeElement === $("q")) { $("q").value = ""; search(); $("q").blur(); }
  });
  addEventListener("hashchange", show);
  if ("scrollRestoration" in history) history.scrollRestoration = "manual";
  document.querySelector(".skip").onclick = function (e) { e.preventDefault(); $("main").focus(); };
  overview();
  setInterval(function () { if (!document.hidden && !$("box").open) overview(); }, 60000);
})();
