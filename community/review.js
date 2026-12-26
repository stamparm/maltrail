// The maintainers' page. Text goes in with textContent only: every name in here was sent by a stranger.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = text; return e; }
  function add(parent) { for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]); return parent; }
  function button(text, act, cls) { var b = el("button", cls, text); b.type = "button"; b.onclick = act; return b; }
  function tag(text, cls) { return el("span", "tag " + (cls || ""), text); }
  function n(x) { return Number(x || 0).toLocaleString("en"); }
  function when(s) { return s ? new Date(s * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : ""; }
  function date(s) { return s ? new Date(s + "T12:00:00").toLocaleDateString("en-GB", { day: "numeric", month: "short" }) : "-"; }
  function many(x, one, more) { return n(x) + " " + (x === 1 ? one : more || one + "s"); }
  function toast(text, bad) { var t = $("toast"); t.textContent = text; t.className = bad ? "bad" : ""; t.hidden = false; clearTimeout(t._t); t._t = setTimeout(function () { t.hidden = true; }, 6000); }
  function call(path, body) {
    return fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { cache: "no-store" })
      .then(function (r) { return r.json().then(function (a) { if (!r.ok) throw new Error(a.error || "HTTP " + r.status); return a; }); });
  }
  function failed(e) { toast(e.message, true); }

  // tab: [name, {choice: [name, what it is, columns, what an empty one says]}]
  var DECIDE = ["trail", "share", "devices", "act"], ONES = ["trail", "inside", "outside", "events", "act"];
  var TABS = {
    look: ["To decide", {
      urgent: ["Urgent", "Is it malware, or a mistake in our list? Devices inside of the networks contacted these. Click one to see where it comes from and who reported it.", DECIDE, "Nothing urgent."],
      few: ["On a few networks", "No hurry. Most of these are what the list is for. Whatever becomes common or grows moves to the urgent ones by itself.", DECIDE, "Nothing yet."],
      suspicious: ["Suspicious services", "Dynamic DNS, IP lookups and the like. They are on the list on purpose, but they are no malware and normal software uses them too. So being common says nothing here.", DECIDE, "Nothing yet."]
    }],
    all: ["All trails", {
      all: ["Everything", "All trails that trusted networks reported in the last 30 days.", ONES, "Nothing yet. A trail comes here when a trusted network has reported it."],
      attackers: ["Attackers", "Came from outside, to the most networks first.", ["trail", "outside", "week", "events"], "No attackers yet. They come here when a trusted network has reported them."],
      newcomers: ["Not trusted yet", "Only reported by networks that are too new, or that you have to check first. Names come before plain addresses, which are mostly attackers.", ["trail", "networks", "since"], "Nothing is waiting."]
    }],
    decided: ["Decided", {
      "false": ["False alarms", "Members get no alerts about these, and their dashboards say so. When a trail is gone from our list for 14 days, its line here goes by itself.", ["trail", "reason", "at", "state", "undo"], "No false alarms yet. Those you call one come here, and can be taken back."],
      real: ["Stay on the list", "Somebody looked at these and kept them. They are not asked about again.", ["trail", "reason", "at", "undo"], "Nothing yet. Trails you keep on the list come here, and can be taken back."],
      journal: ["Journal", "Everything that was decided on this page.", ["at", "what"], "Nothing was decided yet."]
    }],
    networks: ["Networks", { networks: ["", "The servers that report to us. Those you should check are first, ignored ones last. Click one to see what it sent.", ["name", "runs", "first", "last", "days", "trails", "unknown", "ignore"], "No network has reported yet. Maltrail servers report once a day when their admin said yes."] }]
  };
  var GROUPS = {
    1: ["Probably false alarms", "On at least half of the networks, or marked false by users in two or more of them. Malware is rarely that common."],
    2: ["Growing", "On at least twice as many networks as last week. This can be a real outbreak, or a trail that was added lately and is wrong. Open it before you decide."]
  };
  var TITLES = { trail: "Trail", share: "Networks", devices: "Most devices in one network", inside: "Contacted from inside", outside: "Came from outside", networks: "Networks", since: "First seen", events: "Events", week: "This week", reason: "Why", at: "When", state: "In our list", name: "Network", runs: "Runs on", first: "First report", last: "Last report", days: "Days", trails: "Trails", unknown: "Not on our list", what: "What", act: "", undo: "", ignore: "" };
  var HINTS = { inside: "Networks where a device contacted it", outside: "Networks that it contacted", share: "Networks where a device contacted it", devices: "Many devices in a network look like normal software, a single one like an infection", days: "Days with a report", trails: "In the last report", unknown: "Names in the last report that nobody has listed. A real server sends hardly any", events: "In the last 30 days" };
  var SORTABLE = ["trail", "inside", "outside", "events", "week", "first", "last", "days", "trails", "unknown"], NUMBERS = ["networks", "devices", "events", "week", "days", "trails", "unknown"];
  var tab = "look", view = "urgent", page = 0, sort = "", asked = 0, facts = {}, shown = [];

  function ask(title, text, yes, act, placeholder, needed, other, act2) {
    var box = $("box"), input = placeholder && el("input"), go = button(yes, enter, "go");
    function enter() { if (go.disabled) return; box.close(); act(input ? input.value : ""); }
    box.textContent = "";
    if (input) {
      input.placeholder = placeholder; input.maxLength = 200; go.disabled = !!needed;
      input.oninput = function () { go.disabled = needed && !input.value.trim(); };
      input.onkeydown = function (e) { if (e.key === "Enter") { e.preventDefault(); enter(); } };       // or the button behind gets the key too, and asks again
      box.onclick = function (e) { if (e.target.tagName !== "BUTTON") input.focus(); };
    }
    add(box, el("h2", null, title), el("p", "sub", text), input, add(el("div", "end"), button("Cancel", function () { box.close(); }), other && button(other, function () { box.close(); act2(input ? input.value : ""); }), go));
    box.showModal(); if (input) input.focus();
  }

  // ---- deciding ----

  function decide(r, kind, reason, cell) {
    cell.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
    call("/api/decide", { trail: r.trail, kind: kind, reason: reason || "" }).then(function () {
      r.kind = kind; r.reason = reason;
      toast(r.trail + (kind === "false" ? ": members get no alerts about it from the next half hour on" : kind ? " stays on the list" : " is undecided again"));
      // the row stays where it is, and for a moment there is nothing to click: a double click hit the next one
      choices(r, cell); cell.querySelectorAll("button").forEach(function (b) { b.disabled = true; setTimeout(function () { b.disabled = false; }, 700); });
      overview();
    }, function (e) { failed(e); choices(r, cell); });
  }
  function evidence(r) { return why(r) + (r.inside ? ", contacted in " + n(r.inside) + " of " + many(facts.active, "network") : "") + (r.marked ? ", marked false in " + n(r.marked) : "") + ". "; }
  function choices(r, cell) {
    var row = cell.closest("tr"); cell.textContent = "";
    if (row) row.classList.toggle("done", !!r.kind);
    if (r.kind) return add(cell, tab !== "decided" && tag(r.kind === "false" ? "false alarm" : "stays on the list", r.kind === "false" ? "good" : ""), r.kind === "real" && r.reason && tab !== "decided" && el("span", "sub", r.reason + " "), r.kind === "real" && button(r.reason ? "Change why" : "Say why", function () {
      ask("Why does " + r.trail + " stay?", "For whoever looks at it next. Only shown on this page.", "Save", function (why) { if (why.trim()) decide(r, "real", why, cell); }, "For example: command server of a botnet, seen in a sandbox");
    }), button("Undo", function () { decide(r, null, "", cell); }));
    return add(cell, button("Keep on the list", function () { decide(r, "real", "", cell); }), button("False alarm…", function () {
      ask("False alarm: " + r.trail, evidence(r) + "Every member stops alerting on it within half an hour, and their dashboards say it is a known false alarm. You can undo this. It does not change our list: remove it there too, for everybody who is not a member.", "Call it a false alarm", function (why) { decide(r, "false", why, cell); }, "Why? Members see this, for example: used by many normal programs", true);
    }, "bad"));
  }
  function ignore(r, ignored, note, place, hold) { call("/api/ignore", { network: r.id, ignored: ignored, note: note || "", place: !!place, hold: !!hold }).then(function () { toast(ignored ? "Ignored, the numbers are without it now" : r.ignored ? "No longer ignored" : hold ? "Left out again" : "It is trusted now"); overview().then(load); }, failed); }
  function network(r, cell) {
    if (r.ignored) return add(cell, button("Stop ignoring", function () {
      var all = r.ignored > 1 && r.neighbours > 1;
      ask(all ? "Stop ignoring this address range?" : "Stop ignoring network " + r.name + "?", (r.note ? "It was ignored because: " + r.note + ". " : "") + (all ? "The whole range was ignored, so all networks in it come back. " : "") + "Their reports count again, unless they were left out before.", "Stop ignoring", function () { ignore(r, false); });
    }));
    return add(cell, r.held === 2 && button("Stop trusting", function () { ignore(r, false, "", false, true); }), r.held === 1 && button("Trust it…", function () {
      ask("Trust network " + r.name + "?", n(r.unknown) + " of the " + n(r.trails) + " trails it sent last are not on our list. A real server hardly sends any, so this is most likely not one. When you trust it, all it reports counts. You can undo this.", "Trust it", function () { ignore(r, false); });
    }), button("Ignore…", function () {
      ask("Ignore network " + r.name + "?", "Its reports stop counting, old ones too. It is not told, and you can undo it." + (r.neighbours > 1 ? " There are " + r.neighbours + " networks from the same address range. You can ignore all of them, and whoever comes from there later." : ""), r.neighbours > 1 ? "Ignore all " + r.neighbours : "Ignore it", function (why) { ignore(r, true, why, r.neighbours > 1); }, "Why? Only shown on this page", false, r.neighbours > 1 && "Only this one", function (why) { ignore(r, true, why); });
    }, "bad"));
  }

  // ---- cells ----

  function why(r) { return r.why ? r.why[0] + (r.why[1].indexOf("(static)") === 0 ? "" : ", from " + r.why[1]) : r.list && r.list !== "static" ? "from the feed " + r.list : "gone from our list"; }
  function listed(r) { return !!r.why || !!r.list && r.list !== "static"; }
  function about(r) {      // what to know about a network, wherever it is named
    var t = [];
    if (r.ignored) t.push(tag(r.ignored > 1 ? "ignored with its address range" : "ignored", "bad"));
    else if (r.held === 1) t.push(tag("suspicious, not trusted", "warn"));
    else if (r.held === 2) t.push(tag("suspicious, but trusted by us", "warn"));
    else if (r.days < facts.trust_days) t.push(tag("new, day " + Math.max(r.days, 1) + " of " + facts.trust_days));
    if (r.neighbours > 1) t.push(tag(r.neighbours + " from one address range", r.neighbours > 4 ? "warn" : ""));
    return t;
  }
  function share(x) {
    var bar = el("span", "share"), i = el("i"), part = facts.active ? Math.min(100, Math.round(100 * x / facts.active)) : 0;
    i.style.width = part + "%";
    return add(el("td"), add(bar, i), document.createTextNode(n(x) + (facts.active ? " of " + n(facts.active) : "")));
  }
  function cell(key, r) {
    var c, d;
    if (key === "trail") {
      c = add(el("td", "name"), add(el("div"), r.id ? button(r.trail, function () { open(c.closest("tr"), "trail", r); }) : document.createTextNode(r.trail)));
      d = add(el("div", "why"), el("span", "sub", why(r)));
      if (tab === "look") add(d, r.marked && tag("marked false in " + many(r.marked, "network"), r.marked > 1 ? "warn" : ""), r.sort === 2 && tag("last week " + n(r.before) + ", now " + n(r.week), "hot"), r.connected && tag("connection made in " + many(r.connected, "network")));
      if (tab === "decided" && !listed(r)) d.textContent = "";
      return add(c, d);
    }
    if (key === "share") return share(r.inside);
    if (key === "inside" || key === "outside") return r[key] ? share(r[key]) : el("td", "sub", "-");
    if (key === "at") return el("td", "sub", when(r.at));
    if (key === "since") return el("td", "sub", date(r.first));
    if (key === "state") return add(el("td"), tag(listed(r) ? "still there" : "removed", listed(r) ? "warn" : "good"));
    if (key === "name") { c = add(el("td", "name"), add(el("div"), button(r.name, function () { open(c.closest("tr"), "network", r); }))); d = el("div", "why"); about(r).forEach(function (t) { add(d, t); }); return add(c, d, r.note && el("div", "why sub", r.note)); }
    if (key === "runs") return add(el("td"), el("div", null, r.hardware || "not said"), el("div", "sub", r.system));
    if (key === "first" || key === "last") return el("td", "sub", date(r[key]));
    if (key === "unknown") return el("td", "n" + (r.unknown > 20 && r.unknown * 5 > r.trails ? " bad" : ""), n(r.unknown));
    if (key === "act" && !r.kind && tab === "all" && !r.inside) return el("td");       // attackers from outside are no false alarms
    if (key === "act" || key === "undo") return choices(r, el("td", "act"));
    if (key === "ignore") return network(r, el("td", "act"));
    d = r[key];
    return el("td", NUMBERS.indexOf(key) > -1 ? "n" : key === "events" ? "n" : "", NUMBERS.indexOf(key) > -1 ? n(d) : d === null || d === "" ? "-" : d);
  }
  function row(columns, r) {
    var tr = el("tr", r.kind && tab !== "decided" ? "done" : "");
    columns.forEach(function (key) { var c = cell(key, r); if (TITLES[key]) c.setAttribute("data-label", TITLES[key]); add(tr, c); });
    return tr;
  }

  // ---- a row, opened ----

  function open(tr, what, r) {
    var next = tr.nextSibling;
    if (next && next.className === "open") { next.remove(); tr.classList.remove("on"); return; }
    call("/api/" + what + "?id=" + r.id).then(function (a) {
      var old = document.querySelector("tr.open"), c = el("td"), line = add(el("tr", "open"), c);
      if (old) { old.previousSibling.classList.remove("on"); old.remove(); }
      c.colSpan = tr.children.length; (what === "trail" ? trail : sender)(c, a);
      tr.classList.add("on"); tr.after(line);
    }, failed);
  }
  function list(names, rows) {
    var t = el("table"), h = el("tr"), body = el("tbody");
    names.forEach(function (x) { add(h, el("th", x === "Events" || x === "Devices" || x === "Days" ? "n" : "", x)); });
    rows.forEach(function (cells) { var tr = el("tr"); cells.forEach(function (c, i) { if (names[i]) c.setAttribute("data-label", names[i]); add(tr, c); }); add(body, tr); });
    return add(el("div", "wrap"), add(t, add(el("thead"), h), body));
  }
  function out(text, url) { var a = el("a", null, text); a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; }
  function chart(days) {        // [{day, networks, waiting, events}] of the last 30
    var bars = el("div", "days"), by = {}, most = 1, i, day, d;
    days.forEach(function (d) { by[d.day] = d; most = Math.max(most, d.networks + (d.waiting || 0)); });
    for (i = 30; i >= 0; i--) {
      day = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); d = by[day];
      var col = el("span"), a = el("i", "new"), b = el("i");
      if (d) { a.style.height = 100 * (d.waiting || 0) / most + "%"; b.style.height = 100 * d.networks / most + "%"; }
      col.title = date(day) + ": " + (d ? many(d.networks, "network") + (d.waiting ? " and " + n(d.waiting) + " that are not trusted" : "") + (d.events === undefined ? "" : ", " + many(d.events, "event")) : "nothing"); add(bars, add(col, a, b));
    }
    return add(el("div", "chart"), el("span", "sub", n(most)), bars);
  }
  function trail(c, r) {
    var waiting = r.days.some(function (d) { return d.waiting > 0; }), s = r.source || {}, from = el("p");
    if (s.file) add(from, el("b", null, "Listed in: "), out(s.file, "https://github.com/stamparm/trails/blob/main/" + s.file.split("/").map(encodeURIComponent).join("/")));
    if (/^https?:\/\//.test(s.report)) add(from, el("b", null, " because of: "), out(s.report.split(" ")[0], s.report.split(" ")[0]), document.createTextNode(s.report.split(" ").slice(1).join(" ").replace(/^\(#\s*/, " (")));
    else if (s.report) add(from, el("b", null, " because of: "), document.createTextNode(s.report));
    else if (s.file) add(from, document.createTextNode(", the file names no report for it"));
    if (!s.file) add(from, el("b", null, "Listed as: "), document.createTextNode(why(r) + ". Where it comes from is not known here"));
    var links = add(el("p", "links"), out("Find it in our trails", "https://github.com/search?type=code&q=" + encodeURIComponent("repo:stamparm/trails \"" + r.trail + "\"")), out("Look it up at VirusTotal", "https://www.virustotal.com/gui/search/" + encodeURIComponent(encodeURIComponent(r.trail))));
    add(c, from, s.names && add(el("p"), el("b", null, "Also called: "), document.createTextNode(s.names)), r.reason && add(el("p"), el("b", null, "Decided: "), document.createTextNode(r.reason)), links,
      el("p", "sub", "Networks per day, last 30 days" + (waiting ? " (grey: not trusted)" : "") + ". First hit on " + date(r.days.length && r.days[0].day < r.first ? r.days[0].day : r.first) + "."), chart(r.days));
    if (r.networks.length) add(c, list(["Network", "Runs on", "Last hit", "Events", "Devices", ""], r.networks.map(function (x) {
      var t = el("td"); about(x).forEach(function (one) { add(t, one); });
      return [el("td", "name", x.name), el("td", "", x.hardware || "not said"), el("td", "sub", date(x.last)), el("td", "n", n(x.events)), el("td", "n", n(x.devices)), add(t, x.inbound === 1 && tag("from outside"), x.connected === 1 && tag("connected"), x.marked === 1 && tag("marked false", "warn"))];
    })), r.networks.length === 50 && el("p", "sub", "The first 50."));
  }
  function sender(c, r) {
    var facts = [r.system, r.hardware, r.sensors && many(r.sensors, "sensor"), r.packets !== null && r.packets !== undefined && n(r.packets) + " packets/s", r.lost !== null && r.lost !== undefined && r.lost + "% lost", "Maltrail " + r.version].filter(Boolean).join(", ");
    add(c, add(el("p"), el("b", null, "Runs on: "), document.createTextNode(facts)),
      el("p", "sub", "Last report: " + many(r.trails, "trail") + ", " + n(r.unknown) + " of them not on our list" + (r.unknown ? " and dropped." : ".") + (r.sent.length ? " What it sent in the last 30 days" + (r.more ? ", the first 100" : "") + ":" : "")),
      r.sent.length && list(["Trail", "Days", "Events", "Devices", ""], r.sent.map(function (x) {
        return [add(el("td", "name"), el("div", null, x.trail), el("div", "why sub", why(x))), el("td", "n", n(x.days)), el("td", "n", n(x.events)), el("td", "n", n(x.devices)), add(el("td"), x.inbound === 1 && tag("from outside"), x.connected === 1 && tag("connected"), x.marked === 1 && tag("marked false", "warn"))];
      })));
  }

  // ---- the page ----

  function choice() { return TABS[tab][1][view]; }
  function paint(a) {
    var head = $("head"), body = $("rows"), columns = choice()[2], h = el("tr"), group = 0;
    facts.active = a.active; shown = a.rows; head.textContent = body.textContent = "";
    columns.forEach(function (key) {
      var th = el("th", NUMBERS.indexOf(key) > -1 ? "n" : ""), on = sort.replace("-", "") === key, can = tab !== "look" && tab !== "decided" && view !== "newcomers" && SORTABLE.indexOf(key) > -1;
      if (HINTS[key]) th.title = HINTS[key];
      add(h, add(th, can ? button(TITLES[key] + (on ? sort.charAt(0) === "-" ? " ↓" : " ↑" : ""), function () { sort = sort === "-" + key ? key : "-" + key; page = 0; load(); }, on ? "on" : "") : document.createTextNode(TITLES[key])));
    });
    if (a.rows.length) add(head, h);
    if (tab === "networks" && facts.joined && facts.joined.length) growth();
    a.rows.forEach(function (r) {
      if (view === "urgent" && r.sort !== group) {
        group = r.sort; var g = add(el("td"), add(el("div"), el("b", null, GROUPS[group][0]), el("em", null, n((facts.look || {})[group]))), el("div", "sub", GROUPS[group][1]));
        g.colSpan = columns.length; add(body, add(el("tr", "group g" + group), g));
      }
      add(body, row(columns, r));
    });
    if (!a.rows.length) {
      var q = $("q").value.trim(), c = add(el("td", "empty"), el("p", null, q ? "Nothing found here." : choice()[3]), q && view !== "all" && tab !== "networks" && button("Search all trails", function () { go("all"); }));
      add(body, add(el("tr"), c));
    }
    $("copy").hidden = view !== "false" || !a.rows.length;
    var p = $("pager"); p.textContent = "";
    if (a.pages > 1) {
      var back = button("Back", function () { page--; load(); up(); }), on = button("Next", function () { page++; load(); up(); });
      back.disabled = a.page < 1; on.disabled = a.page >= a.pages - 1;
      add(p, back, el("span", "sub", "Page " + (a.page + 1) + " of " + n(a.pages) + ", " + n(a.total) + (a.more ? "+" : "") + " in all"), on);
    }
  }
  function up() { $("tabs").scrollIntoView(); }
  function growth() {
    var days = [], sum = 0, by = {}, i, day;
    facts.joined.forEach(function (d) { by[d[0]] = d[1]; });
    for (i = 30; i >= 0; i--) { day = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); sum += by[day] || 0; if (sum) days.push({ day: day, networks: sum }); }
    var c = el("td"); c.colSpan = choice()[2].length;
    add($("rows"), add(el("tr", "group"), add(c, el("div", "sub", "Networks that take part, last 30 days, without suspicious and ignored ones"), chart(days))));
  }
  function load() {
    var mine = ++asked, only = $("only"), some = TABS[tab][1];
    Object.keys(TABS).forEach(function (t) { $("tab-" + t).className = t === tab ? "on" : ""; });
    only.textContent = "";
    if (Object.keys(some).length > 1) Object.keys(some).forEach(function (v) { add(only, button(some[v][0], function () { go(tab, v); }, v === view ? "on" : "")); });
    $("about").textContent = choice()[1];
    call("/api/rows?view=" + view + "&page=" + page + "&sort=" + encodeURIComponent(sort) + "&q=" + encodeURIComponent($("q").value.trim())).then(function (a) { if (mine === asked) paint(a); }, function (e) { if (mine === asked) failed(e); });
  }
  function go(t, v) {
    if ((t === "networks") !== (tab === "networks")) $("q").value = "";        // names of trails are not names of networks
    if ((t === "networks") !== (tab === "networks")) setTimeout(overview, 0);
    tab = t; view = v || Object.keys(TABS[t][1])[0]; page = 0; sort = ""; $("toast").hidden = true;
    $("q").placeholder = t === "networks" ? "Search a network…" : "Search a name or malware…"; load();
  }
  function note(cls, title, text, yes, act) { add($("notes"), add(el("div", "note " + cls), add(el("div"), el("b", null, title), document.createTextNode(" " + text)), yes && button(yes, act))); }
  function overview() {
    return call("/api/overview").then(function (o) {
      var s = $("state"), old = Date.now() / 1000 - o.published_at > 3 * 86400, left = o.trust_days - (o.oldest || 0), first = !facts.trust_days;
      facts = o; $("notes").textContent = "";
      s.textContent = [o.active && many(o.active, "trusted network"), o.waiting && many(o.waiting, "network") + " too new to count", o.ignored && n(o.ignored) + " ignored", n(o.today) + " reported today", o.trails && many(o.trails, "trail") + " hit in 30 days"].filter(Boolean).join(" · ");
      s.title = n(o.published) + " trails on our list. The database has " + (o.size / 1048576).toFixed(0) + " of " + n(Math.round(o.room / 1048576)) + " MB";
      if (o.full) note("bad", "The database is full.", "New networks are turned away until old days are cleaned up.");
      if (!o.published) note("warn", "The list of trails is not here yet.", "Reports are turned away until it is, and the servers send them again later.");
      else if (old) note("warn", "The list of trails is old.", "The last update that worked was on " + when(o.published_at) + ".");
      if (o.held && tab !== "networks") note("warn", many(o.held, "suspicious network") + ".", "Much of what " + (o.held === 1 ? "it" : "they") + " sent is not on our list, which a real server hardly does. Left out of all numbers until you decide.", "Check " + (o.held === 1 ? "it" : "them"), function () { go("networks"); });
      if (!o.active && !o.networks) note("good", "It works, and waits for the first report.", "Maltrail servers report once a day when their admin said yes.");
      else if (!o.active) note("good", "It works.", many(o.networks, "network has", "networks have") + " reported" + (o.today === o.networks ? " today" : ", " + n(o.today) + " of them today") + ". A network is trusted after reports on " + o.trust_days + " different days, so that nobody can flood us. " + (left > 0 ? "The first one has " + n(o.oldest) + ", so there is something to decide from about " + date(new Date(Date.now() + left * 864e5).toISOString().slice(0, 10)) + " on. Until then there is nothing to do." : "The first one is there, its trails show up within minutes."), tab !== "networks" && "See what was reported", function () { go("networks"); });
      $("tab-look").lastChild.textContent = n((o.look[1] || 0) + (o.look[2] || 0));
      $("tab-networks").lastChild.textContent = o.held ? n(o.held) : "";
      if (first) load();
    }, failed);
  }

  Object.keys(TABS).forEach(function (t) { var b = button(TABS[t][0], function () { go(t); }); b.id = "tab-" + t; add($("tabs"), add(b, el("em"))); });
  var typing; $("q").oninput = function () { clearTimeout(typing); typing = setTimeout(function () { page = 0; load(); }, 250); };
  $("copy").onclick = function () {
    var t = el("textarea"); shown = shown.filter(function (r) { return r.kind === "false" && listed(r); }); t.value = shown.map(function (r) { return r.trail; }).join("\n"); add(document.body, t); t.select();
    var ok = false; try { ok = document.execCommand("copy"); } catch (e) { } t.remove(); toast(ok ? many(shown.length, "name") + " copied" : "Copying did not work", !ok);
  };
  overview();
  setInterval(function () { if (!document.hidden) overview(); }, 60000);
})();
