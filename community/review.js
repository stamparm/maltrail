// The maintainers' page. Text goes in with textContent only: every name in here was sent by a stranger.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = text; return e; }
  function add(parent) { for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]); return parent; }
  function button(text, act, cls) { var b = el("button", cls, text); b.type = "button"; b.onclick = act; return b; }
  function n(x) { return Number(x || 0).toLocaleString("en"); }
  function when(s) { return s ? new Date(s * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : ""; }
  function many(x, one, more) { return n(x) + " " + (x === 1 ? one : more); }
  function toast(text, bad) { var t = $("toast"); t.textContent = text; t.className = bad ? "bad" : ""; t.hidden = false; clearTimeout(t._t); t._t = setTimeout(function () { t.hidden = true; }, 5000); }
  function call(path, body) {
    return fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { cache: "no-store" })
      .then(function (r) { return r.json().then(function (a) { if (!r.ok) throw new Error(a.error || "HTTP " + r.status); return a; }); });
  }

  var VIEWS = {
    look: ["Needs a look", "Contacted from inside, and nobody has decided yet. What many networks hit, or what users marked as a false positive, comes first: that is hardly malware.", ["trail", "inside", "marked", "connected", "events", "list", "act"]],
    spreading: ["Spreading", "On more networks this week than the week before.", ["trail", "week", "before", "inside", "connected", "events", "list", "act"]],
    attackers: ["Attackers", "Came from outside to the most networks.", ["trail", "outside", "week", "events", "list"]],
    all: ["All trails", "Everything that networks we trust have reported in the last 30 days.", ["trail", "type", "inside", "outside", "marked", "events", "list", "act"]],
    newcomers: ["Not counted yet", "Only reported by networks that are new or ignored.", ["trail", "type", "list"]],
    "false": ["False alarms", "Members get no alerts about these, and their dashboards say so. When a trail is gone from the list for 14 days, its line goes by itself.", ["trail", "reason", "at", "state", "undo"]],
    networks: ["Networks", "Who reports. The oddest are first: a real server only reports trails that are on our list.", ["name", "system", "hardware", "sensors", "packets", "lost", "first", "days", "trails", "unknown", "version", "ignore"]],
    journal: ["Journal", "What was decided here.", ["at", "what"]]
  };
  var TITLES = { trail: "Trail", type: "Type", inside: "Networks", outside: "Networks", marked: "Marked false", connected: "Connected", events: "Events", list: "From", week: "This week", before: "Week before", reason: "Why", at: "When", state: "Status", name: "Network", first: "First", last: "Last", days: "Days", trails: "Trails", unknown: "Not on our list", version: "Version", system: "System", hardware: "Hardware", sensors: "Sensors", packets: "Packets/s", lost: "Lost", what: "What", act: "", undo: "", ignore: "" };
  var SORTABLE = ["trail", "type", "inside", "outside", "marked", "connected", "events", "list", "week", "before", "first", "last", "days", "trails", "unknown"], NUMBERS = ["sensors", "packets", "marked", "connected", "events", "week", "before", "days", "trails", "unknown"];
  var view = "look", page = 0, sort = "", asked = 0, facts = {}, shown = [];

  function ask(title, text, yes, act, placeholder, other, act2) {
    var box = $("box"), input = placeholder && el("input"), form = el("div");
    box.textContent = "";
    if (input) { input.placeholder = placeholder; input.maxLength = 200; input.onkeydown = function (e) { if (e.key === "Enter") go(); }; }
    function go() { box.close(); act(input ? input.value : ""); }
    add(box, el("h2", null, title), el("p", "sub", text), input, add(el("div", "end"), button("Cancel", function () { box.close(); }), other && button(other, function () { box.close(); act2(input.value); }), button(yes, go, "go")));
    box.showModal(); if (input) input.focus();
  }
  function done(promise, text) { promise.then(function () { toast(text); load(); overview(); }, function (e) { toast(e.message, true); }); }
  function falseAlarm(r) {
    ask("False alarm: " + r.trail, "Every member stops alerting on it within half an hour, and their dashboards say it is a known false alarm. Fix it in the list of trails too, that reaches everybody.", "Call it a false alarm", function (why) {
      done(call("/api/decide", { trail: r.trail, kind: "false", reason: why }), "Members get it within half an hour");
    }, "Why? Members see this, for example: used by many normal programs");
  }

  function share(x) {
    var c = el("td"), bar = el("span", "share"), i = el("i"), part = facts.active ? Math.min(100, Math.round(100 * x / facts.active)) : 0;
    i.style.width = part + "%";
    return add(c, add(bar, i), document.createTextNode(n(x) + (facts.active ? "  (" + part + "%)" : "")));
  }
  function cell(key, r) {
    var c, d;
    if (key === "trail") {
      c = el("td", "name"); c.title = r.trail;
      add(c, r.id ? button(r.trail, function () { detail(r.id); }) : document.createTextNode(r.trail), r.kind === "false" && el("span", "tag good", "false alarm"), r.kind === "real" && el("span", "tag", "stays"));
      return c;
    }
    if (key === "inside" || key === "outside") return share(r[key]);
    if (key === "at") return el("td", "sub", when(r.at));
    if (key === "state") return add(el("td"), el("span", "tag " + (r.gone ? "good" : "warn"), r.gone ? "fixed in the list" : "still in the list"));
    if (key === "name") { c = el("td", "name", r.name); return add(c, r.ignored ? el("span", "tag bad", r.ignored > 1 ? "place ignored" : "ignored") : r.days < facts.trust_days && el("span", "tag", "new"), r.neighbours > 1 && el("span", "tag warn", r.neighbours + " from one place"), r.note && el("span", "tag", r.note)); }
    if (key === "lost") return el("td", "sub", r.lost === null || r.lost === undefined ? "-" : r.lost + "%");
    if (key === "unknown") { c = el("td", "n", n(r.unknown)); if (r.unknown > 5 && r.unknown * 5 > r.trails) c.className = "n bad"; return c; }
    if (key === "act") {
      c = el("td", "act");
      if (r.kind) return add(c, button("Undo", function () { done(call("/api/decide", { trail: r.trail, kind: null }), "Undecided again"); }));
      return add(c, button("It is real", function () { done(call("/api/decide", { trail: r.trail, kind: "real" }), "It stays, and is not asked again"); }), button("False alarm", function () { falseAlarm(r); }, "bad"));
    }
    if (key === "undo") return add(el("td", "act"), button("Undo", function () { done(call("/api/decide", { trail: r.trail, kind: null }), "Members are alerted on it again within half an hour"); }));
    if (key === "ignore") return add(el("td", "act"), r.ignored ? button("Take back", function () { done(call("/api/ignore", { network: r.id, ignored: false }), "It has to earn trust again"); })
      : button("Ignore", function () {
        function go(place) { return function (why) { done(call("/api/ignore", { network: r.id, ignored: true, note: why, place: place }), "Ignored"); }; }
        ask("Ignore network " + r.name + "?", "Its reports are deleted and no longer count. It is not told. The whole place means everybody in the same address range, also who comes from there later.", "Ignore it", go(false), "Why? Only shown here", "Ignore the whole place", go(true));
      }, "bad"));
    d = r[key];
    return el("td", NUMBERS.indexOf(key) > -1 ? "n" : key === "what" || key === "reason" ? "" : "sub", NUMBERS.indexOf(key) > -1 ? n(d) : d === null || d === "" ? "-" : d);
  }

  function detail(id) {
    call("/api/trail?id=" + id).then(function (r) {
      var box = $("box"), bars = el("div", "days"), by = {}, most = 1, i, day, b, t = el("table"), body = el("tbody"), h = el("tr");
      box.textContent = "";
      r.days.forEach(function (d) { by[d.day] = d; most = Math.max(most, d.networks); });
      for (i = 30; i >= 0; i--) {
        day = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); b = el("i", by[day] ? "" : "none");
        b.style.height = by[day] ? Math.round(100 * by[day].networks / most) + "%" : "1px"; b.title = day + ": " + (by[day] ? many(by[day].networks, "network", "networks") + ", " + many(by[day].events, "event", "events") : "nothing"); add(bars, b);
      }
      ["Network", "Last", "Events", "Devices", ""].forEach(function (x) { add(h, el("th", null, x)); });
      r.networks.forEach(function (x) { add(body, add(el("tr"), el("td", "name", x.name), el("td", "sub", x.last), el("td", "n", n(x.events)), el("td", "n", n(x.devices)), add(el("td"), x.connected && el("span", "tag", "connected"), x.marked && el("span", "tag warn", "marked false"), x.days < facts.trust_days && el("span", "tag", "new")))); });
      var links = el("p"), a = el("a", null, "Find it in the trails");
      a.href = "https://github.com/search?type=code&q=" + encodeURIComponent("repo:stamparm/trails \"" + r.trail + "\""); a.target = "_blank"; a.rel = "noopener noreferrer";
      add(box, el("h2", null, r.trail), el("p", "sub", (r.listed ? "On our list" : "From " + (r.list === "static" ? "our list, but gone from it now" : "the feed " + r.list)) + ", first reported " + r.first + ". Networks per day in the last month:"), bars, add(links, a), r.networks.length && add(t, add(el("thead"), h), body), add(el("div", "end"), button("Close", function () { box.close(); })));
      box.showModal();
    }, function (e) { toast(e.message, true); });
  }

  function paint(a) {
    var head = $("head"), body = $("rows"), columns = VIEWS[view][2], h = el("tr");
    facts.active = a.active; shown = a.rows; head.textContent = body.textContent = "";
    columns.forEach(function (key) {
      var th = el("th", NUMBERS.indexOf(key) > -1 ? "n" : ""), on = sort.replace("-", "") === key;
      add(h, add(th, SORTABLE.indexOf(key) > -1 ? button(TITLES[key] + (on ? sort.charAt(0) === "-" ? " ↓" : " ↑" : ""), function () { sort = sort === "-" + key ? key : "-" + key; page = 0; load(); }, on ? "on" : "") : document.createTextNode(TITLES[key])));
    });
    add(head, h);
    a.rows.forEach(function (r) { var tr = el("tr"); columns.forEach(function (key) { add(tr, cell(key, r)); }); add(body, tr); });
    if (!a.rows.length) { var c = el("td", "empty", $("q").value ? "Nothing with that name." : view === "look" ? "Nothing to look at. A network counts after it has reported on " + (facts.trust_days || 3) + " days." : "Nothing here yet."); c.colSpan = columns.length; add(body, add(el("tr"), c)); }
    $("count").textContent = a.total ? n(a.total) + (a.more ? "+" : "") : "";
    $("copy").hidden = view !== "false" || !a.rows.length;
    var p = $("pager"); p.textContent = "";
    if (a.pages > 1) {
      var back = button("Back", function () { page--; load(); }), on = button("Next", function () { page++; load(); });
      back.disabled = a.page < 1; on.disabled = a.page >= a.pages - 1;
      add(p, back, el("span", "sub", "Page " + (a.page + 1) + " of " + n(a.pages)), on);
    }
  }
  function load() {
    var mine = ++asked;
    Object.keys(VIEWS).forEach(function (v) { $("tab-" + v).className = v === view ? "on" : ""; });
    $("about").textContent = VIEWS[view][1];
    call("/api/rows?view=" + view + "&page=" + page + "&sort=" + encodeURIComponent(sort) + "&q=" + encodeURIComponent($("q").value.trim())).then(function (a) { if (mine === asked) paint(a); }, function (e) { if (mine === asked) toast(e.message, true); });
  }
  function overview() {
    call("/api/overview").then(function (o) {
      facts = o;
      var box = $("tiles"); box.textContent = "";
      function tile(number, text, part) { var t = add(el("div", "tile"), el("b", null, number), el("span", null, text)); if (part !== undefined) { var m = el("div", "meter"), i = el("i"); i.style.width = Math.min(100, 100 * part) + "%"; add(t, add(m, i)); } add(box, t); }
      tile(n(o.active), "networks we trust");
      tile(n(o.networks), "networks, " + n(o.waiting) + " of them new" + (o.ignored ? ", " + n(o.ignored) + " ignored" : ""));
      tile(n(o.today), "reported today");
      tile(n(o.trails), "trails hit in 30 days");
      tile(n(o["false"]), "known false alarms");
      tile((o.size / 1048576).toFixed(0) + " MB", "of " + n(Math.round(o.room / 1048576)) + " MB used", o.size / o.room);
      var s = $("state"), old = Date.now() / 1000 - o.published_at > 3 * 86400;
      s.className = old || o.full ? "warn" : "";
      s.textContent = o.full ? "The database is full, no new networks are taken" : !o.published ? "The list of trails is not loaded yet" : n(o.published) + " published trails" + (old ? ", not updated since " + when(o.published_at) : "");
      $("tab-look").lastChild.textContent = o.look > 10000 ? "10,000+" : n(o.look);
      $("tab-false").lastChild.textContent = n(o["false"]);
    }, function (e) { toast(e.message, true); });
  }

  Object.keys(VIEWS).forEach(function (v) { var b = button(VIEWS[v][0], function () { view = v; page = 0; sort = ""; $("q").value = ""; load(); }); b.id = "tab-" + v; if (v === "look" || v === "false") add(b, el("em")); add($("tabs"), b); });
  var typing; $("q").oninput = function () { clearTimeout(typing); typing = setTimeout(function () { page = 0; load(); }, 250); };
  $("copy").onclick = function () {
    var t = el("textarea"); t.value = shown.map(function (r) { return r.trail; }).join("\n"); add(document.body, t); t.select();
    var ok = false; try { ok = document.execCommand("copy"); } catch (e) { } t.remove(); toast(ok ? many(shown.length, "name", "names") + " copied" : "Copying did not work", !ok);
  };
  overview(); load();
  setInterval(function () { if (!document.hidden) overview(); }, 60000);
})();
