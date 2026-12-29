// The Settings page: login and one-time codes, users, alerts, and every option of core/options.py.
// What may be changed by whom is decided by the server (core/webconfig.py), this only shows it.
// Every value ends up in the page as text, never as HTML.
(function () {
  "use strict";
  var app = document.getElementById("app"), bar = document.getElementById("savebar"), toastBox = document.getElementById("toast");
  var me = null, data = null, sensors = null;
  var changes = {}, wrong = {};            // {option: value} not saved yet, {option: what is wrong}
  var search = "", onlyChanged = false, showAdvanced = false, showCommands = false, jump = null, timer = null;

  // ---- small things ----
  function h(tag, attrs) {
    var e = document.createElement(tag), i, k;
    for (k in attrs || {}) {
      if (attrs[k] === null || attrs[k] === undefined || attrs[k] === false) continue;
      if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), attrs[k]);
      else if (k === "value" || k === "checked") e[k] = attrs[k];
      else e.setAttribute(k, attrs[k] === true ? "" : attrs[k]);
    }
    for (i = 2; i < arguments.length; i++) add(e, arguments[i]);
    return e;
  }
  function add(e, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(function (x) { add(e, x); });
    else e.appendChild(c.nodeType ? c : document.createTextNode(c));
  }
  function show() { app.textContent = ""; add(app, Array.prototype.slice.call(arguments)); }
  function toast(text, bad) {
    toastBox.textContent = text; toastBox.className = "toast" + (bad ? " bad" : ""); toastBox.hidden = false;
    clearTimeout(toastBox._t); toastBox._t = setTimeout(function () { toastBox.hidden = true; }, bad ? 9000 : 4000);
  }
  function button(text, act, cls) { return h("button", { type: "button", "class": cls || "ghost-btn", onclick: act }, text); }
  function primary(text, act) { return button(text, act, "btn-primary"); }
  // One click, one request: the button waits for the answer.
  function busy(btn, promise) {
    btn.disabled = true;
    function done() { btn.disabled = false; }
    promise.then(done, done);
    return promise;
  }
  // The server is away for a second or two when it starts over with new settings, also those somebody else
  // saved. What may be sent twice waits for it, instead of failing.
  var PATIENT = ["all", "save", "list/save", "trails"];
  function api(action, body, until) {
    until = until || Date.now() + 10000;
    var opt = { credentials: "same-origin", cache: "no-store" };
    if (body) { opt.method = "POST"; opt.headers = { "Content-Type": "application/json" }; opt.body = JSON.stringify(body); }
    return fetch("/config/" + action, opt).then(function (r) {
      return r.json().catch(function () { return { error: "The server answered HTTP " + r.status }; }).then(function (a) {
        if (r.ok) return a;
        if (r.status === 401) start();              // logged out meanwhile
        var e = new Error(a.error || "HTTP " + r.status); e.answer = a; e.status = r.status; throw e;
      });
    }, function () {
      if (PATIENT.indexOf(action) < 0 || Date.now() > until) throw new Error("Cannot reach the server");
      return wait(700).then(function () { return api(action, body, until); });
    });
  }
  function failed(e) { toast(e.message, true); }
  function ago(then, now) {
    var s = Math.max(0, now - then);
    return s < 90 ? "just now" : s < 7200 ? Math.floor(s / 60) + " minutes ago" : s < 172800 ? Math.floor(s / 3600) + " hours ago" : Math.floor(s / 86400) + " days ago";
  }
  function copy(input, btn) {
    input.select();
    var ok = false; try { ok = document.execCommand("copy"); } catch (e) { }     // navigator.clipboard needs HTTPS
    btn.textContent = ok ? "Copied" : "Press Ctrl+C";
    setTimeout(function () { btn.textContent = "Copy"; }, 2500);
  }
  function oneTimeLink(code, text) {
    var i = h("input", { type: "text", readonly: true, value: location.origin + "/settings#code=" + code, "aria-label": "Link" }), b = button("Copy", function () { copy(i, b); });
    return h("div", null, h("p", null, text), h("div", { "class": "onelink" }, i, b));
  }
  // Resolves to true or false.
  function ask(title, text, yes, content) {
    return new Promise(function (resolve) {
      function end(v) { o.remove(); document.removeEventListener("keydown", key); resolve(v); }
      function key(e) { if (e.key === "Escape") end(false); }
      var go = primary(yes, function () { end(true); }),
          o = h("div", { "class": "modal-overlay", role: "dialog", "aria-modal": "true", "aria-label": title, onclick: function (e) { if (e.target === o) end(false); } },
            h("div", { "class": "modal" }, h("div", { "class": "modal-h" }, title), text && h("p", null, text), content,
              h("div", { "class": "modal-actions" }, button("Cancel", function () { end(false); }, "btn-ghost"), go)));
      document.body.appendChild(o); document.addEventListener("keydown", key);
      (o.querySelector("input") || go).focus();
    });
  }

  // ---- theme, shared with the dashboard ----
  var SUN = '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>', MOON = '<path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"/>';
  function theme(t) {
    document.body.classList.toggle("light", t === "light");
    document.getElementById("theme").innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (t === "light" ? MOON : SUN) + "</svg>";
  }
  function stored() { try { return localStorage.getItem("mt_theme") || "dark"; } catch (e) { return "dark"; } }
  theme(stored());
  document.getElementById("theme").onclick = function () {
    var t = document.body.classList.contains("light") ? "dark" : "light";
    try { localStorage.setItem("mt_theme", t); } catch (e) { }
    theme(t);
  };
  document.getElementById("logout").onclick = function () { fetch("/logout", { credentials: "same-origin", redirect: "manual" }).then(function () { location.hash = ""; location.reload(); }); };

  // ---- before one is in ----
  function gate() { return h("form", { "class": "gate", autocomplete: "on" }, Array.prototype.slice.call(arguments)); }
  function passwordProblem(a, b) {
    if (a.length < 8) return "The password must have at least 8 characters.";
    if (a === "changeme!") return "This is a well-known default password. Please choose another one.";
    if (a !== b) return "The passwords do not match.";
  }
  function loginGate() {
    var user = h("input", { type: "text", id: "g_user", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false" }),
        pass = h("input", { type: "password", id: "g_pass", name: "password", autocomplete: "current-password" }),
        err = h("div", { "class": "err", role: "alert" }), go = h("button", { "class": "btn-primary", type: "submit" }, "Log in"),
        g = gate(h("h1", null, "Log in"), h("p", null, me.open ? "Log in as an admin to change the settings." : "Log in to open the settings."),
          h("label", { "for": "g_user" }, "Username"), user, h("label", { "for": "g_pass" }, "Password"), pass, err,
          h("div", { "class": "actions" }, me.open ? h("a", { "class": "linkbtn", href: "/" }, "Back to the dashboard") : h("span"), go));
    g.onsubmit = function (e) {
      e.preventDefault();
      if (!user.value || !pass.value) { err.textContent = "Enter your username and password."; return; }
      err.textContent = "";
      busy(go, MTAuth.login(user.value, pass.value)).then(function (problem) { if (problem) { err.textContent = problem; pass.select(); } else start(); })
        .catch(function () { err.textContent = "Cannot reach the server."; });
    };
    show(g); user.focus();
  }
  function noAdminGate() {
    show(h("div", { "class": "gate" }, h("h1", null, "Create the first admin account"),
      h("p", null, "Open the setup link that the installer printed. It works once."),
      h("p", null, "No link? Run this on the computer where Maltrail is installed to get a new one:"), h("code", null, "sudo maltrail setup"),
      h("p", null, "With Docker:"), h("code", null, "docker exec -it maltrail-server maltrail setup"),
      h("p", null, "This makes sure that only someone with access to that computer can become the admin."),
      me.open ? h("a", { "class": "linkbtn", href: "/" }, "Back to the dashboard") : null));
  }
  function codeGate(code) {
    api("code", { code: code }).then(function (what) {
      var user = h("input", { type: "text", id: "g_user", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", value: what.name || "admin", readonly: !!what.name }),
          a = h("input", { type: "password", id: "g_a", autocomplete: "new-password" }), b = h("input", { type: "password", id: "g_b", autocomplete: "new-password" }),
          err = h("div", { "class": "err", role: "alert" }), go = h("button", { "class": "btn-primary", type: "submit" }, what.kind === "reset" ? "Change password" : "Create account"),
          g = gate(h("h1", null, what.kind === "setup" ? "Welcome to Maltrail" : what.kind === "reset" ? "Choose a new password" : "Create your account"),
            h("p", null, what.kind === "setup" ? "Create the admin account for this dashboard." : what.kind === "reset" ? "Your old password will stop working." : "You have been invited as " + (what.admin ? "an admin. Choose a password." : "a viewer. Choose a password.")),
            h("label", { "for": "g_user" }, "Username"), user, !what.name && h("p", { style: "margin:6px 0 0" }, "Letters, digits and . _ @ - without spaces"), h("label", { "for": "g_a" }, "Password"), a, h("label", { "for": "g_b" }, "Confirm password"), b, err, h("div", { "class": "actions" }, h("span"), go));
      g.onsubmit = function (e) {
        e.preventDefault();
        var problem = !/^[\w.@-]{1,64}$/.test(user.value.trim()) ? "The username can have letters, digits and . _ @ - but no spaces." : passwordProblem(a.value, b.value); err.textContent = problem || "";
        if (problem) return;
        go.disabled = true;
        setTimeout(function () {        // the button is painted before the key derivation holds the page
          busy(go, api("accept", { code: code, name: user.value.trim(), field: MTAuth.passwordField(a.value, me.iterations) })).then(function () {
            history.replaceState(null, "", "/settings");
            if (what.kind !== "setup" && me.open) start(); else location.href = "/";
          }, function (x) { err.textContent = x.message; });
        }, 20);
      };
      show(g); (what.name ? a : user).focus(); if (!what.name) user.select();
    }, function (e) {
      show(h("div", { "class": "gate" }, h("h1", null, "This link is not valid"), h("p", null, e.message + "."),
        h("a", { "class": "linkbtn", href: "/settings", onclick: function () { setTimeout(function () { location.reload(); }, 0); } }, "Continue")));
    });
  }

  var owner = null, drafts = {}, openForm = null;     // whose, {list: text not saved yet}, the alert channel being filled in
  function start() {
    clearInterval(timer);
    return api("me").then(function (m) {
      me = m; data = null; wrong = {}; bar.hidden = true;
      if (me.user && me.user !== owner) { owner = me.user; changes = {}; drafts = {}; openForm = null; }      // what was typed waits for the same user to log in again
      var code = /[#&](?:code|setup)=([\w-]+)/.exec(location.hash);
      var out = document.getElementById("logout"); out.hidden = !me.user; out.textContent = "Log out (" + me.user + ")";
      document.getElementById("back").hidden = !me.user && !me.open;
      if (!me.managed) return show(h("div", { "class": "gate" }, h("h1", null, "Settings are managed in a file"),
        h("p", null, "This server was started with '-c' and its own configuration file. Edit that file to change the settings, or start the server without '-c' to manage them here.")));
      if (code) return codeGate(code[1]);
      if (!me.has_admin) return noAdminGate();
      if (!me.user) return loginGate();
      if (!me.admin) return paint();
      if (location.hash === "#moved") history.replaceState(null, "", "/settings#server");
      var mute = /[#&]mute=([^&]+)/.exec(location.hash);
      return load().then(function () { if (me.unconfirmed !== null) stillThere(); else if (me.ask_community) MTCommunity.ask(function () { load(); }); if (me.unconfirmed === null && mute) try { muteDialog(decodeURIComponent(mute[1])); } catch (e) { } });
    }).catch(function (e) { show(h("p", { "class": "loading" }, e.message + ", trying again…")); setTimeout(start, 3000); });
  }
  function load() {
    return Promise.all([api("all"), fetch("/sensors", { credentials: "same-origin" }).then(function (r) { return r.json(); }).catch(function () { return null; })])
      .then(function (r) { data = r[0]; sensors = r[1]; paint(); paintBar(); });
  }

  // ---- one setting ----
  function option(name) { for (var i = 0; i < data.options.length; i++) if (data.options[i].name === name) return data.options[i]; }
  function present(o) { return changes.hasOwnProperty(o.name) ? changes[o.name] : o.value; }
  function same(a, b) { return JSON.stringify(a === null || a === undefined || (Array.isArray(a) && !a.length) ? "" : a) === JSON.stringify(b === null || b === undefined || (Array.isArray(b) && !b.length) ? "" : b); }
  function change(o, value, row) {
    delete wrong[o.name];
    if (o.secret ? value === undefined : same(value === null ? o.default : value, o.value) && !(value === null && o.changed)) delete changes[o.name]; else changes[o.name] = value;
    if (row) { row.classList.toggle("dirty", changes.hasOwnProperty(o.name)); row.classList.remove("bad"); var w = row.querySelector(".wrong"); if (w) w.remove(); }
    paintBar();
  }
  function isLines(o) { return o.kind === "lines" || Array.isArray(o.value) || /^BLACKLIST(?!_ALLOWLIST$)/.test(o.name); }
  function word(o, value) { var i = o.choices.indexOf(value); return o.words && o.words[i] || value; }
  var UNITS = [["days", 86400], ["hours", 3600], ["minutes", 60], ["seconds", 1]];
  function unitOf(seconds) { return +seconds > 0 ? UNITS.filter(function (u) { return seconds % u[1] === 0; })[0] : UNITS[3]; }
  function shownDefault(o) {
    var d = o.default !== null ? o.default : o.unset, u;
    if (o.kind === "bool") d = d === "true" ? "on" : "off";
    else if (o.kind === "choice") d = word(o, d).replace(" (recommended)", "");
    else if (o.kind === "list" && o.choices && o.choices.length) d = "all on";
    else if (o.unit === "seconds") { u = unitOf(d); d = d / u[1] + " " + (+d === u[1] ? u[0].slice(0, -1) : u[0]); }
    else if (o.unit) d += " " + o.unit;
    return d.length > 80 ? d.slice(0, 77) + "…" : d;
  }
  // 86400 is typed as "1 day", and stored in seconds.
  function duration(o, id, value, off, set) {
    var known = /^\d+$/.test(value || ""), usual = o.default !== null ? o.default : o.unset, u = unitOf(known ? value : usual);
    var i = h("input", { type: "text", id: id, disabled: off, inputmode: "numeric", autocomplete: "off", value: known ? value / u[1] : value || "", placeholder: o.default !== null ? "Not set" : usual / u[1], oninput: put }),
        s = h("select", { "aria-label": o.label + ", unit", disabled: off, onchange: put }, UNITS.map(function (x) { return h("option", { value: x[1], selected: x === u }, x[0]); }));
    function put() { var v = i.value.trim(), n = v * s.value; set(!v ? "" : isNaN(n) ? v : String(Math.round(n * 1000) / 1000)); }
    return h("div", { "class": "ctl" }, h("div", { "class": "duration" }, i, s));
  }
  // A list whose lines have two parts, as a table. The parts are joined the way the command line takes them.
  function pairs(o, id, value, off, set) {
    var names = o.name === "IP_ALIASES", sep = names ? ":" : ";", hints = (o.example || "").split(sep), body = h("div", { "class": "pairs" });
    function split(line) { var m = names && /^\[([^\]]*)\]:?([\s\S]*)$/.exec(line), i = line.indexOf(sep); return m ? [m[1], m[2].trim()] : i < 0 ? [line, ""] : [line.slice(0, i).trim(), line.slice(i + 1).trim()]; }
    function put() {
      set(Array.prototype.map.call(body.querySelectorAll(".pair"), function (r) {
        var a = r.children[0].value.trim(), b = r.children[1].value.trim();
        return a || b ? (names && a.indexOf(":") > -1 ? "[" + a + "]" : a) + sep + b : "";
      }).filter(Boolean));
    }
    function line(v) {
      var r = h("div", { "class": "pair" }, [0, 1].map(function (n) { return h("input", { type: "text", spellcheck: "false", autocomplete: "off", disabled: off, value: v[n], placeholder: "e.g. " + hints[n], "aria-label": o.columns[n], oninput: put }); }),
        !off && h("button", { type: "button", "class": "ghost-btn", title: "Remove", "aria-label": "Remove", onclick: function () { r.remove(); if (!body.querySelector(".pair")) line(["", ""]); put(); } }, "\u00d7"));
      body.appendChild(r); return r;
    }
    add(body, h("div", { "class": "pairhead" }, o.columns.map(function (c) { return h("span", null, c); })));
    (value && value.length ? value.map(split) : [["", ""]]).forEach(line);
    body.querySelector("input").id = id;
    return h("div", { "class": "ctl" }, body, !off && button("Add another", function () { line(["", ""]).querySelector("input").focus(); }));
  }
  // A list of what is turned off, shown the other way round: a tick is what is on.
  function ticks(o, id, value, off, set) {
    var out = String(value || "").split(/[,\s]+/).filter(Boolean);
    return h("div", { "class": "ctl ticks" }, o.choices.map(function (c, n) {
      return h("label", null, h("input", { type: "checkbox", id: n ? null : id, disabled: off, checked: out.indexOf(c) < 0, onchange: function () {
        out = out.filter(function (x) { return x !== c; }); if (!this.checked) out.push(c); set(out.join(", "));
      } }), word(o, c));
    }));
  }
  // ---- the name and logo in the dashboard's corner: "ADDRESS-OF-IMAGE NAME", either may be missing ----
  function logoRow(o) {
    var now = changes.hasOwnProperty(o.name) ? /^((?:https?:)?\/\/\S+|data:image\/\S+)?\s*([\s\S]*)$/.exec(changes[o.name] || "").slice(1) : data.logo.slice(), off = o.environment, row;
    var view = h("div", { "class": "logoview" }), name = h("input", { type: "text", id: "o_" + o.name, disabled: off, autocomplete: "off", value: now[1], placeholder: "e.g. " + o.example, oninput: function () { now[1] = name.value.trim(); put(); } });
    var file = h("input", { type: "file", accept: "image/*", hidden: true, onchange: function () { if (file.files[0]) shrink(file.files[0]); file.value = ""; } });
    function put() { paintView(); change(o, now.filter(Boolean).join(" "), row); }
    // Drawn anew as a small PNG: a photo of 5 MB is not sent with every page, and nothing but its picture is kept.
    function shrink(f) {
      var i = new Image(), url = URL.createObjectURL(f);
      i.onerror = function () { URL.revokeObjectURL(url); toast("This file is not an image that your browser can show", true); };
      i.onload = function () {
        var k = Math.min(56 / i.naturalHeight, 440 / i.naturalWidth), c = h("canvas", { width: Math.max(1, Math.round(i.naturalWidth * k)) || 56, height: Math.max(1, Math.round(i.naturalHeight * k)) || 56 });
        c.getContext("2d").drawImage(i, 0, 0, c.width, c.height); URL.revokeObjectURL(url);
        now[0] = c.toDataURL("image/png"); put();
      };
      i.src = url;
    }
    function paintView() {
      view.textContent = "";
      add(view, now[0] || now[1] ? h("span", { "class": "brandlogo" }, now[0] && h("img", { "class": "own", src: now[0], alt: "" }), now[1]) : h("span", { "class": "sub" }, "The Maltrail logo"));
      if (!off) add(view, h("div", { "class": "btns" }, button(now[0] ? "Change image" : "Upload image", function () { file.click(); }), now[0] && button("Remove image", function () { now[0] = ""; put(); })));
    }
    paintView();
    return row = frame(o, h("div", { "class": "ctl" }, name, view, file), "Shown in the top left corner of the dashboard instead of the Maltrail logo.");
  }

  // ---- where the network is, for the map: a country and a city instead of two numbers ----
  var cities = null;
  function locationRow() {
    var lat = option("HOME_LAT"), lon = option("HOME_LON"), off = lat.environment || lon.environment, row,
        ctl = h("div", { "class": "ctl place" }), country = h("select", { "aria-label": "Country", id: "o_HOME_LAT", disabled: off }), city = h("select", { "aria-label": "City", disabled: off });
    function put(a, b) { change(lat, a, row); change(lon, b, row); row.classList.toggle("dirty", changes.hasOwnProperty("HOME_LAT") || changes.hasOwnProperty("HOME_LON")); fill(); }
    function nearest(a, b) {
      var best = null, least = Infinity, k = Math.cos(a * Math.PI / 180), c;
      for (c in cities) cities[c].forEach(function (x) { var e = Math.abs(x[2] - b), d; e = Math.min(e, 360 - e) * k; d = e * e + (x[1] - a) * (x[1] - a); if (d < least) { least = d; best = [c, x[0]]; } });
      return best.concat(least < 0.0002);     // within about 1.5 km it is that city
    }
    function fill() {
      var a = present(lat), b = present(lon), known = a && b && isFinite(a) && isFinite(b), at = known ? nearest(+a, +b) : [];
      country.textContent = city.textContent = "";
      add(country, [h("option", { value: "" }, "Not set"), Object.keys(cities).map(function (c) { return h("option", { value: c, selected: c === at[0] }, c); })]);
      city.disabled = off; city.hidden = !known;
      if (known) add(city, [!at[2] && h("option", { value: "", selected: true }, "Near " + at[1] + " (" + a + ", " + b + ")"),
        cities[at[0]].map(function (x, i) { return [x[0], i]; }).sort(function (x, y) { return x[0].localeCompare(y[0]); }).map(function (x) { return h("option", { value: x[1], selected: at[2] && x[0] === at[1] }, x[0]); })]);
    }
    function pick(x) { put(String(x[1]), String(x[2])); }
    country.onchange = function () { if (country.value) pick(cities[country.value][0]); else put("", ""); };      // the largest city is the first
    city.onchange = function () { if (city.value) pick(cities[country.value][city.value]); };
    var find = button("Detect automatically", function () { busy(find, api("locate", {})).then(function (r) { put(r.lat, r.lon); }, failed); });
    row = frame({ name: "HOME_LAT", label: "Your location", environment: off, help: "" }, ctl, "Marks your network on the attack map and draws a line to it from each attacker. 'Detect automatically' asks the public service RIPEstat where your public IP address is.");
    if (changes.hasOwnProperty("HOME_LAT") || changes.hasOwnProperty("HOME_LON")) row.classList.add("dirty");
    (cities ? Promise.resolve(cities) : fetch("/js/cities.json").then(function (r) { return r.json(); })).then(function (c) { cities = c; fill(); add(ctl, [country, city, !off && find]); }).catch(function () { add(ctl, "The list of cities could not be loaded. Set HOME_LAT and HOME_LON under All settings."); });
    return row;
  }
  // A row whose control is not one of the usual ones.
  function frame(o, ctl, help) {
    return h("div", { "class": "row" + (changes.hasOwnProperty(o.name) ? " dirty" : "") + (wrong[o.name] ? " bad" : ""), "data-name": o.name },
      h("div", null, h("div", { "class": "t" }, h("label", { "for": "o_" + o.name }, o.label)), h("div", { "class": "d" }, help), showCommands && h("div", { "class": "meta" }, command(o)),
        o.environment && h("div", { "class": "meta" }, "Set by the environment variable MALTRAIL_" + o.name),
        wrong[o.name] && h("div", { "class": "wrong", role: "alert" }, "This value " + wrong[o.name])), ctl);
  }
  // The same setting on the command line, on the page that lists them all. A click copies it.
  function command(o) {
    if (!showCommands || location.hash !== "#all" || o.environment) return null;
    var v = !o.secret && typeof o.value === "string" && o.value.length < 60 && !/\n/.test(o.value) && o.value || (!o.secret && !o.value && /^([\d.]+|true|false)$/.test(o.unset) ? o.unset : "");     // what is so now, never an example: it is pasted into a shell
    v = !v || v.length > 80 ? "VALUE" : /^[\w@%+=:,.\/-]+$/.test(v) ? v : "'" + v.replace(/'/g, "'\\''") + "'";
    var text = "maltrail set " + o.name + " " + v, said = h("span", { "class": "said" });
    function icon() { said.innerHTML = '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></svg>'; }
    icon();
    return h("button", { type: "button", "class": "cmdline", title: "Copy this command", "aria-label": "Copy: " + text, onclick: function () {
      var t = h("textarea", { value: text }); document.body.appendChild(t); t.select();
      var ok = false; try { ok = document.execCommand("copy"); } catch (e) { }
      t.remove(); said.textContent = ok ? "Copied" : "Cannot copy"; setTimeout(icon, 1500);
    } }, h("span", { "class": "cmd" }, "maltrail set ", h("b", null, o.name), " " + v), said);
  }
  function settingRow(o) {
    if (o.name === "HEADER_LOGO") return logoRow(o);
    var ticked = o.kind === "list" && o.choices && o.choices.length > 0, id = "o_" + o.name, value = present(o), off = o.environment, ctl, row, wide = isLines(o) || ticked || o.kind === "regex" || (typeof o.value === "string" && o.value.length > 60 && !/^(dir|file|path|url)$/.test(o.kind));
    function set(v) { change(o, v, row); }
    if (o.secret) {
      ctl = h("div", { "class": "ctl" });
      (function paintSecret() {
        ctl.textContent = "";
        if (changes.hasOwnProperty(o.name)) {
          var i = h("input", { type: "password", id: id, autocomplete: "off", value: changes[o.name] || "", placeholder: changes[o.name] === null ? "Removed when you save" : "", oninput: function () { set(i.value); } });
          add(ctl, h("div", { "class": "btns" }, i, button("Cancel", function () { set(undefined); paintSecret(); }))); if (changes[o.name] !== null) setTimeout(function () { i.focus(); }, 0);
        } else add(ctl, h("div", { "class": "btns" }, h("span", { "class": "badge" + (o.value ? " ok" : "") }, o.value ? "Set" : "Not set"),
          !off && button(o.value ? "Change" : "Set", function () { changes[o.name] = ""; paintBar(); paintSecret(); }), !off && o.value && button("Remove", function () { set(null); paintSecret(); })));
      })();
    } else if (o.kind === "bool") {
      var on = value === null || value === undefined ? o.unset === "true" : value === "true";
      ctl = h("div", { "class": "ctl sw" }, h("input", { type: "checkbox", role: "switch", "class": "switch", id: id, checked: on, disabled: off, onchange: function () { set(this.checked ? "true" : "false"); } }));
    } else if (o.kind === "choice") {
      ctl = h("div", { "class": "ctl" }, h("select", { id: id, disabled: off, onchange: function () { set(this.value); } },
        o.choices.map(function (c) { return h("option", { value: c, selected: c === (value || o.unset) }, word(o, c)); })));
    } else if (o.columns && o.columns.length) {
      ctl = pairs(o, id, value, off, set);
    } else if (ticked) {
      ctl = ticks(o, id, value, off, set);
    } else if (o.unit === "seconds" && o.kind === "int") {
      ctl = duration(o, id, value, off, set);
    } else if (wide) {
      ctl = h("div", { "class": "ctl" }, h("textarea", { id: id, disabled: off, rows: isLines(o) ? 4 : 3, spellcheck: "false", placeholder: o.example ? "e.g. " + o.example : "", value: Array.isArray(value) ? value.join("\n") : value || "",
        oninput: function () { set(isLines(o) ? this.value.split("\n").map(function (x) { return x.trim(); }).filter(Boolean) : this.value.replace(/\n/g, "")); } }));
    } else {
      var input = h("input", { type: "text", id: id, disabled: off, spellcheck: "false", autocomplete: "off", inputmode: o.kind === "int" ? "numeric" : o.kind === "float" ? "decimal" : null, value: value || "", placeholder: o.example ? "e.g. " + o.example : o.default !== null ? "Not set" : /^[\d.]+$/.test(o.unset) ? o.unset : "", oninput: function () { set(this.value.trim()); } });
      ctl = h("div", { "class": "ctl" }, o.unit ? h("div", { "class": "unit" }, input, o.unit) : input);
    }
    row = h("div", { "class": "row" + (wide ? " wide" : "") + (o.kind === "bool" ? " switchrow" : "") + (changes.hasOwnProperty(o.name) ? " dirty" : "") + (wrong[o.name] ? " bad" : ""), "data-name": o.name },
      h("div", null, h("div", { "class": "t" }, ticked ? h("span", null, o.label.replace("Disabled b", "B")) : h("label", { "for": id, title: "maltrail set " + o.name }, o.label)), o.help && h("div", { "class": "d" }, o.help), showCommands && h("div", { "class": "meta" }, command(o)),
        h("div", { "class": "meta" }, off ? h("span", null, "Set by the environment variable MALTRAIL_" + o.name) : o.changed && !o.secret ? h("span", null, "Default: " + shownDefault(o) + ". ", h("button", { type: "button", "class": "linkbtn", onclick: function () { change(o, null); paint(); } }, "Reset to default")) : null),
        wrong[o.name] && h("div", { "class": "wrong", role: "alert" }, "This value " + wrong[o.name])), ctl);
    if (changes[o.name] === null && !o.secret) row.querySelector(".meta").appendChild(document.createTextNode("Changes to the default when you save"));
    return row;
  }
  // A titled group. The title stands above the card, so that it is not taken for one of the settings in it.
  function box(title, text) { return h("section", { "class": "part" }, h("h2", null, title), text && h("p", { "class": "about" }, text), h("div", { "class": "box" }, Array.prototype.slice.call(arguments, 2))); }
  function rows(names) { return names.map(option).filter(Boolean).map(settingRow); }
  function group(id, leaveOut) { return data.options.filter(function (o) { return o.group === id && !o.advanced && (leaveOut || []).indexOf(o.name) < 0; }).map(settingRow); }
  function moreHint(id) {
    var n = data.options.filter(function (o) { return o.group === id && o.advanced; }).length;
    return n ? h("p", null, h("a", { "class": "linkbtn", href: "#all", onclick: function () { search = titleOf(id).toLowerCase(); showAdvanced = true; } }, "Show " + n + " advanced " + (n === 1 ? "setting" : "settings"))) : null;
  }
  function titleOf(id) { for (var i = 0; i < data.groups.length; i++) if (data.groups[i][0] === id) return data.groups[i][1]; return id === "old" ? "Former names" : id; }

  // ---- saving ----
  function count() { return Object.keys(changes).length; }
  function paintBar() {
    var n = count();
    bar.hidden = !n; if (!n) return;
    var server = Object.keys(changes).some(function (k) { var o = option(k); return o && o.restarts; });
    bar.textContent = "";
    var go = primary("Save changes", function () { save(go); });
    add(bar, [h("span", null, n + (n === 1 ? " unsaved change" : " unsaved changes") + (server ? ". Maltrail will restart, which takes a few seconds." : "")), button("Discard", function () { changes = {}; wrong = {}; paintBar(); paint(); }), go]);
  }
  function save(btn) {
    var sent = {}, was = {}, k; for (k in changes) { sent[k] = changes[k]; if (Array.isArray(changes[k])) was[k] = option(k).value || []; }
    return busy(btn, api("save", { changes: sent, was: was })).then(function (r) {
      for (k in sent) if (same(changes[k], sent[k])) delete changes[k];     // not what was typed while this was on its way
      wrong = {}; paintBar();
      if (r.moved && r.server) return moveTo(r.place, r.moved);
      return settled(r, r.saved.length ? "Settings saved" : "Nothing to save, these are the current settings");
    }, function (e) {
      if (!e.answer || !e.answer.problems) return failed(e);
      wrong = {}; e.answer.problems.forEach(function (p) { wrong[p[0]] = p[1]; });
      var here = e.answer.problems.some(function (p) { return app.querySelector('[data-name="' + p[0] + '"]'); });
      if (!here) { search = ""; onlyChanged = false; showAdvanced = true; location.hash = "#all"; }
      paint();
      var first = app.querySelector(".row.bad"); if (first) first.scrollIntoView({ block: "center" });
      toast("Not saved. Please correct the " + (e.answer.problems.length === 1 ? "marked setting" : e.answer.problems.length + " marked settings"), true);
    });
  }
  function wait(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  // Until the server has started over: another `started`, or it says why it did not.
  function restarted(before, until) {
    return wait(700).then(function () { return api("me").catch(function () { return null; }); }).then(function (m) {
      if (m && m.started !== before) return true;
      if (Date.now() > until) return false;
      return restarted(before, until);
    });
  }
  function settled(r, text) {
    if (!r.server) return load().then(function () { toast(text); });
    toast("Restarting with the new settings…");
    return restarted(me.started, Date.now() + 20000).then(function (ok) { return api("me").then(function (m) { me = m; return load(); }).then(function () {
      if (ok) toast(text); else toast("Saved, but the server could not start with these settings and still uses the previous ones", true); }); }).catch(failed);
  }
  function moveTo(place, seconds) {
    var here = data.listening, port = location.port || (location.protocol === "https:" ? "443" : "80"), overlay = h("div", { "class": "modal-overlay" }, h("div", { "class": "modal" }, h("div", { "class": "modal-h" }, "Moving the dashboard to its new address…"), h("p", null, "You will be taken there automatically.")));
    if (port !== String(here.port)) {     // a proxy or a container's port in between: only its owner knows the way
      return settled({ server: true }, "Settings saved").then(function () { return api("me"); }).then(function (m) { me = m; if (m.unconfirmed !== null) stillThere(); }).catch(failed);
    }
    var any = !place.address || place.address === "0.0.0.0" || place.address === "::", host = any || place.address === here.address ? location.hostname : place.address;
    if (host.indexOf(":") > -1 && host.charAt(0) !== "[") host = "[" + host + "]";
    var url = (place.https ? "https" : "http") + "://" + host + ":" + place.port + "/settings#moved", before = me.started, until = Date.now() + 12000;
    document.body.appendChild(overlay);
    (function gone() {
      fetch("/config/me", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.json(); }).then(function (m) {
        if (m.started !== before) throw 0;
        if (Date.now() > until) { overlay.remove(); return load().then(function () { toast("The dashboard is still at its old address", true); }); }
        setTimeout(gone, 400);
      }).catch(function () {
        setTimeout(function () {
          var same = url.split("#")[0] === location.href.split("#")[0];      // only the certificate is new: another #part alone loads nothing
          location.href = url; if (same) location.reload();
        }, 1500);
        setTimeout(function () { overlay.querySelector("p").textContent = "If the page does not open, go to "; add(overlay.querySelector("p"), h("a", { "class": "linkbtn", href: url }, url)); add(overlay.querySelector("p"), ". If you do not confirm the new address there within " + (seconds > 90 ? Math.round(seconds / 60) + " minutes" : "a minute") + ", the old one is restored."); }, 5000);
      });
    })();
  }
  function stillThere() {
    var end = Date.now() + me.unconfirmed * 1000, text = h("p"),
        o = h("div", { "class": "modal-overlay", role: "dialog", "aria-modal": "true", "aria-label": "Keep the new address?" }, h("div", { "class": "modal" }, h("div", { "class": "modal-h" }, "Keep the new address?"), text,
          h("div", { "class": "modal-actions" }, primary("Keep", function () { busy(this, api("confirm", {})).then(function () { clearInterval(t); o.remove(); toast("New address confirmed"); }, failed); }))));
    function tick() {
      var s = Math.ceil((end - Date.now()) / 1000);
      if (s > 0) text.textContent = "The dashboard now uses this address. If you do not confirm, the old address is restored in " + s + (s === 1 ? " second." : " seconds.");
      else { clearInterval(t); text.textContent = "The new address was not confirmed, so the dashboard is back at its old address. Please open it there."; o.querySelector(".modal-actions").remove(); }
    }
    var t = setInterval(tick, 500); tick();
    document.body.appendChild(o); o.querySelector("button").focus();
  }

  function communityState() {
    var c = data.community, at = c.at && new Date(c.at * 1000), helped = c.helped || {}, did = [];
    if (helped["false"]) did.push("correct " + helped["false"] + " false alarm" + (helped["false"] === 1 ? "" : "s"));
    if (helped.add) did.push("add " + helped.add + " new trail" + (helped.add === 1 ? "" : "s"));
    return h("div", { "class": "pad" }, h("p", { style: "margin:0 0 10px" }, !c.on ? "Nothing is shared at the moment." : c.problem ? "The last report could not be sent: " + c.problem + ". It is tried again every hour." :
      at ? "The report for " + c.date + " was sent." + (typeof c.networks === "number" ? " " + c.networks + (c.networks === 1 ? " network takes part." : " networks take part.") : "") + (c.false_alarms ? " You get no alerts about " + c.false_alarms + " known false alarm" + (c.false_alarms === 1 ? "." : "s.") : "") + (did.length ? " Your reports helped to " + did.join(" and to ") + ". Thank you!" : "") : "The first report goes out within a few minutes."),
      h("div", { "class": "btns" }, button("See exactly what is shared", MTCommunity.show)));
  }

  // ---- the sections ----
  var SECTIONS = {
    server: ["General", function () {
      return [h("p", { "class": "lead" }, "The dashboard: its address, its appearance and where events are stored."),
        box("Address", "After a change you have to confirm the new address. Otherwise the old one is restored, so you cannot lock yourself out.", rows(["HTTP_ADDRESS", "HTTP_PORT", "DASHBOARD_URL"])),
        box("HTTPS", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, button("Create a certificate", function () { certificate(this, null); }), button("Upload a certificate", function () {
          var t = h("textarea", { rows: 10, spellcheck: "false", placeholder: "-----BEGIN CERTIFICATE-----\n…\n-----BEGIN PRIVATE KEY-----\n…" });
          ask("Upload a certificate", "Paste the certificate and its private key in PEM format.", "Use certificate", t).then(function (y) { if (y) certificate(null, t.value); });
        })), h("p", { style: "color:var(--muted);margin:10px 0 0" }, "You can create a self-signed certificate here. Browsers show a warning for it the first time.")), rows(["USE_SSL", "SSL_PEM"])),
        box("Appearance", null, rows(["HEADER_LOGO"]), locationRow(), rows(["IP_ALIASES"])),
        box("Community", null, communityState(), rows(["ENABLE_COMMUNITY"])),
        box("Internet access", null, group("server", ["ENABLE_COMMUNITY", "HTTP_ADDRESS", "HTTP_PORT", "USE_SSL", "SSL_PEM", "TRUSTED_PROXIES", "USE_LOGIN", "SESSION_EXPIRATION_HOURS", "ENABLE_MASK_CUSTOM", "HEADER_LOGO", "IP_ALIASES", "HOME_LAT", "HOME_LON"])),
        box("Event log", null, group("events"), moreHint("events"))];
    }],
    users: ["Users", function () {
      var u = data.users, invite = h("div"), name = h("input", { type: "text", autocomplete: "off", autocapitalize: "none", spellcheck: "false" }), role = roleSelect(false), nets = h("input", { type: "text", placeholder: "All networks", autocomplete: "off" });
      role.onchange = function () { nets.disabled = role.value === "admin"; };
      function act(action, body, said) { return api(action, body).then(function (r) { if (r.users) data.users = r; if (said) toast(said); return r; }).catch(function (e) { failed(e); throw e; }); }
      var table = h("table", { "class": "list" }, h("tr", null, h("th", null, "Username"), h("th", null, "Role"), h("th", null, "Can see"), h("th")),
        u.users.map(function (x) {
          return h("tr", null, h("td", null, x.name, x.name === me.user && h("span", { "class": "sub" }, " (you)"), x.weak && h("div", { "class": "sub" }, "must choose a new password")), h("td", null, x.admin ? "Admin" : "Viewer"), h("td", { "class": "sub" }, x.networks || "All networks"),
            h("td", { "class": "act" }, h("div", { "class": "btns" },
              button("Edit", function () { editUser(x); }),
              button("Reset password", function () { act("user/reset", { name: x.name }).then(function (r) { ask("Reset the password of " + x.name, null, "Done", oneTimeLink(r.code, "Send this link to " + x.name + " to choose a new password. It works once and expires after one day. The current password works until the link is used.")); }, function () { }); }),
              button("Log out", function () { act("user/logout", { name: x.name }, x.name + " was logged out on all devices").then(function () { if (x.name === me.user) start(); }, function () { }); }),
              x.name !== me.user && button("Delete", function () { ask("Delete " + x.name + "?", "This user is logged out immediately and can no longer log in.", "Delete").then(function (y) { if (y) act("user/remove", { name: x.name }, x.name + " was deleted").then(paint, function () { }); }); }, "ghost-btn danger"))));
        }),
        u.invited.map(function (x) {
          return h("tr", null, h("td", null, x.name), h("td", null, x.admin ? "Admin" : "Viewer"), h("td", { "class": "sub" }, x.networks || "All networks"), h("td", { "class": "act" }, h("div", { "class": "btns" }, h("span", { "class": "badge" }, "Invited"),
            button("New link", function () { act("user/invite", { name: x.name, admin: x.admin, networks: x.networks }).then(function (r) { ask("Invitation for " + x.name, null, "Done", oneTimeLink(r.code, "Send this link to " + x.name + ". It works once and expires after 7 days. The previous link no longer works.")); }, function () { }); }),
            button("Cancel invitation", function () { act("user/remove", { name: x.name }).then(paint, function () { }); }, "ghost-btn danger"))));
        }));
      function editUser(x) {
        var r = roleSelect(x.admin), n = h("input", { type: "text", value: x.networks, placeholder: "All networks", disabled: x.admin });
        r.onchange = function () { n.disabled = r.value === "admin"; };
        ask("Edit " + x.name, null, "Save", h("div", null, h("label", null, "Role"), r, h("label", null, "Can see"), n, h("p", null, "Limit a viewer to events of certain networks or addresses, for example 10.1.0.0/16, 192.168.1.5. Leave it empty for all."))).then(function (y) {
          if (y) act("user/change", { name: x.name, admin: r.value === "admin", networks: r.value === "admin" ? "" : n.value }, "User saved").then(function () { if (x.name === me.user) start(); else paint(); }, function () { editUser({ name: x.name, admin: r.value === "admin", networks: n.value }); });
        });
      }
      var go = primary("Create invitation link", function () {
        busy(go, act("user/invite", { name: name.value.trim(), admin: role.value === "admin", networks: role.value === "admin" ? "" : nets.value })).then(function (r) {
          var who = name.value.trim(); invite.textContent = "";
          api("all").then(function (d) { data = d; var keep = invite; paint(); app.querySelector("#newuser").replaceWith(keep); add(keep, oneTimeLink(r.code, "Send this link to " + who + " to choose a password and log in. It works once and expires after 7 days.")); keep.id = "newuser"; });
        }, function () { });
      });
      invite.id = "newuser";
      return [h("p", { "class": "lead" }, "Admins can change settings. Viewers can only look at the dashboard, and you can limit them to certain networks."),
        u.locked && h("div", { "class": "note warn" }, "Users are set by the environment variable MALTRAIL_USERS and cannot be changed here."),
        h("section", { "class": "box scroll" }, table),
        box("Invite a user", "Viewers can be limited to certain networks, for example 10.1.0.0/16, 192.168.1.5.", h("div", { "class": "pad" }, h("div", { "class": "fields" }, h("label", null, "Username", name), h("label", null, "Role", role), h("label", null, "Can see", nets), h("div", null, go)), invite)),
        box("Login and privacy", null, rows(["USE_LOGIN", "SESSION_EXPIRATION_HOURS", "TRUSTED_PROXIES", "ENABLE_MASK_CUSTOM"])), ownPassword()];
    }],
    alerts: ["Alerts", alertsSection],
    sensors: ["Sensors", function () {
      var list = (sensors && sensors.sensors) || [];
      return [h("p", { "class": "lead" }, "Sensors monitor network traffic and report what they find. The settings below apply only to the sensor on this computer."),
        box("Connected sensors", null, list.length ? h("table", { "class": "list" }, h("tr", null, h("th", null, "Sensor"), h("th", null, "Status"), h("th", null, "Last contact")),
          list.map(function (s) { return h("tr", null, h("td", null, s.sensor, s.problem && h("div", { "class": "sub" }, s.problem.charAt(0).toUpperCase() + s.problem.slice(1))), h("td", null, h("span", { "class": "badge " + (s.stale ? "bad" : s.problem ? "warn" : "ok") }, s.stale ? "Offline" : s.problem ? "Problem" : "Online")), h("td", { "class": "sub" }, ago(s.last_seen, sensors.now))); }))
          : h("p", null, "No sensors yet. A sensor appears here within five minutes after it starts.")),
        box("Sensor", null, group("sensor", ["STATS_ADDRESS"]), moreHint("sensor")), box("Detection", null, group("detection", ["USER_IGNORELIST"]), moreHint("detection")), box("Packet capture", null, group("capture"), moreHint("capture"))];
    }],
    trails: ["Trails", trailsSection],
    integrations: ["Integrations", function () {
      return [h("p", { "class": "lead" }, "Connect Maltrail to your SIEM, firewall and monitoring."),
        box("Log forwarding", "Sends every event to other log systems.", group("forwarding"), moreHint("forwarding")),
        box("Firewall blocklists", "Lists of attackers' IP addresses that fail2ban or a firewall can download from /fail2ban and /blacklist.", group("blocking"), moreHint("blocking")),
        box("Add another blocklist", "It gets its own rules and is available at /blacklist/name.", h("div", { "class": "pad" }, (function () {
          var i = h("input", { type: "text", placeholder: "e.g. ssh", "aria-label": "Name of the blocklist", spellcheck: "false" });
          return h("div", { "class": "btns" }, h("div", { style: "width:200px" }, i), button("Add", function () {
            var n = "BLACKLIST_" + i.value.trim().toUpperCase();
            if (!/^BLACKLIST_[A-Z0-9_]+$/.test(n)) return toast("Use only letters, digits and _ in the name", true);
            if (!option(n)) data.options.push({ name: n, group: "blocking", kind: "lines", label: "Which events fill /blacklist/" + n.slice(10).toLowerCase(), help: option("BLACKLIST").help, example: option("BLACKLIST").example, default: null, unset: "not set", value: [], unit: "", restarts: true });
            search = n; location.hash = "#all";
          }));
        })())),
        box("Monitoring", null, rows(["STATS_ADDRESS"]))];
    }],
    backup: ["Backup", function () {
      var file = h("input", { type: "file", accept: ".json,application/json", hidden: true, onchange: function () {
        var f = file.files[0]; if (!f) return;
        var r = new FileReader();
        r.onload = function () {
          var content; try { content = JSON.parse(r.result); } catch (e) { return toast("This file is not a Maltrail backup", true); }
          ask("Restore '" + f.name + "'?", "This replaces all settings. Users, the address, the port and HTTPS stay as they are. You can undo it under Previous versions.", "Restore").then(function (y) { if (y) replaced("restore", { content: content }, "Backup restored"); });
        };
        r.readAsText(f);
      } });
      function replaced(action, body, said) { return api(action, body).then(function (r) { return settled(r, said); }, function (e) { if (e.answer && e.answer.problems) toast("Nothing was changed: " + e.answer.problems.map(function (p) { return p.join(" "); }).join(", "), true); else failed(e); }); }
      return [h("p", { "class": "lead" }, "Save all settings, users and custom lists to a file, or undo earlier changes. Events are not included."),
        box("Backup file", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, h("a", { "class": "btn-primary btnlink", href: "/config/backup", download: "maltrail-setup-" + new Date().toISOString().slice(0, 10) + ".json" }, "Download backup"), button("Restore from file", function () { file.click(); }), file),
          h("p", { "class": "d", style: "color:var(--muted);margin:12px 0 0" }, "The file contains passwords and keys. Keep it in a safe place."))),
        box("Previous versions", "The last ten versions of your settings. Restoring one does not change users, the address, the port or HTTPS.", data.history.length ? h("table", { "class": "list" }, data.history.map(function (v) {
          return h("tr", null, h("td", null, when(v.id)), h("td", { "class": "sub" }, v.differs.length ? "Different: " + v.differs.map(function (n) { var o = option(n); return o ? o.label : n === "ALERT_CHANNELS" ? "Alert channels" : n; }).join(", ") : "Same as the current settings"),
            h("td", { "class": "act" }, v.differs.length ? button("Restore", function () { replaced("go-back", { id: v.id }, "Restored the settings from " + when(v.id)); }) : null));
        })) : h("p", null, "No changes yet.")),
        box("Reset", null, h("div", { "class": "pad" }, button("Reset all settings", function () { ask("Reset all settings to their defaults?", "Users, the address, the port, HTTPS, events and trails are kept.", "Reset").then(function (y) { if (y) replaced("reset", {}, "All settings were reset to their defaults"); }); }, "ghost-btn danger"))),
        box("Change log", null, data.log.length ? h("div", { "class": "pad" }, h("pre", { "class": "out", style: "margin:0" }, data.log.join("\n"))) : h("p", null, "No changes yet."))];
    }],
    all: ["All settings", function () {
      var out = h("div"), q = h("input", { type: "search", value: search, placeholder: "Search " + data.options.length + " settings", "aria-label": "Search settings", oninput: function () { search = q.value; fill(); } });
      function toggle(text, get, set) { return h("label", null, h("input", { type: "checkbox", "class": "switch", checked: get(), onchange: function () { set(this.checked); fill(); } }), text); }
      function fill() {
        var words = search.toLowerCase().split(/\s+/).filter(Boolean), n = 0; out.textContent = jump.textContent = "";
        data.groups.concat([["old", "Former names"]]).forEach(function (g) {
          var l = data.options.filter(function (o) {
            var text = [o.name, o.label, o.help, g[1]].join(" ").toLowerCase();
            return o.group === g[0] && (!onlyChanged || o.changed || o.environment || changes.hasOwnProperty(o.name)) && (showAdvanced || !o.advanced || words.length || onlyChanged || wrong[o.name] || changes.hasOwnProperty(o.name)) && words.every(function (w) { return text.indexOf(w) > -1; });
          });
          n += l.length; if (!l.length) return;
          var b = box(g[1], null, l.map(settingRow)); add(out, b);
          add(jump, button(g[1], function () { b.scrollIntoView({ block: "start" }); }, "jumpto"));
        });
        if (!n) add(out, h("p", { "class": "loading" }, onlyChanged ? "All settings have their default values." : "No settings found."));
      }
      fill();
      return [h("p", { "class": "lead" }, "Every setting in one place."),
        h("div", { "class": "filter" }, q, toggle("Changed only", function () { return onlyChanged; }, function (v) { onlyChanged = v; }), toggle("Show advanced", function () { return showAdvanced; }, function (v) { showAdvanced = v; }), toggle("Show commands", function () { return showCommands; }, function (v) { showCommands = v; })), out];
    }],
    me: ["My account", function () { return [ownPassword()]; }]
  };
  function when(id) { return id.slice(0, 4) + "-" + id.slice(4, 6) + "-" + id.slice(6, 8) + " " + id.slice(9, 11) + ":" + id.slice(11, 13) + ":" + id.slice(13, 15); }
  function roleSelect(admin) { return h("select", null, h("option", { value: "viewer", selected: !admin }, "Viewer"), h("option", { value: "admin", selected: admin }, "Admin")); }
  function ownPassword() {
    var old = h("input", { type: "password", autocomplete: "current-password" }), a = h("input", { type: "password", autocomplete: "new-password" }), b = h("input", { type: "password", autocomplete: "new-password" }), err = h("div", { "class": "err", role: "alert" }),
        go = primary("Change password", function () {
          var problem = passwordProblem(a.value, b.value); err.textContent = problem || ""; if (problem) return;
          go.disabled = true;
          setTimeout(function () {
            busy(go, MTAuth.prove(me.user, old.value).then(function (p) { return api("password", { nonce: p.nonce, proof: p.proof, field: MTAuth.passwordField(a.value, me.iterations) }); }))
              .then(function () { old.value = a.value = b.value = ""; toast("Password changed. You were logged out on all other devices"); }, function (e) { err.textContent = e.message || "Cannot reach the server"; });
          }, 20);
        });
    return box("Change your password", null, h("div", { "class": "pad" }, h("div", { "class": "fields" }, h("label", null, "Current password", old), h("label", null, "New password", a), h("label", null, "Confirm new password", b), h("div", null, go)), err));
  }
  function certificate(btn, pem) {
    var p = api("certificate", pem ? { pem: pem } : {}).then(function (r) {
      var o = option("SSL_PEM"); if (!same(o.value, r.path)) changes.SSL_PEM = r.path;
      if (option("USE_SSL").value !== "true") changes.USE_SSL = "true";
      paintBar(); paint(); toast(count() ? "The certificate is ready. Save the changes to use it" : "The certificate is ready");
    }, failed);
    if (btn) busy(btn, p);
  }

  function trailsSection() {
    var t = data.trails, state = h("div", { "class": "pad" }), disabled = option("DISABLED_FEEDS");
    function paintState() {
      state.textContent = "";
      var go = primary(t.running ? "Updating…" : "Update now", function () { busy(go, api("trails/update", {})).then(function (r) { t = data.trails = r; watch(); }, failed); });
      go.disabled = t.running;
      add(state, [h("div", { "class": "btns" }, go, h("span", null, t.running ? "Started " + ago(t.started, t.now) : t.changed ? "Last updated " + ago(t.changed, t.now) + ", " + Math.round(t.size / 1048576) + " MB" : "No trails yet. Nothing can be detected until they are downloaded"),
        t.ended && !t.running && h("span", { "class": "badge " + (t.failed ? "bad" : "ok") }, t.failed ? "Last update failed" : "Updated")),
        (t.running || t.failed) && t.output && h("pre", { "class": "out" }, t.output.split("\n").slice(-12).join("\n"))]);
    }
    function watch() {
      paintState(); clearInterval(timer);
      if (t.running) timer = setInterval(function () { api("trails").then(function (r) { t = data.trails = r; paintState(); if (!r.running) { clearInterval(timer); toast(r.failed ? "The update failed" : "Trails updated", r.failed); } }, function () { }); }, 1500);
    }
    watch();
    function offNames() { return String(present(disabled) || "").split(/[^\w]+/).filter(Boolean); }
    var feeds = data.feeds.map(function (f) {
      var needs = f.requires && !(option(f.requires) || {}).value;
      return h("tr", null, h("td", null, f.name, h("div", { "class": "sub" }, f.url)), h("td", { "class": "sub" }, f.info, needs && h("div", null, h("span", { "class": "badge warn" }, "Needs " + ((option(f.requires) || {}).label || f.requires)))),
        h("td", { "class": "act" }, h("input", { type: "checkbox", role: "switch", "class": "switch", "aria-label": f.name, disabled: disabled.environment, checked: offNames().indexOf(f.name) < 0, onchange: function () {
          var n = offNames().filter(function (x) { return x !== f.name; }); if (!this.checked) n.push(f.name);
          change(disabled, n.join(", "));
        } })));
    });
    return [h("p", { "class": "lead" }, "Trails are the known malicious domains, IP addresses and URLs that Maltrail looks for in your traffic."),
      box("Trail updates", null, state), listEditor("trails"), listEditor("whitelist"), listEditor("ignore"),
      box("Trail settings", null, group("trails", ["DISABLED_FEEDS", "CUSTOM_TRAILS_DIR", "USER_WHITELIST"]), moreHint("trails")),
      box("Public feeds", "Turn off feeds that cause false alarms in your network.", h("table", { "class": "list" }, feeds))];
  }
  function listEditor(kind) {
    var l = data.lists[kind], names = Object.keys(l.lists), first = kind === "trails" ? (names.indexOf("own") > -1 || !names.length ? "own" : names[0]) : kind, body = h("div", { "class": "pad" });
    if (names.indexOf(first) < 0) names.unshift(first);
    function paintList(name) {
      body.textContent = "";
      var area = h("textarea", { rows: 6, spellcheck: "false", placeholder: "e.g. " + l.hint.split(/, | or /).join("\n"), "aria-label": l.title, value: kind + "/" + name in drafts ? drafts[kind + "/" + name] : (l.lists[name] || []).join("\n") }), err = h("div", { "class": "err", role: "alert" }),
          go = primary("Save list", function () {
            err.textContent = "";
            busy(go, api("list/save", { kind: kind, name: name, entries: area.value.split("\n"), was: l.lists[name] || [] })).then(function (r) {
              delete drafts[kind + "/" + name]; if (r.kept) { toast(r.kept + (r.kept === 1 ? " entry that somebody else added meanwhile was kept" : " entries that somebody else added meanwhile were kept")); area.value = (r.lists[name] || []).join("\n"); }
              l = data.lists[kind] = r; go.textContent = "Saved, " + r.count + (r.count === 1 ? " entry" : " entries");
              if (r.unused && r.unused.length) err.textContent = "On the whitelist, so never detected: " + r.unused.join(", ");
              if (kind === "trails") setTimeout(function () { load().then(function () { toast("List saved. Trails are being updated"); }); }, 600);
            }, function (e) { err.textContent = e.message; });
          });
      area.oninput = function () { go.textContent = "Save list"; drafts[kind + "/" + name] = area.value; };
      if (kind === "trails") add(body, h("div", { "class": "btns", style: "margin-bottom:10px" }, h("div", { style: "width:220px" }, h("select", { "aria-label": "List", onchange: function () { paintList(this.value); } }, names.map(function (n) { return h("option", { value: n, selected: n === name }, (n === "own" ? "Default list" : n) + " (" + (l.lists[n] || []).length + ")"); }))),
        button("New list", function () { var i = h("input", { type: "text", spellcheck: "false" }); ask("Create a list", "Events show the name of the list, so choose one that describes its content, for example phishing.", "Create", i).then(function (y) {
          if (!y) return; var n = i.value.trim().replace(/\s+/g, "_"); if (!/^\w[\w-]{0,39}$/.test(n)) return toast("Use 1 to 40 letters, digits, _ or - in the name", true);
          if (names.indexOf(n) < 0) names.push(n); paintList(n);
        }); })));
      add(body, [area, err, h("div", { "class": "btns" }, go)]);
    }
    paintList(first);
    return box(l.title, { trails: "Add domains, IP addresses and URLs that Maltrail should report. One per line.", whitelist: "IP addresses, networks and domains that are never reported. A domain includes its subdomains. One per line.", ignore: "Traffic that is never reported. One rule per line: source IP;source port;destination IP;destination port. Use * for any." }[kind],
      !l.own && h("p", null, "This list is read from " + l.path + ". If you save it here, Maltrail keeps its own copy and no longer uses that file." + (l.odd ? " Lines in it that are not valid and will be left out: " + l.odd + "." : "")), body);
  }
  var RULES = { high: "High only (recommended)", medium: "Medium and high", low: "All, including scanners from the internet", none: "None" };
  function alertsSection() {
    var a = data.alerts, forms = h("div");
    function kindOf(k) { return a.kinds.filter(function (x) { return x.key === k; })[0]; }
    function form(c) {
      var kind = kindOf(c.kind), inputs = {}, errors = {}, answer = h("div", { "class": "err", role: "status" });
      function field(key, label, help, ctl) {
        errors[key] = h("div", { "class": "wrong", role: "alert" });
        return h("div", { "class": "row" + (ctl.className === "switch" ? " switchrow" : "") }, h("div", null, h("div", { "class": "t" }, h("label", { "for": ctl.id }, label)), help && h("div", { "class": "d" }, help), errors[key]), h("div", { "class": "ctl" + (ctl.className === "switch" ? " sw" : "") }, ctl));
      }
      function box1(key, on) { return (inputs[key] = h("input", { type: "checkbox", role: "switch", "class": "switch", id: "c_" + key, checked: on })); }
      var rows = kind.fields.map(function (f) {
        var v = c.settings[f.key], id = "c_" + f.key;
        inputs[f.key] = f.choices ? h("select", { id: id }, f.choices.map(function (x) { return h("option", { value: x, selected: x === (v || f.default) }, { starttls: "STARTTLS", tls: "TLS", none: "None (not secure)" }[x] || x); }))
          : h("input", { type: f.secret && f.key !== "url" ? "password" : "text", id: id, autocomplete: "off", spellcheck: "false", value: v === true ? "" : v !== undefined ? v : f.default, placeholder: v === true ? "Saved. Leave empty to keep it" : f.example ? "e.g. " + f.example : "" });
        return field(f.key, f.label + (f.required ? "" : " (optional)"), f.help, inputs[f.key]);
      });
      inputs.name = h("input", { type: "text", id: "c_name", value: c.name || kind.label, maxlength: 40 });
      inputs.severity = h("select", { id: "c_severity" }, Object.keys(RULES).map(function (s) { return h("option", { value: s, selected: s === c.severity }, RULES[s]); }));
      inputs.summary = h("input", { type: "text", id: "c_summary", value: c.summary, placeholder: "e.g. 08:00" });
      rows.push(field("severity", "Severity", "Which threats to alert about. High means that a device contacted known malware.", inputs.severity), field("landed", "New threats that got through", "Also alert about threats of any severity that were not seen in the last 30 days, if a connection was made.", box1("landed", c.landed)),
        field("sensors", "Sensor problems", "Alert when a sensor goes offline, drops packets or cannot do its job.", box1("sensors", c.sensors)), field("summary", "Daily summary", "Time to send a summary of the previous day. Leave it empty to turn it off.", inputs.summary), field("name", "Name", "To recognize this channel in the list.", inputs.name), field("on", "Enabled", null, box1("on", c.on)));
      function read() {
        var out = { id: c.id, kind: c.kind, name: inputs.name.value, severity: inputs.severity.value, landed: inputs.landed.checked, sensors: inputs.sensors.checked, on: inputs.on.checked, summary: inputs.summary.value.trim(), settings: {} };
        kind.fields.forEach(function (f) { var v = inputs[f.key].value.trim(); out.settings[f.key] = f.secret && !v && c.settings[f.key] === true ? true : v; });
        return out;
      }
      function post(btn, action, then) {
        for (var k in errors) errors[k].textContent = "";
        answer.textContent = ""; answer.style.color = "";
        busy(btn, api(action, { channel: read() })).then(then, function (e) {
          answer.textContent = e.message;
          ((e.answer || {}).problems || []).forEach(function (p) { if (errors[p[0]]) errors[p[0]].textContent = p[1]; });
        });
      }
      var test = button("Send test message", function () { post(test, "alert/test", function (r) {
        answer.style.color = r.delivered ? "var(--text)" : ""; answer.textContent = r.delivered ? "Test message sent. Please check that it arrived." : r.answer; }); }),
          go = primary("Save", function () { post(go, "alert/save", function (r) { openForm = null; data.alerts = r; paint(); toast("Channel saved"); }); });
      var restored = openForm === c; openForm = c;
      forms.textContent = "";
      add(forms, h("section", { "class": "part", id: "channel", oninput: function () { openForm = read(); openForm.typed = true; } }, h("h2", null, (c.id ? "Edit " : "Add ") + kind.label), h("p", { "class": "about" }, kind.help, " ", h("a", { "class": "linkbtn", href: "https://github.com/stamparm/maltrail/blob/master/docs/alerts.md", target: "_blank", rel: "noopener noreferrer" }, "Step-by-step guide")), h("div", { "class": "box" }, rows,
        h("div", { "class": "pad" }, h("div", { "class": "btns" }, go, test, button("Cancel", function () { openForm = null; forms.textContent = ""; })), answer))));
      if (!restored) { forms.scrollIntoView({ block: "start" }); inputs[kind.fields[0].key].focus({ preventScroll: true }); }
    }
    function rule(c) { return [c.severity === "none" ? "" : c.severity === "high" ? "High severity" : c.severity === "medium" ? "Medium and high severity" : "All severities", c.landed && "new threats that got through", c.sensors && "sensor problems", c.summary && "summary at " + c.summary].filter(Boolean).join(", "); }
    var list = a.channels.length ? h("table", { "class": "list" }, a.channels.map(function (c) {
      var s = a.status[c.id] || {};
      return h("tr", null, h("td", null, c.name, h("div", { "class": "sub" }, kindOf(c.kind).label)), h("td", { "class": "sub" }, rule(c), s.last_error && h("div", { style: "color:var(--sev-high)" }, s.last_error + (s.queued ? " (" + s.queued + " waiting)" : ""))),
        h("td", null, h("span", { "class": "badge" + (!c.on ? "" : s.failures ? " bad" : s.sent ? " ok" : "") }, !c.on ? "Disabled" : s.failures ? "Failing" : s.sent ? s.sent + " sent" : "Ready")),
        h("td", { "class": "act" }, h("div", { "class": "btns" }, button("Edit", function () { form(c); }), button("Delete", function () { ask("Delete '" + c.name + "'?", "Alerts are no longer sent to this channel.", "Delete").then(function (y) { if (y) api("alert/remove", { id: c.id }).then(function (r) { data.alerts = r; paint(); }, failed); }); }, "ghost-btn danger"))));
    })) : h("p", null, "No alert channels yet. Add one below to be notified about threats.");
    if (openForm) form(openForm);
    return [h("p", { "class": "lead" }, "Get notified when Maltrail finds a threat or a sensor has a problem."),
      a.locked && h("div", { "class": "note warn" }, "Alert channels are set by the environment variable MALTRAIL_ALERT_CHANNELS and cannot be changed here."),
      a.old_webhook && h("div", { "class": "note" }, "Another webhook is configured with ALERT_WEBHOOK_URL. You can find it under All settings."),
      h("section", { "class": "box scroll" }, list),
      box("Add a channel", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, a.kinds.map(function (k) { return button(k.label, function () { form({ kind: k.key, settings: {}, severity: "high", landed: true, sensors: true, summary: "", on: true }); }); })))), forms,
      box("Rules for all channels", null, group("alerts", ["DASHBOARD_URL"]), moreHint("alerts"))];
  }
  // The "Mute this alert" link of an alert.
  function muteDialog(what) {
    var at = what.indexOf(";"), src = what.slice(0, at), trail = what.slice(at + 1), all = h("input", { type: "checkbox", "class": "switch" });
    history.replaceState(null, "", "/settings#alerts"); paint();
    ask("Mute this alert?", "You will get no more alerts about " + trail + " from " + src + ". The dashboard still shows it. You can undo this under Alerts, Muted alerts.", "Mute",
      h("label", { style: "display:flex;gap:10px;align-items:center;margin-top:10px;text-transform:none;letter-spacing:0;font-size:13px" }, all, "Mute it for all devices")).then(function (y) {
      if (y) api("alert/mute", { source: all.checked ? "*" : src, trail: trail }).then(function () { return load(); }).then(function () { toast("Alert muted"); }).catch(failed);
    });
  }

  // ---- the page ----
  function paint() {
    clearInterval(timer);
    var ids = me.admin ? Object.keys(SECTIONS).filter(function (id) { return id !== "me"; }) : ["me"], id = location.hash.slice(1);
    if (ids.indexOf(id) < 0) id = ids[0];
    var y = window.scrollY, kept = app.querySelector(".pane") && app.querySelector(".pane").id === "s_" + id;
    jump = h("div", { "class": "jump" });       // the groups of the one long page
    var menu = h("nav", { "class": "menu", "aria-label": "Settings" }, ids.map(function (i) {
      return h("a", { href: "#" + i, "class": i === id ? "on" : null, "aria-current": i === id ? "page" : null }, SECTIONS[i][0]);
    }), id === "all" && jump);
    show(h("div", { "class": "shell" }, menu, h("main", { "class": "pane", id: "s_" + id, style: "padding:0" }, h("h1", null, SECTIONS[id][0]),
      me.admin && data.refused.map(function (r) { return h("div", { "class": "note bad" }, "The " + r[0] + " could not start with the current settings and still uses the previous ones. Correct them, or restore an earlier version under Backup.", h("pre", null, r[1])); }),
      SECTIONS[id][1]())));
    window.scrollTo(0, kept ? y : 0);
    var on = menu.querySelector(".on"); if (on && menu.scrollWidth > menu.clientWidth) menu.scrollLeft = on.offsetLeft - 20;
  }
  window.addEventListener("hashchange", function () { if (/[#&](code|setup|mute)=/.test(location.hash)) start(); else if (me && me.user && (data || !me.admin)) paint(); });
  window.addEventListener("beforeunload", function (e) { if (count() || Object.keys(drafts).length || openForm && openForm.typed) { e.preventDefault(); e.returnValue = ""; } });
  start();
})();
