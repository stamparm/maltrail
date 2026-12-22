// The Settings page: login and one-time codes, users, alerts, and every option of core/options.py.
// What may be changed by whom is decided by the server (core/webconfig.py), this only shows it.
// Every value ends up in the page as text, never as HTML.
(function () {
  "use strict";
  var app = document.getElementById("app"), bar = document.getElementById("savebar"), toastBox = document.getElementById("toast");
  var me = null, data = null, sensors = null;
  var changes = {}, wrong = {};            // {option: value} not saved yet, {option: what is wrong}
  var search = "", onlyChanged = false, showAdvanced = false, timer = null;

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
  function api(action, body) {
    var opt = { credentials: "same-origin", cache: "no-store" };
    if (body) { opt.method = "POST"; opt.headers = { "Content-Type": "application/json" }; opt.body = JSON.stringify(body); }
    return fetch("/config/" + action, opt).then(function (r) {
      return r.json().catch(function () { return { error: "The server answered HTTP " + r.status }; }).then(function (a) {
        if (r.ok) return a;
        if (r.status === 401) start();              // logged out meanwhile
        var e = new Error(a.error || "HTTP " + r.status); e.answer = a; e.status = r.status; throw e;
      });
    }, function () { throw new Error("The server cannot be reached"); });
  }
  function failed(e) { toast(e.message, true); }
  function ago(then, now) {
    var s = Math.max(0, now - then);
    return s < 90 ? "just now" : s < 5400 ? Math.round(s / 60) + " minutes ago" : s < 129600 ? Math.round(s / 3600) + " hours ago" : Math.round(s / 86400) + " days ago";
  }
  function copy(input, btn) {
    input.select();
    var ok = false; try { ok = document.execCommand("copy"); } catch (e) { }     // navigator.clipboard needs HTTPS
    btn.textContent = ok ? "Copied" : "Press Ctrl+C";
    setTimeout(function () { btn.textContent = "Copy"; }, 2500);
  }
  function oneTimeLink(code, text) {
    var i = h("input", { type: "text", readonly: true, value: location.origin + "/settings#code=" + code, "aria-label": "link" }), b = button("Copy", function () { copy(i, b); });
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
    if (a.length < 8) return "A password needs at least 8 characters.";
    if (a === "changeme!") return "That password is public, everybody knows it.";
    if (a !== b) return "The two passwords differ.";
  }
  function loginGate() {
    var user = h("input", { type: "text", id: "g_user", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false" }),
        pass = h("input", { type: "password", id: "g_pass", name: "password", autocomplete: "current-password" }),
        err = h("div", { "class": "err", role: "alert" }), go = h("button", { "class": "btn-primary", type: "submit" }, "Log in"),
        g = gate(h("h1", null, "Log in"), h("p", null, me.open ? "Everybody can look at this dashboard. Changing its settings needs an admin." : "The settings need a login."),
          h("label", { "for": "g_user" }, "Name"), user, h("label", { "for": "g_pass" }, "Password"), pass, err,
          h("div", { "class": "actions" }, me.open ? h("a", { "class": "linkbtn", href: "/" }, "Back to the dashboard") : h("span"), go));
    g.onsubmit = function (e) {
      e.preventDefault();
      if (!user.value || !pass.value) { err.textContent = "Enter a name and a password."; return; }
      err.textContent = "";
      busy(go, MTAuth.login(user.value, pass.value)).then(function (problem) { if (problem) { err.textContent = problem; pass.select(); } else start(); })
        .catch(function () { err.textContent = "The server cannot be reached."; });
    };
    show(g); user.focus();
  }
  function noAdminGate() {
    show(h("div", { "class": "gate" }, h("h1", null, "No admin yet"),
      h("p", null, "The first admin is created with a link that works once. The installer printed one, and so does the server each time it starts."),
      h("p", null, "To get a new link, run this on the machine Maltrail runs on:"), h("code", null, "sudo maltrail setup"),
      h("p", null, "In Docker:"), h("code", null, "docker exec -it maltrail-server maltrail setup"),
      h("p", null, "This way only somebody with access to that machine can become the admin."),
      me.open ? h("a", { "class": "linkbtn", href: "/" }, "Back to the dashboard") : null));
  }
  function codeGate(code) {
    api("code", { code: code }).then(function (what) {
      var user = h("input", { type: "text", id: "g_user", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", value: what.name || "admin", readonly: !!what.name }),
          a = h("input", { type: "password", id: "g_a", autocomplete: "new-password" }), b = h("input", { type: "password", id: "g_b", autocomplete: "new-password" }),
          err = h("div", { "class": "err", role: "alert" }), go = h("button", { "class": "btn-primary", type: "submit" }, what.kind === "reset" ? "Set the password" : "Create"),
          g = gate(h("h1", null, what.kind === "setup" ? "Welcome to Maltrail" : what.kind === "reset" ? "A new password" : "You are invited"),
            h("p", null, what.kind === "setup" ? "Choose a name and a password. You will be the admin." : what.kind === "reset" ? "Choose a new password. The old one stops working." : "Choose a password. You will be " + (what.admin ? "an admin." : "able to look at the dashboard.")),
            h("label", { "for": "g_user" }, "Name"), user, h("label", { "for": "g_a" }, "Password"), a, h("label", { "for": "g_b" }, "The same again"), b, err, h("div", { "class": "actions" }, h("span"), go));
      g.onsubmit = function (e) {
        e.preventDefault();
        var problem = passwordProblem(a.value, b.value); err.textContent = problem || "";
        if (problem) return;
        go.disabled = true;
        setTimeout(function () {        // the button is painted before the key derivation holds the page
          busy(go, api("accept", { code: code, name: user.value.trim(), field: MTAuth.passwordField(a.value, me.iterations) })).then(function () {
            history.replaceState(null, "", "/settings");
            if (what.kind === "setup" || me.open) start(); else location.href = "/";
          }, function (x) { err.textContent = x.message; });
        }, 20);
      };
      show(g); (what.name ? a : user).focus();
    }, function (e) {
      show(h("div", { "class": "gate" }, h("h1", null, "This link does not work"), h("p", null, e.message + "."),
        h("a", { "class": "linkbtn", href: "/settings", onclick: function () { setTimeout(function () { location.reload(); }, 0); } }, "Go on")));
    });
  }

  function start() {
    clearInterval(timer);
    return api("me").then(function (m) {
      me = m; data = null; changes = {}; wrong = {}; paintBar();
      var code = /[#&](?:code|setup)=([\w-]+)/.exec(location.hash);
      document.getElementById("logout").hidden = !me.user;
      document.getElementById("back").hidden = !me.user && !me.open;
      if (!me.managed) return show(h("div", { "class": "gate" }, h("h1", null, "The settings are in a file"),
        h("p", null, "This server was started with a configuration file of its own ('-c'), so its settings are changed in that file. Started without '-c' it takes them over from here.")));
      if (code) return codeGate(code[1]);
      if (!me.has_admin) return noAdminGate();
      if (!me.user) return loginGate();
      if (!me.admin) return paint();
      if (location.hash === "#moved") history.replaceState(null, "", "/settings#server");
      var mute = /[#&]mute=([^&]+)/.exec(location.hash);
      return load().then(function () { if (me.unconfirmed !== null) stillThere(); else if (mute) try { muteDialog(decodeURIComponent(mute[1])); } catch (e) { } });
    }).catch(function (e) { show(h("p", { "class": "loading" }, e.message + ", trying again…")); setTimeout(start, 3000); });
  }
  function load() {
    return Promise.all([api("all"), fetch("/sensors", { credentials: "same-origin" }).then(function (r) { return r.json(); }).catch(function () { return null; })])
      .then(function (r) { data = r[0]; sensors = r[1]; paint(); });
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
  function isLines(o) { return o.kind === "lines" || Array.isArray(o.value) || /^BLACKLIST/.test(o.name); }
  function shownDefault(o) {
    var d = o.default !== null ? o.default : o.unset;
    if (o.kind === "bool") d = d === "true" ? "on" : "off";
    return d.length > 80 ? d.slice(0, 77) + "…" : d;
  }
  function settingRow(o) {
    var id = "o_" + o.name, value = present(o), off = o.environment, ctl, row, wide = isLines(o) || o.kind === "regex" || (typeof o.value === "string" && o.value.length > 60 && !/^(dir|file|path|url)$/.test(o.kind));
    function set(v) { change(o, v, row); }
    if (o.secret) {
      ctl = h("div", { "class": "ctl" });
      (function paintSecret() {
        ctl.textContent = "";
        if (changes.hasOwnProperty(o.name)) {
          var i = h("input", { type: "password", id: id, autocomplete: "off", value: changes[o.name] || "", placeholder: changes[o.name] === null ? "removed when saved" : "", oninput: function () { set(i.value); } });
          add(ctl, h("div", { "class": "btns" }, i, button("Cancel", function () { set(undefined); paintSecret(); }))); if (changes[o.name] !== null) setTimeout(function () { i.focus(); }, 0);
        } else add(ctl, h("div", { "class": "btns" }, h("span", { "class": "badge" + (o.value ? " ok" : "") }, o.value ? "set" : "not set"),
          !off && button(o.value ? "Change" : "Set", function () { changes[o.name] = ""; paintBar(); paintSecret(); }), !off && o.value && button("Remove", function () { set(null); paintSecret(); })));
      })();
    } else if (o.kind === "bool") {
      var on = value === null || value === undefined ? o.unset === "true" : value === "true";
      ctl = h("div", { "class": "ctl sw" }, h("input", { type: "checkbox", role: "switch", "class": "switch", id: id, checked: on, disabled: off, onchange: function () { set(this.checked ? "true" : "false"); } }));
    } else if (o.kind === "choice") {
      ctl = h("div", { "class": "ctl" }, h("select", { id: id, disabled: off, onchange: function () { set(this.value); } },
        o.choices.map(function (c) { return h("option", { value: c, selected: c === (value || o.unset) }, c); })));
    } else if (wide) {
      ctl = h("div", { "class": "ctl" }, h("textarea", { id: id, disabled: off, rows: isLines(o) ? 4 : 3, spellcheck: "false", placeholder: isLines(o) ? "one per line" : "", value: Array.isArray(value) ? value.join("\n") : value || "",
        oninput: function () { set(isLines(o) ? this.value.split("\n").map(function (x) { return x.trim(); }).filter(Boolean) : this.value.replace(/\n/g, "")); } }));
    } else {
      var input = h("input", { type: "text", id: id, disabled: off, spellcheck: "false", autocomplete: "off", inputmode: o.kind === "int" ? "numeric" : o.kind === "float" ? "decimal" : null, value: value || "", placeholder: o.default === null ? o.unset : "not set", oninput: function () { set(this.value.trim()); } });
      ctl = h("div", { "class": "ctl" }, o.unit ? h("div", { "class": "unit" }, input, o.unit) : input);
    }
    row = h("div", { "class": "row" + (wide ? " wide" : "") + (o.kind === "bool" ? " switchrow" : "") + (changes.hasOwnProperty(o.name) ? " dirty" : "") + (wrong[o.name] ? " bad" : ""), "data-name": o.name },
      h("div", null, h("div", { "class": "t" }, h("label", { "for": id }, o.label)), o.help && h("div", { "class": "d" }, o.help),
        h("div", { "class": "meta" }, o.name, off ? " · set by the environment (MALTRAIL_" + o.name + ")" : o.changed && !o.secret ? [" · default: " + shownDefault(o) + " · ", h("button", { type: "button", "class": "linkbtn", onclick: function () { change(o, null); paint(); } }, "reset")] : null),
        wrong[o.name] && h("div", { "class": "wrong", role: "alert" }, "This " + wrong[o.name])), ctl);
    if (changes[o.name] === null && !o.secret) row.querySelector(".meta").appendChild(document.createTextNode("goes back to the default when saved"));
    return row;
  }
  function box(title, text) { return h("section", { "class": "box" }, title && h("h2", null, title), text && h("p", null, text), Array.prototype.slice.call(arguments, 2)); }
  function rows(names) { return names.map(option).filter(Boolean).map(settingRow); }
  function group(id, leaveOut) { return data.options.filter(function (o) { return o.group === id && !o.advanced && (leaveOut || []).indexOf(o.name) < 0; }).map(settingRow); }
  function moreHint(id) {
    var n = data.options.filter(function (o) { return o.group === id && o.advanced; }).length;
    return n ? h("p", null, h("a", { "class": "linkbtn", href: "#all", onclick: function () { search = titleOf(id).toLowerCase(); showAdvanced = true; } }, n + " more for experts")) : null;
  }
  function titleOf(id) { for (var i = 0; i < data.groups.length; i++) if (data.groups[i][0] === id) return data.groups[i][1]; return id === "old" ? "Old names" : id; }

  // ---- saving ----
  function count() { return Object.keys(changes).length; }
  function paintBar() {
    var n = count();
    bar.hidden = !n; if (!n) return;
    var server = Object.keys(changes).some(function (k) { var o = option(k); return o && o.restarts; });
    bar.textContent = "";
    var go = primary("Save", function () { save(go); });
    add(bar, [h("span", null, n + (n === 1 ? " change" : " changes") + (server ? ", Maltrail starts over with " + (n === 1 ? "it" : "them") + ". That takes a few seconds" : "")), button("Discard", function () { changes = {}; wrong = {}; paintBar(); paint(); }), go]);
  }
  function save(btn) {
    var sent = {}, k; for (k in changes) sent[k] = changes[k];
    return busy(btn, api("save", { changes: sent })).then(function (r) {
      changes = {}; wrong = {}; paintBar();
      if (r.moved && r.server) return moveTo(r.place, r.moved);
      return settled(r, r.saved.length ? "Saved" : "Nothing to change, it is already so");
    }, function (e) {
      if (!e.answer || !e.answer.problems) return failed(e);
      wrong = {}; e.answer.problems.forEach(function (p) { wrong[p[0]] = p[1]; });
      var here = e.answer.problems.some(function (p) { return app.querySelector('[data-name="' + p[0] + '"]'); });
      if (!here) { search = ""; onlyChanged = false; showAdvanced = true; location.hash = "#all"; }
      paint();
      var first = app.querySelector(".row.bad"); if (first) first.scrollIntoView({ block: "center" });
      toast("Nothing was saved, " + (e.answer.problems.length === 1 ? "one value is" : e.answer.problems.length + " values are") + " wrong", true);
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
    toast("Starting over with the new settings…");
    return restarted(me.started, Date.now() + 20000).then(function (ok) { return api("me").then(function (m) { me = m; return load(); }).then(function () {
      if (ok) toast(text); else toast("Saved, but the server goes on with the previous settings", true); }); }).catch(failed);
  }
  function moveTo(place, seconds) {
    var here = data.listening, port = location.port || (location.protocol === "https:" ? "443" : "80"), overlay = h("div", { "class": "modal-overlay" }, h("div", { "class": "modal" }, h("div", { "class": "modal-h" }, "Moving to the new address…"), h("p", null, "This page follows by itself.")));
    if (port !== String(here.port)) {     // a proxy or a container's port in between: only its owner knows the way
      return settled({ server: true }, "Saved").then(function () { return api("me"); }).then(function (m) { me = m; if (m.unconfirmed !== null) stillThere(); }).catch(failed);
    }
    var any = !place.address || place.address === "0.0.0.0" || place.address === "::", host = any || place.address === here.address ? location.hostname : place.address;
    if (host.indexOf(":") > -1 && host.charAt(0) !== "[") host = "[" + host + "]";
    var url = (place.https ? "https" : "http") + "://" + host + ":" + place.port + "/settings#moved", before = me.started, until = Date.now() + 12000;
    document.body.appendChild(overlay);
    (function gone() {
      fetch("/config/me", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.json(); }).then(function (m) {
        if (m.started !== before) throw 0;
        if (Date.now() > until) { overlay.remove(); return load().then(function () { toast("The server did not move", true); }); }
        setTimeout(gone, 400);
      }).catch(function () {
        setTimeout(function () { location.href = url; }, 1500);
        setTimeout(function () { overlay.querySelector("p").textContent = "It did not open? Go to "; add(overlay.querySelector("p"), h("a", { "class": "linkbtn", href: url }, url)); add(overlay.querySelector("p"), ". Without a confirmation there, everything is back at the old address in " + Math.round(seconds / 60) + " minute(s)."); }, 5000);
      });
    })();
  }
  function stillThere() {
    var end = Date.now() + me.unconfirmed * 1000, text = h("p"),
        o = h("div", { "class": "modal-overlay", role: "dialog", "aria-modal": "true", "aria-label": "Still there?" }, h("div", { "class": "modal" }, h("div", { "class": "modal-h" }, "Still there?"), text,
          h("div", { "class": "modal-actions" }, primary("Keep the new address", function () { busy(this, api("confirm", {})).then(function () { clearInterval(t); o.remove(); toast("The new address stays"); }, failed); }))));
    function tick() {
      var s = Math.ceil((end - Date.now()) / 1000);
      if (s > 0) text.textContent = "The dashboard has a new address and you can reach it. Without a confirmation the old one comes back in " + s + " s.";
      else { clearInterval(t); text.textContent = "Nobody confirmed, so the dashboard is back at its old address. Open it there."; o.querySelector(".modal-actions").remove(); }
    }
    var t = setInterval(tick, 500); tick();
    document.body.appendChild(o); o.querySelector("button").focus();
  }

  // ---- the sections ----
  var SECTIONS = {
    users: ["Users", function () {
      var u = data.users, invite = h("div"), name = h("input", { type: "text", autocomplete: "off", autocapitalize: "none", spellcheck: "false" }), role = roleSelect(false), nets = h("input", { type: "text", placeholder: "all", autocomplete: "off" });
      role.onchange = function () { nets.disabled = role.value === "admin"; };
      function act(action, body, said) { return api(action, body).then(function (r) { if (r.users) data.users = r; if (said) toast(said); return r; }).catch(function (e) { failed(e); throw e; }); }
      var table = h("table", { "class": "list" }, h("tr", null, h("th", null, "Name"), h("th", null, "Role"), h("th", null, "Networks"), h("th")),
        u.users.map(function (x) {
          return h("tr", null, h("td", null, x.name, x.name === me.user && h("span", { "class": "sub" }, " (you)"), x.weak && h("div", { "class": "sub" }, "needs a new password")), h("td", null, x.admin ? "admin" : "viewer"), h("td", { "class": "sub" }, x.networks || "all"),
            h("td", { "class": "act" }, h("div", { "class": "btns" },
              button("Edit", function () { editUser(x); }),
              button("New password", function () { act("user/reset", { name: x.name }).then(function (r) { ask("A new password for " + x.name, null, "Done", oneTimeLink(r.code, "Send this link to " + x.name + ". It works once, for a day. The present password works until then.")); }, function () { }); }),
              button("Log out", function () { act("user/logout", { name: x.name }, x.name + " is logged out everywhere").then(function () { if (x.name === me.user) start(); }, function () { }); }),
              x.name !== me.user && button("Remove", function () { ask("Remove " + x.name + "?", x.name + " is logged out at once and cannot log in any more.", "Remove").then(function (y) { if (y) act("user/remove", { name: x.name }, x.name + " is removed").then(paint, function () { }); }); }, "ghost-btn danger"))));
        }),
        u.invited.map(function (x) {
          return h("tr", null, h("td", null, x.name), h("td", null, x.admin ? "admin" : "viewer"), h("td", { "class": "sub" }, x.networks || "all"), h("td", { "class": "act" }, h("div", { "class": "btns" }, h("span", { "class": "badge" }, "invited"),
            button("New link", function () { act("user/invite", { name: x.name, admin: x.admin, networks: x.networks }).then(function (r) { ask("Invitation for " + x.name, null, "Done", oneTimeLink(r.code, "The older link no longer works. This one works once, for 7 days.")); }, function () { }); }),
            button("Remove", function () { act("user/remove", { name: x.name }).then(paint, function () { }); }, "ghost-btn danger"))));
        }));
      function editUser(x) {
        var r = roleSelect(x.admin), n = h("input", { type: "text", value: x.networks, placeholder: "all", disabled: x.admin });
        r.onchange = function () { n.disabled = r.value === "admin"; };
        ask("Edit " + x.name, null, "Save", h("div", null, h("label", null, "Role"), r, h("label", null, "Networks"), n, h("p", null, "Only events of these addresses are shown, e.g. 10.1.0.0/16, 192.168.1.5. Empty shows all."))).then(function (y) {
          if (y) act("user/change", { name: x.name, admin: r.value === "admin", networks: r.value === "admin" ? "" : n.value }, "Saved").then(function () { if (x.name === me.user) start(); else paint(); }, function () { });
        });
      }
      var go = primary("Create a link", function () {
        busy(go, act("user/invite", { name: name.value.trim(), admin: role.value === "admin", networks: role.value === "admin" ? "" : nets.value })).then(function (r) {
          var who = name.value.trim(); invite.textContent = "";
          api("all").then(function (d) { data = d; var keep = invite; paint(); app.querySelector("#newuser").replaceWith(keep); add(keep, oneTimeLink(r.code, "Send this link to " + who + ". There they choose their own password. It works once, for 7 days.")); keep.id = "newuser"; });
        }, function () { });
      });
      invite.id = "newuser";
      return [h("p", { "class": "lead" }, "Admins see everything and change settings. Viewers look at the dashboard, if you want only at their own networks."),
        u.locked && h("div", { "class": "note warn" }, "The users are set by the environment (MALTRAIL_USERS), so they cannot be changed here."),
        h("section", { "class": "box scroll" }, table),
        box("Add somebody", null, h("div", { "class": "pad" }, h("div", { "class": "fields" }, h("label", null, "Name", name), h("label", null, "Role", role), h("label", null, "Networks", nets), h("div", null, go)), invite)),
        box("Who can look", null, rows(["USE_LOGIN", "SESSION_EXPIRATION_HOURS", "ENABLE_MASK_CUSTOM"])), ownPassword()];
    }],
    alerts: ["Alerts", alertsSection],
    sensors: ["Sensors", function () {
      var list = (sensors && sensors.sensors) || [];
      return [h("p", { "class": "lead" }, "What watches the network. These settings are for the sensor on this machine, a sensor elsewhere has its own."),
        h("section", { "class": "box scroll" }, h("h2", null, "Reporting in"), list.length ? h("table", { "class": "list" }, h("tr", null, h("th", null, "Sensor"), h("th", null, "State"), h("th", null, "Last heard of")),
          list.map(function (s) { var silent = sensors.now - s.last_seen > (sensors.stale_after || 900); return h("tr", null, h("td", null, s.sensor), h("td", null, h("span", { "class": "badge " + (silent ? "bad" : "ok") }, silent ? "silent" : "working")), h("td", { "class": "sub" }, ago(s.last_seen, sensors.now))); }))
          : h("p", null, "No sensor has reported in yet. It does so within five minutes after its start.")),
        box("The sensor", null, group("sensor"), moreHint("sensor")), box("What it looks for", null, group("detection"), moreHint("detection")), box("Packet capture", null, group("capture"), moreHint("capture"))];
    }],
    trails: ["Trails", trailsSection],
    server: ["Server", function () {
      return [h("p", { "class": "lead" }, "Where the dashboard is, and what it keeps."),
        box("Address", "A new address has to be confirmed from there, otherwise the old one comes back by itself.", rows(["HTTP_ADDRESS", "HTTP_PORT"])),
        box("HTTPS", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, button("Make a certificate", function () { certificate(this, null); }), button("Paste one", function () {
          var t = h("textarea", { rows: 10, spellcheck: "false", placeholder: "-----BEGIN CERTIFICATE-----\n…\n-----BEGIN PRIVATE KEY-----\n…" });
          ask("Paste the certificate and its key", null, "Use it", t).then(function (y) { if (y) certificate(null, t.value); });
        })), h("p", { style: "color:var(--muted);margin:10px 0 0" }, "A certificate made here is not signed by anybody, so browsers warn once before they accept it.")), rows(["USE_SSL", "SSL_PEM"])),
        box("The dashboard", null, group("server", ["HTTP_ADDRESS", "HTTP_PORT", "USE_SSL", "SSL_PEM", "USE_LOGIN", "SESSION_EXPIRATION_HOURS", "ENABLE_MASK_CUSTOM"]), moreHint("server")),
        box("Event log", null, group("events"), moreHint("events")), box("Blocklists for firewalls", "Served at /fail2ban and /blacklist.", group("blocking"), moreHint("blocking")), box("Limits", null, moreHint("limits"))];
    }],
    backup: ["Backup", function () {
      var file = h("input", { type: "file", accept: ".json,application/json", hidden: true, onchange: function () {
        var f = file.files[0]; if (!f) return;
        var r = new FileReader();
        r.onload = function () {
          var content; try { content = JSON.parse(r.result); } catch (e) { return toast("This is not a saved setup", true); }
          ask("Load '" + f.name + "'?", "It replaces every setting. Users, the address, the port and HTTPS stay as they are here. 'Go back' undoes it.", "Load").then(function (y) { if (y) replaced("restore", { content: content }, "Loaded"); });
        };
        r.readAsText(f);
      } });
      function replaced(action, body, said) { return api(action, body).then(function (r) { return settled(r, said); }, function (e) { if (e.answer && e.answer.problems) toast("Nothing changed: " + e.answer.problems.map(function (p) { return p.join(" "); }).join(", "), true); else failed(e); }); }
      return [h("p", { "class": "lead" }, "The whole setup is one small file: settings, users and your own lists. Events are not in it."),
        box("Save and load", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, h("a", { "class": "btn-primary btnlink", href: "/config/backup", download: "maltrail-setup-" + new Date().toISOString().slice(0, 10) + ".json" }, "Download"), button("Load a file", function () { file.click(); }), file),
          h("p", { "class": "d", style: "color:var(--muted);margin:12px 0 0" }, "The file holds keys and password fields, so keep it private."))),
        box("Go back", "Each change keeps the version before it, the last ten are here. Users, the address, the port and HTTPS stay as they are now.", data.history.length ? h("table", { "class": "list" }, data.history.map(function (v) {
          return h("tr", null, h("td", null, when(v.id)), h("td", { "class": "sub" }, v.differs.length ? "differs in " + v.differs.map(function (n) { var o = option(n); return o ? o.label : n === "ALERT_CHANNELS" ? "Alert channels" : n; }).join(", ") : "the same settings as now"),
            h("td", { "class": "act" }, v.differs.length ? button("Go back to this", function () { replaced("go-back", { id: v.id }, "Back to " + when(v.id)); }) : null));
        })) : h("p", null, "Nothing was changed yet.")),
        box("Start over", null, h("div", { "class": "pad" }, button("Reset every setting", function () { ask("Reset every setting?", "Users, the address, the port, HTTPS, events and trails stay.", "Reset").then(function (y) { if (y) replaced("reset", {}, "Everything has its default again"); }); }, "ghost-btn danger"))),
        box("Who changed what", null, data.log.length ? h("div", { "class": "pad" }, h("pre", { "class": "out", style: "margin:0" }, data.log.join("\n"))) : h("p", null, "Nothing yet."))];
    }],
    all: ["All settings", function () {
      var out = h("div"), q = h("input", { type: "search", value: search, placeholder: "search " + data.options.length + " settings", "aria-label": "search settings", oninput: function () { search = q.value; fill(); } });
      function toggle(text, get, set) { return h("label", null, h("input", { type: "checkbox", "class": "switch", checked: get(), onchange: function () { set(this.checked); fill(); } }), text); }
      function fill() {
        var words = search.toLowerCase().split(/\s+/).filter(Boolean), n = 0; out.textContent = "";
        data.groups.concat([["old", "Old names"]]).forEach(function (g) {
          var l = data.options.filter(function (o) {
            var text = [o.name, o.label, o.help, g[1]].join(" ").toLowerCase();
            return o.group === g[0] && (!onlyChanged || o.changed || o.environment || changes.hasOwnProperty(o.name)) && (showAdvanced || !o.advanced || words.length || onlyChanged || wrong[o.name] || changes.hasOwnProperty(o.name)) && words.every(function (w) { return text.indexOf(w) > -1; });
          });
          n += l.length; if (l.length) add(out, box(g[1], null, l.map(settingRow)));
        });
        if (!n) add(out, h("p", { "class": "loading" }, onlyChanged ? "Everything has its default." : "No setting like that."));
      }
      fill();
      return [h("p", { "class": "lead" }, "Every setting there is, with the name the command line uses: ", h("span", { style: "font-family:var(--mono)" }, "maltrail set NAME VALUE")),
        h("div", { "class": "filter" }, q, toggle("only changed", function () { return onlyChanged; }, function (v) { onlyChanged = v; }), toggle("for experts", function () { return showAdvanced; }, function (v) { showAdvanced = v; })), out,
        box("Another blocklist", "Each has a name and is served at /blacklist/NAME.", h("div", { "class": "pad" }, (function () {
          var i = h("input", { type: "text", placeholder: "NAME", spellcheck: "false" });
          return h("div", { "class": "btns" }, h("div", { style: "width:200px" }, i), button("Add", function () {
            var n = "BLACKLIST_" + i.value.trim().toUpperCase();
            if (!/^BLACKLIST_[A-Z0-9_]+$/.test(n)) return toast("A name has letters, digits and _", true);
            if (!option(n)) data.options.push({ name: n, group: "blocking", kind: "lines", label: n, help: "One rule per line.", default: null, unset: "nothing", value: [], unit: "", restarts: true });
            search = n; paint();
          }));
        })()))];
    }],
    me: ["My account", function () { return [ownPassword()]; }]
  };
  function when(id) { return id.slice(0, 4) + "-" + id.slice(4, 6) + "-" + id.slice(6, 8) + " " + id.slice(9, 11) + ":" + id.slice(11, 13) + ":" + id.slice(13, 15); }
  function roleSelect(admin) { return h("select", null, h("option", { value: "viewer", selected: !admin }, "viewer"), h("option", { value: "admin", selected: admin }, "admin")); }
  function ownPassword() {
    var old = h("input", { type: "password", autocomplete: "current-password" }), a = h("input", { type: "password", autocomplete: "new-password" }), b = h("input", { type: "password", autocomplete: "new-password" }), err = h("div", { "class": "err", role: "alert" }),
        go = primary("Change", function () {
          var problem = passwordProblem(a.value, b.value); err.textContent = problem || ""; if (problem) return;
          go.disabled = true;
          setTimeout(function () {
            busy(go, MTAuth.prove(me.user, old.value).then(function (p) { return api("password", { nonce: p.nonce, proof: p.proof, field: MTAuth.passwordField(a.value, me.iterations) }); }))
              .then(function () { old.value = a.value = b.value = ""; toast("You have a new password. Other browsers are logged out"); }, function (e) { err.textContent = e.message || "The server cannot be reached"; });
          }, 20);
        });
    return box("Your password", null, h("div", { "class": "pad" }, h("div", { "class": "fields" }, h("label", null, "The present one", old), h("label", null, "The new one", a), h("label", null, "Again", b), h("div", null, go)), err));
  }
  function certificate(btn, pem) {
    var p = api("certificate", pem ? { pem: pem } : {}).then(function (r) {
      var o = option("SSL_PEM"); if (!same(o.value, r.path)) changes.SSL_PEM = r.path;
      if (option("USE_SSL").value !== "true") changes.USE_SSL = "true";
      paintBar(); paint(); toast(count() ? "The certificate is ready. Save to switch HTTPS on" : "The new certificate counts from the next start on");
    }, failed);
    if (btn) busy(btn, p);
  }

  function trailsSection() {
    var t = data.trails, state = h("div", { "class": "pad" }), disabled = option("DISABLED_FEEDS");
    function paintState() {
      state.textContent = "";
      var go = primary(t.running ? "Updating…" : "Update now", function () { busy(go, api("trails/update", {})).then(function (r) { t = data.trails = r; watch(); }, failed); });
      go.disabled = t.running;
      add(state, [h("div", { "class": "btns" }, go, h("span", null, t.running ? "running since " + ago(t.started, t.now) : t.changed ? "Last updated " + ago(t.changed, t.now) + ", " + Math.round(t.size / 1048576) + " MB" : "There are no trails yet, so nothing is detected"),
        t.ended && !t.running && h("span", { "class": "badge " + (t.failed ? "bad" : "ok") }, t.failed ? "the last update failed" : "updated")),
        (t.running || t.failed) && t.output && h("pre", { "class": "out" }, t.output.split("\n").slice(-12).join("\n"))]);
    }
    function watch() {
      paintState(); clearInterval(timer);
      if (t.running) timer = setInterval(function () { api("trails").then(function (r) { t = data.trails = r; paintState(); if (!r.running) { clearInterval(timer); toast(r.failed ? "The update failed" : "The trails are updated", r.failed); } }, function () { }); }, 1500);
    }
    watch();
    function offNames() { return String(present(disabled) || "").split(/[^\w]+/).filter(Boolean); }
    var feeds = data.feeds.map(function (f) {
      var needs = f.requires && !(option(f.requires) || {}).value;
      return h("tr", null, h("td", null, f.name, h("div", { "class": "sub" }, f.url)), h("td", { "class": "sub" }, f.info, needs && h("div", null, h("span", { "class": "badge warn" }, "needs " + ((option(f.requires) || {}).label || f.requires)))),
        h("td", { "class": "act" }, h("input", { type: "checkbox", role: "switch", "class": "switch", "aria-label": f.name, disabled: disabled.environment, checked: offNames().indexOf(f.name) < 0, onchange: function () {
          var n = offNames().filter(function (x) { return x !== f.name; }); if (!this.checked) n.push(f.name);
          change(disabled, n.join(", "));
        } })));
    });
    return [h("p", { "class": "lead" }, "Trails are what is looked for: known bad domains, addresses and URLs."),
      box("The present set", null, state), listEditor("trails"), listEditor("whitelist"), listEditor("ignore"),
      box("Updating", null, group("trails", ["DISABLED_FEEDS", "CUSTOM_TRAILS_DIR", "USER_WHITELIST"]), moreHint("trails")),
      h("section", { "class": "box scroll" }, h("h2", null, "Feeds"), h("table", { "class": "list" }, feeds))];
  }
  function listEditor(kind) {
    var l = data.lists[kind], names = Object.keys(l.lists), first = kind === "trails" ? (names.indexOf("own") > -1 || !names.length ? "own" : names[0]) : kind, body = h("div", { "class": "pad" });
    if (names.indexOf(first) < 0) names.unshift(first);
    function paintList(name) {
      body.textContent = "";
      var area = h("textarea", { rows: 6, spellcheck: "false", placeholder: "one per line: " + l.hint, "aria-label": l.title, value: (l.lists[name] || []).join("\n") }), err = h("div", { "class": "err", role: "alert" }),
          go = primary("Save the list", function () {
            err.textContent = "";
            busy(go, api("list/save", { kind: kind, name: name, entries: area.value.split("\n") })).then(function (r) {
              l = data.lists[kind] = r; go.textContent = "Saved, " + r.count + (r.count === 1 ? " entry" : " entries");
              if (kind === "trails") setTimeout(function () { load().then(function () { toast("Saved. The trails are being built again with them"); }); }, 600);
            }, function (e) { err.textContent = e.message; });
          });
      area.oninput = function () { go.textContent = "Save the list"; };
      if (kind === "trails") add(body, h("div", { "class": "btns", style: "margin-bottom:10px" }, h("div", { style: "width:220px" }, h("select", { "aria-label": "list", onchange: function () { paintList(this.value); } }, names.map(function (n) { return h("option", { value: n, selected: n === name }, n + " (" + (l.lists[n] || []).length + ")"); }))),
        button("New list", function () { var i = h("input", { type: "text", spellcheck: "false" }); ask("A new list", "Events found by it are called after it, so name what it holds, e.g. phishing_2027.", "Create", i).then(function (y) {
          if (!y) return; var n = i.value.trim().replace(/\s+/g, "_"); if (!/^\w[\w-]{0,39}$/.test(n)) return toast("A name has 1 to 40 letters, digits, _ or -", true);
          if (names.indexOf(n) < 0) names.push(n); paintList(n);
        }); })));
      add(body, [area, err, h("div", { "class": "btns" }, go)]);
    }
    paintList(first);
    return box(l.title, { trails: "Your own indicators, found like all others. An empty list is removed.", whitelist: "Never reported, whatever a list says about it.", ignore: "Events between these addresses and ports are not reported." }[kind] + " One entry per line: " + l.hint + ".",
      !l.own && h("p", null, "These entries are from " + l.path + ". Saving here copies them into Maltrail's own list, and the file is no longer used." + (l.odd ? " " + l.odd + " line(s) there are not understood and left out." : "")), body);
  }
  var RULES = { high: "high severity: a host contacted known malware", medium: "medium and high", low: "everything, also scanners from outside", none: "nothing because of its severity" };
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
        inputs[f.key] = f.choices ? h("select", { id: id }, f.choices.map(function (x) { return h("option", { value: x, selected: x === (v || f.default) }, x); }))
          : h("input", { type: f.secret && f.key !== "url" ? "password" : "text", id: id, autocomplete: "off", spellcheck: "false", value: v === true ? "" : v !== undefined ? v : f.default, placeholder: v === true ? "set, leave empty to keep it" : f.required ? "" : "not needed" });
        return field(f.key, f.label, f.help, inputs[f.key]);
      });
      inputs.name = h("input", { type: "text", id: "c_name", value: c.name || kind.label, maxlength: 40 });
      inputs.severity = h("select", { id: "c_severity" }, Object.keys(RULES).map(function (s) { return h("option", { value: s, selected: s === c.severity }, RULES[s]); }));
      inputs.summary = h("input", { type: "text", id: "c_summary", value: c.summary, placeholder: "never, or a time like 08:00" });
      rows.push(field("severity", "Send at once", null, inputs.severity), field("landed", "Also what is new and got through", "Whatever its severity, if it was not seen in the last 30 days and a connection was made.", box1("landed", c.landed)),
        field("sensors", "Also sensor trouble", "A sensor that is silent or drops packets.", box1("sensors", c.sensors)), field("summary", "Daily summary", "What the day before brought, in one message.", inputs.summary), field("name", "Name", null, inputs.name), field("on", "Switched on", null, box1("on", c.on)));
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
      var test = button("Send a test", function () { post(test, "alert/test", function (r) {
        answer.style.color = r.delivered ? "var(--text)" : ""; answer.textContent = r.delivered ? "Delivered. Look whether it arrived." : r.answer; }); }),
          go = primary("Save", function () { post(go, "alert/save", function (r) { data.alerts = r; paint(); toast("Saved"); }); });
      forms.textContent = "";
      add(forms, h("section", { "class": "box", id: "channel" }, h("h2", null, (c.id ? "Change " : "Add ") + kind.label), h("p", null, kind.help, " ", h("a", { "class": "linkbtn", href: "https://github.com/stamparm/maltrail/blob/master/docs/alerts.md", target: "_blank", rel: "noopener noreferrer" }, "Step by step")), rows,
        h("div", { "class": "pad" }, h("div", { "class": "btns" }, go, test, button("Cancel", function () { forms.textContent = ""; })), answer)));
      forms.scrollIntoView({ block: "start" }); inputs[kind.fields[0].key].focus({ preventScroll: true });
    }
    function rule(c) { return [c.severity === "none" ? "" : c.severity === "high" ? "high severity" : c.severity === "medium" ? "medium and up" : "every severity", c.landed && "new and got through", c.sensors && "sensor trouble", c.summary && "summary at " + c.summary].filter(Boolean).join(", "); }
    var list = a.channels.length ? h("table", { "class": "list" }, a.channels.map(function (c) {
      var s = a.status[c.id] || {};
      return h("tr", null, h("td", null, c.name, h("div", { "class": "sub" }, kindOf(c.kind).label)), h("td", { "class": "sub" }, rule(c), s.last_error && h("div", { style: "color:var(--sev-high)" }, s.last_error + (s.queued ? " (" + s.queued + " waiting)" : ""))),
        h("td", null, h("span", { "class": "badge" + (!c.on ? "" : s.failures ? " bad" : s.sent ? " ok" : "") }, !c.on ? "off" : s.failures ? "failing" : s.sent ? s.sent + " sent" : "ready")),
        h("td", { "class": "act" }, h("div", { "class": "btns" }, button("Edit", function () { form(c); }), button("Remove", function () { ask("Remove '" + c.name + "'?", "No alerts are sent there any more.", "Remove").then(function (y) { if (y) api("alert/remove", { id: c.id }).then(function (r) { data.alerts = r; paint(); }, failed); }); }, "ghost-btn danger"))));
    })) : h("p", null, "Nobody is told anything yet. Add a channel and send a test.");
    return [h("p", { "class": "lead" }, "Get a message when something matters. The same threat is told once a day."),
      a.locked && h("div", { "class": "note warn" }, "The channels are set by the environment (MALTRAIL_ALERT_CHANNELS), so they cannot be changed here."),
      a.old_webhook && h("div", { "class": "note" }, "A webhook is also set by ALERT_WEBHOOK_URL, see All settings."),
      h("section", { "class": "box scroll" }, list),
      box("Add a channel", null, h("div", { "class": "pad" }, h("div", { "class": "btns" }, a.kinds.map(function (k) { return button(k.label, function () { form({ kind: k.key, settings: {}, severity: "high", landed: true, sensors: true, summary: "", on: true }); }); })))), forms,
      box("For every channel", null, group("alerts"), moreHint("alerts")), box("To a log collector", "Every event, not only alerts.", group("forwarding"), moreHint("forwarding"))];
  }
  // The "don't tell me again" link of an alert.
  function muteDialog(what) {
    var at = what.indexOf(";"), src = what.slice(0, at), trail = what.slice(at + 1), all = h("input", { type: "checkbox", "class": "switch" });
    history.replaceState(null, "", "/settings#alerts"); paint();
    ask("Don't tell me again?", "No more alerts when " + src + " meets " + trail + ". The dashboard still shows it, and you can undo this under Alerts.", "Don't tell me again",
      h("label", { style: "display:flex;gap:10px;align-items:center;margin-top:10px;text-transform:none;letter-spacing:0;font-size:13px" }, all, "whatever device it is")).then(function (y) {
      if (y) api("alert/mute", { source: all.checked ? "*" : src, trail: trail }).then(function () { return load(); }).then(function () { toast("No more alerts on it"); }).catch(failed);
    });
  }

  // ---- the page ----
  function paint() {
    clearInterval(timer);
    var ids = me.admin ? Object.keys(SECTIONS).filter(function (id) { return id !== "me"; }) : ["me"], id = location.hash.slice(1);
    if (ids.indexOf(id) < 0) id = ids[0];
    var y = window.scrollY, kept = app.querySelector(".pane") && app.querySelector(".pane").id === "s_" + id;
    var menu = h("nav", { "class": "menu", "aria-label": "settings" }, ids.map(function (i) {
      return h("a", { href: "#" + i, "class": i === id ? "on" : null, "aria-current": i === id ? "page" : null }, SECTIONS[i][0]);
    }));
    show(h("div", { "class": "shell" }, menu, h("main", { "class": "pane", id: "s_" + id, style: "padding:0" }, h("h1", null, SECTIONS[id][0]),
      me.admin && data.refused.map(function (r) { return h("div", { "class": "note bad" }, "The " + r[0] + " cannot use the present settings and goes on with the previous ones. Change them, or go back to an earlier version under Backup.", h("pre", null, r[1])); }),
      SECTIONS[id][1]())));
    window.scrollTo(0, kept ? y : 0);
    var on = menu.querySelector(".on"); if (on && menu.scrollWidth > menu.clientWidth) menu.scrollLeft = on.offsetLeft - 20;
  }
  window.addEventListener("hashchange", function () { if (/[#&](code|setup|mute)=/.test(location.hash)) start(); else if (me && me.user && (data || !me.admin)) paint(); });
  window.addEventListener("beforeunload", function (e) { if (count()) { e.preventDefault(); e.returnValue = ""; } });
  start();
})();
