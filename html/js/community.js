// The Maltrail community: asks the admin once, and shows word for word what a day's report holds.
// Used by the dashboard and the Settings page.
(function () {
  "use strict";
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; }
  function call(action, body) {
    return fetch("/config/" + action, body ? { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.json().then(function (a) { if (!r.ok) throw new Error(a.error || "HTTP " + r.status); return a; }); });
  }

  function show() {
    var o = el("div", "modal-overlay"), m = el("div", "modal comm-modal"), text = el("p", null, "Putting together the report of yesterday…"), out = el("pre"), row = el("div", "modal-actions"), close = el("button", "btn-primary", "Close");
    o.setAttribute("role", "dialog"); o.setAttribute("aria-modal", "true"); o.setAttribute("aria-label", "What is shared");
    out.hidden = true; out.tabIndex = 0;
    function end() { o.remove(); document.removeEventListener("keydown", key); }
    function key(e) { if (e.key === "Escape") { e.stopPropagation(); end(); } }
    close.onclick = end; o.onclick = function (e) { if (e.target === o) end(); };
    row.appendChild(close);
    m.appendChild(el("div", "modal-h", "What is shared")); m.appendChild(text); m.appendChild(out); m.appendChild(row); o.appendChild(m);
    document.body.appendChild(o); document.addEventListener("keydown", key); close.focus();
    call("community").then(function (r) {
      var n = r.report.trails.length;
      text.textContent = "This is the whole report for " + r.report.date + ", " + (n ? n + (n === 1 ? " trail" : " trails") + " from Maltrail's public lists, and what Maltrail runs on." : "a day without a hit.") +
        " It goes out once a day together with a random number that tells one network from another. Your own trails, local addresses, device names and other traffic are never in it.";
      out.textContent = JSON.stringify(r.report, null, 1); out.hidden = false;
    }).catch(function (e) { text.textContent = "The report could not be shown: " + e.message; });
  }

  // `done(yes)` after the answer was saved
  function ask(done) {
    if (document.getElementById("community_ask")) return;
    var c = el("section", "comm-ask"), row = el("div", "comm-actions"), yes = el("button", "btn-primary", "Yes, count me in"), no = el("button", "btn-ghost", "No thanks"), what = el("button", "linkbtn", "See exactly what is shared"), err = el("div", "modal-err");
    c.id = "community_ask"; c.setAttribute("aria-label", "Maltrail community");
    c.appendChild(el("div", "modal-h", "Help make Maltrail better for everybody?"));
    c.appendChild(el("p", null, "Once a day your server would tell us which of Maltrail's public trails were hit, what looks bad but is not on a list yet, and what it runs on. That shows us new malware, false alarms and which hardware copes with how much traffic. In return you see how many other networks saw the same threat."));
    c.appendChild(el("p", null, "What is not on a list yet: whole names under suspicious endings like .cc, attackers, the servers of their malware and suspicious connections. The settings can turn that part off. Never your own trails, your local addresses or the rest of your traffic."));
    function answer(value) {
      yes.disabled = no.disabled = true; err.textContent = "";
      call("save", { changes: { ENABLE_COMMUNITY: value } }).then(function () { c.remove(); if (done) done(value === "true"); })
        .catch(function (e) { yes.disabled = no.disabled = false; err.textContent = "Not saved: " + e.message; });
    }
    yes.onclick = function () { answer("true"); }; no.onclick = function () { answer("false"); }; what.onclick = show;
    [yes, no, what].forEach(function (b) { b.type = "button"; row.appendChild(b); });
    c.appendChild(err); c.appendChild(row); document.body.appendChild(c);
  }

  // what came of a report by hand (core/community.py:tell)
  function answer(told) {
    var why = told.reason ? ": " + told.reason : "";
    return { gone: "It was corrected. The trail is off the list and goes with your next trail update.", "false": "It is a known false alarm" + why + ".", real: "Somebody looked at it, and it stays on the list" + why + ".",
      add: "Known. It is going on the list.", fine: "Somebody looked at it and found it harmless" + why + ".", skip: "Somebody looked at it, and it cannot be told what it is. It is looked at again when more networks see it." }[told.answer] || (told.answer === "open" ? "Nobody has looked at it yet." : "The answer is \"" + told.answer + "\"" + why + ".");
  }

  // Report one threat by hand. `threat`: the fields of core/httpd.py:_report. `done(told)` after it was sent
  function report(threat, kind, done) {
    var o = el("div", "modal-overlay"), m = el("form", "modal comm-modal comm-report"), note = el("textarea"), out = el("pre"), more = el("details"), err = el("div", "modal-err"), row = el("div", "modal-actions"),
      cancel = el("button", "btn-ghost", "Cancel"), go = el("button", "btn-primary", "Send"), content = null, asked = 0, from = document.activeElement;
    o.setAttribute("role", "dialog"); o.setAttribute("aria-modal", "true"); o.setAttribute("aria-label", "Report to Maltrail");
    function end() { o.remove(); document.removeEventListener("keydown", key, true); if (from && from.focus) from.focus(); }
    function key(e) { if (e.key === "Escape") { e.stopPropagation(); e.preventDefault(); end(); } }
    function post(send) {
      var body = Object.assign({ kind: kind, note: note.value }, threat, send ? { send: 1 } : {});
      // the server decodes a form twice (do_POST, then parse_qs)
      return fetch("/report", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: Object.keys(body).map(function (k) { return k + "=" + encodeURIComponent(encodeURIComponent(body[k])); }).join("&") })
        .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); }).then(function (a) { if (a.error) throw new Error(a.error); return a; });
    }
    function paint() { if (content) { content.kind = kind; content.note = note.value.trim().replace(/\s+/g, " ").slice(0, 500); out.textContent = JSON.stringify(content, null, 1); } }
    m.appendChild(el("div", "modal-h", "Report to Maltrail"));
    var what = el("div", "comm-what", "…"); m.appendChild(what);
    [["false", "It is a false alarm", "Harmless, and it should not be on the list."], ["look", "Please have a look", "You are not sure what this is, or it is worse than Maltrail says."]].forEach(function (k) {
      var l = el("label", "comm-kind"), i = el("input"), t = el("span"); i.type = "radio"; i.name = "kind"; i.value = k[0]; i.checked = k[0] === kind; i.onchange = function () { kind = k[0]; paint(); };
      t.appendChild(el("b", null, k[1])); t.appendChild(document.createTextNode(k[2])); l.appendChild(i); l.appendChild(t); m.appendChild(l);
    });
    note.id = "comm_note"; note.maxLength = 500; note.rows = 3; note.placeholder = "For example: this is the update server of our printer"; note.oninput = paint;
    var l = el("label", null, "What do you know about it? (optional)"); l.htmlFor = note.id; m.appendChild(l); m.appendChild(note);
    more.appendChild(el("summary", null, "Exactly this is sent")); more.appendChild(out); m.appendChild(more);
    m.appendChild(el("p", null, "It goes to the people who maintain Maltrail, without your name and the addresses of your network. Open this threat again later to see what came of it."));
    cancel.type = "button"; cancel.onclick = end; go.type = "submit"; go.disabled = true; row.appendChild(cancel); row.appendChild(go); m.appendChild(err); m.appendChild(row);
    m.onsubmit = function (e) {
      e.preventDefault(); if (go.disabled) return; go.disabled = true; err.textContent = "";
      post(true).then(function (a) {
        m.textContent = ""; m.appendChild(el("div", "modal-h", "Thank you")); m.appendChild(el("p", null, a.told.answer === "open" ? "The report has arrived. A person looks at it." : answer(a.told)));
        cancel.textContent = "Close"; row.textContent = ""; row.appendChild(cancel); m.appendChild(row); cancel.focus(); if (done) done(a.told);
      }).catch(function (e) { go.disabled = false; err.textContent = "Not sent: " + e.message; });
    };
    o.onclick = function (e) { if (e.target === o) end(); };
    o.appendChild(m); document.body.appendChild(o); document.addEventListener("keydown", key, true); note.focus();
    post(false).then(function (a) { content = a.content; what.textContent = content.name || content.trail; if (content.info) what.appendChild(el("span", null, content.info)); go.disabled = false; paint(); })
      .catch(function (e) { what.textContent = threat.raw; more.hidden = true; err.textContent = e.message.replace(/^./, function (c) { return c.toUpperCase(); }) + "."; });
  }

  window.MTCommunity = { ask: ask, show: show, report: report, answer: answer };
})();
