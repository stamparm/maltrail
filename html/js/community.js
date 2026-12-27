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

  window.MTCommunity = { ask: ask, show: show };
})();
