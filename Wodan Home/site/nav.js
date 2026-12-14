/* Wodan app switcher, shared by every Wodan app. Served by the Wodan control
 * centre (Wodan.exe) at http://127.0.0.1:8760/nav.js. An app includes it with
 *   <script src="http://127.0.0.1:8760/nav.js" async></script>
 * and, optionally, an element with id "wodan-switcher" where the button
 * should go (otherwise it floats in the bottom-left corner). If Wodan.exe
 * isn't running, the script simply doesn't load and nothing is shown.
 * Shortcut: Alt+W opens it; Alt+1 to Alt+9 jump straight to an app.
 */
(function () {
  "use strict";
  if (window.__wodanSwitcher) return;
  window.__wodanSwitcher = true;
  var HOME = "http://127.0.0.1:8760";
  var ICON = {
    home: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 5l4.5 14L12 9l4.5 10L21 5"/></svg>',
    forensics: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round"><circle cx="10" cy="10" r="6"/><path d="M15 15l5 5"/></svg>',
    offense: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="2.5" fill="#fff"/><path d="M12 1v4M12 19v4M1 12h4M19 12h4"/></svg>',
    console: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 8l4 4-4 4M12 17h7"/></svg>',
    vault: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
    default: '<svg viewBox="0 0 24 24" fill="#fff"><rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/></svg>'
  };
  var BG = { home: "linear-gradient(135deg,#8a6bff,#5a32f0)", forensics: "linear-gradient(135deg,#9b7bff,#5a32f0)",
    offense: "linear-gradient(135deg,#ff7a59,#e8336b)", console: "linear-gradient(135deg,#2fd3a7,#1b8fd6)", vault: "linear-gradient(135deg,#3ad0c0,#2a6fdb)", default: "linear-gradient(135deg,#8a6bff,#3ba7e0)" };
  var STATE = { up: "Online", starting: "Starting…", down: "Not running", failed: "Didn't start" };
  var CSS = [
    ":host{font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif;line-height:normal}",
    ".btn{display:inline-flex;align-items:center;gap:8px;height:36px;padding:0 13px 0 8px;border-radius:10px;border:1px solid rgba(138,107,255,.35);",
    " background:rgba(138,107,255,.10);color:inherit;font-family:inherit;font-weight:600;font-size:13.5px;line-height:1;cursor:pointer;white-space:nowrap}",
    ".btn:hover,.btn[aria-expanded=true]{border-color:rgba(138,107,255,.8);background:rgba(138,107,255,.18)}",
    ".btn .m{width:22px;height:22px;border-radius:7px;display:grid;place-items:center;background:" + BG.home + "}",
    ".btn .m svg{width:13px;height:13px}",
    ".btn .chev{width:12px;height:12px;opacity:.7}",
    ".float{position:fixed;left:16px;bottom:16px;z-index:2147483000;box-shadow:0 8px 24px rgba(0,0,0,.35);background:#17142a;color:#f3f1fb}",
    ".pop{position:fixed;z-index:2147483001;width:290px;background:#17142a;color:#f3f1fb;border:1px solid rgba(255,255,255,.12);border-radius:14px;",
    " box-shadow:0 22px 50px rgba(0,0,0,.5);padding:8px;display:none}",
    ".pop.open{display:block;animation:in .14s ease-out}",
    "@keyframes in{from{opacity:0;transform:translateY(-4px)}}",
    ".h{font-weight:600;font-size:11px;line-height:1;letter-spacing:.08em;text-transform:uppercase;color:#8d87aa;padding:8px 10px 6px}",
    "a.i{display:flex;align-items:center;gap:11px;padding:8px 10px;border-radius:10px;color:inherit;text-decoration:none;font-size:14px}",
    "a.i:hover,a.i:focus-visible{background:rgba(255,255,255,.07);outline:none}",
    "a.i.here{background:rgba(138,107,255,.16)}",
    "a.i.off{opacity:.55}",
    ".ic{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;flex:none}",
    ".ic svg{width:16px;height:16px}",
    ".t{flex:1;min-width:0}.t b{display:block;font-weight:600}.t small{display:block;color:#a9a3c2;font-size:12px;margin-top:2px}",
    ".dot{width:7px;height:7px;border-radius:50%;background:#f2b63b;display:inline-block;margin-right:5px;vertical-align:1px}",
    ".dot.up{background:#1fbf8f}.dot.down,.dot.failed{background:#f0466b}",
    "kbd{font:500 11px/1 ui-monospace,Consolas,monospace;color:#8d87aa;border:1px solid rgba(255,255,255,.14);border-radius:5px;padding:3px 5px}",
    ".f{border-top:1px solid rgba(255,255,255,.08);margin-top:6px;padding:8px 10px 4px;font-size:12px;color:#8d87aa}"
  ].join("\n");

  var apps = [], host, root, btn, pop;

  function hereOrigin(u) {
    try {
      var a = new URL(u), b = location;
      return a.port === b.port && (a.hostname === b.hostname || (/^(127\.0\.0\.1|localhost)$/.test(a.hostname) && /^(127\.0\.0\.1|localhost)$/.test(b.hostname)));
    } catch (e) { return false; }
  }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function load() {
    return fetch(HOME + "/api/apps", { cache: "no-store", credentials: "omit" })
      .then(function (r) { return r.json(); })
      .then(function (d) { apps = (d.apps || []).filter(function (a) { return /^https?:\/\/(127\.0\.0\.1|localhost):\d+\//.test(a.url); }); });
  }
  function current() { for (var i = 0; i < apps.length; i++) if (hereOrigin(apps[i].url)) return apps[i]; return null; }
  function list() {
    var cur = current();
    var html = '<div class="h">Wodan apps</div>';
    apps.forEach(function (a, i) {
      var here = cur && cur.id === a.id, st = a.state || "up";
      html += '<a class="i' + (here ? " here" : "") + (st !== "up" ? " off" : "") + '" href="' + esc(a.url) + '" data-i="' + i + '">' +
        '<span class="ic" style="background:' + (BG[a.icon] || BG.default) + '">' + (ICON[a.icon] || ICON.default) + "</span>" +
        '<span class="t"><b>' + esc(a.name) + "</b><small>" + (here ? "You are here" : '<span class="dot ' + esc(st) + '"></span>' + (STATE[st] || esc(st))) + "</small></span>" +
        (i < 9 ? "<kbd>Alt " + (i + 1) + "</kbd>" : "") + "</a>";
    });
    html += '<div class="f"><kbd>Alt W</kbd> opens this menu</div>';
    pop.innerHTML = html;
  }
  function place() {
    var r = btn.getBoundingClientRect(), w = 290, h = pop.offsetHeight || 300;
    var left = Math.min(Math.max(8, r.right - w), window.innerWidth - w - 8);
    var top = r.bottom + 8;
    if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 8);
    if (r.left < window.innerWidth / 2 && btn.classList.contains("float")) left = Math.max(8, r.left);
    pop.style.left = left + "px"; pop.style.top = top + "px";
  }
  function open() {
    list(); pop.classList.add("open"); btn.setAttribute("aria-expanded", "true"); place();
    load().then(function () { if (pop.classList.contains("open")) { list(); place(); } }).catch(function () {});
  }
  function close() { pop.classList.remove("open"); btn.setAttribute("aria-expanded", "false"); }
  function go(i) {
    var a = apps[i];
    if (!a) return;
    if (a.state && a.state !== "up" && a.id !== "home") { open(); return; }
    location.href = a.url;
  }
  function build() {
    var slot = document.getElementById("wodan-switcher");
    host = document.createElement("span");
    host.style.display = "inline-flex";
    (slot || document.body).appendChild(host);
    root = host.attachShadow ? host.attachShadow({ mode: "open" }) : host;
    var style = document.createElement("style");
    style.textContent = CSS;
    root.appendChild(style);
    btn = document.createElement("button");
    btn.className = "btn" + (slot ? "" : " float");
    btn.type = "button";
    btn.title = "Switch between Wodan apps (Alt+W)";
    btn.setAttribute("aria-haspopup", "true");
    btn.setAttribute("aria-expanded", "false");
    var cur = current();
    btn.innerHTML = '<span class="m">' + ICON.home + "</span>" + (cur && cur.id !== "home" ? "Apps" : "Wodan") +
      '<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg>';
    pop = document.createElement("div");
    pop.className = "pop";
    pop.setAttribute("role", "menu");
    root.appendChild(btn);
    // The menu lives directly under <body>: a header with a blur or transform
    // would otherwise trap its fixed position inside the header.
    var popHost = document.createElement("span");
    document.body.appendChild(popHost);
    var popRoot = popHost.attachShadow ? popHost.attachShadow({ mode: "open" }) : popHost;
    var style2 = document.createElement("style");
    style2.textContent = CSS;
    popRoot.appendChild(style2);
    popRoot.appendChild(pop);
    btn.addEventListener("click", function (e) { e.stopPropagation(); pop.classList.contains("open") ? close() : open(); });
    pop.addEventListener("click", function (e) {
      var a = e.target.closest ? e.target.closest("a.i") : null;
      if (a) { e.preventDefault(); close(); go(+a.getAttribute("data-i")); }
    });
    document.addEventListener("click", function (e) { if (e.target !== host && e.target !== popHost) close(); });
    window.addEventListener("resize", function () { if (pop.classList.contains("open")) place(); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") return close();
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.code === "KeyW") { e.preventDefault(); pop.classList.contains("open") ? close() : open(); }
      else if (/^Digit[1-9]$/.test(e.code)) { e.preventDefault(); go(+e.code.slice(5) - 1); }
    });
  }
  function start() { load().then(build).catch(function () { /* Wodan.exe isn't running: show nothing */ }); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
