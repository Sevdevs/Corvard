/* Elucetic app switcher, shared by every Elucetic app. Served by the Elucetic control
 * centre (Elucetic.exe) at http://127.0.0.1:8760/nav.js. An app includes it with
 *   <script src="http://127.0.0.1:8760/nav.js" async></script>
 * and, optionally, an element with id "elucetic-switcher" where the button
 * should go (otherwise it floats in the bottom-left corner). If Elucetic.exe
 * isn't running, the script simply doesn't load and nothing is shown.
 * Shortcut: Alt+W opens it; Alt+1 to Alt+9 jump straight to an app.
 */
(function () {
  "use strict";
  if (window.__eluceticSwitcher) return;
  window.__eluceticSwitcher = true;
  var HOME = "http://127.0.0.1:8760";
  var ICON = {
    home: '<svg viewBox="-2 0 122 122" fill="#fff" aria-hidden="true"><path d="M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z"/><path d="M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z"/><path d="M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z"/><path d="M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z"/><path d="M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z"/></svg>',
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
    var html = '<div class="h">Elucetic apps</div>';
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
    var slot = document.getElementById("elucetic-switcher");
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
    btn.title = "Switch between Elucetic apps (Alt+W)";
    btn.setAttribute("aria-haspopup", "true");
    btn.setAttribute("aria-expanded", "false");
    var cur = current();
    btn.innerHTML = '<span class="m">' + ICON.home + "</span>" + (cur && cur.id !== "home" ? "Apps" : "Elucetic") +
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
  function start() { load().then(build).catch(function () { /* Elucetic.exe isn't running: show nothing */ }); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
