package main

const pageHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Elucetic Console</title><link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9Ii0yIDAgMTIyIDEyMiIgZmlsbD0iIzliODBmZiI+PHBhdGggZD0iTTE3LjAgODguNUwxNi44IDg0LjNMMTYuOCA4MC4xTDE2LjggNzUuOUwxNi44IDcxLjhMMTcuMCA2Ny43TDE3LjIgNjMuNkwxNy41IDU5LjVMMTcuOSA1NS40TDE4LjMgNTEuNEwxOC44IDQ3LjRMMTkuMyA0My4zTDE5LjkgMzkuM0wyMC42IDM1LjNMMjEuNCAzMS4zQTcuNSA3LjUgMCAwIDAgNi42IDI4LjdMNi4wIDMzLjJMNS42IDM3LjZMNS4zIDQyLjBMNS4yIDQ2LjRMNS4xIDUwLjhMNS4yIDU1LjFMNS41IDU5LjVMNS45IDYzLjlMNi40IDY4LjJMNy4xIDcyLjVMNy45IDc2LjhMOC44IDgxLjFMOS45IDg1LjNMMTEuMCA4OS41QTMuMCAzLjAgMCAwIDAgMTcuMCA4OC41WiIvPjxwYXRoIGQ9Ik0yNy4wIDkxLjdMMjkuMCA4Ni4xTDMxLjAgODAuNUwzMy4xIDc1LjBMMzUuMyA2OS42TDM3LjYgNjQuMkw0MC4wIDU4LjlMNDIuNCA1My42TDQ1LjAgNDguNEw0Ny43IDQzLjJMNTAuNCAzOC4xTDUzLjMgMzMuMUw1Ni4yIDI4LjBMNTkuMiAyMy4xTDYyLjMgMTguMkE4LjIgOC4yIDAgMCAwIDQ4LjEgOS45TDQ1LjMgMTUuM0w0Mi42IDIwLjlMNDAuMSAyNi40TDM3LjcgMzIuMEwzNS40IDM3LjdMMzMuMyA0My40TDMxLjMgNDkuMUwyOS41IDU0LjlMMjcuNyA2MC43TDI2LjIgNjYuNUwyNC43IDcyLjRMMjMuNCA3OC4zTDIyLjIgODQuM0wyMS4yIDkwLjNBMy4wIDMuMCAwIDAgMCAyNy4wIDkxLjdaIi8+PHBhdGggZD0iTTM1LjIgOTguM0wzOS4zIDkzLjRMNDMuNSA4OC41TDQ3LjggODMuOEw1Mi4yIDc5LjJMNTYuNyA3NC43TDYxLjIgNzAuM0w2NS44IDY1LjlMNzAuNSA2MS43TDc1LjMgNTcuNkw4MC4xIDUzLjZMODUuMSA0OS43TDkwLjEgNDUuOUw5NS4yIDQyLjJMMTAwLjQgMzguNkE4LjUgOC41IDAgMCAwIDkwLjEgMjUuMUw4NS4xIDI5LjRMODAuMSAzMy45TDc1LjMgMzguNEw3MC42IDQzLjFMNjYuMCA0Ny44TDYxLjUgNTIuN0w1Ny4yIDU3LjZMNTMuMCA2Mi42TDQ4LjkgNjcuOEw0NC45IDczLjBMNDEuMSA3OC4zTDM3LjQgODMuOEwzMy44IDg5LjNMMzAuMyA5NC45QTMuMCAzLjAgMCAwIDAgMzUuMiA5OC4zWiIvPjxwYXRoIGQ9Ik00MC4yIDEwNy4wTDQ1LjEgMTA0LjNMNTAuMSAxMDEuNkw1NS4xIDk5LjFMNjAuMSA5Ni43TDY1LjEgOTQuNEw3MC4yIDkyLjJMNzUuMyA5MC4yTDgwLjUgODguMkw4NS43IDg2LjRMOTAuOSA4NC44TDk2LjIgODMuMkwxMDEuNSA4MS43TDEwNi44IDgwLjRMMTEyLjIgNzkuMkE4LjIgOC4yIDAgMCAwIDEwNy45IDYzLjJMMTAyLjMgNjUuMUw5Ni44IDY3LjFMOTEuMyA2OS4zTDg1LjkgNzEuNUw4MC42IDc0LjBMNzUuNCA3Ni42TDcwLjMgNzkuM0w2NS4yIDgyLjFMNjAuMiA4NS4xTDU1LjQgODguM0w1MC42IDkxLjVMNDUuOSA5NC45TDQxLjMgOTguNUwzNi43IDEwMi4xQTMuMCAzLjAgMCAwIDAgNDAuMiAxMDcuMFoiLz48cGF0aCBkPSJNNDEuNyAxMTcuMEw0NS45IDExNi40TDUwLjEgMTE2LjBMNTQuMiAxMTUuNkw1OC4zIDExNS4zTDYyLjQgMTE1LjJMNjYuNSAxMTUuMUw3MC42IDExNS4xTDc0LjYgMTE1LjFMNzguNyAxMTUuM0w4Mi43IDExNS42TDg2LjcgMTE1LjlMOTAuNyAxMTYuM0w5NC44IDExNi44TDk4LjggMTE3LjRBNy41IDcuNSAwIDAgMCAxMDAuOCAxMDIuNkw5Ni4zIDEwMi4yTDkxLjggMTAxLjlMODcuNCAxMDEuOEw4Mi45IDEwMS45TDc4LjUgMTAyLjFMNzQuMSAxMDIuNUw2OS43IDEwMy4xTDY1LjQgMTAzLjhMNjEuMSAxMDQuNkw1Ni44IDEwNS43TDUyLjYgMTA2LjhMNDguNCAxMDguMUw0NC4yIDEwOS42TDQwLjEgMTExLjJBMy4wIDMuMCAwIDAgMCA0MS43IDExNy4wWiIvPjwvc3ZnPg==">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0c0b14;--panel:#15131f;--panel2:#1d1a2b;--line:#2b2740;--text:#ece9f6;--weak:#a29cbc;--hint:#6f6a88;--brand:#7c5cff;--ok:#2fbf71;--bad:#ff4d6d;--warn:#f0b429}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--text);font:14px/1.5 "Segoe UI",system-ui,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:12px 18px;border-bottom:1px solid var(--line);background:var(--panel)}
.mark{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#8a6bff,#5531e0);display:grid;place-items:center;font-weight:800}
header b{font-size:16px}.state{margin-left:auto;font-size:13px;color:var(--weak)}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--hint);margin-right:6px}.dot.on{background:var(--ok)}
main{display:grid;grid-template-columns:330px 1fr;height:calc(100% - 55px)}
aside{border-right:1px solid var(--line);padding:16px;overflow:auto;background:var(--panel)}
h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--weak);margin:16px 0 8px}h3:first-child{margin-top:0}
select,button,input{font:inherit;color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:7px 10px}
button{cursor:pointer}button.primary{background:var(--brand);border-color:var(--brand);font-weight:600}button:disabled{opacity:.5;cursor:default}
.row{display:flex;gap:8px;align-items:center;margin-bottom:8px}.grow{flex:1;min-width:0}
.dev{padding:7px 9px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px;font-size:12.5px}.dev b{font-weight:600}.dev .s{color:var(--weak)}.dev.bad{border-color:var(--bad)}.dev.bad .s{color:var(--bad)}.dev.port{border-color:var(--ok)}
.hint{color:var(--hint);font-size:12px}.err{color:var(--bad);font-size:13px;margin:6px 0}
section{display:flex;flex-direction:column;min-width:0}
.tools{display:flex;gap:6px;flex-wrap:wrap;padding:10px 14px;border-bottom:1px solid var(--line);background:var(--panel)}
#term{flex:1;margin:0;padding:14px 16px;overflow:auto;font:13.5px/1.35 Consolas,"Cascadia Mono","DejaVu Sans Mono",monospace;white-space:pre-wrap;word-break:break-all;outline:none;background:#08070d}
#term:focus{box-shadow:inset 0 0 0 1px var(--brand)}.cur{background:var(--text);color:#08070d}
.cmd{display:flex;gap:8px;padding:10px 14px;border-top:1px solid var(--line);background:var(--panel)}
#line{flex:1;font-family:Consolas,monospace}
</style></head><body>
<header><div class="mark"><svg width="18" height="18" viewBox="-2 0 122 122" fill="#fff" aria-hidden="true"><path d="M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z"/><path d="M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z"/><path d="M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z"/><path d="M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z"/><path d="M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z"/></svg></div><b>Elucetic Console</b><span class="hint">serial console for switches and routers</span>
<span class="state" id="state"><span class="dot"></span>Not connected</span><span id="elucetic-switcher" style="margin-left:12px"></span></header>
<main><aside>
<h3>Connect</h3>
<div class="row"><select id="port" class="grow"></select><button id="refresh" title="Look for ports again">↻</button></div>
<div class="row"><select id="baud" class="grow"><option>9600</option><option>19200</option><option>38400</option><option>57600</option><option>115200</option></select>
<button id="connect" class="primary">Connect</button><button id="disconnect" disabled>Disconnect</button></div>
<div class="hint">Cisco default: 9600 baud, 8 data bits, no parity, 1 stop bit, no flow control.</div>
<div id="openErr" class="err"></div>
<h3>What Windows sees</h3>
<div id="diag" class="hint">Checking…</div>
<h3>Session log</h3>
<div id="log" class="hint">Everything the switch sends is saved to a log file next to Elucetic Console while connected.</div>
</aside>
<section>
<div class="tools">
<button data-k="\r">Enter</button><button data-k=" ">Space (more)</button><button data-k="?">?</button><button data-k="\t">Tab</button>
<button data-k="\u0003">Ctrl+C</button><button data-k="\u001a">Ctrl+Z</button><button data-k="\u001e">Ctrl+Shift+6</button>
<button id="brk" title="Send a serial break (used for password recovery on some devices)">Break</button><button id="clear">Clear screen</button>
</div>
<pre id="term" tabindex="0"></pre>
<form class="cmd" id="cmdf"><input id="line" autocomplete="off" spellcheck="false" placeholder="Type a command and press Enter (or click the black area and type directly)"><button class="primary">Send</button></form>
</section></main>
<script>
const TOKEN = "{{TOKEN}}";
const $ = s => document.querySelector(s);
async function api(path, opts = {}) {
  const r = await fetch(path, {...opts, headers: {"X-Token": TOKEN, ...(opts.headers || {})}});
  if (r.status === 403) { location.reload(); throw new Error("reloading"); } // Elucetic was restarted: get its new page
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
/* terminal: lines with a cursor; understands CR, LF, backspace and strips escape codes */
let lines = [[]], col = 0, esc = "";
function feed(s) {
  for (const ch of s) {
    if (esc) { esc += ch; if (/^\x1b(\[[0-9;?]*[@-~]|[^\[])$/.test(esc) || esc.length > 16) esc = ""; continue; }
    if (ch === "\x1b") { esc = ch; continue; }
    const row = lines[lines.length - 1];
    if (ch === "\n") { lines.push([]); col = 0; }
    else if (ch === "\r") { col = 0; }
    else if (ch === "\b") { col = Math.max(0, col - 1); }
    else if (ch < " " || ch === "\x7f") { }
    else { row[col] = ch; col++; }
  }
  if (lines.length > 6000) lines = lines.slice(-5000);
  render();
}
function render() {
  const t = $("#term"), atEnd = t.scrollTop + t.clientHeight >= t.scrollHeight - 30;
  const last = lines[lines.length - 1];
  const before = lines.slice(0, -1).map(r => Array.from(r, c => c || " ").join("")).join("\n");
  const head = Array.from(last.slice(0, col), c => c || " ").join(""), cur = last[col] || " ", tail = Array.from(last.slice(col + 1), c => c || " ").join("");
  t.textContent = "";
  t.append(document.createTextNode((before ? before + "\n" : "") + head));
  const c = document.createElement("span"); c.className = "cur"; c.textContent = cur; t.append(c);
  t.append(document.createTextNode(tail));
  if (atEnd) t.scrollTop = t.scrollHeight;
}
let next = -1;
async function poll() {
  for (;;) {
    try { const r = await api("/api/output?from=" + next); if (r.data) feed(r.data); next = r.next; }
    catch (e) { await new Promise(r => setTimeout(r, 2000)); }
  }
}
const send = s => api("/api/send", {method: "POST", body: s}).then(r => { if (!r.ok) $("#openErr").textContent = r.error; });
/* type directly into the black area, like a real terminal */
$("#term").addEventListener("keydown", e => {
  const k = e.key, map = {Enter: "\r", Backspace: "\b", Tab: "\t", Escape: "\x1b", ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D", Delete: "\x7f"};
  let s = null;
  if (e.ctrlKey && k.length === 1 && /[a-z]/i.test(k)) s = String.fromCharCode(k.toUpperCase().charCodeAt(0) - 64);
  else if (e.ctrlKey && e.shiftKey && k === "^") s = "\x1e";
  else if (map[k]) s = map[k];
  else if (k.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) s = k;
  if (s !== null) { e.preventDefault(); send(s); }
});
$("#term").addEventListener("paste", e => { e.preventDefault(); send(e.clipboardData.getData("text").replace(/\r?\n/g, "\r")); });
$("#cmdf").addEventListener("submit", e => { e.preventDefault(); send($("#line").value + "\r"); $("#line").value = ""; });
document.querySelectorAll("[data-k]").forEach(b => b.addEventListener("click", () => send(JSON.parse('"' + b.dataset.k + '"'))));
$("#brk").addEventListener("click", () => api("/api/break", {method: "POST"}));
$("#clear").addEventListener("click", () => { lines = [[]]; col = 0; render(); });
async function loadPorts() {
  const r = await api("/api/ports");
  const sel = $("#port"), keep = sel.value;
  sel.innerHTML = r.ports && r.ports.length ? r.ports.map(p => '<option value="' + p.name + '">' + p.name + ' (' + p.device.replace(/^\\Device\\/, "") + ')</option>').join("") : '<option value="">No COM ports found</option>';
  if (keep) sel.value = keep;
  $("#connect").disabled = !(r.ports && r.ports.length);
}
const esc_ = s => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
async function loadDiag() {
  const r = await api("/api/diag");
  const d = [].concat(r.devices || []);
  if (r.error) { $("#diag").innerHTML = '<div class="err">' + esc_(r.error) + "</div>"; return; }
  const rel = d.filter(x => x.Class === "Ports" || x.Status !== "OK" || /usb serial|cdc|cisco|console|com\d/i.test(x.FriendlyName || ""));
  $("#diag").innerHTML = rel.length ? rel.map(x => '<div class="dev ' + (x.Status !== "OK" ? "bad" : x.Class === "Ports" ? "port" : "") + '"><b>' + esc_(x.FriendlyName || x.InstanceId) + '</b><div class="s">' + esc_(x.Class || "no class") + " · " + esc_(x.Status) + (x.Problem && x.Problem !== "CM_PROB_NONE" ? " · " + esc_(x.Problem) : "") + '</div><div class="hint">' + esc_(x.InstanceId) + "</div></div>").join("")
    : "No serial or console devices are connected. Check the cable (some mini-USB cables only charge) and that the switch is on.";
}
async function loadState() {
  const s = await api("/api/state");
  $("#state").innerHTML = '<span class="dot' + (s.connected ? " on" : "") + '"></span>' + (s.connected ? "Connected to " + esc_(s.port) + " at " + s.baud + " baud" : "Not connected");
  $("#connect").disabled = s.connected; $("#disconnect").disabled = !s.connected;
  if (s.log) $("#log").innerHTML = 'Saving to <span style="font-family:Consolas,monospace;word-break:break-all">' + esc_(s.log) + "</span>";
  if (s.error) $("#openErr").textContent = s.error;
}
$("#refresh").addEventListener("click", () => { loadPorts(); loadDiag(); });
$("#connect").addEventListener("click", async () => {
  $("#openErr").textContent = "";
  const r = await api("/api/open", {method: "POST", body: JSON.stringify({port: $("#port").value, baud: +$("#baud").value})});
  if (!r.ok) $("#openErr").textContent = r.error;
  await loadState(); $("#term").focus();
});
$("#disconnect").addEventListener("click", async () => { await api("/api/close", {method: "POST"}); loadState(); });
loadPorts(); loadDiag(); loadState(); poll();
setInterval(() => { loadState(); if (!$("#connect").disabled) loadPorts(); }, 4000);
setInterval(loadDiag, 8000);
</script><script src="http://127.0.0.1:8760/nav.js" async></script></body></html>`
