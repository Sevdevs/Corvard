package main

const pageHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Wodan Console</title>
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
<header><div class="mark">W</div><b>Wodan Console</b><span class="hint">serial console for switches and routers</span>
<span class="state" id="state"><span class="dot"></span>Not connected</span><span id="wodan-switcher" style="margin-left:12px"></span></header>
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
<div id="log" class="hint">Everything the switch sends is saved to a log file next to Wodan Console while connected.</div>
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
  if (r.status === 403) { location.reload(); throw new Error("reloading"); } // Wodan was restarted: get its new page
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
