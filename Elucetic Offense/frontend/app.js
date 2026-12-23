"use strict";

/* ===================================================================== *
 *  Elucetic front end - vanilla JS single-page app, live via SSE.
 * ===================================================================== */

const TOKEN = document.querySelector('meta[name="elucetic-token"]').content;
const VERSION = document.querySelector('meta[name="elucetic-version"]').content;

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)" };
const REVIEW = { open: "Open", confirmed: "Confirmed", false_positive: "False positive", accepted_risk: "Accepted risk", resolved: "Resolved" };
const ACTIVE = ["queued", "running"];

const state = {
  page: "dashboard",
  scans: [], engines: [], engagements: [], findings: [], assets: [], audit: [],
  summary: null, health: null,
  schedules: [], queue: null, settings: null, exploitRuns: [],
  scanFilter: "all", scanQuery: "",
  ff: { severity: new Set(), status: "open", engine: "", q: "" },
  selected: new Set(),
  assetQuery: "",
  exploit: null, reportScanId: "",
  drawer: null, // {type:'scan'|'finding', id, tab}
  logTimer: null,
  priorities: null, intel: null, integrity: null, anchorResult: null,
  ffSort: "priority",
};

/* ---- icons ----------------------------------------------------------- */
const I = (d, extra = "") => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ${extra}>${d}</svg>`;
const ICON = {
  dashboard: I('<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>'),
  scans: I('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>'),
  findings: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4M12 16h.01"/>'),
  assets: I('<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>'),
  engagements: I('<path d="M9 12l2 2 4-4"/><path d="M5 3h14a1 1 0 0 1 1 1v16l-4-2-4 2-4-2-4 2V4a1 1 0 0 1 1-1z"/>'),
  tools: I('<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/>'),
  audit: I('<path d="M4 6h16M4 12h16M4 18h10"/>'),
  schedules: I('<rect x="3" y="4.5" width="18" height="16" rx="2"/><path d="M3 9h18M8 2.5v4M16 2.5v4M12 13v3l2 1"/>'),
  queue: I('<path d="M4 6h16M4 12h10M4 18h7"/><circle cx="18" cy="15" r="3"/><path d="M18 13.5V15l1 .8"/>'),
  settings: I('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>'),
  plus: I('<path d="M12 5v14M5 12h14"/>'),
  trash: I('<path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M6 7l1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13"/>'),
  pause: I('<rect x="7" y="5" width="3.5" height="14" rx="1"/><rect x="13.5" y="5" width="3.5" height="14" rx="1"/>'),
  bell: I('<path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0"/>'),
  x: I('<path d="M18 6L6 18M6 6l12 12"/>'),
  check: I('<path d="M5 12l5 5L20 7"/>', 'stroke-width="3"'),
  stop: I('<rect x="6" y="6" width="12" height="12" rx="2"/>'),
  download: I('<path d="M12 4v12M6 10l6 6 6-6M4 20h16"/>'),
  refresh: I('<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>'),
  search: I('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>'),
  shieldOk: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/>'),
  shieldBad: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M10 10l4 4M14 10l-4 4"/>'),
  info: I('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'),
  sun: I('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: I('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>'),
  play: I('<path d="M7 4l13 8-13 8z"/>'),
  exploit: I('<circle cx="12" cy="12" r="8"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/><circle cx="12" cy="12" r="2.5"/>'),
  report: I('<path d="M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>'),
  // engine icons
  subfinder: I('<circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/>'),
  nmap: I('<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M7 20h10M12 16v4M7 8h2M11 8h2M15 8h2M7 12h2M11 12h2"/>'),
  httpx: I('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
  nuclei: I('<circle cx="12" cy="12" r="2"/><ellipse cx="12" cy="12" rx="9" ry="3.5"/><ellipse cx="12" cy="12" rx="9" ry="3.5" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9" ry="3.5" transform="rotate(120 12 12)"/>'),
  ffuf: I('<path d="M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4z"/><path d="M14 17h6M17 14v6"/>'),
  dnsx: I('<path d="M12 3C7 7 7 17 12 21M12 3c5 4 5 14 0 18M3 12h18M4.5 7.5h15M4.5 16.5h15"/>'),
  katana: I('<path d="M3 21l8-8M14 4l6 6-9 2-3-3z"/><path d="M4 20l3-1"/>'),
  sslyze: I('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
  gowitness: I('<rect x="3" y="6" width="18" height="13" rx="2"/><circle cx="12" cy="12.5" r="3.5"/><path d="M8 6l1.5-2h5L16 6"/>'),
  zap: I('<path d="M13 2L4 14h6l-1 8 9-12h-6z"/>'),
  metasploit: I('<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 7v10M7 9.5v5M17 9.5v5"/>'),
};

/* ---- helpers --------------------------------------------------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
// Today on this PC's calendar (toISOString would give the UTC day).
const localDay = (d = new Date()) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function timeAgo(iso) {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
function when(iso) {
  return iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—";
}
function duration(a, b) {
  if (!a) return "—";
  const s = Math.max(0, ((b ? new Date(b) : new Date()) - new Date(a)) / 1000);
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
}
const engineName = id => (state.engines.find(e => e.id === id) || {}).name || id;
const sevBadge = s => `<span class="badge sev sev-${esc(s)}"><span class="dot"></span>${esc(s)}</span>`;
const TIER_ORDER = { P1: 0, P2: 1, P3: 2, P4: 3 };
const tierBadge = p => p ? `<span class="badge tier tier-${esc(p.tier)}" title="Priority score ${p.score}/100">${esc(p.tier)} · ${esc(p.label)}</span>`
  : `<span class="badge" title="Triaged out of the priority list">—</span>`;
const owaspBadge = c => (c && c.owasp)
  ? `<span class="badge owasp" title="${esc(c.owasp.name)}">${esc(c.owasp.id)}</span>${c.popia ? `<span class="badge popia-dot" title="Personal information at risk — POPIA Condition 7">POPIA</span>` : ""}`
  : "";
function complianceBox(c) {
  if (!c || !c.mapped) return "";
  const iso = c.iso27001.length ? `<dt>ISO 27001</dt><dd>${c.iso27001.map(i => esc(i.id) + " " + esc(i.name)).join("<br>")}</dd>` : "";
  const cwe = c.cwe.length ? `<dt>CWE</dt><dd>${c.cwe.map(esc).join(", ")}</dd>` : "";
  const popia = c.popia ? `<dt>POPIA</dt><dd><span class="badge popia-dot">${esc(c.popia.condition)}</span><div class="hint" style="margin-top:4px">${esc(c.popia.note)}</div></dd>` : "";
  return `<div class="section-title">Compliance</div><dl class="kv">${c.owasp ? `<dt>OWASP</dt><dd>${esc(c.owasp.id)} ${esc(c.owasp.name)}</dd>` : ""}${cwe}${iso}${popia}</dl>`;
}
function fmtPct(v) {
  const x = v * 100;
  if (x >= 99.9 && x < 100) return `${x.toFixed(3).replace(/\.?0+$/, "")}%`;
  return x >= 1 ? `${x.toFixed(1)}%` : `${x.toFixed(2)}%`;
}
function signalChips(p) {
  if (!p) return "";
  const s = p.signals || {};
  const out = [];
  if (s.exploit_confirmed) out.push(`<span class="sig sig-exploit">Exploit confirmed</span>`);
  if (s.scan_verified) out.push(`<span class="sig sig-verified">ZAP-verified</span>`);
  if (s.kev) out.push(`<span class="sig sig-kev">CISA KEV</span>`);
  if (s.ransomware) out.push(`<span class="sig sig-kev">Ransomware use</span>`);
  if (s.epss != null) out.push(`<span class="sig">EPSS ${fmtPct(s.epss)}</span>`);
  return out.join("");
}
function priorityCompare(a, b) {
  const pa = a.priority, pb = b.priority;
  const ta = pa ? TIER_ORDER[pa.tier] : 9, tb = pb ? TIER_ORDER[pb.tier] : 9;
  if (ta !== tb) return ta - tb;
  const sa = pa ? pa.score : -1, sb = pb ? pb.score : -1;
  if (sa !== sb) return sb - sa;
  const so = SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  return so || b.id - a.id;
}
const statusBadge = s => `<span class="badge st-${esc(s)}"><span class="dot"></span>${esc(String(s).replace("_", " "))}</span>`;

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: { "X-Elucetic-Token": TOKEN } };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const res = await fetch(`/api${path}`, init);
  if (res.status === 204) return null;  // done, nothing to say (a deleted schedule)
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    let msg = data && data.detail ? data.detail : `Request failed (${res.status})`;
    if (Array.isArray(msg)) msg = msg.map(d => d.msg).join("; ");
    throw new Error(msg);
  }
  return data;
}

function toast(msg, kind = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.innerHTML = `${kind === "bad" ? ICON.shieldBad : ICON.check}<span>${esc(msg)}</span>`;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("leave"); setTimeout(() => el.remove(), 260); }, kind === "bad" ? 6000 : 3500);
}

/* ---- navigation -------------------------------------------------------- */
const PAGES = [
  { id: "dashboard", label: "Dashboard", sub: "Overview of the engagement: recon, findings and tool readiness" },
  { section: "Recon & Scan" },
  { id: "scans", label: "Scans", sub: "Every scan is checked against an active engagement before any tool runs" },
  { id: "schedules", label: "Schedules", sub: "Recurring scans that re-check scope every time they fire" },
  { id: "queue", label: "Queue", sub: "What is running now, what is waiting, and how much capacity is left" },
  { id: "findings", label: "Findings", sub: "Normalised results from every tool, worst first" },
  { id: "assets", label: "Assets", sub: "Hosts, services and URLs observed during authorised scans" },
  { section: "Exploit" },
  { id: "exploit", label: "Exploit", sub: "Operator-driven verification and exploitation of confirmed, in-scope findings" },
  { section: "Report" },
  { id: "report", label: "Reports", sub: "Generate client-ready reports from a completed scan" },
  { section: "Governance" },
  { id: "engagements", label: "Engagements", sub: "Written authorisations that define what may be scanned" },
  { id: "audit", label: "Audit log", sub: "Scope decisions and scan lifecycle events" },
  { section: "Configuration" },
  { id: "tools", label: "Tools", sub: "The tools Elucetic orchestrates" },
  { id: "settings", label: "Settings", sub: "Integrations, notifications and report branding" },
];

function renderNav() {
  const active = state.scans.filter(s => ACTIVE.includes(s.status)).length;
  const open = state.summary ? state.summary.by_review_status.open || 0 : 0;
  const counts = { scans: active || "", findings: open || "" };
  $("#nav").innerHTML = PAGES.map(p => p.section
    ? `<div class="nav-section">${esc(p.section)}</div>`
    : `<button class="nav-item ${state.page === p.id ? "active" : ""}" data-page="${p.id}">${ICON[p.id]}<span>${esc(p.label)}</span>${counts[p.id] ? `<span class="count">${counts[p.id]}</span>` : ""}</button>`
  ).join("");
}

function go(page) {
  state.page = page;
  const meta = PAGES.find(p => p.id === page);
  $("#pageTitle").textContent = meta.label;
  $("#pageSub").textContent = meta.sub;
  $$(".page").forEach(el => el.classList.toggle("active", el.id === `page-${page}`));
  renderNav();
  renderTopActions();
  RENDER[page]();
  LOAD[page] && LOAD[page]().catch(e => toast(e.message, "bad"));
  $("#content").scrollTop = 0;
}

function renderTopActions() {
  const el = $("#topActions");
  if (state.page === "engagements") el.innerHTML = `<button class="btn btn-primary" id="newEngBtn">${ICON.plus}New engagement</button>`;
  else if (state.page === "tools") el.innerHTML = `<button class="btn" id="refreshTools">${ICON.refresh}Re-check tools</button>`;
  else if (state.page === "schedules") el.innerHTML = `<button class="btn btn-primary" id="newScheduleBtn">${ICON.plus}New schedule</button>`;
  else if (state.page === "queue") el.innerHTML = `<button class="btn" id="refreshQueue">${ICON.refresh}Refresh</button>`;
  else if (state.page === "settings") el.innerHTML = `<button class="btn" id="testIntegrations">${ICON.bell}Send test notification</button>`;
  else el.innerHTML = "";
}

/* ---- data loading ------------------------------------------------------ */
async function loadScans() { state.scans = await api("/scans"); }
async function loadEngines() { state.engines = await api("/engines"); }
async function loadEngagements() { state.engagements = await api("/engagements"); }
async function loadSummary() { state.summary = await api("/findings/summary"); }
async function loadPriorities() { try { state.priorities = await api("/priorities?limit=6"); } catch (e) { state.priorities = null; } }
async function loadIntel() { try { state.intel = await api("/intel/status"); } catch (e) { state.intel = null; } }
async function loadIntegrity() { try { state.integrity = await api("/integrity"); } catch (e) { state.integrity = null; } }
async function loadCompliance() { try { state.compliance = await api("/compliance"); } catch (e) { state.compliance = null; } }

async function loadFindings() {
  const p = new URLSearchParams();
  if (state.ff.severity.size) p.set("severity", [...state.ff.severity].join(","));
  if (state.ff.status) p.set("review_status", state.ff.status);
  if (state.ff.engine) p.set("engine", state.ff.engine);
  if (state.ff.q) p.set("q", state.ff.q);
  state.findings = await api(`/findings?${p}`);
}

const LOAD = {
  dashboard: async () => { await Promise.all([loadScans(), loadSummary(), loadEngagements(), loadPriorities(), loadIntegrity(), loadCompliance()]); renderDashboard(); renderNav(); },
  scans: async () => { await loadScans(); renderScans(); },
  findings: async () => { await Promise.all([loadFindings(), loadSummary()]); renderFindings(); renderNav(); },
  assets: async () => { state.assets = await api("/assets" + (state.assetQuery ? `?q=${encodeURIComponent(state.assetQuery)}` : "")); renderAssets(); },
  engagements: async () => { await loadEngagements(); renderEngagements(); },
  tools: async () => { await loadEngines(); renderTools(); },
  audit: async () => { state.audit = await api("/audit"); renderAudit(); },
  exploit: async () => {
    await loadScans();
    const q = state.reportScanId ? `?scan_id=${state.reportScanId}` : "";
    const [plan, runs] = await Promise.all([
      api("/exploit/plan" + q),
      api("/exploit/runs" + (state.reportScanId ? `?scan_id=${state.reportScanId}` : "")),
    ]);
    state.exploit = plan;
    state.exploitRuns = runs;
    renderExploit();
    watchExploits();
  },
  report: async () => { await loadScans(); renderReport(); },
  schedules: async () => { await Promise.all([loadSchedules(), loadEngines()]); renderSchedules(); },
  queue: async () => { state.queue = await api("/queue"); renderQueue(); watchExploits(); },
  settings: async () => { const [st] = await Promise.all([api("/settings"), loadIntel(), loadIntegrity()]); state.settings = st; renderSettings(); },
};

async function loadSchedules() { state.schedules = await api("/schedules"); }

/* ---- shared fragments -------------------------------------------------- */
function scanProgressText(scan) {
  if (!ACTIVE.includes(scan.status)) {
    return scan.status === "completed" ? `Finished in ${duration(scan.started_at, scan.finished_at)}` : (scan.error || "").split("\n")[0];
  }
  if (scan.status === "queued") return "Waiting for a worker…";
  const running = (scan.runs || []).filter(r => r.status === "running");
  if (!running.length) return "Preparing…";
  return running.map(r => `${engineName(r.engine)}: ${r.progress_label || "running"}`).join(" · ");
}

function progressClass(status) {
  if (ACTIVE.includes(status)) return "live";
  if (status === "completed") return "done";
  if (["failed", "interrupted"].includes(status)) return "bad";
  if (["partial", "timed_out"].includes(status)) return "warn";
  return "";
}

function scanItem(scan, i = 0) {
  return `<div class="scan-item" data-scan="${esc(scan.id)}" style="animation-delay:${Math.min(i, 8) * 30}ms">
    <div style="min-width:0">
      <div class="scan-target">${esc(scan.target)}</div>
      <div class="engine-tags">${(scan.engines || []).map(e => `<span class="engine-tag">${esc(engineName(e))}</span>`).join("")}</div>
      <div style="margin-top:8px"><div class="progress ${progressClass(scan.status)}"><i style="width:${scan.status === "completed" ? 100 : scan.progress}%"></i></div></div>
      <div class="cell-sub" style="margin-top:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(scanProgressText(scan))}</div>
    </div>
    <div class="hide-sm">${statusBadge(scan.status)}</div>
    <div class="hide-sm cell-sub">${esc(timeAgo(scan.created_at))}<br>${scan.findings_count ?? 0} findings</div>
    <div class="row">${ACTIVE.includes(scan.status) ? `<button class="btn btn-sm btn-danger" data-stop="${esc(scan.id)}">${ICON.stop}Stop</button>` : `<span class="badge">${scan.progress}%</span>`}</div>
  </div>`;
}

function emptyState(icon, title, body, action = "") {
  return `<div class="empty">${ICON[icon] || ICON.info}<div style="font-weight:600;color:var(--text);margin-bottom:4px">${esc(title)}</div><div>${body}</div>${action ? `<div style="margin-top:14px">${action}</div>` : ""}</div>`;
}

/* ---- dashboard --------------------------------------------------------- */
function renderDashboard() {
  const el = $("#page-dashboard");
  const active = state.scans.filter(s => ACTIVE.includes(s.status)).length;
  const sev = state.summary ? state.summary.by_severity : null;
  const total = sev ? Object.values(sev).reduce((a, b) => a + b, 0) : 0;
  const urgent = sev ? sev.critical + sev.high : 0;
  const now = localDay();
  const liveEng = state.engagements.filter(e => e.active && (!e.end_date || e.end_date >= now) && (!e.start_date || e.start_date <= now)).length;
  const h = state.health;
  const svc = (ok, label, detail) => `<div class="row" style="justify-content:space-between;padding:6px 0"><span class="row"><span class="status-dot ${ok ? "ok" : "bad"}"></span>${label}</span><span class="hint">${esc(detail || (ok ? "Online" : "Unavailable"))}</span></div>`;

  el.innerHTML = `
    <div class="grid grid-4">
      <div class="card stat" style="--glow:rgba(109,74,255,.25)"><div class="stat-label">${ICON.scans}Active scans</div><div class="stat-value">${active}</div><div class="stat-foot">${Math.max(state.scans.length, state.summary && state.summary.scans_total || 0)} total</div></div>
      <div class="card stat" style="--glow:rgba(240,70,107,.22)"><div class="stat-label">${ICON.findings}Critical &amp; high</div><div class="stat-value">${sev ? urgent : "—"}</div><div class="stat-foot">Excluding resolved and false positives</div></div>
      <div class="card stat" style="--glow:rgba(59,167,224,.2)"><div class="stat-label">${ICON.audit}All findings</div><div class="stat-value">${sev ? total : "—"}</div><div class="stat-foot">${state.summary ? state.summary.by_review_status.open : 0} awaiting review</div></div>
      <div class="card stat" style="--glow:rgba(31,191,143,.2)"><div class="stat-label">${ICON.engagements}Live engagements</div><div class="stat-value">${liveEng}</div><div class="stat-foot">Authorising scans today</div></div>
    </div>
    ${fixFirstCard()}
    <div class="grid grid-2" style="margin-top:16px;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr)">
      <div class="card">
        <div class="card-title">Recent scans<span class="spacer"></span><button class="btn btn-sm btn-ghost" data-go="scans">View all</button></div>
        ${state.scans.length ? state.scans.slice(0, 5).map(scanItem).join("") : emptyState("scans", "No scans yet", "Add an engagement, then start your first scan.", `<button class="btn btn-primary" data-newscan>${ICON.plus}New scan</button>`)}
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-title">Findings by severity<span class="spacer"></span><button class="btn btn-sm btn-ghost" data-go="findings">Open</button></div>
          <div class="sevbar">${total ? SEVERITIES.map(s => `<span style="flex-grow:${sev[s]};background:${SEV_COLOR[s]}"></span>`).join("") : ""}</div>
          <div class="sev-legend">${SEVERITIES.map(s => `<div data-sev="${s}"><b>${sev ? sev[s] : "—"}</b><small><i style="background:${SEV_COLOR[s]}"></i>${s}</small></div>`).join("")}</div>
        </div>
        <div class="card">
          <div class="card-title">System</div>
          ${h ? svc(h.database, "Database", h.detail.database) + svc(h.queue, "Task queue", h.detail.queue) + svc(h.worker, "Scan worker", h.detail.worker) : '<div class="skeleton"></div>'}
          ${integrityRow()}
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Version</span><span class="mono">${esc(VERSION)}</span></div>
        </div>
        ${complianceCard()}
      </div>
    </div>`;
}

function complianceCard() {
  const c = state.compliance;
  if (!c || !c.mapped) return "";
  const bars = (c.owasp || []).slice(0, 5).map(o =>
    `<div class="row" style="justify-content:space-between;padding:3px 0"><span class="cell-sub"><span class="badge owasp">${esc(o.id)}</span> ${esc(o.name)}</span><b>${o.count}</b></div>`).join("");
  const popia = c.popia
    ? `<div class="row" style="gap:8px;margin-top:8px"><span class="badge popia-dot">POPIA</span><span class="cell-sub">${c.popia} finding${c.popia === 1 ? "" : "s"} put personal information at risk (Condition 7)</span></div>`
    : `<div class="hint" style="margin-top:8px">No finding maps to a personal-information risk.</div>`;
  return `<div class="card"><div class="card-title">Compliance<span class="spacer"></span><button class="btn btn-sm btn-ghost" data-go="findings">Open</button></div>
    <div class="hint" style="margin-bottom:6px">${c.mapped} finding${c.mapped === 1 ? "" : "s"} mapped · OWASP Top 10, ISO 27001, POPIA</div>
    ${bars}${popia}</div>`;
}

function fixFirstCard() {
  const pr = state.priorities;
  if (!pr) return "";
  const counts = pr.counts || {};
  const chips = ["P1", "P2", "P3", "P4"].map(t => `<span class="badge tier tier-${t}">${t} · ${counts[t] || 0}</span>`).join("");
  const intelNever = pr.intel && pr.intel.enabled && !pr.intel.kev_last_success_at;
  const body = pr.items.length ? pr.items.map(f => `
      <div class="ff-item clickable" data-finding="${f.id}">
        <div>${tierBadge(f.priority)}</div>
        <div style="min-width:0">
          <div class="cell-title">${esc(f.title)}</div>
          <div class="cell-sub">${esc(f.matched_at || f.target)}</div>
          <div class="ff-why">${esc(f.priority.reasons[0] || "")}</div>
        </div>
        <div class="ff-sigs">${signalChips(f.priority)}</div>
      </div>`).join("")
    : emptyState("findings", "Nothing to fix", "No open findings in the latest scan of any target.");
  return `
    <div class="card" style="margin-top:16px">
      <div class="card-title">${ICON.findings}<span class="t">Fix first</span><span class="spacer"></span><span class="chips">${chips}</span><button class="btn btn-sm btn-ghost" data-go="findings">All findings</button></div>
      <div class="hint" style="margin:-8px 0 10px">Ranked by evidence of exploitation, using each tool's latest results for every target.</div>
      ${intelNever ? `<div class="hint" style="margin:-6px 0 10px">Threat intelligence hasn't been loaded yet, so CISA KEV and EPSS signals are missing. It loads automatically on the worker, or refresh it under Settings.</div>` : ""}
      ${body}
    </div>`;
}

function integrityRow() {
  const g = state.integrity;
  if (!g) return "";
  const ok = g.ok;
  const text = ok ? `Intact · ${g.entries.toLocaleString()} sealed${g.pending ? ` · ${g.pending} pending` : ""}` : `${g.problem_count} problem(s) detected`;
  return `<div class="row" style="justify-content:space-between;padding:6px 0"><span class="row"><span class="status-dot ${ok ? "ok" : "bad"}"></span>Audit chain</span><span class="hint">${esc(text)}</span></div>`;
}

/* ---- scans ------------------------------------------------------------- */
function renderScans() {
  const el = $("#page-scans");
  const f = state.scanFilter, q = state.scanQuery.toLowerCase();
  const list = state.scans.filter(s => {
    if (f === "active" && !ACTIVE.includes(s.status)) return false;
    if (f === "completed" && s.status !== "completed") return false;
    if (f === "issues" && !["failed", "partial", "interrupted", "stopped"].includes(s.status)) return false;
    return !q || s.target.toLowerCase().includes(q);
  });
  el.innerHTML = `
    <div class="toolbar">
      ${["all", "active", "completed", "issues"].map(k => `<button class="chip ${f === k ? "on" : ""}" data-scanfilter="${k}">${k}</button>`).join("")}
      <span style="flex:1"></span>
      <div class="search" style="width:260px">${ICON.search}<input class="input" id="scanSearch" placeholder="Filter by target" value="${esc(state.scanQuery)}"></div>
    </div>
    ${list.length ? list.map(scanItem).join("") : `<div class="card">${emptyState("scans", "Nothing here", "No scans match this filter.")}</div>`}`;
}

/* ---- findings ---------------------------------------------------------- */
function renderFindings() {
  const el = $("#page-findings");
  const ff = state.ff;
  const sel = state.selected;
  const rows = state.ffSort === "priority" ? [...state.findings].sort(priorityCompare) : state.findings;
  el.innerHTML = `
    <div class="toolbar">
      ${SEVERITIES.map(s => `<button class="chip ${ff.severity.has(s) ? "on" : ""}" data-sevchip="${s}">${s}</button>`).join("")}
      <span class="seg" style="margin-left:8px">Sort <button class="chip ${state.ffSort === "priority" ? "on" : ""}" data-ffsort="priority">Priority</button><button class="chip ${state.ffSort === "severity" ? "on" : ""}" data-ffsort="severity">Severity</button></span>
      <span style="flex:1"></span>
      <select class="input" id="ffStatus" style="width:170px">
        <option value="">All statuses</option>
        ${Object.entries(REVIEW).map(([k, v]) => `<option value="${k}" ${ff.status === k ? "selected" : ""}>${v}</option>`).join("")}
      </select>
      <select class="input" id="ffEngine" style="width:140px">
        <option value="">All tools</option>
        ${["subfinder", "nmap", "httpx", "dnsx", "katana", "sslyze", "gowitness", "nuclei", "ffuf"].map(e => `<option value="${e}" ${ff.engine === e ? "selected" : ""}>${esc(engineName(e))}</option>`).join("")}
      </select>
      <div class="search" style="width:240px">${ICON.search}<input class="input" id="ffQuery" placeholder="Title, host or CVE" value="${esc(ff.q)}"></div>
    </div>
    ${sel.size ? `<div class="bulkbar"><b>${sel.size} selected</b><span style="flex:1"></span>
      <select class="input" id="bulkStatus" style="width:170px">${Object.entries(REVIEW).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select>
      <button class="btn btn-primary btn-sm" id="bulkApply">Apply</button><button class="btn btn-ghost btn-sm" id="bulkClear">Clear</button></div>` : ""}
    ${rows.length ? `<div class="table-wrap"><table>
      <thead><tr><th style="width:36px"><input type="checkbox" class="check" id="selAll" ${sel.size && sel.size === rows.length ? "checked" : ""}></th><th>Priority</th><th>Severity</th><th>OWASP</th><th>Finding</th><th>Tool</th><th>Status</th><th>First seen</th></tr></thead>
      <tbody>${rows.map(f => `<tr class="clickable ${sel.has(f.id) ? "selected" : ""}" data-finding="${f.id}">
        <td><input type="checkbox" data-sel="${f.id}" ${sel.has(f.id) ? "checked" : ""}></td>
        <td>${tierBadge(f.priority)}</td>
        <td>${sevBadge(f.severity)}</td>
        <td>${owaspBadge(f.compliance)}</td>
        <td><div class="cell-title">${esc(f.title)}</div><div class="cell-sub">${esc(f.target)}${f.cve ? ` · ${esc(f.cve)}` : ""}${f.cvss ? ` · CVSS ${f.cvss}` : ""}</div>${f.priority ? `<div class="ff-sigs" style="margin-top:4px">${signalChips(f.priority)}</div>` : ""}</td>
        <td>${esc(engineName(f.engine))}</td>
        <td><span class="badge">${esc(REVIEW[f.review_status] || f.review_status)}</span></td>
        <td class="cell-sub">${f.sightings > 1 ? `<span class="badge" title="Seen in ${f.sightings} scans">×${f.sightings}</span> ` : ""}${esc(timeAgo(f.first_seen))}</td></tr>`).join("")}</tbody></table></div>`
      : `<div class="card">${emptyState("findings", "No findings", "Nothing matches these filters yet.")}</div>`}`;
}

/* ---- assets ------------------------------------------------------------ */
function renderAssets() {
  const el = $("#page-assets");
  el.innerHTML = `
    <div class="toolbar"><div class="search" style="width:300px">${ICON.search}<input class="input" id="assetSearch" placeholder="Filter assets" value="${esc(state.assetQuery)}"></div>
      <span class="hint">Discovered hosts are never scanned automatically. In-scope ones can be scanned with one click.</span></div>
    ${state.assets.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Asset</th><th>Kind</th><th>Scope</th><th>Services / technologies</th><th>Seen by</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${state.assets.map(a => `<tr>
        <td class="mono">${esc(a.value)}</td>
        <td><span class="badge">${esc(a.kind)}</span></td>
        <td>${a.in_scope ? '<span class="badge st-completed"><span class="dot"></span>In scope</span>' : '<span class="badge">Out of scope</span>'}</td>
        <td class="cell-sub" style="max-width:320px">${esc((a.services || []).slice(-3).join(" · "))}</td>
        <td class="cell-sub">${esc((a.sources || []).join(", "))}</td>
        <td class="cell-sub">${esc(timeAgo(a.last_seen))}</td>
        <td>${a.in_scope && a.kind !== "url" ? `<button class="btn btn-sm" data-scanasset="${esc(a.value)}">${ICON.play}Scan</button>` : ""}</td>
      </tr>`).join("")}</tbody></table></div>`
      : `<div class="card">${emptyState("assets", "No assets yet", "Assets appear as scans discover hosts, services and web endpoints.")}</div>`}`;
}

/* ---- engagements ------------------------------------------------------- */
function engagementState(e) {
  const today = localDay();
  if (!e.active) return ["Inactive", "st-stopped"];
  if (e.start_date && e.start_date > today) return ["Not started", "st-partial"];
  if (e.end_date && e.end_date < today) return ["Expired", "st-failed"];
  return ["Live", "st-completed"];
}

function renderEngagements() {
  const el = $("#page-engagements");
  el.innerHTML = state.engagements.length ? `<div class="grid grid-3">${state.engagements.map((e, i) => {
    const [label, cls] = engagementState(e);
    return `<div class="card eng-card ${e.active ? "" : "inactive"}" style="animation-delay:${i * 40}ms">
      <div class="row"><b style="font-size:15px">${esc(e.client_name)}</b><span style="flex:1"></span><span class="badge ${cls}"><span class="dot"></span>${label}</span></div>
      <div class="cell-sub">Authorised by ${esc(e.authorized_by)} · ${esc(e.start_date || "no start")} → ${esc(e.end_date || "open-ended")}</div>
      <div class="scope-list">${e.scope.map(s => `<code>${esc(s)}</code>`).join("")}</div>
      ${e.notes ? `<div class="cell-sub">${esc(e.notes)}</div>` : ""}
      <div class="row" style="margin-top:4px"><label class="switch"><input type="checkbox" data-engtoggle="${e.id}" ${e.active ? "checked" : ""}><span></span></label><span class="cell-sub">${e.active ? "Active" : "Deactivated"}</span></div>
    </div>`;
  }).join("")}</div>`
    : `<div class="card">${emptyState("engagements", "No engagements", "An engagement records who authorised testing, which targets are in scope, and for how long. Scans are blocked until one covers the target.", `<button class="btn btn-primary" id="newEngBtn2">${ICON.plus}New engagement</button>`)}</div>`;
}

function openEngagementModal() {
  openModal(`
    <div class="modal-head"><h2>New engagement</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="engForm"><div class="modal-body">
      <div class="field-row">
        <div class="field"><label>Client / organisation</label><input class="input" name="client_name" required maxlength="200"></div>
        <div class="field"><label>Authorised by</label><input class="input" name="authorized_by" required maxlength="200" placeholder="Name and role of the person who signed off"></div>
      </div>
      <div class="field"><label>Scope (one per line)</label><textarea class="input mono" name="scope" required rows="4" placeholder="example.com&#10;*.staging.example.com&#10;203.0.113.0/28"></textarea><span class="hint">A domain also covers its subdomains. IPs and CIDR ranges are supported.</span></div>
      <div class="field-row">
        <div class="field"><label>Start date</label><input class="input" type="date" name="start_date"></div>
        <div class="field"><label>End date</label><input class="input" type="date" name="end_date"></div>
      </div>
      <div class="field"><label>Notes</label><textarea class="input" name="notes" rows="2" placeholder="Reference number, rules of engagement, testing windows…"></textarea></div>
      <label class="check"><input type="checkbox" name="confirm" required> I hold written authorisation to test every target listed above.</label>
    </div>
    <div class="modal-foot"><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit">Create engagement</button></div></form>`, true);
  $("#engForm").addEventListener("submit", async ev => {
    ev.preventDefault();
    const d = new FormData(ev.target);
    try {
      await api("/engagements", { method: "POST", body: {
        client_name: d.get("client_name"), authorized_by: d.get("authorized_by"),
        scope: String(d.get("scope")).split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
        start_date: d.get("start_date") || null, end_date: d.get("end_date") || null, notes: d.get("notes") || "",
      } });
      closeModal();
      toast("Engagement created");
      await loadEngagements();
      if (state.page === "engagements") renderEngagements();
    } catch (e) { toast(e.message, "bad"); }
  });
}

/* ---- tools ------------------------------------------------------------- */
function renderTools() {
  const el = $("#page-tools");
  if (!state.engines.length) { el.innerHTML = `<div class="card"><div class="skeleton" style="width:60%"></div></div>`; return; }
  const missing = state.engines.filter(e => !e.available);
  el.innerHTML = `
    ${missing.length ? `<div class="card" style="margin-bottom:16px;border-color:color-mix(in srgb,var(--warning) 40%,transparent)">
      <div class="card-title" style="color:var(--warning)">${ICON.info}${missing.length} tool${missing.length > 1 ? "s" : ""} not installed</div>
      <div class="muted">The tools are part of Offense and are installed when Elucetic builds it. If one is missing, the build was interrupted: stop Elucetic from Elucetic Home, connect to the internet and open <b>Elucetic.exe</b> again.</div>
    </div>` : ""}
    <div class="engine-grid" style="grid-template-columns:repeat(auto-fill,minmax(300px,1fr))">${state.engines.map(e => `
      <div class="card" style="display:flex;flex-direction:column;gap:8px">
        <div class="row"><div class="engine-icon">${ICON[e.id] || ICON.tools}</div><div><b>${esc(e.name)}</b><div class="cell-sub">${esc(e.category)} · stage ${e.stage}</div></div><span style="flex:1"></span>
          ${e.available ? '<span class="badge st-completed"><span class="dot"></span>Ready</span>' : '<span class="badge st-failed"><span class="dot"></span>Missing</span>'}</div>
        <div class="muted" style="font-size:13px">${esc(e.description)}</div>
        ${e.available ? `<div class="cell-sub mono tool-path">v${esc(e.version)} · ${esc(e.path)}</div>` : `<a href="${esc(e.homepage)}" target="_blank" rel="noopener noreferrer">Download ${esc(e.name)} →</a>`}
        ${e.domain_only ? '<div class="hint">Works on domain names only.</div>' : ""}
      </div>`).join("")}</div>
    <div class="card" style="margin-top:16px">
      <div class="card-title">How a scan runs</div>
      <div class="muted" style="font-size:13px">Three stages. <b>Stage 1</b> (subfinder, Nmap, httpx) discovers hosts and live web services. <b>Stage 2</b> (dnsx resolves subfinder's subdomains, katana crawls the live site, sslyze checks TLS, gowitness screenshots) builds on that. <b>Stage 3</b> (Nuclei, ffuf) tests every URL katana found, not just the home page. Nuclei's dos, fuzz, intrusive and bruteforce templates stay off unless you explicitly enable them.</div>
    </div>`;
}

/* ---- audit ------------------------------------------------------------- */
function renderAudit() {
  const el = $("#page-audit");
  el.innerHTML = state.audit.length ? `<div class="table-wrap"><table>
    <thead><tr><th>When</th><th>Event</th><th>Decision</th><th>Target</th><th>Details</th></tr></thead>
    <tbody>${state.audit.map(a => `<tr>
      <td class="cell-sub" style="white-space:nowrap">${esc(when(a.at))}</td>
      <td>${esc(a.action)}</td>
      <td>${a.decision ? `<span class="badge ${a.decision === "denied" ? "st-failed" : "st-completed"}">${esc(a.decision)}</span>` : ""}</td>
      <td class="mono">${esc(a.target)}</td>
      <td class="cell-sub" style="max-width:420px">${esc(a.details)}</td></tr>`).join("")}</tbody></table></div>`
    : `<div class="card">${emptyState("audit", "No events yet", "Scope decisions and scan lifecycle events will be recorded here.")}</div>`;
}

/* ---- exploit ------------------------------------------------------------ */
function riskBadge(r) {
  const cls = { safe: "st-completed", caution: "st-partial", intrusive: "st-failed" }[r] || "";
  return `<span class="badge ${cls}">${esc(r)}</span>`;
}

function verdictBadge(v) {
  if (!v) return "";
  const cls = { confirmed: "st-failed", not_confirmed: "st-completed", inconclusive: "st-partial" }[v] || "";
  const txt = { confirmed: "Confirmed vulnerable", not_confirmed: "Not confirmed", inconclusive: "Inconclusive" }[v] || v;
  return `<span class="badge ${cls}">${esc(txt)}</span>`;
}

function renderExploit() {
  const el = $("#page-exploit");
  const data = state.exploit || { plan: [], note: "" };
  const runs = state.exploitRuns || [];
  const launchable = data.executable;
  const completed = state.scans.filter(s => ["completed", "partial"].includes(s.status));
  const scanPicker = `<div class="search" style="width:280px"><select class="input" id="exploitScan">
      <option value="">All in-scope findings</option>
      ${completed.map(s => `<option value="${esc(s.id)}" ${state.reportScanId === s.id ? "selected" : ""}>${esc(s.target)} · ${esc(timeAgo(s.created_at))}</option>`).join("")}
    </select></div>`;
  el.innerHTML = `
    <div class="card" style="margin-bottom:16px;display:flex;gap:12px;align-items:flex-start;border-color:color-mix(in srgb,var(--primary) 35%,transparent)">
      ${ICON.shieldOk}
      <div><b>Operator-driven by design.</b> <span class="muted">Elucetic suggests which tool and module fits each confirmed finding; you review and launch it yourself, by hand. Each action runs only against that finding's own in-scope target, is re-checked against the engagement when it fires, and is logged. Nothing is exploited automatically.</span></div>
    </div>
    ${data.plan.length && data.tools && Object.values(data.tools).some(v => !v) ? `<div class="card" style="margin-bottom:16px;border-color:color-mix(in srgb,var(--warning) 40%,transparent)">
      <div class="card-title" style="color:var(--warning)">${ICON.info}${[["metasploit", "Metasploit"], ["zap", "OWASP ZAP"]].filter(([k]) => data.tools[k] === false).map(([, n]) => n).join(" and ")} not installed</div>
      <div class="muted">They are optional because of their size (about 3 GB). To add them: in the <b>Elucetic Offense</b> folder, create a text file named <code>.env</code> with the line <code>ELUCETIC_INSTALL_EXPLOIT_TOOLS=true</code>, then stop Elucetic from Elucetic Home and open <b>Elucetic.exe</b> again. The next start takes longer while they download.</div></div>` : ""}
    <div class="toolbar">${scanPicker}<span class="hint">Launch an action and its verdict appears under Recent actions. Intrusive actions ask you to confirm first.</span></div>
    ${runs.length ? `<div class="card" style="margin-bottom:16px"><div class="card-title">Recent actions</div>
      ${runs.slice(0, 12).map(r => `<div class="row" style="padding:8px 0;gap:12px;border-bottom:1px solid var(--border)">
        <div class="engine-icon" style="width:30px;height:30px">${ICON[r.tool] || ICON.exploit}</div>
        <div style="flex:1;min-width:0"><b>${esc(r.tool)}</b> <span class="mono cell-sub">${esc(r.action)}</span><div class="cell-sub mono">${esc(r.target)}</div>
          ${r.output ? `<div class="evidence" style="margin-top:6px;max-height:120px">${esc(r.output)}</div>` : ""}
          ${r.error ? `<div class="cell-sub" style="color:var(--sev-high)">${esc(r.error)}</div>` : ""}</div>
        ${statusBadge(r.status)}${verdictBadge(r.verdict)}
        ${ACTIVE.includes(r.status) ? `<button class="btn btn-sm btn-danger" data-exploitstop="${esc(r.id)}">${ICON.stop}</button>` : ""}
      </div>`).join("")}</div>` : ""}
    ${data.plan.length ? data.plan.map((r, ri) => `
      <div class="card" style="margin-bottom:10px">
        <div class="row" style="margin-bottom:8px">${sevBadge(r.severity)}<b>${esc(r.title)}</b><span style="flex:1"></span><span class="cell-sub mono">${esc(r.target)}</span></div>
        ${r.matched_at ? `<div class="cell-sub mono" style="margin-bottom:8px">${esc(r.matched_at)}</div>` : ""}
        <div class="runs">${r.suggestions.map((sg, i) => {
          const missing = data.tools && data.tools[sg.tool] === false;
          const canLaunch = launchable && (sg.tool === "zap" || sg.tool === "metasploit") && !missing;
          return `<div class="run" style="display:flex;align-items:center;gap:12px">
            <div class="engine-icon" style="width:30px;height:30px">${ICON[sg.tool] || ICON.exploit}</div>
            <div style="flex:1;min-width:0"><b>${esc(sg.tool)}</b> <span class="mono cell-sub">${esc(sg.action)}</span><div class="cell-sub">${esc(sg.detail)}</div></div>
            ${riskBadge(sg.risk)}
            ${canLaunch
              ? `<button class="btn btn-sm" data-launch="${r.finding_id}" data-sgidx="${i}" data-risk="${esc(sg.risk)}" data-sgtool="${esc(sg.tool)}" data-sgaction="${esc(sg.action)}">${ICON.play}Launch</button>`
              : `<button class="btn btn-sm" disabled title="${missing ? "This tool isn't installed" : "Informational suggestion"}">${missing ? "Not installed" : "—"}</button>`}
          </div>`;
        }).join("")}</div>
      </div>`).join("")
    : `<div class="card">${emptyState("exploit", "No exploit paths yet", "Run a scan first. Confirmed, in-scope findings that map to a verification or exploit action will appear here, worst first.")}</div>`}`;
}

/* ---- reports ------------------------------------------------------------ */
function renderReport() {
  const el = $("#page-report");
  const done = state.scans.filter(s => ["completed", "partial"].includes(s.status));
  el.innerHTML = `
    <div class="card" style="margin-bottom:16px"><div class="muted">Generate a client-ready report from a completed scan. The HTML opens in a tab (print to PDF from there); the Word version is editable before you send it. Once a target has been scanned more than once, <b>Re-test</b> shows what is new, fixed and still open since the scan before.</div></div>
    ${done.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Target</th><th>Scan</th><th>Findings</th><th>Finished</th><th>Report</th></tr></thead>
      <tbody>${done.map(s => `<tr>
        <td><div class="cell-title">${esc(s.target)}</div><div class="cell-sub">${(s.engines || []).length} tools</div></td>
        <td class="mono cell-sub">${esc(s.id.slice(0, 8))}</td>
        <td>${s.findings_count ?? 0}</td>
        <td class="cell-sub">${esc(timeAgo(s.finished_at || s.created_at))}</td>
        <td class="row">
          <a class="btn btn-sm" href="/api/scans/${esc(s.id)}/report?format=html" target="_blank" rel="noopener">${ICON.report}HTML</a>
          <a class="btn btn-sm" href="/api/scans/${esc(s.id)}/report?format=docx">${ICON.download}Word</a>
          ${done.some(o => o.id !== s.id && o.target === s.target && o.engagement_id === s.engagement_id && o.created_at < s.created_at)
            ? `<a class="btn btn-sm" href="/api/scans/${esc(s.id)}/report?format=retest" target="_blank" rel="noopener" title="What is new, fixed and still open since the previous scan of this target">${ICON.refresh}Re-test</a>` : ""}
        </td></tr>`).join("")}</tbody></table></div>`
    : `<div class="card">${emptyState("report", "No completed scans yet", "Finish a scan and it'll be available here to turn into a report.")}</div>`}`;
}

/* ---- schedules ---------------------------------------------------------- */
function intervalLabel(h) {
  if (h % 168 === 0) { const w = h / 168; return w === 1 ? "Weekly" : `Every ${w} weeks`; }
  if (h % 24 === 0) { const d = h / 24; return d === 1 ? "Daily" : `Every ${d} days`; }
  return `Every ${h}h`;
}

function renderSchedules() {
  const el = $("#page-schedules");
  const list = state.schedules;
  el.innerHTML = `
    <div class="card" style="margin-bottom:16px;display:flex;gap:12px;align-items:flex-start">
      ${ICON.schedules}
      <div class="muted">A schedule re-assesses a target on a fixed cadence. Every run is re-checked against an active, in-date engagement at the moment it fires — a schedule can't outlive its authorisation. Each run diffs against the previous one, so you see what's new, fixed or still open.</div>
    </div>
    ${list.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Target</th><th>Tools</th><th>Cadence</th><th>Last run</th><th>Next run</th><th>Active</th><th></th></tr></thead>
      <tbody>${list.map(s => `<tr>
        <td class="mono">${esc(s.target)}</td>
        <td class="cell-sub">${(s.engines || []).map(e => esc(engineName(e))).join(", ")}</td>
        <td>${esc(intervalLabel(s.interval_hours))}</td>
        <td class="cell-sub">${s.last_run_at ? esc(timeAgo(s.last_run_at)) : "—"}</td>
        <td class="cell-sub">${s.active ? esc(when(s.next_run_at)) : "—"}</td>
        <td><label class="switch"><input type="checkbox" data-schedtoggle="${s.id}" ${s.active ? "checked" : ""}><span></span></label></td>
        <td class="row"><button class="btn btn-sm btn-danger" data-scheddel="${s.id}">${ICON.trash}</button></td>
      </tr>`).join("")}</tbody></table></div>`
    : `<div class="card">${emptyState("schedules", "No schedules yet", "Create one to re-scan a target automatically. It needs an active engagement, just like a manual scan.", `<button class="btn btn-primary" id="newScheduleBtn2">${ICON.plus}New schedule</button>`)}</div>`}`;
}

async function openNewSchedule() {
  if (!state.engines.length) await loadEngines().catch(() => {});
  const chosen = new Set(PRESETS.Full.filter(id => (state.engines.find(e => e.id === id) || {}).available !== false));
  openModal(`
    <div class="modal-head"><h2>New schedule</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="scheduleForm"><div class="modal-body">
      <div class="field"><label>Target</label><input class="input" id="schedTarget" placeholder="example.com or https://app.example.com" autocomplete="off" required></div>
      <div class="preflight" id="schedPreflight">${ICON.info}<div>The target must be covered by an active engagement.</div></div>
      <div class="section-title">Tools</div>
      <div class="presets">${Object.keys(PRESETS).map(p => `<button type="button" class="chip" data-schedpreset="${esc(p)}">${esc(p)}</button>`).join("")}</div>
      <div class="engine-grid" id="schedEngineGrid">${state.engines.map(e => `
        <div class="engine-card ${chosen.has(e.id) ? "on" : ""} ${e.available ? "" : "unavailable"}" data-schedengine="${e.id}" tabindex="0">
          <span class="tick">${ICON.check}</span>
          <div class="top"><div class="engine-icon">${ICON[e.id] || ICON.tools}</div><div><h4>${esc(e.name)}</h4><div class="meta">${esc(e.category)} · stage ${e.stage}</div></div></div>
          <p>${esc(e.description)}</p>
        </div>`).join("")}</div>
      <div class="section-title">Cadence</div>
      <div class="field-row">
        <div class="field"><label>Repeat every</label><select class="input" id="schedInterval">
          <option value="24">Daily</option>
          <option value="168" selected>Weekly</option>
          <option value="336">Every 2 weeks</option>
          <option value="720">Monthly (30 days)</option>
        </select></div>
        <div class="field"><label>First run</label><label class="row"><span class="switch"><input type="checkbox" id="schedNow"><span></span></span><span class="cell-sub">Run immediately, then on cadence</span></label></div>
      </div>
    </div>
    <div class="modal-foot"><span class="hint" style="margin-right:auto" id="schedHint"></span><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit" id="createSchedule" disabled>${ICON.schedules}Create schedule</button></div>
    </form>`);

  let timer = null, seq = 0;
  const refresh = () => {
    $$("#schedEngineGrid .engine-card").forEach(c => c.classList.toggle("on", chosen.has(c.dataset.schedengine)));
    $("#schedHint").textContent = `${chosen.size} tool${chosen.size === 1 ? "" : "s"} selected`;
    clearTimeout(timer);
    timer = setTimeout(preflight, 300);
  };
  async function preflight() {
    const mine = ++seq;
    const target = $("#schedTarget").value.trim();
    const box = $("#schedPreflight");
    $("#createSchedule").disabled = true;
    if (!target) { box.className = "preflight"; box.innerHTML = `${ICON.info}<div>The target must be covered by an active engagement.</div>`; return; }
    if (!chosen.size) { box.className = "preflight bad"; box.innerHTML = `${ICON.shieldBad}<div>Select at least one tool.</div>`; return; }
    try {
      const r = await api("/scans/preflight", { method: "POST", body: { target, engines: [...chosen], options: {} } });
      if (mine !== seq) return;
      box.className = `preflight ${r.ready ? "ok" : "bad"}`;
      box.innerHTML = `${r.ready ? ICON.shieldOk : ICON.shieldBad}<div>${r.ready
        ? `<b>Authorised</b> by ${r.engagements.map(e => esc(e.client_name)).join(", ")}`
        : `<b>Not authorised yet</b>${r.errors.length ? `<ul>${r.errors.map(e => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}`}</div>`;
      $("#createSchedule").disabled = !r.ready;
    } catch (e) {
      if (mine !== seq) return;
      box.className = "preflight bad"; box.innerHTML = `${ICON.shieldBad}<div>${esc(e.message)}</div>`;
    }
  }
  const m = $("#modal");
  m.addEventListener("click", e => {
    const card = e.target.closest("[data-schedengine]");
    if (card) { const id = card.dataset.schedengine; chosen.has(id) ? chosen.delete(id) : chosen.add(id); refresh(); }
    const preset = e.target.closest("[data-schedpreset]");
    if (preset) { chosen.clear(); PRESETS[preset.dataset.schedpreset].forEach(id => chosen.add(id)); refresh(); }
  });
  m.addEventListener("keydown", e => {
    const card = e.target.closest("[data-schedengine]");
    if (card && (e.key === " " || e.key === "Enter")) { e.preventDefault(); card.click(); }
  });
  m.addEventListener("input", refresh);
  $("#scheduleForm").addEventListener("submit", async ev => {
    ev.preventDefault();
    const btn = $("#createSchedule");
    btn.disabled = true; btn.textContent = "Creating…";
    try {
      await api("/schedules", { method: "POST", body: {
        target: $("#schedTarget").value.trim(), engines: [...chosen], options: {},
        interval_hours: Number($("#schedInterval").value), start_now: $("#schedNow").checked,
      } });
      closeModal();
      toast("Schedule created");
      await loadSchedules();
      if (state.page === "schedules") renderSchedules();
    } catch (e) {
      toast(e.message, "bad");
      btn.disabled = false; btn.innerHTML = `${ICON.schedules}Create schedule`;
    }
  });
  refresh();
}

/* ---- queue -------------------------------------------------------------- */
function renderQueue() {
  const el = $("#page-queue");
  const q = state.queue;
  if (!q) { el.innerHTML = `<div class="card"><div class="skeleton" style="width:50%"></div></div>`; return; }
  const cap = q.capacity;
  const row = (sc, extra = "") => `<div class="scan-item" data-scan="${esc(sc.id)}">
    <div style="min-width:0"><div class="scan-target">${esc(sc.target)}</div>
      <div style="margin-top:8px"><div class="progress ${sc.status === "running" ? "live" : ""}"><i style="width:${sc.progress || 0}%"></i></div></div>
      <div class="cell-sub" style="margin-top:6px">${sc.worker_id ? `worker ${esc(sc.worker_id)}` : "waiting for a worker"}</div></div>
    <div class="hide-sm">${statusBadge(sc.status)}</div>
    <div class="hide-sm cell-sub">${extra}</div>
    <div class="row"><button class="btn btn-sm btn-danger" data-stop="${esc(sc.id)}">${ICON.stop}Stop</button></div>
  </div>`;
  el.innerHTML = `
    <div class="grid grid-4" style="margin-bottom:16px">
      <div class="card stat"><div class="stat-label">${ICON.queue}Running</div><div class="stat-value">${q.running.length}</div></div>
      <div class="card stat"><div class="stat-label">${ICON.schedules}Queued</div><div class="stat-value">${q.queued.length}</div></div>
      <div class="card stat"><div class="stat-label">${ICON.exploit}Exploit runs</div><div class="stat-value">${q.exploit_active.length}</div></div>
      <div class="card stat"><div class="stat-label">${ICON.info}Capacity</div><div class="stat-value">${cap.active}/${cap.max_active_scans}</div><div class="stat-foot">${cap.max_active_scans_per_client ? `${cap.max_active_scans_per_client} per client` : "no per-client cap"}</div></div>
    </div>
    <div class="card" style="margin-bottom:16px"><div class="card-title">Running now</div>
      ${q.running.length ? q.running.map(sc => row(sc, "in progress")).join("") : `<div class="muted" style="padding:8px 0">Nothing running.</div>`}</div>
    <div class="card" style="margin-bottom:16px"><div class="card-title">Waiting</div>
      ${q.queued.length ? q.queued.map(sc => row(sc, `position ${sc.position}`)).join("") : `<div class="muted" style="padding:8px 0">Queue is empty.</div>`}</div>
    ${q.exploit_active.length ? `<div class="card"><div class="card-title">Active exploit runs</div>
      ${q.exploit_active.map(r => `<div class="row" style="padding:8px 0;gap:12px"><div class="engine-icon" style="width:30px;height:30px">${ICON[r.tool] || ICON.exploit}</div>
        <div style="flex:1;min-width:0"><b>${esc(r.tool)}</b> <span class="mono cell-sub">${esc(r.action)}</span><div class="cell-sub mono">${esc(r.target)}</div></div>
        ${statusBadge(r.status)}<button class="btn btn-sm btn-danger" data-exploitstop="${esc(r.id)}">${ICON.stop}Stop</button></div>`).join("")}</div>` : ""}`;
}

/* ---- settings ----------------------------------------------------------- */
function renderSettings() {
  const el = $("#page-settings");
  const s = state.settings;
  if (!s) { el.innerHTML = `<div class="card"><div class="skeleton" style="width:50%"></div></div>`; return; }
  const intg = s.integrations;
  const label = { slack: "Slack", webhook: "Webhook (Teams/custom)", email: "Email (SMTP)", jira: "Jira", ado: "Azure DevOps" };
  const anyOn = Object.values(intg).some(Boolean);
  const svc = (on, name) => `<div class="row" style="justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--border)">
    <span class="row"><span class="status-dot ${on ? "ok" : "bad"}"></span>${esc(name)}</span>
    <span class="badge ${on ? "st-completed" : ""}">${on ? "Configured" : "Not set"}</span></div>`;
  el.innerHTML = `
    <div class="grid grid-2" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
      <div class="card">
        <div class="card-title">${ICON.bell}Integrations</div>
        <div class="muted" style="margin-bottom:8px">A finished scan notifies every configured sink. Jira and Azure DevOps open one ticket per finding at or above the threshold below. Set them in a text file named <code>.env</code> in the <b>Elucetic Offense</b> folder (<code>.env.example</code> there lists every setting), then restart Elucetic. Secrets never appear here.</div>
        ${Object.keys(label).map(k => svc(intg[k], label[k])).join("")}
        <div class="row" style="margin-top:12px"><button class="btn ${anyOn ? "btn-primary" : ""}" id="testIntegrations2" ${anyOn ? "" : "disabled"}>${ICON.bell}Send test notification</button>
          ${anyOn ? "" : `<span class="hint">Configure at least one integration first.</span>`}</div>
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-title">Notifications</div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Minimum severity to notify</span><span>${sevBadge(s.notify.min_severity)}</span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Notify on</span><span class="cell-sub">${s.notify.on_status.map(esc).join(", ")}</span></div>
        </div>
        <div class="card">
          <div class="card-title">Report branding</div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Company</span><span>${esc(s.branding.company)}</span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Accent</span><span class="row"><span style="width:14px;height:14px;border-radius:4px;background:#${esc(s.branding.accent)};display:inline-block"></span><span class="mono">#${esc(s.branding.accent)}</span></span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Contact</span><span class="cell-sub">${esc(s.branding.contact || "—")}</span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Logo</span><span class="cell-sub">${s.branding.logo_set ? "Set" : "Default"}</span></div>
        </div>
        <div class="card">
          <div class="card-title">Scale</div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Max concurrent scans</span><span>${s.scale.max_active_scans}</span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Per-client cap</span><span>${s.scale.max_active_scans_per_client || "none"}</span></div>
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Stale-scan reaper</span><span>${s.scale.scan_stale_seconds}s</span></div>
        </div>
      </div>
    </div>
    <div class="grid grid-2" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr);margin-top:16px">
      ${intelCard()}
      ${integrityCard()}
    </div>`;
}

function kvRow(label, value, mono = false) {
  return `<div class="row" style="justify-content:space-between;gap:12px;padding:6px 0"><span class="muted">${esc(label)}</span><span class="${mono ? "mono" : "cell-sub"}" style="text-align:right;word-break:break-all">${value}</span></div>`;
}

function intelCard() {
  const i = state.intel;
  if (!i) return `<div class="card"><div class="card-title">Threat intelligence</div><div class="hint">Unavailable.</div></div>`;
  const src = (n) => i.sources[n];
  const line = (n, name) => {
    const x = src(n);
    const okText = x.last_success_at ? `updated ${esc(timeAgo(x.last_success_at))}` : "never loaded";
    return kvRow(name, `${okText}${x.error || x.last_error ? `<div style="color:var(--danger)">${esc(x.last_error)}</div>` : ""}`);
  };
  return `<div class="card">
    <div class="card-title">${ICON.findings}<span class="t">Threat intelligence</span><span class="spacer"></span>
      <button class="btn btn-sm" id="intelRefresh" ${i.enabled ? "" : "disabled"}>${ICON.refresh}Refresh now</button></div>
    <div class="muted" style="margin-bottom:8px">CISA's Known Exploited Vulnerabilities catalog and FIRST EPSS scores feed the priority ranking. Cached locally, so ranking keeps working offline; refreshed every ${i.max_age_hours}h.</div>
    ${i.enabled ? "" : `<div class="hint" style="margin-bottom:8px">Disabled (ELUCETIC_INTEL_ENABLED=false). Nothing is fetched.</div>`}
    ${line("kev", "CISA KEV")}
    ${kvRow("KEV catalog", src("kev").entries ? `${src("kev").entries.toLocaleString()} CVEs${src("kev").version ? ` · version ${esc(src("kev").version)}` : ""}` : "—")}
    ${line("epss", "FIRST EPSS")}
    ${kvRow("Your findings", `${i.finding_cves} CVE(s) · ${i.finding_cves_scored} scored by EPSS · ${i.finding_cves_in_kev} known exploited`)}
  </div>`;
}

function integrityCard() {
  const g = state.integrity;
  if (!g) return `<div class="card"><div class="card-title">Evidence integrity</div><div class="hint">Unavailable.</div></div>`;
  const a = state.anchorResult;
  const status = g.ok
    ? `<span class="badge st-completed">Intact</span>`
    : `<span class="badge st-failed">${g.problem_count} problem(s)</span>`;
  return `<div class="card">
    <div class="card-title">${ICON.audit}<span class="t">Evidence integrity</span><span class="spacer"></span>
      <button class="btn btn-sm" id="integrityVerify">${ICON.refresh}Seal &amp; verify</button></div>
    <div class="muted" style="margin-bottom:8px">Every audit event is sealed into a keyed hash chain, and every scan and exploit artifact is fingerprinted with SHA-256. Editing or deleting a sealed record breaks the chain.</div>
    ${kvRow("Audit chain", `${status} <span class="hint">${g.entries.toLocaleString()} sealed${g.pending ? ` · ${g.pending} awaiting seal` : ""}</span>`)}
    ${g.hint ? `<div class="hint" style="margin:6px 0;color:var(--warning)">${esc(g.hint)}</div>` : ""}
    ${g.problems && g.problems.length && !g.key_mismatch_suspected ? `<div class="run-error" style="margin:6px 0">${g.problems.slice(0, 8).map(p => esc(`#${p.seq}: ${p.detail}`)).join("<br>")}</div>` : ""}
    ${kvRow("Current anchor", g.head ? `#${g.head.seq} · ${esc(g.head.hash)}` : "—", true)}
    ${kvRow("Key fingerprint", esc(g.key_fingerprint), true)}
    <div class="section-title">Check an anchor from a report</div>
    <div class="row" style="gap:8px;flex-wrap:wrap">
      <input class="input" id="anchorSeq" type="number" min="1" placeholder="Entry #" style="width:110px">
      <input class="input mono" id="anchorHash" placeholder="64-character hash from the report" style="flex:1 1 240px;min-width:0">
      <button class="btn" id="anchorCheck">Check</button>
    </div>
    ${a ? `<div class="hint" style="margin-top:8px;color:${a.match ? "var(--success)" : "var(--danger)"}">${a.match ? "Matches — nothing recorded up to that report has been rewritten." : esc(a.detail)}</div>` : ""}
  </div>`;
}

const RENDER = {
  dashboard: renderDashboard, scans: renderScans, findings: renderFindings, assets: renderAssets,
  engagements: renderEngagements, tools: renderTools, audit: renderAudit,
  exploit: renderExploit, report: renderReport,
  schedules: renderSchedules, queue: renderQueue, settings: renderSettings,
};

/* ---- modal & drawer ----------------------------------------------------- */
function openModal(html, narrow = false) {
  // A fresh element every time: the scan and schedule forms listen on it, and
  // listeners left from an earlier form would act on this one too.
  const old = $("#modal"), m = old.cloneNode(false);
  old.replaceWith(m);
  m.className = `modal ${narrow ? "narrow" : ""}`;
  m.innerHTML = html;
  $("#modalBackdrop").classList.add("open");
  setTimeout(() => { const f = m.querySelector("input:not([type=checkbox]),textarea"); f && f.focus(); }, 60);
}
function closeModal() { $("#modalBackdrop").classList.remove("open"); }

function openDrawer(html) {
  $("#drawer").innerHTML = html;
  $("#drawer").classList.add("open");
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#drawerBackdrop").classList.add("open");
}
function closeDrawer() {
  $("#drawer").classList.remove("open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#drawerBackdrop").classList.remove("open");
  state.drawer = null;
  clearInterval(state.logTimer);
}

/* ---- scan detail -------------------------------------------------------- */
async function openScan(id, tab = "overview") {
  state.drawer = { type: "scan", id, tab, runId: null };
  const scan = await api(`/scans/${id}`);
  renderScanDrawer(scan);
}

function renderScanDrawer(scan) {
  const d = state.drawer;
  if (!d || d.type !== "scan" || d.id !== scan.id) return;
  const eng = state.engagements.find(e => e.id === scan.engagement_id);
  const isActive = ACTIVE.includes(scan.status);
  const head = `
    <div class="drawer-head" id="scanHead">
      <div style="flex:1;min-width:0"><h2>${esc(scan.target)}</h2>
        <div class="row" style="margin-top:6px">${statusBadge(scan.status)}<span class="cell-sub">Started ${esc(when(scan.started_at || scan.created_at))} · ${esc(duration(scan.started_at, scan.finished_at))}</span></div></div>
      ${isActive ? `<button class="btn btn-danger btn-sm" data-stop="${esc(scan.id)}">${ICON.stop}Stop</button>` : `<button class="btn btn-sm" data-rescan="${esc(scan.id)}">${ICON.refresh}Rescan</button>`}
      <a class="btn btn-sm" href="/api/scans/${esc(scan.id)}/export?format=csv">${ICON.download}CSV</a>
      <a class="btn btn-sm" href="/api/scans/${esc(scan.id)}/export?format=json">${ICON.download}JSON</a>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button>
    </div>`;
  const top = `
      <div class="progress ${progressClass(scan.status)}" style="margin-bottom:6px"><i style="width:${scan.status === "completed" ? 100 : scan.progress}%"></i></div>
      ${scan.error && !isActive ? `<div class="cell-sub" style="margin-bottom:10px">${esc(scan.error)}</div>` : ""}
      <div class="tabs">${["overview", "findings", ...(isActive ? [] : ["changes"]), "logs"].map(t => `<button class="tab ${d.tab === t ? "active" : ""}" data-tab="${t}">${t[0].toUpperCase() + t.slice(1)}${t === "findings" ? ` (${scan.findings_count || 0})` : ""}</button>`).join("")}</div>`;
  // Patch the open drawer in place rather than rebuilding it, so live
  // updates don't reset the log viewer's scroll or re-fetch findings.
  const inPlace = $("#drawer").classList.contains("open") && $("#scanHead") && d.scan && d.scan.id === scan.id;
  if (inPlace) {
    $("#scanHead").outerHTML = head;
    $("#scanTop").innerHTML = top;
  } else {
    openDrawer(`${head}<div class="drawer-body"><div id="scanTop">${top}</div><div id="drawerTab"></div></div>`);
  }
  const prev = d.scan;
  d.scan = scan;
  if (d.tab === "findings") {
    if (!inPlace || d.rendered !== "findings" || (prev && prev.findings_count !== scan.findings_count)) {
      d.rendered = "findings";
      renderScanFindings(scan.id);
    }
    return;
  }
  if (d.tab === "changes") {
    if (!inPlace || d.rendered !== "changes") { d.rendered = "changes"; renderChanges(scan.id); }
    return;
  }
  if (d.tab === "logs") {
    if (!$("#logView")) { d.rendered = "logs"; renderLogsTab(scan); }
    return;
  }
  d.rendered = "overview";
  {
    $("#drawerTab").innerHTML = `
      <dl class="kv">
        <dt>Engagement</dt><dd>${eng ? `${esc(eng.client_name)} <span class="cell-sub">(#${eng.id})</span>` : `#${esc(scan.engagement_id)}`}</dd>
        <dt>Scan ID</dt><dd class="mono">${esc(scan.id)}</dd>
        <dt>Queued</dt><dd>${esc(when(scan.created_at))}</dd>
        <dt>Finished</dt><dd>${esc(when(scan.finished_at))}</dd>
        ${isActive ? "" : `<dt>Evidence</dt><dd id="evidenceCell"><button class="btn btn-sm btn-ghost" data-verifyevidence="${esc(scan.id)}">Verify artifacts</button></dd>`}
      </dl>
      <div class="runs">${scan.runs.map(r => `
        <div class="run">
          <div class="run-head"><div class="engine-icon" style="width:28px;height:28px">${ICON[r.engine] || ICON.tools}</div>
            <div><b>${esc(engineName(r.engine))}</b> <span class="stage">stage ${r.stage}${r.tool_version ? ` · v${esc(r.tool_version)}` : ""}</span></div>
            <span style="flex:1"></span>${statusBadge(r.status)}</div>
          <div class="progress ${progressClass(r.status === "pending" ? "" : r.status)}"><i style="width:${["completed", "skipped"].includes(r.status) ? 100 : r.progress}%"></i></div>
          <div class="run-label"><span>${esc(r.progress_label || (r.status === "pending" ? "Waiting for earlier stage" : ""))}</span><span>${r.findings_count} findings · ${esc(duration(r.started_at, r.finished_at))}</span></div>
          ${r.error ? `<div class="run-error" ${r.status === "skipped" ? 'style="color:var(--text-weak);font-family:var(--font)"' : ""}>${esc(r.error)}</div>` : ""}
          ${r.command ? `<div class="cmd">$ ${esc(r.command)}</div>` : ""}
          ${r.started_at ? `<button class="btn btn-sm btn-ghost" style="margin-top:6px" data-viewlog="${r.id}">View console output</button>` : ""}
        </div>`).join("")}</div>`;
  }
}

async function renderScanFindings(scanId) {
  $("#drawerTab").innerHTML = '<div class="skeleton"></div>';
  const rows = await api(`/findings?scan_id=${encodeURIComponent(scanId)}`);
  if (!state.drawer || state.drawer.id !== scanId || state.drawer.tab !== "findings") return;
  $("#drawerTab").innerHTML = rows.length ? `<div class="table-wrap"><table><tbody>${rows.map(f => `
    <tr class="clickable" data-finding="${f.id}"><td style="width:100px">${sevBadge(f.severity)}</td>
    <td><div class="cell-title" style="max-width:420px">${esc(f.title)}</div><div class="cell-sub">${esc(f.target)} · ${esc(engineName(f.engine))}</div></td></tr>`).join("")}</tbody></table></div>`
    : emptyState("findings", "No findings for this scan", "");
}

async function renderChanges(scanId) {
  $("#drawerTab").innerHTML = '<div class="skeleton"></div>';
  let r;
  try { r = await api(`/scans/${encodeURIComponent(scanId)}/diff`); } catch (e) { toast(e.message, "bad"); return; }
  if (!state.drawer || state.drawer.id !== scanId || state.drawer.tab !== "changes") return;
  if (!r.previous_scan) {
    $("#drawerTab").innerHTML = emptyState("scans", "Nothing to compare with yet", "This is the first finished scan of this target. Rescan it later to see what is new, fixed or still open.");
    return;
  }
  const list = (title, rows, empty) => `<div class="section-title">${title} (${rows.length})</div>${rows.length
    ? `<div class="table-wrap"><table><tbody>${rows.map(f => `<tr class="clickable" data-finding="${f.id}"><td style="width:100px">${sevBadge(f.severity)}</td>
      <td><div class="cell-title" style="max-width:420px">${esc(f.title)}</div><div class="cell-sub">${esc(f.matched_at || f.target)} · ${esc(engineName(f.engine))}</div></td></tr>`).join("")}</tbody></table></div>`
    : `<div class="hint">${empty}</div>`}`;
  $("#drawerTab").innerHTML = `
    <div class="hint" style="margin-bottom:8px">Compared with the scan of ${esc(when(r.previous_scan.finished_at || r.previous_scan.created_at))}. <a href="#" data-openscan="${esc(r.previous_scan.id)}">Open that scan</a></div>
    ${r.not_retested.total ? `<div class="warn-box" style="margin-bottom:8px">${r.not_retested.total} earlier finding${r.not_retested.total === 1 ? " was" : "s were"} not checked this time, because ${esc(r.not_retested.engines.map(engineName).join(", "))} didn't run to the end in this scan. ${r.not_retested.total === 1 ? "It is" : "They are"} not counted as fixed.</div>` : ""}
    ${list("New", r.new, "Nothing new.")}${list("Fixed", r.fixed, "Nothing has gone away.")}${list("Still open", r.still_open, "Nothing from before is still open.")}`;
}

function renderLogsTab(scan) {
  const runs = scan.runs.filter(r => r.started_at);
  if (!runs.length) { $("#drawerTab").innerHTML = emptyState("audit", "No output yet", "Console output appears once a tool starts."); return; }
  const d = state.drawer;
  d.runId = d.runId && runs.some(r => r.id === d.runId) ? d.runId : runs[0].id;
  $("#drawerTab").innerHTML = `
    <div class="toolbar">${runs.map(r => `<button class="chip ${r.id === d.runId ? "on" : ""}" data-logrun="${r.id}">${esc(engineName(r.engine))}</button>`).join("")}</div>
    <pre class="log" id="logView">Loading…</pre>`;
  refreshLog();
  clearInterval(state.logTimer);
  state.logTimer = setInterval(() => {
    const cur = state.drawer && state.drawer.scan;
    if (cur && ACTIVE.includes(cur.status)) refreshLog();
  }, 2000);
}

async function refreshLog() {
  const d = state.drawer;
  if (!d || d.tab !== "logs" || !d.runId) return;
  try {
    const text = await api(`/scans/${d.id}/runs/${d.runId}/log?lines=400`);
    const el = $("#logView");
    if (!el) return;
    const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
    el.textContent = text || "(no output yet)";
    if (atBottom) el.scrollTop = el.scrollHeight;
  } catch (e) { /* transient */ }
}

/* ---- finding detail ----------------------------------------------------- */
async function openFinding(id) {
  let f;
  try { f = await api(`/findings/${id}`); } catch (e) { toast(e.message, "bad"); return; }
  state.drawer = { type: "finding", id };
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2>${esc(f.title)}</h2>
      <div class="row" style="margin-top:6px">${sevBadge(f.severity)}<span class="cell-sub">${esc(f.severity_source)}</span></div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body">
      ${f.priority ? `<div class="prio-box">
        <div class="row" style="gap:8px">${tierBadge(f.priority)}<span class="hint">score ${f.priority.score}/100</span><span style="flex:1"></span>${signalChips(f.priority)}</div>
        <ul class="why">${f.priority.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul></div>`
        : `<div class="hint" style="margin-bottom:12px">Triaged as ${esc(REVIEW[f.review_status] || f.review_status)}, so it is left out of the priority ranking.</div>`}
      <dl class="kv">
        <dt>Target</dt><dd class="mono">${esc(f.target)}</dd>
        <dt>Location</dt><dd class="mono">${esc(f.matched_at)}</dd>
        <dt>Tool</dt><dd>${esc(engineName(f.engine))}</dd>
        ${f.cve ? `<dt>CVE</dt><dd>${esc(f.cve)}</dd>` : ""}
        ${f.cvss ? `<dt>CVSS</dt><dd>${f.cvss}</dd>` : ""}
        <dt>First seen</dt><dd>${esc(when(f.first_seen))}</dd>
        <dt>Scan</dt><dd><a href="#" data-openscan="${esc(f.scan_id)}" class="mono">${esc(f.scan_id.slice(0, 8))}</a></dd>
      </dl>
      ${complianceBox(f.compliance)}
      ${f.description ? `<div class="section-title">Description</div><div class="muted" style="white-space:pre-wrap">${esc(f.description)}</div>` : ""}
      ${f.evidence ? `<div class="section-title">Evidence</div><div class="evidence">${esc(f.evidence)}</div>` : ""}
      ${f.references && f.references.length ? `<div class="section-title">References</div>${f.references.map(r => /^https?:\/\//i.test(r) ? `<div><a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></div>` : `<div>${esc(r)}</div>`).join("")}` : ""}
      <div class="section-title">Review</div>
      <div class="field"><select class="input" id="revStatus">${Object.entries(REVIEW).map(([k, v]) => `<option value="${k}" ${f.review_status === k ? "selected" : ""}>${v}</option>`).join("")}</select></div>
      <div class="field"><textarea class="input" id="revNotes" placeholder="Notes: why this is a false positive, remediation owner, ticket number…">${esc(f.review_notes)}</textarea></div>
      <button class="btn btn-primary" data-savereview="${f.id}">Save review</button>
      <div class="hint" style="margin-top:8px">Your decision carries forward when a later scan finds the same issue.</div>
    </div>`);
}

/* ---- new scan modal ----------------------------------------------------- */
const PRESETS = {
  "Quick recon": ["subfinder", "dnsx", "httpx"],
  "Network": ["nmap"],
  "Web": ["httpx", "katana", "nuclei", "ffuf"],
  "TLS": ["httpx", "sslyze"],
  "Full": ["subfinder", "nmap", "httpx", "dnsx", "katana", "sslyze", "gowitness", "nuclei", "ffuf"],
};

async function openNewScan(prefill = "") {
  if (!state.engines.length) await loadEngines().catch(() => {});
  const chosen = new Set(PRESETS.Full.filter(id => (state.engines.find(e => e.id === id) || {}).available !== false));
  openModal(`
    <div class="modal-head"><h2>New scan</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="scanForm"><div class="modal-body">
      <div class="field"><label>Target</label><input class="input" id="scanTarget" placeholder="example.com, 203.0.113.10 or https://app.example.com" value="${esc(prefill)}" autocomplete="off" required></div>
      <div class="preflight" id="preflight">${ICON.info}<div>Enter a target to check it against your engagements.</div></div>
      <div class="section-title">Tools</div>
      <div class="presets">${Object.keys(PRESETS).map(p => `<button type="button" class="chip" data-preset="${esc(p)}">${esc(p)}</button>`).join("")}</div>
      <div class="engine-grid" id="engineGrid">${state.engines.map(e => `
        <div class="engine-card ${chosen.has(e.id) ? "on" : ""} ${e.available ? "" : "unavailable"}" data-engine="${e.id}" tabindex="0">
          <span class="tick">${ICON.check}</span>
          <div class="top"><div class="engine-icon">${ICON[e.id] || ICON.tools}</div><div><h4>${esc(e.name)}</h4><div class="meta">${esc(e.category)} · stage ${e.stage}</div></div></div>
          <p>${esc(e.description)}</p>
          <div class="meta">${e.available ? `<span class="status-dot ok"></span>v${esc(e.version)}` : `<span class="status-dot bad"></span>Not installed`}</div>
        </div>`).join("")}</div>
      <details class="opts"><summary>Tool options</summary>
        <div class="opt-group" data-for="nmap"><h5>Nmap</h5>
          <div class="field-row">
            <div class="field"><label>Ports</label><input class="input mono" id="o-nmap-ports" placeholder="Leave empty for top ports"></div>
            <div class="field"><label>Top ports</label><input class="input" type="number" id="o-nmap-top" value="1000" min="10" max="65535"></div>
          </div>
          <div class="field-row">
            <div class="field"><label>Timing</label><select class="input" id="o-nmap-timing"><option value="T4">Aggressive (T4)</option><option value="T3">Normal (T3)</option><option value="T2">Polite (T2)</option></select></div>
            <div class="field"><label>Service / version detection</label><label class="row"><span class="switch"><input type="checkbox" id="o-nmap-sv" checked><span></span></span><span class="cell-sub">-sV</span></label></div>
          </div>
        </div>
        <div class="opt-group" data-for="httpx"><h5>httpx</h5>
          <div class="field"><label>Ports to probe</label><input class="input mono" id="o-httpx-ports" value="80,443,8000,8080,8443"></div>
        </div>
        <div class="opt-group" data-for="nuclei"><h5>Nuclei</h5>
          <div class="field"><label>Severities</label><div class="row" style="flex-wrap:wrap">${SEVERITIES.map(s => `<button type="button" class="chip on" data-nsev="${s}">${s}</button>`).join("")}</div>
            <div class="cell-sub" style="margin-top:4px">Unchecking <code>info</code> drops thousands of low-value templates (header/tech detection) and cuts scan time sharply.</div></div>
          <div class="field-row">
            <div class="field"><label>Scan speed</label>
              <select class="input" id="o-nuclei-speed">
                <option value="100,25">Polite — 100 req/s</option>
                <option value="150,50" selected>Balanced — 150 req/s (default)</option>
                <option value="300,100">Fast — 300 req/s (louder)</option>
                <option value="500,150">Aggressive — 500 req/s (lab only)</option>
                <option value="custom">Custom…</option>
              </select>
            </div>
            <div class="field"><label>Only these tags (optional)</label><input class="input mono" id="o-nuclei-tags" placeholder="cve,exposure,misconfig"></div>
          </div>
          <div class="field-row">
            <div class="field"><label>Requests / second</label><input class="input" type="number" id="o-nuclei-rate" value="150" min="1" max="1000"></div>
            <div class="field"><label>Template concurrency</label><input class="input" type="number" id="o-nuclei-conc" value="50" min="1" max="200"></div>
          </div>
          <label class="row"><span class="switch"><input type="checkbox" id="o-nuclei-intrusive"><span></span></span><span>Include intrusive templates (dos, fuzz, intrusive, bruteforce)</span></label>
          <div class="warn-box" id="intrusiveAck" style="display:none"><label class="check"><input type="checkbox" id="o-nuclei-ack"> I have explicit permission for intrusive testing, and I accept the risk of service disruption or account lockouts.</label></div>
        </div>
        <div class="opt-group" data-for="ffuf"><h5>ffuf</h5>
          <div class="field-row">
            <div class="field"><label>Threads</label><input class="input" type="number" id="o-ffuf-threads" value="40" min="1" max="200"></div>
            <div class="field"><label>Max requests / second (0 = unlimited)</label><input class="input" type="number" id="o-ffuf-rate" value="150" min="0" max="5000"></div>
          </div>
          <div class="field-row">
            <div class="field"><label>Extensions</label><input class="input mono" id="o-ffuf-ext" placeholder=".php,.bak"></div>
            <div class="field"><label>Custom wordlist path</label><input class="input mono" id="o-ffuf-wordlist" placeholder="Built-in list"></div>
          </div>
        </div>
        <div class="opt-group" data-for="subfinder"><h5>subfinder</h5>
          <label class="row"><span class="switch"><input type="checkbox" id="o-subfinder-all"><span></span></span><span>Use every source (slower, more thorough)</span></label>
        </div>
      </details>
      <details class="opts"><summary>Authenticated testing</summary>
        <div class="opt-group" style="display:block">
          <div class="muted" style="font-size:13px;margin-bottom:8px">Reach the logged-in surface of a web app. These credentials are sent by every web tool (httpx, katana, Nuclei, ffuf, gowitness) and are redacted everywhere Elucetic stores or shows them — they never appear in the audit log, the API or reports.</div>
          <div class="field"><label>Session cookie</label><input class="input mono" id="o-auth-cookie" placeholder="session=abc123; csrf=xyz" autocomplete="off"></div>
          <div class="field"><label>Bearer / JWT token</label><input class="input mono" id="o-auth-bearer" placeholder="eyJhbGci… (with or without the 'Bearer' prefix)" autocomplete="off"></div>
          <div class="field"><label>Custom headers (one per line, <code>Name: value</code>)</label><textarea class="input mono" id="o-auth-headers" placeholder="X-Api-Key: 1234&#10;X-Tenant: acme"></textarea></div>
        </div>
      </details>
    </div>
    <div class="modal-foot"><span class="hint" style="margin-right:auto" id="scanHint"></span><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit" id="startScan" disabled>${ICON.play}Start scan</button></div>
    </form>`);

  const nsev = new Set(SEVERITIES);
  const authBlock = () => {
    const cookie = $("#o-auth-cookie").value.trim();
    const bearer = $("#o-auth-bearer").value.trim();
    const headers = $("#o-auth-headers").value.split("\n").map(l => l.trim()).filter(Boolean);
    const auth = {};
    if (cookie) auth.cookie = cookie;
    if (bearer) auth.bearer = bearer;
    if (headers.length) auth.headers = headers;
    return Object.keys(auth).length ? auth : null;
  };
  const body = () => {
    const auth = authBlock();
    const options = {
      nmap: { ports: $("#o-nmap-ports").value.trim(), top_ports: Number($("#o-nmap-top").value) || 1000, timing: $("#o-nmap-timing").value, service_detection: $("#o-nmap-sv").checked },
      httpx: { ports: $("#o-httpx-ports").value.trim() },
      nuclei: { severities: [...nsev], tags: $("#o-nuclei-tags").value.trim(), rate_limit: Number($("#o-nuclei-rate").value) || 150, concurrency: Number($("#o-nuclei-conc").value) || 50, include_intrusive: $("#o-nuclei-intrusive").checked },
      ffuf: { threads: Number($("#o-ffuf-threads").value) || 40, rate: Number($("#o-ffuf-rate").value), extensions: $("#o-ffuf-ext").value.trim(), wordlist: $("#o-ffuf-wordlist").value.trim() },
      subfinder: { all_sources: $("#o-subfinder-all").checked },
    };
    if (auth) options.auth = auth;
    return { target: $("#scanTarget").value.trim(), engines: [...chosen], acknowledge_intrusive: $("#o-nuclei-ack").checked, options };
  };

  let timer = null, seq = 0;
  const refresh = () => {
    $$("#engineGrid .engine-card").forEach(c => c.classList.toggle("on", chosen.has(c.dataset.engine)));
    $$(".opt-group").forEach(g => { g.style.display = chosen.has(g.dataset.for) ? "" : "none"; });
    $("#intrusiveAck").style.display = $("#o-nuclei-intrusive").checked ? "" : "none";
    $("#scanHint").textContent = `${chosen.size} tool${chosen.size === 1 ? "" : "s"} selected`;
    clearTimeout(timer);
    timer = setTimeout(preflight, 300);
  };
  async function preflight() {
    const mine = ++seq;
    const b = body();
    const box = $("#preflight");
    $("#startScan").disabled = true;
    if (!b.target) { box.className = "preflight"; box.innerHTML = `${ICON.info}<div>Enter a target to check it against your engagements.</div>`; return; }
    if (!b.engines.length) { box.className = "preflight bad"; box.innerHTML = `${ICON.shieldBad}<div>Select at least one tool.</div>`; return; }
    try {
      const r = await api("/scans/preflight", { method: "POST", body: b });
      if (mine !== seq) return;
      const ok = r.ready;
      const lines = [
        ...r.errors.map(e => `<li>${esc(e)}</li>`),
        ...r.warnings.map(w => `<li style="color:var(--warning)">${esc(w)}</li>`),
      ];
      box.className = `preflight ${ok ? "ok" : "bad"}`;
      box.innerHTML = `${ok ? ICON.shieldOk : ICON.shieldBad}<div>${ok
        ? `<b>Authorised</b> by ${r.engagements.map(e => `${esc(e.client_name)} (${esc(e.authorized_by)})`).join(", ")}`
        : "<b>This scan can't start yet</b>"}${lines.length ? `<ul>${lines.join("")}</ul>` : ""}</div>`;
      $("#startScan").disabled = !ok;
    } catch (e) {
      if (mine !== seq) return;
      box.className = "preflight bad";
      box.innerHTML = `${ICON.shieldBad}<div>${esc(e.message)}</div>`;
    }
  }

  const m = $("#modal");
  m.addEventListener("click", e => {
    const card = e.target.closest("[data-engine]");
    if (card) { const id = card.dataset.engine; chosen.has(id) ? chosen.delete(id) : chosen.add(id); refresh(); }
    const preset = e.target.closest("[data-preset]");
    if (preset) { chosen.clear(); PRESETS[preset.dataset.preset].forEach(id => chosen.add(id)); refresh(); }
    const ns = e.target.closest("[data-nsev]");
    if (ns) { const s = ns.dataset.nsev; nsev.has(s) ? nsev.delete(s) : nsev.add(s); ns.classList.toggle("on", nsev.has(s)); refresh(); }
  });
  m.addEventListener("keydown", e => {
    const card = e.target.closest("[data-engine]");
    if (card && (e.key === " " || e.key === "Enter")) { e.preventDefault(); card.click(); }
  });
  m.addEventListener("input", refresh);
  m.addEventListener("change", refresh);
  // Scan-speed preset drives the rate + concurrency fields; a manual edit to
  // either field flips the preset to "Custom" so the two never disagree.
  $("#o-nuclei-speed").addEventListener("change", e => {
    if (e.target.value === "custom") return;
    const [rate, conc] = e.target.value.split(",");
    $("#o-nuclei-rate").value = rate;
    $("#o-nuclei-conc").value = conc;
  });
  ["o-nuclei-rate", "o-nuclei-conc"].forEach(id =>
    $("#" + id).addEventListener("input", () => { $("#o-nuclei-speed").value = "custom"; }));
  $("#scanForm").addEventListener("submit", async ev => {
    ev.preventDefault();
    const btn = $("#startScan");
    btn.disabled = true;
    btn.textContent = "Starting…";
    try {
      const scan = await api("/scans", { method: "POST", body: body() });
      closeModal();
      toast(`Scan of ${scan.target} queued`);
      await loadScans();
      go("scans");
      openScan(scan.id);
    } catch (e) {
      toast(e.message, "bad");
      btn.disabled = false;
      btn.innerHTML = `${ICON.play}Start scan`;
    }
  });
  refresh();
}

/* ---- live updates ------------------------------------------------------- */
// Redraw a page without taking the cursor, or what was just typed, from a box.
function keepTyping(id, render) {
  const el = document.getElementById(id);
  const typing = el && document.activeElement === el;
  const value = typing ? el.value : "", at = typing ? el.selectionStart : 0;
  render();
  if (!typing) return;
  const now = document.getElementById(id);
  if (now) { now.value = value; now.focus(); now.setSelectionRange(at, at); }
}

// Exploit actions aren't part of the scan stream: while one is running, keep
// the pages that show it up to date.
let exploitTimer = null;
function watchExploits() {
  clearTimeout(exploitTimer);
  const active = state.page === "exploit" ? (state.exploitRuns || []).some(r => ACTIVE.includes(r.status))
    : state.page === "queue" ? !!(state.queue && state.queue.exploit_active.length) : false;
  if (active) exploitTimer = setTimeout(() => { if (LOAD[state.page]) LOAD[state.page]().catch(() => watchExploits()); }, 3000);
}

function onScans(scans) {
  const before = new Map(state.scans.map(s => [s.id, s.status]));
  // The stream carries the newest scans only: keep the older ones loaded earlier.
  const fresh = new Set(scans.map(s => s.id));
  if (scans.some(s => !before.has(s.id))) loadSummary().then(() => { if (state.page === "dashboard") renderDashboard(); }).catch(() => {});
  state.scans = [...scans, ...state.scans.filter(s => !fresh.has(s.id))];
  let finished = false;
  for (const s of scans) {
    const prev = before.get(s.id);
    if (prev && ACTIVE.includes(prev) && !ACTIVE.includes(s.status)) {
      finished = true;
      const ok = s.status === "completed";
      toast(`Scan of ${s.target} ${s.status.replace("_", " ")} · ${s.findings_count} findings`, ok ? "ok" : "bad");
    }
  }
  if (state.page === "dashboard") renderDashboard();
  if (state.page === "scans") keepTyping("scanSearch", renderScans);
  if (state.page === "queue") LOAD.queue();
  if (state.drawer && state.drawer.type === "scan") {
    const cur = scans.find(s => s.id === state.drawer.id);
    if (cur) renderScanDrawer(cur);
  }
  if (finished) {
    Promise.all([loadSummary(), loadPriorities()]).then(() => { renderNav(); if (state.page === "dashboard") renderDashboard(); });
    if (state.page === "findings") LOAD.findings();
  }
  renderNav();
}

function connectStream() {
  const es = new EventSource("/api/stream");
  es.addEventListener("scans", ev => { try { onScans(JSON.parse(ev.data)); } catch (e) { /* ignore */ } });
  es.onerror = () => { setHealthRow(false, "Reconnecting to Elucetic…"); };
  es.onopen = () => checkHealth();
}

function setHealthRow(ok, text) {
  $("#healthRow").innerHTML = `<span class="status-dot ${ok ? "ok" : "bad"}"></span>${esc(text)}`;
}

async function checkHealth() {
  try {
    const h = await api("/system/health");
    state.health = h;
    if (h.version !== VERSION && !$("#modalBackdrop").classList.contains("open")) return location.reload(); // Offense was updated under this page
    const ok = h.database && h.queue && h.worker;
    const problem = !h.database ? "Database offline" : !h.queue ? "Task queue offline" : !h.worker ? "No scan worker" : "";
    setHealthRow(ok, ok ? "All services online" : problem);
    if (state.page === "dashboard") renderDashboard();
  } catch (e) {
    setHealthRow(false, "Elucetic is not responding");
  }
}

/* ---- global events ------------------------------------------------------ */
let pressedOn = null;
document.addEventListener("mousedown", e => { pressedOn = e.target; }, true);
document.addEventListener("click", async e => {
  const t = e.target;
  const navBtn = t.closest(".nav-item[data-page]");
  if (navBtn) return go(navBtn.dataset.page);
  if (t.closest("[data-go]")) return go(t.closest("[data-go]").dataset.go);
  if (t.closest("#newScanBtn, [data-newscan]")) return openNewScan();
  if (t.closest("#newEngBtn, #newEngBtn2")) return openEngagementModal();
  if (t.closest("#newScheduleBtn, #newScheduleBtn2")) return openNewSchedule();
  if (t.closest("#refreshQueue")) return LOAD.queue();
  const sortBtn = t.closest("[data-ffsort]");
  if (sortBtn) { state.ffSort = sortBtn.dataset.ffsort; return renderFindings(); }
  if (t.closest("#intelRefresh")) {
    const btn = t.closest("button"); btn.disabled = true;
    try {
      const r = await api("/intel/refresh", { method: "POST" });
      toast(r.queued ? "Refresh started on the worker — this takes a few seconds" : "Threat intelligence refreshed");
      setTimeout(async () => { await loadIntel(); if (state.page === "settings") renderSettings(); }, r.queued ? 8000 : 0);
    } catch (err) { toast(err.message, "bad"); }
    btn.disabled = false;
    return;
  }
  if (t.closest("#integrityVerify")) {
    const btn = t.closest("button"); btn.disabled = true;
    try {
      await api("/integrity/seal", { method: "POST" });
      await loadIntegrity();
      toast(state.integrity && state.integrity.ok ? "Audit chain verified intact" : "Integrity problems found", state.integrity && state.integrity.ok ? "ok" : "bad");
      renderSettings();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
    return;
  }
  if (t.closest("#anchorCheck")) {
    const seq = Number($("#anchorSeq").value), hash = $("#anchorHash").value.trim();
    if (!seq || !hash) { toast("Enter the entry number and hash from the report", "bad"); return; }
    try { state.anchorResult = await api("/integrity/anchor", { method: "POST", body: { seq, hash } }); renderSettings(); }
    catch (err) { toast(err.message, "bad"); }
    return;
  }
  const verifyEv = t.closest("[data-verifyevidence]");
  if (verifyEv) {
    verifyEv.disabled = true;
    try {
      const r = await api(`/scans/${verifyEv.dataset.verifyevidence}/evidence`);
      const cell = $("#evidenceCell");
      if (cell) cell.innerHTML = !r.recorded ? `<span class="hint">${esc(r.detail)}</span>`
        : r.ok ? `<span class="pill-ok">${r.files} file(s) unchanged</span> <span class="hint mono">sha256 ${esc(r.manifest_sha256.slice(0, 16))}…${r.sealed ? " · sealed" : " · awaiting seal"}</span>`
        : `<span class="pill-bad">${r.problems.length} problem(s)</span><div class="run-error">${r.problems.slice(0, 6).map(p => esc(`${p.path || ""} ${p.detail}`)).join("<br>")}</div>`;
    } catch (err) { toast(err.message, "bad"); verifyEv.disabled = false; }
    return;
  }
  if (t.closest("#testIntegrations, #testIntegrations2")) {
    const btn = t.closest("button"); btn.disabled = true;
    try {
      const r = await api("/integrations/test", { method: "POST" });
      const ok = Object.entries(r.results).filter(([, v]) => v).map(([k]) => k);
      const bad = Object.entries(r.results).filter(([, v]) => !v).map(([k]) => k);
      toast(`Test sent${ok.length ? ` · ok: ${ok.join(", ")}` : ""}${bad.length ? ` · failed: ${bad.join(", ")}` : ""}`, bad.length ? "bad" : "ok");
    } catch (err) { toast(err.message, "bad"); }
    btn.disabled = false;
    return;
  }

  const schedDel = t.closest("[data-scheddel]");
  if (schedDel) {
    if (!confirm("Delete this schedule? It will stop firing.")) return;
    try { await api(`/schedules/${schedDel.dataset.scheddel}`, { method: "DELETE" }); toast("Schedule deleted"); await loadSchedules(); renderSchedules(); }
    catch (err) { toast(err.message, "bad"); }
    return;
  }

  const launch = t.closest("[data-launch]");
  if (launch) {
    const intrusive = launch.dataset.risk === "intrusive";
    const msg = `Launch ${launch.dataset.sgtool} — ${launch.dataset.sgaction}?\n\nThis runs the real tool against this finding's in-scope target.${intrusive ? "\n\nThis action is INTRUSIVE and may disrupt the target. Only continue if you have explicit permission." : ""}`;
    if (!confirm(msg)) return;
    launch.disabled = true;
    try {
      await api("/exploit/launch", { method: "POST", body: {
        finding_id: Number(launch.dataset.launch), suggestion_index: Number(launch.dataset.sgidx),
        acknowledge_intrusive: intrusive,
      } });
      toast("Action launched — watch the verdict above");
      await LOAD.exploit();
    } catch (err) { toast(err.message, "bad"); launch.disabled = false; }
    return;
  }

  const exploitStop = t.closest("[data-exploitstop]");
  if (exploitStop) {
    exploitStop.disabled = true;
    try { await api(`/exploit/runs/${exploitStop.dataset.exploitstop}/stop`, { method: "POST" }); toast("Stopping action…"); await LOAD.exploit(); }
    catch (err) { toast(err.message, "bad"); }
    return;
  }
  // Only a click that also began on the backdrop: selecting text in a form and
  // letting go outside it must not throw the form away.
  if (t.closest("[data-close]") || (t.id === "modalBackdrop" && pressedOn === t)) return closeModal();
  if (t.closest("[data-closedrawer]") || (t.id === "drawerBackdrop" && pressedOn === t)) return closeDrawer();
  if (t.closest("#themeToggle")) return toggleTheme();
  if (t.closest("#refreshTools")) { Object.assign(state, { engines: [] }); renderTools(); await loadEngines(); return renderTools(); }

  const stop = t.closest("[data-stop]");
  if (stop) {
    e.stopPropagation();
    stop.disabled = true;
    try { await api(`/scans/${stop.dataset.stop}/stop`, { method: "POST" }); toast("Stopping scan…"); } catch (err) { toast(err.message, "bad"); }
    return;
  }
  const rescan = t.closest("[data-rescan]");
  if (rescan) {
    const s = state.drawer && state.drawer.scan;
    if (!s) return;
    const intrusive = !!(s.options && s.options.nuclei && s.options.nuclei.include_intrusive);
    if (intrusive && !confirm("This scan includes intrusive templates, which can disrupt the target or lock accounts.\n\nRun it again only if you still have explicit permission for intrusive testing.")) return;
    rescan.disabled = true;
    try {
      const scan = await api(`/scans/${s.id}/rescan`, { method: "POST", body: { acknowledge_intrusive: intrusive } });
      toast("Rescan queued");
      await loadScans();
      openScan(scan.id);
    } catch (err) { toast(err.message, "bad"); rescan.disabled = false; }
    return;
  }
  const scanEl = t.closest("[data-scan]");
  if (scanEl) return openScan(scanEl.dataset.scan);
  const tab = t.closest("[data-tab]");
  if (tab && state.drawer) {
    state.drawer.tab = tab.dataset.tab;
    clearInterval(state.logTimer);
    $("#drawerTab") && ($("#drawerTab").innerHTML = "");
    return renderScanDrawer(state.drawer.scan);
  }
  const viewlog = t.closest("[data-viewlog]");
  if (viewlog && state.drawer) {
    state.drawer.tab = "logs";
    state.drawer.runId = Number(viewlog.dataset.viewlog);
    $("#drawerTab").innerHTML = "";
    return renderScanDrawer(state.drawer.scan);
  }
  const logrun = t.closest("[data-logrun]");
  if (logrun && state.drawer) {
    state.drawer.runId = Number(logrun.dataset.logrun);
    $$("[data-logrun]").forEach(c => c.classList.toggle("on", c === logrun));
    return refreshLog();
  }
  const openscan = t.closest("[data-openscan]");
  if (openscan) { e.preventDefault(); return openScan(openscan.dataset.openscan); }

  // findings
  const chk = t.closest("[data-sel]");
  if (chk) {
    e.stopPropagation();
    const id = Number(chk.dataset.sel);
    chk.checked ? state.selected.add(id) : state.selected.delete(id);
    return renderFindings();
  }
  if (t.id === "selAll") {
    state.selected = t.checked ? new Set(state.findings.map(f => f.id)) : new Set();
    return renderFindings();
  }
  const row = t.closest("[data-finding]");
  if (row) return openFinding(Number(row.dataset.finding));
  const sevchip = t.closest("[data-sevchip]");
  if (sevchip) {
    const s = sevchip.dataset.sevchip;
    state.ff.severity.has(s) ? state.ff.severity.delete(s) : state.ff.severity.add(s);
    state.selected.clear();
    return LOAD.findings();
  }
  const legend = t.closest("[data-sev]");
  if (legend) { state.ff.severity = new Set([legend.dataset.sev]); state.ff.status = ""; return go("findings"); }
  if (t.id === "bulkClear") { state.selected.clear(); return renderFindings(); }
  if (t.id === "bulkApply") {
    try {
      const r = await api("/findings/bulk", { method: "PATCH", body: { ids: [...state.selected], review_status: $("#bulkStatus").value } });
      toast(`Updated ${r.updated} findings`);
      state.selected.clear();
      await LOAD.findings();
    } catch (err) { toast(err.message, "bad"); }
    return;
  }
  const save = t.closest("[data-savereview]");
  if (save) {
    try {
      await api(`/findings/${save.dataset.savereview}`, { method: "PATCH", body: { review_status: $("#revStatus").value, review_notes: $("#revNotes").value } });
      toast("Review saved");
      closeDrawer();
      if (state.page === "findings") LOAD.findings();
    } catch (err) { toast(err.message, "bad"); }
    return;
  }
  const scanAsset = t.closest("[data-scanasset]");
  if (scanAsset) return openNewScan(scanAsset.dataset.scanasset);
  const sf = t.closest("[data-scanfilter]");
  if (sf) { state.scanFilter = sf.dataset.scanfilter; return renderScans(); }
});

document.addEventListener("change", async e => {
  const t = e.target;
  if (t.id === "ffStatus") { state.ff.status = t.value; state.selected.clear(); return LOAD.findings(); }
  if (t.id === "ffEngine") { state.ff.engine = t.value; state.selected.clear(); return LOAD.findings(); }
  if (t.id === "exploitScan") { state.reportScanId = t.value; return LOAD.exploit(); }
  if (t.dataset.schedtoggle) {
    try {
      await api(`/schedules/${t.dataset.schedtoggle}`, { method: "PATCH", body: { active: t.checked } });
      toast(t.checked ? "Schedule resumed" : "Schedule paused");
      await loadSchedules(); renderSchedules();
    } catch (err) { toast(err.message, "bad"); await loadSchedules(); renderSchedules(); }
  }
  if (t.dataset.engtoggle) {
    try {
      await api(`/engagements/${t.dataset.engtoggle}`, { method: "PATCH", body: { active: t.checked } });
      toast(t.checked ? "Engagement activated" : "Engagement deactivated");
      await loadEngagements();
      renderEngagements();
    } catch (err) { toast(err.message, "bad"); }
  }
});

const debounced = {};
function debounce(key, fn, ms = 300) { clearTimeout(debounced[key]); debounced[key] = setTimeout(fn, ms); }
document.addEventListener("input", e => {
  const t = e.target;
  if (t.id === "ffQuery") debounce("ff", () => { state.ff.q = t.value.trim(); state.selected.clear(); LOAD.findings().then(() => { const el = $("#ffQuery"); if (!el || state.page !== "findings") return; el.focus(); el.setSelectionRange(el.value.length, el.value.length); }); });
  if (t.id === "scanSearch") debounce("ss", () => { state.scanQuery = t.value; if (state.page !== "scans") return; renderScans(); const el = $("#scanSearch"); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }, 150);
  if (t.id === "assetSearch") debounce("as", () => { state.assetQuery = t.value.trim(); LOAD.assets().then(() => { const el = $("#assetSearch"); if (!el || state.page !== "assets") return; el.focus(); el.setSelectionRange(el.value.length, el.value.length); }); });
});

document.addEventListener("keydown", e => {
  if (e.key === "Escape") {
    if ($("#modalBackdrop").classList.contains("open")) closeModal();
    else if (state.drawer) closeDrawer();
  }
});

function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("elucetic-theme", next); } catch (e) { /* private mode */ }
  syncThemeButton();
}
function syncThemeButton() {
  const light = document.documentElement.dataset.theme === "light";
  $("#themeToggle").innerHTML = `${light ? ICON.moon : ICON.sun}<span>${light ? "Dark theme" : "Light theme"}</span>`;
}

/* ---- boot --------------------------------------------------------------- */
(async function boot() {
  syncThemeButton();
  renderNav();
  go("dashboard");
  loadEngines().catch(() => {});
  connectStream();
  checkHealth();
  setInterval(checkHealth, 15000);
})();
