"use strict";

/* ===================================================================== *
 *  Elucetic platform front end. Vanilla JS, same shell and theme as Elucetic.
 *  Module: Forensics (cases, evidence, memory analysis, custody).
 * ===================================================================== */

const TOKEN = document.querySelector('meta[name="elucetic-token"]').content;
const VERSION = document.querySelector('meta[name="elucetic-version"]').content;

const TIERS = ["P1", "P2", "P3", "P4"];
const TIER_NAME = { P1: "Investigate now", P2: "Investigate soon", P3: "Review", P4: "Note" };
const BASIS = {
  consent: "Consent of the owner", court_order: "Court order / warrant", employer_policy: "Employer policy",
  contract: "Contract / engagement letter", incident_response: "Incident response mandate", other: "Other",
};
const KINDS = { memory: "Memory image", disk: "Disk image", triage: "Triage collection", logs: "Logs", transactions: "Transactions", employees: "Employee list", file: "File" };
const REVIEW = { open: "Open", confirmed: "Confirmed", benign: "Benign", false_positive: "False positive" };
const ACTIVE = ["queued", "running"];
const ANALYSABLE = ["memory", "logs", "disk", "triage", "transactions", "employees"];
const ART_CATS = { persistence: "Persistence", execution: "Program execution", user_activity: "User activity", devices: "Devices", accounts: "Accounts", security: "Security tools", remote_access: "Remote access" };
const ISO_TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
const LEVELS = ["critical", "high", "medium", "low", "informational"];
const levelBadge = l => `<span class="badge sev sev-${l === "informational" ? "info" : esc(l)}"><span class="dot"></span>${esc(l === "informational" ? "info" : l)}</span>`;

const state = {
  page: "dashboard", caseId: null, caseTab: "overview",
  dash: null, cases: [], health: null, inbox: null, integrity: null, anchorResult: null, collections: [],
  c: null,              // open case detail
  jobs: [], findings: [], processes: [], connections: [], timeline: null, custody: [],
  evFilter: "",         // evidence filter for analysis tabs
  showDismissed: false,
  tlKinds: new Set(), tlQuery: "",
  procView: "tree", procQuery: "",
  detections: null, detLevels: new Set(["critical", "high", "medium"]), detQuery: "",
  arts: null, artCats: new Set(), artQuery: "",
  txns: null, txnFlagged: true, txnQuery: "",
  netExternalOnly: false,
  caseQuery: "",
  drawer: null,
  pollTimer: null,
};

/* ---- icons ----------------------------------------------------------- */
const I = (d, extra = "") => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ${extra}>${d}</svg>`;
const ICON = {
  dashboard: I('<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>'),
  cases: I('<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
  inbox: I('<path d="M4 13l2.5-8h11L20 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1z"/><path d="M4 13h4l1.5 2.5h5L16 13h4"/>'),
  collect: I('<path d="M12 3v10"/><path d="M8 9l4 4 4-4"/><rect x="3" y="14" width="18" height="7" rx="2"/>'),
  offense: I('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>'),
  integrity: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/>'),
  findings: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4M12 16h.01"/>'),
  memory: I('<rect x="4" y="6" width="16" height="12" rx="1.5"/><path d="M8 6v12M12 6v12M16 6v12M2 9h2M2 15h2M20 9h2M20 15h2"/>'),
  disk: I('<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>'),
  triage: I('<path d="M21 8l-9-5-9 5 9 5z"/><path d="M3 8v8l9 5 9-5V8M12 13v8"/>'),
  logs: I('<path d="M4 6h16M4 12h16M4 18h10"/>'),
  file: I('<path d="M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5"/>'),
  plus: I('<path d="M12 5v14M5 12h14"/>'),
  x: I('<path d="M18 6L6 18M6 6l12 12"/>'),
  check: I('<path d="M5 12l5 5L20 7"/>', 'stroke-width="3"'),
  refresh: I('<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>'),
  search: I('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>'),
  shieldBad: I('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M10 10l4 4M14 10l-4 4"/>'),
  info: I('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'),
  report: I('<path d="M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>'),
  play: I('<path d="M7 4l13 8-13 8z"/>'),
  lock: I('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
  back: I('<path d="M15 18l-6-6 6-6"/>'),
  network: I('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
  sun: I('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: I('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>'),
};

/* ---- helpers --------------------------------------------------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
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
  return iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
}
// Forensic timestamps: always UTC, to the second, so they match tool output and the report.
function utc(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? esc(iso) : d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
function bytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}
const tierBadge = (t, label) => t ? `<span class="badge tier tier-${esc(t)}">${esc(t)} · ${esc(label || TIER_NAME[t])}</span>` : "";
const statusBadge = s => `<span class="badge st-${esc(s)}"><span class="dot"></span>${esc(String(s).replace("_", " "))}</span>`;
const kindIcon = k => ICON[k] || ICON.file;

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: { "X-Elucetic-Token": TOKEN } };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const res = await fetch(`/api${path}`, init);
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    let msg = data && data.detail ? data.detail : `Request failed (${res.status})`;
    if (Array.isArray(msg)) msg = msg.map(d => `${(d.loc || []).slice(-1)[0] || ""}: ${d.msg}`).join("; ");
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

function emptyState(icon, title, body, action = "") {
  return `<div class="empty">${ICON[icon] || ICON.info}<div style="font-weight:600;color:var(--text);margin-bottom:4px">${esc(title)}</div><div>${body}</div>${action ? `<div style="margin-top:14px">${action}</div>` : ""}</div>`;
}
const kvRow = (label, value, mono = false) =>
  `<div class="row" style="justify-content:space-between;padding:6px 0;gap:14px"><span class="muted">${esc(label)}</span><span class="${mono ? "mono" : ""}" style="text-align:right;word-break:break-all">${value}</span></div>`;

/* ---- navigation -------------------------------------------------------- */
const PAGES = [
  { id: "dashboard", label: "Dashboard", sub: "Open cases, evidence and what needs attention first" },
  { section: "Forensics" },
  { id: "cases", label: "Cases", sub: "Every investigation, with who authorised it and on what basis" },
  { id: "inbox", label: "Evidence inbox", sub: "Acquired evidence waiting to be added to a case" },
  { section: "Governance" },
  { id: "integrity", label: "Integrity", sub: "The sealed chain of custody behind every case" },
];

function renderNav() {
  const open = state.cases.filter(c => c.status === "open").length;
  const inboxN = state.inbox ? state.inbox.files.length : 0;
  const counts = { cases: open || "", inbox: inboxN || "" };
  const activePage = state.page === "case" ? "cases" : state.page;
  $("#nav").innerHTML = PAGES.map(p => p.section
    ? `<div class="nav-section">${esc(p.section)}</div>`
    : `<button class="nav-item ${activePage === p.id ? "active" : ""} ${p.soon ? "soon" : ""}" data-page="${p.id}">${ICON[p.id]}<span>${esc(p.label)}</span>${p.soon ? '<span class="soon-tag">Soon</span>' : counts[p.id] ? `<span class="count">${counts[p.id]}</span>` : ""}</button>`
  ).join("");
}

function go(page, opts = {}) {
  state.page = page;
  if (page === "case") {
    state.caseId = opts.caseId;
    state.caseTab = opts.tab || "overview";
    state.c = null; state.findings = []; state.processes = []; state.connections = []; state.timeline = null;
    state.custody = []; state.jobs = []; state.evFilter = ""; state.detections = null; state.arts = null; state.txns = null;
    location.hash = `#case/${opts.caseId}`;
  } else {
    location.hash = page === "dashboard" ? "" : `#${page}`;
  }
  const meta = PAGES.find(p => p.id === page) || { label: "Case", sub: "" };
  $("#pageTitle").textContent = meta.label;
  $("#pageSub").textContent = meta.sub;
  $$(".page").forEach(el => el.classList.toggle("active", el.id === `page-${page}`));
  closeDrawer();
  renderNav();
  renderTopActions();
  RENDER[page]();
  LOAD[page] && LOAD[page]().catch(e => toast(e.message, "bad"));
  $("#content").scrollTop = 0;
}

function renderTopActions() {
  const el = $("#topActions");
  if (state.page === "cases") el.innerHTML = `<button class="btn btn-primary" data-newcase>${ICON.plus}New case</button>`;
  else if (state.page === "inbox") el.innerHTML = `<button class="btn" id="refreshInbox">${ICON.refresh}Refresh</button>`;
  else if (state.page === "case" && state.c) {
    const c = state.c;
    el.innerHTML = `
      ${c.status === "open" ? `<button class="btn btn-primary" data-addevidence>${ICON.plus}Add evidence</button>` : ""}
      <details class="menu"><summary class="btn">${ICON.report}Report</summary><div class="menu-pop">
        <a href="/api/cases/${c.id}/report" target="_blank" rel="noopener"><b>Open in browser</b><span>Web page, prints to PDF</span></a>
        <a href="/api/cases/${c.id}/report.pdf" download data-report><b>PDF</b><span>A4, ready to send</span></a>
        <a href="/api/cases/${c.id}/report.docx" download data-report><b>Word</b><span>Editable .docx</span></a>
        <div class="menu-note">Each PDF or Word file's SHA-256 is sealed into the chain of custody.</div></div></details>
      <button class="btn" data-casestatus="${c.status === "open" ? "closed" : "open"}">${c.status === "open" ? ICON.lock + "Close case" : ICON.refresh + "Reopen"}</button>`;
  } else el.innerHTML = "";
}

/* ---- data loading ------------------------------------------------------ */
async function loadCases() { state.cases = await api("/cases"); }
async function loadInbox() { try { state.inbox = await api("/inbox"); } catch (e) { state.inbox = null; } }
async function loadCollections() { try { state.collections = await api("/collections"); } catch (e) { state.collections = []; } }
async function loadIntegrity() { try { state.integrity = await api("/integrity"); } catch (e) { state.integrity = null; } }

async function loadCase() {
  const id = state.caseId;
  const [c, jobs] = await Promise.all([api(`/cases/${id}`), api(`/cases/${id}/jobs`)]);
  if (state.caseId !== id) return;
  state.c = c; state.jobs = jobs;
  $("#pageTitle").textContent = c.title;
  $("#pageSub").textContent = `${c.number}${c.client ? " · " + c.client : ""} · ${c.investigator}`;
  renderTopActions();
}

async function loadCaseTab() {
  const id = state.caseId, tab = state.caseTab;
  const ev = state.evFilter ? `evidence_id=${encodeURIComponent(state.evFilter)}` : "";
  if (tab === "overview" || tab === "findings") {
    state.findings = await api(`/cases/${id}/findings?include_dismissed=${state.showDismissed}${ev ? "&" + ev : ""}`);
  }
  if (tab === "processes") state.processes = await api(`/cases/${id}/processes${ev ? "?" + ev : ""}`);
  if (tab === "network") state.connections = await api(`/cases/${id}/connections${ev ? "?" + ev : ""}`);
  if (tab === "transactions") {
    const p = new URLSearchParams();
    if (state.evFilter) p.set("evidence_id", state.evFilter);
    if (state.txnFlagged) p.set("flagged", "true");
    if (state.txnQuery) p.set("q", state.txnQuery);
    p.set("limit", "5000");
    state.txns = await api(`/cases/${id}/transactions?${p}`);
  }
  if (tab === "artefacts") {
    const p = new URLSearchParams();
    if (state.evFilter) p.set("evidence_id", state.evFilter);
    if (state.artCats.size) p.set("category", [...state.artCats].join(","));
    if (state.artQuery) p.set("q", state.artQuery);
    p.set("limit", "3000");
    state.arts = await api(`/cases/${id}/artefacts?${p}`);
  }
  if (tab === "logs") {
    const p = new URLSearchParams();
    if (state.evFilter) p.set("evidence_id", state.evFilter);
    if (state.detLevels.size) p.set("level", [...state.detLevels].join(","));
    if (state.detQuery) p.set("q", state.detQuery);
    p.set("limit", "3000");
    state.detections = await api(`/cases/${id}/detections?${p}`);
  }
  if (tab === "timeline") {
    const p = new URLSearchParams();
    if (state.evFilter) p.set("evidence_id", state.evFilter);
    if (state.tlKinds.size) p.set("kind", [...state.tlKinds].join(","));
    if (state.tlQuery) p.set("q", state.tlQuery);
    p.set("limit", "5000");
    state.timeline = await api(`/cases/${id}/timeline?${p}`);
  }
  if (tab === "custody" || tab === "overview") state.custody = await api(`/cases/${id}/custody`);
}

const onTab = tab => state.page === "case" && state.caseTab === tab;
// Load a tab's data again and redraw it, unless the examiner has moved on to
// another tab or page meanwhile. `box` is a search box to keep typing in.
async function refreshTab(tab, render, box) {
  if (!onTab(tab)) return;
  try { await loadCaseTab(); } catch (e) { toast(e.message, "bad"); return; }
  if (!onTab(tab)) return;
  const el = box && document.getElementById(box), text = el ? el.value : "", at = el ? el.selectionStart : 0;
  render();
  const now = box && document.getElementById(box);
  if (now) { now.value = text; now.focus(); now.setSelectionRange(at, at); }
}

const LOAD = {
  dashboard: async () => {
    const [d] = await Promise.all([api("/dashboard"), loadCases(), loadInbox(), loadIntegrity(), loadCollections()]);
    state.dash = d; renderDashboard(); renderNav();
  },
  cases: async () => { await Promise.all([loadCases(), loadInbox()]); renderCases(); renderNav(); },
  case: async () => { await Promise.all([loadCase(), loadCollections()]); await loadCaseTab(); renderCase(); },
  inbox: async () => { await Promise.all([loadInbox(), loadCases(), loadCollections()]); renderInbox(); renderNav(); },
  integrity: async () => { await loadIntegrity(); renderIntegrity(); },
};

/* ---- collections from Elucetic Collect ------------------------------------ */
const COL_KIND = { memory: "Memory", triage: "Triage", disk: "Disk image" };
// Cards for collections that have files not yet in any case. In a case, the
// button adds them to that case; elsewhere, to the case whose number the
// examiner gave in Elucetic Collect, or to one picked from the list.
function collectionCards(inCase = null) {
  const cols = state.collections.filter(c => c.new > 0);
  if (!cols.length || (inCase && inCase.status !== "open")) return "";
  const open = state.cases.filter(c => c.status === "open");
  return cols.map(col => {
    const files = col.outputs.filter(o => o.present && !o.evidence);
    const match = open.find(c => col.case_reference && c.number.toLowerCase() === col.case_reference.toLowerCase());
    let action;
    if (!col.complete) action = `<span class="badge" title="collection.json has no finish time yet">Still collecting</span>`;
    else if (inCase) action = `<button class="btn btn-primary" data-importcol="${esc(col.folder)}" data-case="${inCase.id}">${ICON.plus}Add to this case</button>`;
    else if (match) action = `<button class="btn btn-primary" data-importcol="${esc(col.folder)}" data-case="${match.id}">${ICON.plus}Add to ${esc(match.number)}</button>`;
    else if (open.length) action = `<select class="input" data-importto="${esc(col.folder)}" style="width:auto"><option value="">Add to case…</option>${open.map(c => `<option value="${c.id}">${esc(c.number)} · ${esc(c.title.slice(0, 40))}</option>`).join("")}</select>`;
    else action = `<button class="btn" data-newcase>${ICON.plus}Open a case first</button>`;
    const other = inCase && col.case_reference && col.case_reference.toLowerCase() !== inCase.number.toLowerCase()
      ? ` · <span style="color:var(--warn, #f2b63b)">collected for ${esc(col.case_reference)}</span>` : "";
    return `<div class="card" style="margin-bottom:16px;border-color:var(--primary-soft)"><div class="module-card"><div class="mi">${ICON.collect}</div><div>
      <div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap"><div>
        <b>New collection from ${esc(col.hostname || "a computer")}</b>
        <div class="cell-sub" style="margin-top:3px">${esc(col.tool)}${col.examiner ? ` · collected by ${esc(col.examiner)}` : ""}${col.finished_utc ? ` · ${esc(when(col.finished_utc))}` : ""}${col.case_reference && !other ? ` · for ${esc(col.case_reference)}` : ""}${other}</div>
      </div><div>${action}</div></div>
      <div class="tier-row" style="margin-top:10px">${files.map(o => `<span class="badge" title="${esc(o.path)}">${esc(COL_KIND[o.kind] || o.kind)} · ${esc(o.size_human)}</span>`).join("")}
        ${col.warnings.length ? `<span class="badge" title="${esc(col.warnings.join("\n"))}">${col.warnings.length} note${col.warnings.length > 1 ? "s" : ""} from Elucetic Collect</span>` : ""}
        ${col.external ? `<span class="badge" title="Analysed where it is, not copied">External folder</span>` : ""}</div>
      <div class="cell-sub" style="margin-top:8px">Elucetic checks each file against the hash Elucetic Collect recorded, seals it into the chain of custody and analyses it.</div>
    </div></div></div>`;
  }).join("");
}

async function importCollection(folder, caseId) {
  try {
    const r = await api(`/cases/${caseId}/collections`, { method: "POST", body: { folder } });
    const c = state.cases.find(x => x.id === caseId);
    toast(r.added.length ? `Added ${r.added.length} file${r.added.length > 1 ? "s" : ""} to ${c ? c.number : "the case"}: checking hashes and analysing now`
      : `Nothing new to add${r.skipped.length ? ": " + r.skipped.map(x => x.why).join("; ") : ""}`, r.added.length ? "ok" : "");
    go("case", { caseId, tab: "evidence" });
  } catch (err) { toast(err.message, "bad"); }
}

/* ---- dashboard --------------------------------------------------------- */
function tierCards(f, caseId = null) {
  return `<div class="tier-cards">${TIERS.map(t => `<div class="tier-card t-${t}" ${caseId ? `data-tiergo="${t}"` : ""}>
    <span class="badge tier tier-${t}">${t}</span><b>${f ? f[t] || 0 : "—"}</b><span class="hint">${TIER_NAME[t]}</span></div>`).join("")}</div>`;
}

function jobLine(j, withCase = false) {
  const label = { intake: "Evidence intake", memory_analysis: "Memory analysis", logs_analysis: "Event log analysis", disk_analysis: "Disk analysis", triage_analysis: "Triage analysis", fraud_analysis: "Fraud analysis", reverify: "Re-verification" }[j.kind] || j.kind;
  const c = withCase ? state.cases.find(x => x.id === j.case_id) : null;
  return `<div style="padding:8px 0;border-bottom:1px solid var(--border)" ${c ? `data-opencase="${c.id}" class="clickable"` : ""}>
    <div class="row" style="justify-content:space-between"><b style="font-weight:600">${label}${c ? ` <span class="cell-sub">· ${esc(c.number)}</span>` : ""}</b>${statusBadge(j.status)}</div>
    <div class="progress ${ACTIVE.includes(j.status) ? "live" : j.status === "completed" ? "done" : "bad"}" style="margin:6px 0 4px"><i style="width:${j.status === "completed" ? 100 : j.progress}%"></i></div>
    <div class="cell-sub">${esc(j.error ? j.error.split("\n")[0] : j.step || "Waiting for the worker…")}</div></div>`;
}

function caseRow(c, i = 0) {
  const f = c.findings || {};
  const chips = TIERS.filter(t => f[t]).map(t => `<span class="badge tier tier-${t}">${t} · ${f[t]}</span>`).join("");
  return `<tr class="clickable" data-opencase="${c.id}" style="animation-delay:${Math.min(i, 8) * 30}ms">
    <td style="width:130px;white-space:nowrap"><span class="mono">${esc(c.number)}</span></td>
    <td><div class="cell-title">${esc(c.title)}</div><div class="cell-sub">${esc(c.client || "—")} · ${esc(c.investigator)}</div></td>
    <td class="hide-sm"><div class="tier-row">${chips || '<span class="hint">No findings</span>'}</div></td>
    <td class="hide-sm num">${c.evidence_count ?? "—"}</td>
    <td style="width:110px">${statusBadge(c.status)}</td>
    <td class="hide-sm cell-sub" style="width:110px">${esc(timeAgo(c.created_at))}</td></tr>`;
}

function renderDashboard() {
  const el = $("#page-dashboard");
  const d = state.dash, h = state.health, g = state.integrity;
  const urgent = d ? (d.findings.P1 || 0) + (d.findings.P2 || 0) : null;
  const svc = (ok, label, detail) => `<div class="row" style="justify-content:space-between;padding:6px 0"><span class="row"><span class="status-dot ${ok === null || ok === undefined ? "wait" : ok ? "ok" : "bad"}"></span>${label}</span><span class="hint">${esc(detail)}</span></div>`;
  el.innerHTML = `${collectionCards()}
    <div class="grid grid-4">
      <div class="card stat" style="--glow:rgba(109,74,255,.25)"><div class="stat-label">${ICON.cases}Open cases</div><div class="stat-value">${d ? d.open_cases : "—"}</div><div class="stat-foot">${state.cases.length} in total</div></div>
      <div class="card stat" style="--glow:rgba(240,70,107,.22)"><div class="stat-label">${ICON.findings}Investigate now / soon</div><div class="stat-value">${urgent ?? "—"}</div><div class="stat-foot">P1 and P2 findings in open cases</div></div>
      <div class="card stat" style="--glow:rgba(59,167,224,.2)"><div class="stat-label">${ICON.memory}Evidence items</div><div class="stat-value">${d ? d.evidence_items : "—"}</div><div class="stat-foot">Hashed, copied and verified</div></div>
      <div class="card stat" style="--glow:rgba(31,191,143,.2)"><div class="stat-label">${ICON.inbox}In the inbox</div><div class="stat-value">${state.inbox ? state.inbox.files.length : "—"}</div><div class="stat-foot">Files ready to add to a case</div></div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-title">${ICON.findings}<span class="t">Findings across open cases</span></div>
      ${tierCards(d && d.findings)}
    </div>
    <div class="grid grid-2" style="margin-top:16px;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr)">
      <div class="card">
        <div class="card-title">Recent cases<span class="spacer"></span><button class="btn btn-sm btn-ghost" data-go="cases">View all</button></div>
        ${state.cases.length ? `<div class="table-wrap"><table><tbody>${state.cases.slice(0, 6).map(caseRow).join("")}</tbody></table></div>`
          : emptyState("cases", "No cases yet", "Open a case first: it records who authorised the investigation and what is in scope.", `<button class="btn btn-primary" data-newcase>${ICON.plus}New case</button>`)}
      </div>
      <div class="stack">
        ${d && d.active_jobs.length ? `<div class="card"><div class="card-title">Working on</div>${d.active_jobs.map(j => jobLine(j, true)).join("")}</div>` : ""}
        <div class="card">
          <div class="card-title">System</div>
          ${h ? svc(h.database, "Database", h.database ? "Online" : "Unavailable")
            + svc(h.queue, "Task queue", h.queue === null ? "Inline mode" : h.queue ? "Online" : "Unavailable")
            + svc(h.worker, "Analysis worker", h.worker === null ? "—" : h.worker ? "Online" : "Not running")
            + svc(!!h.tools.volatility3, "Volatility 3", h.tools.volatility3 ? "v" + h.tools.volatility3 : "Not installed") : '<div class="skeleton"></div>'}
          ${g ? `<div class="row" style="justify-content:space-between;padding:6px 0"><span class="row"><span class="status-dot ${g.ok ? "ok" : "bad"}"></span>Custody chain</span><span class="hint">${g.ok ? `Intact · ${g.entries.toLocaleString()} sealed` : `${g.problem_count} problem(s)`}</span></div>` : ""}
          <div class="row" style="justify-content:space-between;padding:6px 0"><span class="muted">Version</span><span class="mono">${esc(VERSION)}</span></div>
        </div>
      </div>
    </div>`;
}

/* ---- cases ------------------------------------------------------------- */
function renderCases() {
  const el = $("#page-cases");
  const q = state.caseQuery.toLowerCase();
  const list = state.cases.filter(c => !q || [c.number, c.title, c.client, c.investigator].join(" ").toLowerCase().includes(q));
  el.innerHTML = state.cases.length ? `
    <div class="toolbar"><span style="flex:1"></span>
      <div class="search" style="width:280px">${ICON.search}<input class="input" id="caseSearch" placeholder="Search number, title, client" value="${esc(state.caseQuery)}"></div></div>
    <div class="card" style="padding:0"><div class="table-wrap"><table>
      <thead><tr><th>Case</th><th>Title</th><th class="hide-sm">Open findings</th><th class="hide-sm num">Evidence</th><th>Status</th><th class="hide-sm">Opened</th></tr></thead>
      <tbody>${list.map(caseRow).join("") || `<tr><td colspan="6">${emptyState("search", "No match", "No case matches this search.")}</td></tr>`}</tbody></table></div></div>`
    : `<div class="card">${emptyState("cases", "No cases yet", "A case records who authorised the investigation, on what legal basis, and what is in scope. Evidence is always added to a case.", `<button class="btn btn-primary" data-newcase>${ICON.plus}New case</button>`)}</div>`;
}

function openCaseModal() {
  openModal(`
    <div class="modal-head"><h2>New case</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="caseForm"><div class="modal-body">
      <div class="field"><label>Title</label><input class="input" name="title" required minlength="3" maxlength="200" placeholder="e.g. Suspected compromise of finance workstation FIN-07"></div>
      <div class="field-row">
        <div class="field"><label>Client / organisation</label><input class="input" name="client" maxlength="200"></div>
        <div class="field"><label>Lead investigator</label><input class="input" name="investigator" required minlength="2" maxlength="200"></div>
      </div>
      <div class="section-title" style="margin-top:6px">Authority</div>
      <div class="field-row">
        <div class="field"><label>Authorised by</label><input class="input" name="authorised_by" required minlength="2" maxlength="200" placeholder="Name and role of the person who signed off"></div>
        <div class="field"><label>Legal basis</label><select class="input" name="authority_basis" required>${Object.entries(BASIS).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select></div>
      </div>
      <div class="field"><label>Reference</label><input class="input" name="authority_ref" maxlength="200" placeholder="Warrant, mandate, ticket or contract number"></div>
      <div class="field"><label>Scope</label><textarea class="input" name="scope" required minlength="3" rows="3" placeholder="Which devices, accounts and time period you may examine"></textarea><span class="hint">Stay inside this scope. It is printed on the report and sealed into the custody chain.</span></div>
      <div class="field"><label>Notes</label><textarea class="input" name="notes" rows="2"></textarea></div>
      <label class="check"><input type="checkbox" name="confirm" required> I hold the authority described above to examine this evidence.</label>
    </div>
    <div class="modal-foot"><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit">Open case</button></div></form>`);
  $("#caseForm").addEventListener("submit", async ev => {
    ev.preventDefault();
    const d = Object.fromEntries(new FormData(ev.target));
    delete d.confirm;
    const btn = ev.target.querySelector("[type=submit]"); btn.disabled = true;
    try {
      const c = await api("/cases", { method: "POST", body: d });
      closeModal();
      toast(`Case ${c.number} opened`);
      await loadCases();
      go("case", { caseId: c.id });
    } catch (e) { toast(e.message, "bad"); btn.disabled = false; }
  });
}

/* ---- case view ---------------------------------------------------------- */
const CASE_TABS = [
  ["overview", "Overview"], ["evidence", "Evidence"], ["findings", "Findings"], ["processes", "Processes"],
  ["network", "Network"], ["logs", "Event logs"], ["artefacts", "Artefacts"], ["transactions", "Transactions"], ["timeline", "Timeline"], ["custody", "Custody"],
];

function renderCase() {
  const el = $("#page-case");
  const c = state.c;
  if (!c) { el.innerHTML = '<div class="skeleton"></div><div class="skeleton"></div>'; return; }
  const counts = { evidence: c.evidence.length, findings: TIERS.reduce((a, t) => a + (c.findings[t] || 0), 0) };
  const analysed = c.evidence.filter(e => e.meta && (e.meta.memory || e.meta.logs || e.meta.system || e.meta.fraud));
  const evSelect = ["findings", "processes", "network", "logs", "artefacts", "transactions", "timeline"].includes(state.caseTab) && analysed.length > 1
    ? `<select class="input" id="evFilter" style="width:auto;min-width:200px"><option value="">All evidence</option>${analysed.map(e => `<option value="${esc(e.id)}" ${state.evFilter === e.id ? "selected" : ""}>${esc(e.label)}</option>`).join("")}</select>` : "";
  el.innerHTML = `
    <div class="case-head">
      <button class="btn btn-sm btn-ghost" data-go="cases">${ICON.back}Cases</button>
      ${statusBadge(c.status)}
      <span class="hint">Opened ${esc(when(c.created_at))}${c.closed_at ? ` · closed ${esc(when(c.closed_at))}` : ""}</span>
      <span style="flex:1"></span>${evSelect}
    </div>
    <div class="tabs">${CASE_TABS.map(([k, v]) => `<button class="tab ${state.caseTab === k ? "active" : ""}" data-casetab="${k}">${v}${counts[k] ? ` (${counts[k]})` : ""}</button>`).join("")}</div>
    <div id="caseTab"></div>`;
  ({ overview: tabOverview, evidence: tabEvidence, findings: tabFindings, processes: tabProcesses,
     network: tabNetwork, logs: tabLogs, artefacts: tabArtefacts, transactions: tabTransactions, timeline: tabTimeline, custody: tabCustody })[state.caseTab]();
}

function activeJobsFor(evId) { return state.jobs.filter(j => j.evidence_id === evId && ACTIVE.includes(j.status)); }

function tabOverview() {
  const c = state.c;
  const running = state.jobs.filter(j => ACTIVE.includes(j.status));
  const top = state.findings.slice(0, 6);
  $("#caseTab").innerHTML = `${collectionCards(c)}
    ${tierCards(c.findings, c.id)}
    <div class="grid grid-2" style="margin-top:16px;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr)">
      <div class="stack">
        ${running.length ? `<div class="card"><div class="card-title">Working on</div>${running.map(j => jobLine(j)).join("")}</div>` : ""}
        <div class="card">
          <div class="card-title">${ICON.findings}<span class="t">Investigate first</span><span class="spacer"></span><button class="btn btn-sm btn-ghost" data-casetab="findings">All findings</button></div>
          ${top.length ? top.map(findingItem).join("")
            : c.evidence.length ? emptyState("findings", "Nothing flagged", running.length ? "Analysis is still running." : "No finding is open for this case.")
            : emptyState("inbox", "No evidence yet", "Add a memory image from the evidence inbox. Elucetic hashes it, keeps a verified read-only copy and analyses it.", c.status === "open" ? `<button class="btn btn-primary" data-addevidence>${ICON.plus}Add evidence</button>` : "")}
        </div>
      </div>
      <div class="stack">
        <div class="card"><div class="card-title">Authority</div>
          <dl class="kv" style="margin:0">
            <dt>Authorised by</dt><dd>${esc(c.authorised_by)}</dd>
            <dt>Legal basis</dt><dd>${esc(BASIS[c.authority_basis] || c.authority_basis)}</dd>
            ${c.authority_ref ? `<dt>Reference</dt><dd>${esc(c.authority_ref)}</dd>` : ""}
            <dt>Scope</dt><dd style="white-space:pre-wrap">${esc(c.scope)}</dd>
            <dt>Investigator</dt><dd>${esc(c.investigator)}</dd>
            ${c.client ? `<dt>Client</dt><dd>${esc(c.client)}</dd>` : ""}
          </dl></div>
        <div class="card"><div class="card-title">Latest custody events<span class="spacer"></span><button class="btn btn-sm btn-ghost" data-casetab="custody">All</button></div>
          ${state.custody.slice(-5).reverse().map(custodyRow).join("") || '<div class="hint">Nothing recorded yet.</div>'}</div>
      </div>
    </div>`;
}

function findingItem(f) {
  return `<div class="ff-item clickable" data-finding="${f.id}">
    <div>${tierBadge(f.tier, f.tier_label)}</div>
    <div style="min-width:0"><div class="cell-title">${esc(f.title)}</div>
      <div class="ff-why">${esc((f.reasons || [])[0] || f.description || "")}</div></div>
    <div class="cell-sub" style="text-align:right">${f.pid != null ? `PID ${f.pid}` : f.details && f.details.matches ? `${f.details.matches} event${f.details.matches === 1 ? "" : "s"}` : ""}${f.review_status !== "open" ? `<br>${esc(REVIEW[f.review_status])}` : ""}</div></div>`;
}

function tabEvidence() {
  const c = state.c;
  $("#caseTab").innerHTML = collectionCards(c) + (c.evidence.length ? `<div class="card">${c.evidence.map(e => {
    const jobs = activeJobsFor(e.id);
    const mem = e.meta && e.meta.memory;
    const logs = e.meta && e.meta.logs;
    const sys = e.meta && e.meta.system;
    const segs = (e.meta && e.meta.segments) || [];
    const fr = e.meta && e.meta.fraud;
    const emp = e.meta && e.meta.employees;
    const verify = e.last_verified_at ? `<span class="badge ${e.last_verify_ok ? "st-completed" : "st-failed"}">${e.last_verify_ok ? "Verified" : "Verification FAILED"} ${esc(timeAgo(e.last_verified_at))}</span>` : "";
    const acq = e.meta && e.meta.acquisition_hash_match;
    return `<div class="ev-item">
      <div class="ev-icon">${kindIcon(e.kind)}</div>
      <div style="min-width:0">
        <div class="row" style="gap:8px;flex-wrap:wrap"><b>${esc(e.label)}</b><span class="badge">${esc(KINDS[e.kind] || e.kind)}</span>${statusBadge(e.status)}${verify}
          ${acq === true ? '<span class="badge st-completed">Matches acquisition hash</span>' : acq === false ? '<span class="badge st-failed">Acquisition hash MISMATCH</span>' : ""}</div>
        <div class="cell-sub" style="margin:4px 0 6px">${esc(e.original_name)} · ${bytes(e.size)}${e.source_device ? ` · from ${esc(e.source_device)}` : ""}${e.acquired_by ? ` · acquired by ${esc(e.acquired_by)}` : ""}${e.acquisition_tool ? ` with ${esc(e.acquisition_tool)}` : ""} · received ${esc(utc(e.received_at))}</div>
        ${e.sha256 ? `<div class="hash"><b>SHA-256</b>${esc(e.sha256)}</div><div class="hash"><b>MD5</b>${esc(e.md5)}</div>` : ""}
        ${e.error ? `<div class="run-error" style="margin-top:6px">${esc(e.error)}</div>` : ""}
        ${mem ? `<div class="cell-sub" style="margin-top:6px">Memory: ${esc(osName(mem.os))} · ${mem.processes} processes · ${mem.connections} connections · ${mem.injections} injected regions · Volatility ${esc(mem.volatility || "?")}</div>
          ${(mem.warnings || []).map(w => `<div class="hint" style="color:var(--warning)">${esc(w)}</div>`).join("")}` : ""}
        ${fr ? `<div class="cell-sub" style="margin-top:6px">Transactions: <b style="color:var(--text);font-weight:600">${fr.transactions.toLocaleString()}</b> · ${fr.payees} payees · total paid ${esc(money(fr.total_paid))} · ${fr.flagged} flagged${fr.employees ? ` · checked against ${fr.employees} employee account(s)` : ""}</div>
          <div class="cell-sub">${fr.first ? `${esc(fr.first.slice(0, 10))} to ${esc(fr.last.slice(0, 10))} · ` : ""}columns: ${esc(Object.entries(fr.columns || {}).filter(([k]) => k !== "date_order").map(([k, v]) => `${k} = ${v}`).join(", "))} · dates read as ${esc(fr.columns && fr.columns.date_order || "")}</div>
          ${fr.benford ? `<div class="cell-sub">Benford's law: MAD ${fr.benford.mad} over ${fr.benford.n} amounts, ${esc(fr.benford.verdict)}</div>` : ""}
          ${(fr.warnings || []).map(w => `<div class="hint" style="color:var(--warning)">${esc(w)}</div>`).join("")}` : ""}
        ${emp ? `<div class="cell-sub" style="margin-top:6px">Employee list: ${emp.count} bank account(s), used to check every transaction file in this case</div>` : ""}
        ${segs.length ? `<div class="cell-sub" style="margin-top:4px">Split image: ${segs.length + 1} segments, each hashed and verified</div>` : ""}
        ${e.meta && e.meta.in_place ? `<div class="cell-sub" style="margin-top:4px">Analysed in place (not copied, because ${esc(e.meta.in_place_reason || "the examiner chose to")}): ${pathLabel(e.inbox_path)}</div>` : ""}
        ${encryptionLine(e)}
        ${sys ? `<div class="cell-sub" style="margin-top:6px">System: <b style="color:var(--text);font-weight:600">${esc(sys.hostname || (sys.data_drive ? "data drive" : "unknown host"))}</b>${sys.domain ? ` (${esc(sys.domain)})` : ""} · ${esc(sys.os_version || "Windows")}${sys.timezone ? ` · ${esc(sys.timezone)}` : ""}${(sys.ips || []).length ? ` · ${esc(sys.ips.join(", "))}` : ""}</div>
          <div class="cell-sub">${Object.values(sys.artefacts || {}).reduce((a, b) => a + b, 0).toLocaleString()} artefacts from ${Object.keys(sys.artefacts || {}).length} sources · Dissect ${esc(sys.dissect || "?")}</div>
          ${(sys.warnings || []).map(w => `<div class="hint" style="color:var(--warning)">${esc(w)}</div>`).join("")}` : ""}
        ${logs ? `<div class="cell-sub" style="margin-top:6px">Event logs: ${logs.files} file(s) · ${logs.detections.toLocaleString()} rule matches (${["critical", "high", "medium", "low"].filter(l => logs.levels[l]).map(l => `${logs.levels[l]} ${l}`).join(", ") || "no alerts"}) · ${logs.computers.length} computer(s) · Hayabusa ${esc(logs.hayabusa || "?")}${logs.rules ? `, rules ${esc(logs.rules)}` : ""}</div>
          ${logs.first_event ? `<div class="cell-sub">Events from ${esc(utc(logs.first_event))} to ${esc(utc(logs.last_event))}</div>` : ""}
          ${(logs.warnings || []).map(w => `<div class="hint" style="color:var(--warning)">${esc(w)}</div>`).join("")}` : ""}
        ${jobs.map(j => jobLine(j)).join("")}
      </div>
      <div class="row" style="flex-direction:column;align-items:stretch;gap:6px">
        <button class="btn btn-sm" data-custody="${esc(e.id)}">Custody</button>
        ${e.status === "failed" && c.status === "open" ? `<button class="btn btn-sm" data-retry="${esc(e.id)}">Try again</button>` : ""}
        ${e.status === "ready" ? `<button class="btn btn-sm" data-verify="${esc(e.id)}">${ICON.check}Re-verify</button>` : ""}
        ${e.status === "ready" && ["disk", "triage"].includes(e.kind) && (e.key || (e.meta.encryption && e.meta.encryption.was_locked)) ? `<button class="btn btn-sm" data-key="${esc(e.id)}">${e.key ? "Change key" : "Add key"}</button>` : ""}
        ${e.status === "ready" && ANALYSABLE.includes(e.kind) && !jobs.length ? `<button class="btn btn-sm" data-analyse="${esc(e.id)}">${ICON.play}${mem || logs || sys || fr || emp ? "Re-analyse" : "Analyse"}</button>` : ""}
      </div></div>`;
  }).join("")}</div>`
    : `<div class="card">${emptyState("inbox", "No evidence yet", "Use Collect in Elucetic Home, or put acquired evidence in the <b>evidence-inbox</b> folder next to Elucetic, then add it here.", c.status === "open" ? `<button class="btn btn-primary" data-addevidence>${ICON.plus}Add evidence</button>` : "")}</div>`);
}

function encryptionLine(e) {
  const enc = e.meta && e.meta.encryption;
  if (!enc && !e.key) return "";
  const locked = (enc && enc.locked) || [];
  const key = e.key ? `${esc(e.key.label)} on file (fingerprint <span class="mono">${esc(e.key.fingerprint)}</span>) <a href="#" data-unkey="${esc(e.id)}">remove</a>` : "";
  if (locked.length) {
    return `<div class="warn-box" style="margin-top:8px"><b>Encrypted with BitLocker:</b> ${locked.length} volume(s) locked (${locked.map(v => esc(v.volume)).join(", ")}).
      ${e.key ? `The ${key} did not unlock it; check it and add the right one.` : "Add the 48-digit recovery key to read it, then analyse again."}</div>`;
  }
  return `<div class="cell-sub" style="margin-top:4px">${enc && enc.was_locked ? "BitLocker: unlocked. " : ""}${key}</div>`;
}

function openKeyModal(evId) {
  const e = state.c.evidence.find(x => x.id === evId);
  openModal(`
    <div class="modal-head"><h2>BitLocker key</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="keyForm" autocomplete="off"><div class="modal-body">
      <p class="muted" style="margin-top:0">For <b>${esc(e.label)}</b>. The key is kept in Elucetic's protected key store and used only to read this evidence. The case, the reports and the chain of custody record only that a key was added and a short fingerprint of it.</p>
      <div class="field"><label>Type</label><select class="input" name="kind"><option value="recovery_key">Recovery key (48 digits)</option><option value="passphrase">Password</option></select></div>
      <div class="field"><label id="keyLabel">Recovery key</label><input class="input mono" name="value" required autocomplete="off" spellcheck="false" placeholder="123456-123456-123456-123456-123456-123456-123456-123456">
        <span class="hint" id="keyHint">Found in the owner's Microsoft account (account.microsoft.com/devices/recoverykey), Active Directory, Intune or a printout. Each group is checked for typos.</span></div>
    </div>
    <div class="modal-foot"><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit">Save key</button></div></form>`);
  const form = $("#keyForm");
  form.kind.addEventListener("change", () => {
    const rk = form.kind.value === "recovery_key";
    form.value.type = rk ? "text" : "password";
    form.value.placeholder = rk ? "123456-123456-123456-123456-123456-123456-123456-123456" : "";
    $("#keyLabel").textContent = rk ? "Recovery key" : "Password";
    $("#keyHint").textContent = rk ? "Each group of 6 digits is checked for typos." : "The password used to unlock the drive.";
  });
  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const btn = form.querySelector("[type=submit]"); btn.disabled = true;
    try {
      await api(`/evidence/${evId}/key`, { method: "PUT", body: { kind: form.kind.value, value: form.value.value } });
      form.value.value = "";
      closeModal();
      toast("Key saved. Analysing again with it", "ok");
      await api(`/evidence/${evId}/analyse`, { method: "POST" });
      await LOAD.case();
      schedulePoll();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

function osName(os) {
  if (!os) return "Windows";
  const v = os.NtMajorVersion ? `${os.NtMajorVersion}.${os.NtMinorVersion || 0}` : "";
  const b = (os.NtBuildLab || "").split(".")[0];
  return `Windows NT ${v}${b ? " build " + b : ""}${os.Is64Bit === "True" || os.Is64Bit === true ? " x64" : ""}`;
}

function tabFindings() {
  const rows = state.findings;
  $("#caseTab").innerHTML = `
    <div class="toolbar"><span class="hint">Ranked by how strongly each points to compromise. Review each one: dismissed findings stay in the custody record.</span><span style="flex:1"></span>
      <label class="check" style="margin:0"><input type="checkbox" id="showDismissed" ${state.showDismissed ? "checked" : ""}> Show dismissed</label></div>
    <div class="card">${rows.length ? rows.map(findingItem).join("") : emptyState("findings", "No findings", state.c.evidence.length ? "Nothing matched the detection rules, or the evidence hasn't been analysed yet." : "Add and analyse evidence first.")}</div>`;
}

async function openFinding(id) {
  let f = state.findings.find(x => x.id === id);
  if (!f) {
    const all = await api(`/cases/${state.caseId}/findings?include_dismissed=true`);
    f = all.find(x => x.id === id);
  }
  if (!f) return;
  state.drawer = { type: "finding", id };
  const det = Object.entries(f.details || {}).filter(([k, v]) => k !== "examples" && v !== null && v !== "" && !(Array.isArray(v) && !v.length));
  const examples = (f.details && f.details.examples) || [];
  const ev = state.c && state.c.evidence.find(e => e.id === f.evidence_id);
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2>${esc(f.title)}</h2>
      <div class="row" style="margin-top:6px">${tierBadge(f.tier, f.tier_label)}<span class="hint">score ${f.score}/100 · rule <span class="mono">${esc(f.rule)}</span></span></div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body">
      <div class="prio-box"><b>Why this was flagged</b><ul class="why">${(f.reasons || []).map(r => `<li>${esc(r)}</li>`).join("")}</ul></div>
      ${f.description ? `<div class="muted" style="white-space:pre-wrap;margin-bottom:14px">${esc(f.description)}</div>` : ""}
      <dl class="kv">
        ${f.pid != null ? `<dt>Process</dt><dd><a href="#" data-gotopid="${f.pid}">PID ${f.pid}</a></dd>` : ""}
        ${ev ? `<dt>Evidence</dt><dd>${esc(ev.label)}</dd>` : ""}
        ${det.map(([k, v]) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd class="${typeof v === "string" && v.length > 40 && !ISO_TS.test(v) ? "mono" : ""}" style="white-space:pre-wrap">${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : ISO_TS.test(String(v)) ? utc(v) : v)}</dd>`).join("")}
      </dl>
      ${examples.length ? `<div class="section-title">Example event${examples.length > 1 ? "s" : ""}</div>${examples.map(x => `<dl class="kv evidence" style="display:grid;font-family:var(--font);margin-bottom:8px">${Object.entries(x).filter(([, v]) => v !== "" && v !== "-" && v != null).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono" style="white-space:pre-wrap">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</dd>`).join("")}</dl>`).join("")}` : ""}
      ${f.rule.startsWith("injected") && f.pid != null ? `<div class="section-title">Injected memory</div><div id="injBox"><div class="skeleton"></div></div>` : ""}
      <div class="section-title">Review</div>
      <div class="field"><select class="input" id="revStatus">${Object.entries(REVIEW).map(([k, v]) => `<option value="${k}" ${f.review_status === k ? "selected" : ""}>${v}</option>`).join("")}</select></div>
      <div class="field"><textarea class="input" id="revNotes" placeholder="Your reasoning, e.g. why this is benign, or what confirmed it">${esc(f.review_notes)}</textarea></div>
      <button class="btn btn-primary" data-savereview="${f.id}">Save review</button>
      <div class="hint" style="margin-top:8px">Every review decision is sealed into the case's chain of custody.</div>
    </div>`);
  if ($("#injBox")) {
    const inj = (await api(`/cases/${state.caseId}/injections?pid=${f.pid}`)).filter(j => j.evidence_id === f.evidence_id);
    $("#injBox") && ($("#injBox").innerHTML = inj.map(j => `
      <div class="run" style="margin-bottom:8px"><div class="row" style="gap:8px;flex-wrap:wrap"><span class="mono">${esc(j.start)}–${esc(j.end)}</span><span class="badge">${esc(j.protection)}</span>${j.has_mz ? '<span class="badge st-failed">MZ header (PE file)</span>' : ""}</div>
      ${j.hexdump ? `<div class="evidence" style="margin-top:6px">${esc(j.hexdump)}</div>` : ""}
      ${j.disasm ? `<div class="cmd">${esc(j.disasm)}</div>` : ""}</div>`).join("") || '<div class="hint">No regions recorded.</div>');
  }
}

/* processes */
function buildTree(procs) {
  const byKey = new Map(), roots = [];
  procs.forEach(p => { p.children = []; });
  const byPid = new Map();
  procs.forEach(p => { const k = `${p.evidence_id}:${p.pid}`; (byPid.get(k) || byPid.set(k, []).get(k)).push(p); });
  procs.forEach(p => {
    // A parent must have started before the child: guards against PID reuse.
    const cands = (byPid.get(`${p.evidence_id}:${p.ppid}`) || []).filter(q => q !== p &&
      (!q.create_time || !p.create_time || new Date(q.create_time) <= new Date(p.create_time)));
    const parent = cands.sort((a, b) => new Date(b.create_time || 0) - new Date(a.create_time || 0))[0];
    (parent ? parent.children : roots).push(p);
  });
  byKey.clear();
  return roots;
}

function procRow(p, guide) {
  return `<div class="pnode ${p.exit_time ? "exited" : ""}" data-proc="${p.id}">
    <div class="pname"><span class="guide">${guide}</span><span class="n">${esc(p.name)}</span>${p.hidden ? '<span class="tag-hidden">HIDDEN</span>' : ""}${p.during_capture ? '<span class="tag-during" title="Started while memory was being captured">DURING CAPTURE</span>' : ""}${p.flag ? `<span class="badge tier tier-${p.flag}">${p.flag}</span>` : ""}</div>
    <div class="mono cell-sub">${p.pid}</div><div class="mono cell-sub">${p.ppid ?? ""}</div>
    <div class="cell-sub">${p.create_time ? esc(utc(p.create_time).slice(0, 19)) : "—"}</div>
    <div class="cell-sub">${p.exit_time ? "exited" : p.in_pslist ? "running" : "scan only"}</div></div>`;
}

function tabProcesses() {
  const q = state.procQuery.toLowerCase();
  const procs = state.processes;
  let body;
  if (!procs.length) body = emptyState("memory", "No processes", "Analyse a memory image to see its processes.");
  else if (state.procView === "tree" && !q) {
    const out = [];
    const walk = (nodes, prefix) => nodes.forEach((n, i) => {
      const last = i === nodes.length - 1;
      out.push(procRow(n, prefix + (prefix || out.length ? (last ? "└─ " : "├─ ") : "")));
      walk(n.children, prefix + (last ? "   " : "│  "));
    });
    buildTree(procs).forEach(r => { out.push(procRow(r, "")); walk(r.children, ""); });
    body = out.join("");
  } else {
    const list = procs.filter(p => !q || [p.name, p.pid, p.path, p.cmdline].join(" ").toLowerCase().includes(q))
      .filter(p => state.procView !== "flagged" || p.flag || p.hidden);
    body = list.map(p => procRow(p, "")).join("") || emptyState("search", "No match", "");
  }
  $("#caseTab").innerHTML = `
    <div class="toolbar">
      ${[["tree", "Tree"], ["list", "List"], ["flagged", "Flagged only"]].map(([k, v]) => `<button class="chip ${state.procView === k ? "on" : ""}" data-procview="${k}">${v}</button>`).join("")}
      <span style="flex:1"></span><span class="hint">${procs.length} processes · ${procs.filter(p => p.hidden).length} hidden</span>
      <div class="search" style="width:260px">${ICON.search}<input class="input" id="procSearch" placeholder="Name, PID, path or command line" value="${esc(state.procQuery)}"></div></div>
    <div class="card"><div class="ptree">
      <div class="pnode phead"><div>Process</div><div>PID</div><div>PPID</div><div>Started (UTC)</div><div>State</div></div>${body}</div></div>`;
}

function openProcess(id) {
  const p = state.processes.find(x => x.id === id);
  if (!p) return;
  const children = state.processes.filter(x => x.evidence_id === p.evidence_id && x.ppid === p.pid && x !== p);
  const parent = state.processes.find(x => x.evidence_id === p.evidence_id && x.pid === p.ppid);
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2>${esc(p.name)} <span class="hint">PID ${p.pid}</span></h2>
      <div class="row" style="margin-top:6px">${p.hidden ? '<span class="tag-hidden">HIDDEN FROM PROCESS LIST</span>' : ""}${p.during_capture ? '<span class="tag-during">STARTED DURING CAPTURE</span>' : ""}${p.flag ? tierBadge(p.flag) : ""}</div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body"><dl class="kv">
      <dt>Parent</dt><dd>${parent ? `${esc(parent.name)} (PID ${parent.pid})` : `PID ${p.ppid ?? "—"} (not in memory)`}</dd>
      <dt>Path</dt><dd class="mono">${esc(p.path || "—")}</dd>
      <dt>Command line</dt><dd class="mono" style="white-space:pre-wrap">${esc(p.cmdline || "—")}</dd>
      <dt>Started</dt><dd>${esc(utc(p.create_time))}</dd>
      <dt>Exited</dt><dd>${esc(utc(p.exit_time))}</dd>
      <dt>Threads / handles</dt><dd>${p.threads ?? "—"} / ${p.handles ?? "—"}</dd>
      <dt>Session</dt><dd>${p.session ?? "—"}${p.wow64 ? " · 32-bit (WoW64)" : ""}</dd>
      <dt>Seen by</dt><dd>${[p.in_pslist && "pslist (active list)", p.in_psscan && "psscan (memory scan)"].filter(Boolean).join(", ")}</dd>
      ${children.length ? `<dt>Children</dt><dd>${children.map(ch => `${esc(ch.name)} (${ch.pid})`).join(", ")}</dd>` : ""}
    </dl>
    <div class="section-title">Findings on this process</div>
    ${state.findings.filter(f => f.pid === p.pid && f.evidence_id === p.evidence_id).map(findingItem).join("") || '<div class="hint">Open the Findings tab to see findings, or none matched this process.</div>'}
    </div>`);
  state.drawer = { type: "process", id };
  if (!state.findings.length) api(`/cases/${state.caseId}/findings`).then(f => { state.findings = f; });
}

function tabNetwork() {
  const list = state.connections.filter(c => !state.netExternalOnly || c.external);
  $("#caseTab").innerHTML = `
    <div class="toolbar"><button class="chip ${state.netExternalOnly ? "" : "on"}" data-netext="0">All</button><button class="chip ${state.netExternalOnly ? "on" : ""}" data-netext="1">Internet only</button>
      <span style="flex:1"></span><span class="hint">${state.connections.length} connections and listeners · ${state.connections.filter(c => c.external).length} to internet addresses</span></div>
    <div class="card" style="padding:0">${list.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Process</th><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th class="hide-sm">Created (UTC)</th></tr></thead>
      <tbody>${list.map(c => `<tr class="${c.external ? "ext" : ""}"><td>${c.external ? '<span class="ext-dot" title="Internet address"></span>' : ""}${esc(c.owner || "?")} <span class="cell-sub">(${c.pid ?? "?"})</span></td>
        <td>${esc(c.proto)}</td><td class="mono">${esc(c.local_addr)}:${c.local_port ?? ""}</td><td class="mono">${esc(c.foreign_addr)}${c.foreign_port ? ":" + c.foreign_port : ""}</td>
        <td>${esc(c.state || "")}</td><td class="hide-sm cell-sub">${esc(c.created ? utc(c.created) : "—")}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("network", "No connections", state.connections.length ? "None to internet addresses." : "Analyse a memory image to see its network activity.")}</div>`;
}

const TL_KINDS = { finding: "Findings", transaction: "Flagged payments", artefact: "Artefacts", log_alert: "Log alerts", log_event: "Log events", process_start: "Process start", process_exit: "Process exit", network: "Network", acquisition: "Acquisition" };
function tabTimeline() {
  const t = state.timeline;
  $("#caseTab").innerHTML = `
    <div class="toolbar">${Object.entries(TL_KINDS).map(([k, v]) => `<button class="chip ${state.tlKinds.has(k) ? "on" : ""}" data-tlkind="${k}">${v}</button>`).join("")}
      <span style="flex:1"></span>${t ? `<span class="hint">${t.events.length}${t.total > t.events.length ? ` of ${t.total}` : ""} events</span>` : ""}
      <div class="search" style="width:240px">${ICON.search}<input class="input" id="tlSearch" placeholder="Search events" value="${esc(state.tlQuery)}"></div></div>
    <div class="card">${!t ? '<div class="skeleton"></div>' : t.events.length ? `<div class="tl">${t.events.map(e => `
      <div class="tl-ev k-${esc(e.kind)} ${e.details && e.details.pid != null ? "clickable" : ""}" ${e.details && e.details.pid != null ? `data-tlpid="${e.details.pid}"` : ""}>
        <div class="tl-ts">${esc(utc(e.ts))}</div><div class="tl-kind">${esc(TL_KINDS[e.kind] || e.kind)}</div>
        <div>${esc(e.summary)}${e.details && e.details.hidden ? ' <span class="tag-hidden">HIDDEN</span>' : ""}${e.details && e.details.during_capture ? ' <span class="tag-during">DURING CAPTURE</span>' : ""}</div></div>`).join("")}</div>`
      : emptyState("logs", "No events", "Analyse evidence to build the timeline.")}</div>`;
}

function money(x) { return (x < 0 ? "−" : "") + Math.abs(x).toLocaleString("en-ZA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }

function tabTransactions() {
  const d = state.txns;
  $("#caseTab").innerHTML = `
    <div class="toolbar"><button class="chip ${state.txnFlagged ? "on" : ""}" data-txnflag="1">Flagged only</button><button class="chip ${state.txnFlagged ? "" : "on"}" data-txnflag="0">All</button>
      <span style="flex:1"></span>${d ? `<span class="hint">${d.transactions.length}${d.total > d.transactions.length ? ` of ${d.total}` : ""} shown</span>` : ""}
      <div class="search" style="width:240px">${ICON.search}<input class="input" id="txnSearch" placeholder="Payee, reference, account, user" value="${esc(state.txnQuery)}"></div></div>
    <div class="hint" style="margin:-4px 0 10px">Payments from transaction exports, with the fraud tests each one was flagged by. Row numbers refer to the original file.</div>
    <div class="card" style="padding:0">${!d ? '<div class="skeleton" style="margin:16px"></div>' : d.transactions.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Payee</th><th class="num">Amount</th><th class="hide-sm">Reference</th><th class="hide-sm">Account</th><th>Flags</th></tr></thead>
      <tbody>${d.transactions.map(t => `<tr><td class="cell-sub" style="white-space:nowrap">${esc(t.date ? t.date.slice(0, 10) : "—")}<div class="hint">row ${t.row}</div></td>
        <td><div class="cell-title" style="max-width:320px">${esc(t.payee)}</div>${t.user ? `<div class="cell-sub">${esc(t.user)}</div>` : ""}</td>
        <td class="num mono">${esc(money(t.amount))}</td><td class="hide-sm cell-sub">${esc(t.reference)}</td><td class="hide-sm mono cell-sub">${esc(t.account)}</td>
        <td>${t.flags.map(f => `<div style="margin:2px 0"><span class="badge tier tier-${esc(f.slice(0, 2))}">${esc(f.slice(0, 2))}</span> <span class="cell-sub">${esc(f.slice(3))}</span></div>`).join("") || '<span class="hint">—</span>'}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("file", state.txnFlagged ? "Nothing flagged" : "No transactions", state.c.evidence.some(e => e.kind === "transactions") ? "No transaction matches." : "Add a payment or transaction export (CSV or Excel) as evidence of type Transactions.")}</div>`;
}

function tabArtefacts() {
  const d = state.arts;
  const counts = d ? d.categories : {};
  $("#caseTab").innerHTML = `
    <div class="toolbar">${Object.entries(ART_CATS).map(([k, v]) => `<button class="chip ${state.artCats.has(k) ? "on" : ""}" data-artcat="${k}">${v} <b style="margin-left:4px">${counts[k] ?? ""}</b></button>`).join("")}
      <span style="flex:1"></span>${d ? `<span class="hint">${d.artefacts.length}${d.total > d.artefacts.length ? ` of ${d.total}` : ""} shown</span>` : ""}
      <div class="search" style="width:240px">${ICON.search}<input class="input" id="artSearch" placeholder="Program, path, user, URL" value="${esc(state.artQuery)}"></div></div>
    <div class="hint" style="margin:-4px 0 10px">Windows artefacts extracted by Dissect from disk images and triage collections: what ran, what starts automatically, what users did and which devices were connected.</div>
    <div class="card" style="padding:0">${!d ? '<div class="skeleton" style="margin:16px"></div>' : d.artefacts.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Time (UTC)</th><th>Category</th><th>Artefact</th><th class="hide-sm">User</th></tr></thead>
      <tbody>${d.artefacts.map(a => `<tr class="clickable" data-art="${a.id}"><td class="cell-sub" style="white-space:nowrap">${esc(a.ts ? utc(a.ts).replace(" UTC", "") : "—")}</td>
        <td class="cell-sub" style="white-space:nowrap">${esc(ART_CATS[a.category] || a.category)}</td>
        <td><div class="cell-title" style="max-width:640px;white-space:normal">${esc(a.summary)}</div></td><td class="hide-sm cell-sub">${esc(a.user)}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("disk", "No artefacts", state.c.evidence.some(e => e.kind === "disk" || e.kind === "triage") ? "Nothing matches these filters." : "Add a disk image (E01, raw, VMDK, VHDX) or a triage collection (zip) as evidence.")}</div>`;
}

function openArtefact(id) {
  const a = state.arts && state.arts.artefacts.find(x => x.id === id);
  if (!a) return;
  const det = Object.entries(a.details || {}).filter(([, v]) => v !== "" && v != null && !(Array.isArray(v) && !v.length));
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2 style="word-break:break-word">${esc(a.summary)}</h2>
      <div class="row" style="margin-top:6px"><span class="badge">${esc(ART_CATS[a.category] || a.category)}</span><span class="hint">${esc(a.kind.replace(/_/g, " "))}${a.ts ? " · " + esc(utc(a.ts)) : ""}</span></div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body"><dl class="kv">
      ${a.path ? `<dt>Path</dt><dd class="mono">${esc(a.path)}</dd>` : ""}${a.user ? `<dt>User</dt><dd>${esc(a.user)}</dd>` : ""}
      ${det.map(([k, v]) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd class="mono" style="white-space:pre-wrap">${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : ISO_TS.test(String(v)) ? utc(v) : v)}</dd>`).join("")}
    </dl></div>`);
  state.drawer = { type: "artefact", id };
}

function tabLogs() {
  const d = state.detections;
  const lv = d ? d.levels : {};
  $("#caseTab").innerHTML = `
    <div class="toolbar">${LEVELS.map(l => `<button class="chip ${state.detLevels.has(l) ? "on" : ""}" data-detlevel="${l}">${l === "informational" ? "info" : l} <b style="margin-left:4px">${lv[l] ?? ""}</b></button>`).join("")}
      <span style="flex:1"></span>${d ? `<span class="hint">${d.detections.length}${d.total > d.detections.length ? ` of ${d.total}` : ""} shown</span>` : ""}
      <div class="search" style="width:240px">${ICON.search}<input class="input" id="detSearch" placeholder="Rule or computer" value="${esc(state.detQuery)}"></div></div>
    <div class="hint" style="margin:-4px 0 10px">Matches of Sigma and Hayabusa detection rules against the case's Windows event logs. Repeated matches of one rule on one computer are grouped into a single finding.</div>
    <div class="card" style="padding:0">${!d ? '<div class="skeleton" style="margin:16px"></div>' : d.detections.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Time (UTC)</th><th>Level</th><th>Rule</th><th class="hide-sm">Computer</th><th class="hide-sm">Event</th><th class="hide-sm">ATT&amp;CK</th></tr></thead>
      <tbody>${d.detections.map(x => `<tr class="clickable" data-det="${x.id}"><td class="cell-sub" style="white-space:nowrap">${esc(x.ts ? utc(x.ts).replace(" UTC", "") : "—")}</td><td>${levelBadge(x.level)}</td>
        <td><div class="cell-title" style="max-width:420px">${esc(x.rule_title)}</div></td><td class="hide-sm cell-sub">${esc(x.computer)}</td>
        <td class="hide-sm cell-sub">${esc(x.channel.replace("Microsoft-Windows-", ""))} ${x.event_id ?? ""}</td><td class="hide-sm cell-sub">${esc((x.mitre_tags || []).slice(0, 3).join(" "))}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("logs", "No matches", state.c.evidence.some(e => e.kind === "logs") ? "Nothing matches these filters." : "Add Windows event logs (.evtx, or a .zip of them) as evidence of type Logs.")}</div>`;
}

function openDetection(id) {
  const x = state.detections && state.detections.detections.find(d => d.id === id);
  if (!x) return;
  const det = Object.entries(x.details || {}).filter(([, v]) => v !== "" && v !== "-" && v != null);
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2>${esc(x.rule_title)}</h2>
      <div class="row" style="margin-top:6px">${levelBadge(x.level)}<span class="hint">${esc(utc(x.ts))}</span></div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body"><dl class="kv">
      <dt>Computer</dt><dd>${esc(x.computer)}</dd><dt>Log</dt><dd>${esc(x.channel)}</dd>
      <dt>Event ID</dt><dd>${x.event_id ?? "—"}</dd><dt>Record</dt><dd>${x.record_id ?? "—"}</dd>
      ${x.mitre_tactics.length ? `<dt>Tactics</dt><dd>${esc(x.mitre_tactics.join(", "))}</dd>` : ""}
      ${x.mitre_tags.length ? `<dt>Techniques</dt><dd>${esc(x.mitre_tags.join(", "))}</dd>` : ""}
      <dt>Rule file</dt><dd class="mono">${esc(x.rule_file)}</dd><dt>Log file</dt><dd class="mono">${esc(x.evtx_file)}</dd></dl>
      <div class="section-title">Event fields</div>
      <dl class="kv evidence" style="display:grid;font-family:var(--font)">${det.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono" style="white-space:pre-wrap">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</dd>`).join("")}</dl></div>`);
  state.drawer = { type: "detection", id };
}

function custodyRow(e) {
  return `<div class="custody-ev"><div class="cell-sub">${esc(utc(e.at))}</div>
    <div style="min-width:0"><b style="font-weight:600">${esc(e.action)}</b>${e.actor ? ` <span class="cell-sub">· ${esc(e.actor)}</span>` : ""}<div class="cell-sub" style="word-break:break-word">${esc(e.details)}</div></div>
    <div class="seal ${e.sealed_seq ? "" : "pending"}" title="${e.sealed_seq ? "Sealed into the custody chain" : "Awaiting seal"}">${e.sealed_seq ? "#" + e.sealed_seq : "pending"}</div></div>`;
}

function tabCustody() {
  $("#caseTab").innerHTML = `
    <div class="hint" style="margin-bottom:10px">Every action on this case, in order. Each entry is sealed into a keyed hash chain, so a record that is edited or deleted afterwards is detected.</div>
    <div class="card">${state.custody.map(custodyRow).join("") || emptyState("logs", "Nothing recorded", "")}</div>`;
}

async function openCustody(evId) {
  const rows = await api(`/evidence/${evId}/custody`);
  const e = state.c.evidence.find(x => x.id === evId);
  openDrawer(`
    <div class="drawer-head"><div style="flex:1;min-width:0"><h2>Chain of custody</h2><div class="cell-sub" style="margin-top:4px">${esc(e ? e.label : evId)}</div></div>
      <button class="btn btn-ghost icon-btn" data-closedrawer>${ICON.x}</button></div>
    <div class="drawer-body">${e && e.sha256 ? `<div class="hash"><b>SHA-256</b>${esc(e.sha256)}</div><div class="hash" style="margin-bottom:12px"><b>MD5</b>${esc(e.md5)}</div>` : ""}
      ${rows.map(custodyRow).join("")}</div>`);
  state.drawer = { type: "custody", id: evId };
}

/* inbox paths: "@external/..." is the external evidence folder */
function pathLabel(p) {
  return p.startsWith("@external/") ? `<span class="badge" title="External evidence folder">External</span> ${esc(p.slice(10))}` : esc(p);
}

/* add evidence */
async function openEvidenceModal(prefill = "") {
  await loadInbox();
  const files = state.inbox ? state.inbox.files : [];
  const guess = n => /\.(raw|mem|dmp|vmem|lime|bin|crash)$/i.test(n) ? "memory" : /\.(e01|ex01|dd|img|raw\.disk|vhdx?|vmdk|aff4|001)$/i.test(n) ? "disk" : /\.(evtx|log|json)$/i.test(n) ? "logs" : /\.(csv|tsv|xlsx|xlsm)$/i.test(n) ? (/employee|staff|payroll/i.test(n) ? "employees" : "transactions") : /\.zip$/i.test(n) ? "triage" : "file";
  openModal(`
    <div class="modal-head"><h2>Add evidence</h2><span class="spacer"></span><button class="btn btn-ghost icon-btn" data-close>${ICON.x}</button></div>
    <form id="evForm"><div class="modal-body">
      <div class="field"><label>File from the evidence inbox</label>
        ${files.length ? `<div class="inbox-pick">${files.map((f, i) => `<label><input type="radio" name="inbox_path" value="${esc(f.path)}" data-kind="${f.collection && f.collection.kind || guess(f.name)}" data-idx="${i}" ${f.path === prefill ? "checked" : ""} required><span class="p">${pathLabel(f.path)}${f.collection ? ` <span class="badge" title="Recorded by ${esc(f.collection.tool)}">Elucetic Collect</span>` : ""}</span><span class="cell-sub" style="text-align:right">${esc(f.size_human)}</span></label>`).join("")}</div>
          <span class="hint">Elucetic reads the original once and never changes it. For a split E01 image, pick the .E01: its .E02, .E03… segments come along automatically.</span>`
        : `<div class="warn-box">The evidence inbox is empty. Copy the acquired file into the <b>evidence-inbox</b> folder inside the Elucetic folder, then click <a href="#" id="evRefresh">refresh</a>.</div>`}
      </div>
      <div class="field-row">
        <div class="field"><label>Label</label><input class="input" name="label" required minlength="2" maxlength="200" placeholder="e.g. FIN-07 RAM"></div>
        <div class="field"><label>Type</label><select class="input" name="kind">${Object.entries(KINDS).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Source device</label><input class="input" name="source_device" maxlength="200" placeholder="Hostname, serial or asset tag"></div>
        <div class="field"><label>Acquired by</label><input class="input" name="acquired_by" maxlength="200"></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Acquisition tool</label><input class="input" name="acquisition_tool" maxlength="200" placeholder="e.g. WinPmem 4.0, FTK Imager 4.7"></div>
        <div class="field"><label>Acquired at</label><input class="input" type="datetime-local" name="acquired_at"></div>
      </div>
      <div class="field"><label>SHA-256 from acquisition (optional)</label><input class="input mono" name="expected_sha256" maxlength="64" placeholder="Paste the hash the acquisition tool reported"><span class="hint">If given, Elucetic records whether the file it received matches it.</span></div>
      <label class="check" id="inPlaceRow"><input type="checkbox" name="in_place"> Analyse in place: hash and seal the original, but don't copy it</label>
      <div class="hint" id="inPlaceHint" style="margin:-4px 0 8px 26px"></div>
      <label class="check" id="analyseRow"><input type="checkbox" name="analyse" checked> Analyse automatically once verified</label>
    </div>
    <div class="modal-foot"><button type="button" class="btn" data-close>Cancel</button><button class="btn btn-primary" type="submit" ${files.length ? "" : "disabled"}>Add to case</button></div></form>`);
  const form = $("#evForm");
  const sync = () => {
    $("#analyseRow").style.display = ANALYSABLE.includes(form.kind.value) ? "" : "none";
    const sel = form.querySelector("input[name=inbox_path]:checked");
    const f = sel && files[Number(sel.dataset.idx)];
    const forced = !!(f && f.in_place);
    form.in_place.disabled = forced;
    if (forced) form.in_place.checked = true;
    $("#inPlaceHint").textContent = !f ? "" : f.external
      ? "Files in the external evidence folder are always analysed in place. Keep the drive connected while you work on the case."
      : forced ? `This file is larger than the free space in Elucetic's evidence store (${bytes(state.inbox.store_free)}), so it is analysed in place.`
      : "Normally Elucetic works on its own verified copy. Analysing in place saves the space, but the original must stay where it is.";
  };
  // Files written by Elucetic Collect carry their acquisition record: fill the form from it.
  const fillFromCollection = el => {
    const col = files[Number(el.dataset.idx)] && files[Number(el.dataset.idx)].collection;
    if (!col) return;
    const set = (name, v) => { if (v && form[name]) form[name].value = v; };
    set("kind", col.kind);
    set("label", `${col.hostname || "Host"} ${{ memory: "memory", triage: "triage collection", disk: "disk image" }[col.kind] || ""}`.trim());
    set("source_device", col.hostname);
    set("acquired_by", col.examiner);
    set("acquisition_tool", `${col.tool}${col.method ? ` (${col.method})` : ""}`.slice(0, 200));
    set("expected_sha256", col.sha256);
    if (col.acquired_at) {
      const d = new Date(col.acquired_at);
      if (!isNaN(d)) set("acquired_at", new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16));
    }
    toast("Filled in from the Elucetic Collect record");
  };
  form.addEventListener("change", e => {
    if (e.target.name === "inbox_path") {
      form.kind.value = e.target.dataset.kind;
      if (!form.label.value) form.label.value = e.target.value.split("/").pop().replace(/\.[^.]+$/, "").slice(0, 200);
      fillFromCollection(e.target);
    }
    sync();
  });
  const pre = form.querySelector("input[name=inbox_path]:checked");
  if (pre) { form.kind.value = pre.dataset.kind; form.label.value = pre.value.split("/").pop().replace(/\.[^.]+$/, ""); fillFromCollection(pre); }
  sync();
  $("#evRefresh") && $("#evRefresh").addEventListener("click", ev => { ev.preventDefault(); openEvidenceModal(); });
  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const d = Object.fromEntries(new FormData(form));
    const body = { ...d, analyse: !!d.analyse && ANALYSABLE.includes(d.kind), in_place: form.in_place.checked,
                   acquired_at: d.acquired_at ? new Date(d.acquired_at).toISOString() : null };
    const btn = form.querySelector("[type=submit]"); btn.disabled = true;
    try {
      await api(`/cases/${state.caseId}/evidence`, { method: "POST", body });
      closeModal();
      toast("Evidence added. Hashing and verifying now");
      state.caseTab = "evidence";
      await LOAD.case();
      schedulePoll();
    } catch (e) { toast(e.message, "bad"); btn.disabled = false; }
  });
}

/* ---- inbox ------------------------------------------------------------- */
function renderInbox() {
  const el = $("#page-inbox");
  const ib = state.inbox;
  const open = state.cases.filter(c => c.status === "open");
  el.innerHTML = `
    <div class="card" style="margin-bottom:16px"><div class="module-card"><div class="mi">${ICON.inbox}</div><div>
      <b>How evidence gets in</b>
      <div class="muted" style="margin-top:4px">Copy acquired files into the <b>evidence-inbox</b> folder inside the Elucetic Forensics folder. To acquire evidence from a Windows PC, use <b>Collect</b> in Elucetic Home: it runs Elucetic Collect on this PC, or prepares a USB drive for another PC. It captures memory, key artefacts and optionally a full disk image, and records every hash. Its collections appear here and can be added to a case in one go. Elucetic can read that folder but never write to it. When you add a file to a case, Elucetic hashes it (SHA-256 and MD5), copies it into its own evidence store, checks the copy, makes it read-only and seals each step into the chain of custody.</div>
      <div class="muted" style="margin-top:6px">${ib && ib.external ? `External evidence folder connected: <span class="mono">${esc(ib.external)}</span>. Its files are marked <b>External</b>.` : "For disk images too large to copy, connect an external evidence folder (see evidence-external\\README.txt in the Elucetic Forensics folder)."} External files, and files larger than the free space in the evidence store${ib ? ` (${bytes(ib.store_free)})` : ""}, are hashed, sealed and analysed <b>in place</b>, never copied.</div>
    </div></div></div>
    ${collectionCards()}
    <div class="card" style="padding:0">${!ib ? '<div class="skeleton" style="margin:16px"></div>' : ib.files.length ? `<div class="table-wrap"><table>
      <thead><tr><th>File</th><th class="num">Size</th><th class="hide-sm">Modified</th><th></th></tr></thead>
      <tbody>${ib.files.map(f => `<tr><td class="mono">${pathLabel(f.path)}${f.in_place ? ' <span class="badge" title="Analysed where it is, not copied">In place</span>' : ""}${f.collection ? ` <span class="badge" title="${esc(f.collection.tool)} · ${esc(f.collection.examiner)}">Elucetic Collect${f.collection.case_reference ? " · " + esc(f.collection.case_reference) : ""}</span>` : ""}</td><td class="num">${esc(f.size_human)}</td><td class="hide-sm cell-sub">${esc(when(new Date(f.modified * 1000).toISOString()))}</td>
        <td style="text-align:right">${open.length ? `<select class="input" data-addto="${esc(f.path)}" style="width:auto;display:inline-block"><option value="">Add to case…</option>${open.map(c => `<option value="${c.id}">${esc(c.number)} · ${esc(c.title.slice(0, 40))}</option>`).join("")}</select>` : `<button class="btn btn-sm" data-newcase>Open a case first</button>`}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("inbox", "The inbox is empty", "Copy a memory image (.raw, .mem, .dmp, .vmem) or other evidence into the evidence-inbox folder, then refresh.")}</div>`;
}

/* ---- integrity --------------------------------------------------------- */
function renderIntegrity() {
  const g = state.integrity, a = state.anchorResult;
  const el = $("#page-integrity");
  if (!g) { el.innerHTML = '<div class="skeleton"></div>'; return; }
  el.innerHTML = `<div class="card">
    <div class="card-title">${ICON.integrity}<span class="t">Chain of custody</span><span class="spacer"></span><button class="btn btn-sm" id="integrityVerify">${ICON.refresh}Seal &amp; verify</button></div>
    <div class="muted" style="margin-bottom:8px">Every case, evidence and analysis event is sealed into a keyed hash chain, and every analysis output is fingerprinted with SHA-256. Editing or deleting a sealed record breaks the chain.</div>
    ${kvRow("Status", `${g.ok ? '<span class="badge st-completed">Intact</span>' : `<span class="badge st-failed">${g.problem_count} problem(s)</span>`} <span class="hint">${g.entries.toLocaleString()} sealed${g.pending ? ` · ${g.pending} awaiting seal` : ""}</span>`)}
    ${g.hint ? `<div class="hint" style="margin:6px 0;color:var(--warning)">${esc(g.hint)}</div>` : ""}
    ${g.problems && g.problems.length && !g.key_mismatch_suspected ? `<div class="run-error" style="margin:6px 0">${g.problems.slice(0, 8).map(p => esc(`#${p.seq}: ${p.detail}`)).join("<br>")}</div>` : ""}
    ${kvRow("Current anchor", g.head ? `#${g.head.seq} · ${esc(g.head.hash)}` : "—", true)}
    ${kvRow("Key fingerprint", esc(g.key_fingerprint), true)}
    <div class="section-title">Check an anchor from a report</div>
    <div class="hint" style="margin-bottom:8px">Each case report prints the chain anchor at the moment it was produced. Enter it here to prove nothing recorded up to that point has since been changed.</div>
    <div class="row" style="gap:8px;flex-wrap:wrap">
      <input class="input" id="anchorSeq" type="number" min="1" placeholder="Entry #" style="width:110px">
      <input class="input mono" id="anchorHash" placeholder="64-character hash from the report" style="flex:1 1 240px;min-width:0">
      <button class="btn" id="anchorCheck">Check</button></div>
    ${a ? `<div class="hint" style="margin-top:8px;color:${a.match ? "var(--success)" : "var(--danger)"}">${a.match ? "Matches. Nothing recorded up to that report has been rewritten." : esc(a.detail)}</div>` : ""}
  </div>`;
}

const RENDER = {
  dashboard: renderDashboard, cases: renderCases, case: renderCase, inbox: renderInbox,
  integrity: renderIntegrity,
};

/* ---- modal & drawer ----------------------------------------------------- */
function openModal(html, narrow = false) {
  const m = $("#modal");
  m.className = `modal ${narrow ? "narrow" : ""}`;
  m.innerHTML = html;
  $("#modalBackdrop").classList.add("open");
  setTimeout(() => { const f = m.querySelector("input:not([type=checkbox]):not([type=radio]),textarea"); f && f.focus(); }, 60);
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
}

/* ---- live updates ------------------------------------------------------- */
// Poll fast while something is being processed, slowly otherwise.
function anyActive() {
  if (state.page === "case") return state.jobs.some(j => ACTIVE.includes(j.status));
  if (state.page === "dashboard") return !!(state.dash && state.dash.active_jobs.length);
  return false;
}
function schedulePoll() {
  clearTimeout(state.pollTimer);
  state.pollTimer = setTimeout(poll, anyActive() ? 2000 : 15000);
}
async function poll() {
  try {
    await checkHealth();
    if (state.page === "case" && state.caseId) {
      const jobs = await api(`/cases/${state.caseId}/jobs`);
      const changed = JSON.stringify(jobs) !== JSON.stringify(state.jobs);
      const done = state.jobs.filter(j => ACTIVE.includes(j.status))
        .map(j => jobs.find(n => n.id === j.id)).filter(n => n && !ACTIVE.includes(n.status));
      state.jobs = jobs;
      if (changed && !$("#modalBackdrop").classList.contains("open")) {
        if (done.length) {
          await loadCase(); await loadCaseTab();
          const failed = done.some(j => j.status === "failed");
          toast(failed ? "A job finished with an error. See the Evidence tab" : "Processing finished", failed ? "bad" : "ok");
        }
        // Progress is only shown on these tabs. Drawing the others again every
        // two seconds would interrupt typing in their search boxes.
        if (!state.drawer && (done.length || ["overview", "evidence"].includes(state.caseTab))) renderCase();
      }
    } else if (state.page === "dashboard") {
      await LOAD.dashboard();
    }
  } catch (e) { /* transient */ }
  schedulePoll();
}

function setHealthRow(ok, text) { $("#healthRow").innerHTML = `<span class="status-dot ${ok ? "ok" : "bad"}"></span>${esc(text)}`; }
async function checkHealth() {
  try {
    const h = await api("/system/health");
    state.health = h;
    if (h.version !== VERSION && !$("#modalBackdrop").classList.contains("open")) return location.reload(); // Forensics was updated under this page
    const ok = h.database && h.queue !== false && h.worker !== false;
    const problem = !h.database ? "Database offline" : h.queue === false ? "Task queue offline" : h.worker === false ? "No analysis worker" : "";
    setHealthRow(ok, ok ? "All services online" : problem);
  } catch (e) { setHealthRow(false, "Elucetic is not responding"); }
}

/* ---- global events ------------------------------------------------------ */
let pressedOn = null;
document.addEventListener("mousedown", e => { pressedOn = e.target; }, true);
document.addEventListener("click", async e => {
  const t = e.target;
  const mi = t.closest(".menu-pop a");
  if (mi) { mi.closest("details").open = false; if (mi.hasAttribute("data-report")) toast("Building the report…"); return; }
  document.querySelectorAll("details.menu[open]").forEach(d => { if (!d.contains(t)) d.open = false; });
  const navBtn = t.closest(".nav-item[data-page]");
  if (navBtn) return go(navBtn.dataset.page);
  if (t.closest("[data-go]")) return go(t.closest("[data-go]").dataset.go);
  if (t.closest("#newCaseBtn, [data-newcase]")) return openCaseModal();
  // Only a click that also began on the backdrop: selecting text in a form and
  // letting go outside it must not throw the form away.
  if (t.closest("[data-close]") || (t.id === "modalBackdrop" && pressedOn === t)) return closeModal();
  if (t.closest("[data-closedrawer]") || (t.id === "drawerBackdrop" && pressedOn === t)) return closeDrawer();
  if (t.closest("#themeToggle")) return toggleTheme();
  if (t.closest("#refreshInbox")) return LOAD.inbox();

  const oc = t.closest("[data-opencase]");
  if (oc) return go("case", { caseId: Number(oc.dataset.opencase) });
  const tab = t.closest("[data-casetab]");
  if (tab) { state.caseTab = tab.dataset.casetab; closeDrawer(); renderCase(); return refreshTab(state.caseTab, renderCase); }
  const tg = t.closest("[data-tiergo]");
  if (tg) { state.caseTab = "findings"; renderCase(); await loadCaseTab(); return renderCase(); }
  if (t.closest("[data-addevidence]")) return openEvidenceModal();
  const ic = t.closest("[data-importcol]");
  if (ic) { ic.disabled = true; return importCollection(ic.dataset.importcol, Number(ic.dataset.case)); }

  const cs = t.closest("[data-casestatus]");
  if (cs) {
    const to = cs.dataset.casestatus;
    if (to === "closed" && !confirm("Close this case? No more evidence can be added until it is reopened. This is recorded in the chain of custody.")) return;
    try { await api(`/cases/${state.caseId}`, { method: "PATCH", body: { status: to } }); toast(to === "closed" ? "Case closed" : "Case reopened"); await LOAD.case(); }
    catch (err) { toast(err.message, "bad"); }
    return;
  }
  const vf = t.closest("[data-verify]");
  if (vf) {
    vf.disabled = true;
    try { const r = await api(`/evidence/${vf.dataset.verify}/verify`, { method: "POST" }); toast(r.ok ? "Verified: hash matches intake" : r.ok === null ? r.detail : `VERIFICATION FAILED: ${r.detail}`, r.ok ? "ok" : r.ok === null ? "" : "bad"); await LOAD.case(); }
    catch (err) { toast(err.message, "bad"); vf.disabled = false; }
    return;
  }
  const an = t.closest("[data-analyse]");
  if (an) {
    an.disabled = true;
    try { await api(`/evidence/${an.dataset.analyse}/analyse`, { method: "POST" }); toast("Analysis started"); await LOAD.case(); schedulePoll(); }
    catch (err) { toast(err.message, "bad"); an.disabled = false; }
    return;
  }
  const rt = t.closest("[data-retry]");
  if (rt) {
    rt.disabled = true;
    try { await api(`/evidence/${rt.dataset.retry}/retry`, { method: "POST" }); toast("Trying again"); await LOAD.case(); schedulePoll(); }
    catch (err) { toast(err.message, "bad"); rt.disabled = false; }
    return;
  }
  const cu = t.closest("[data-custody]");
  if (cu) return openCustody(cu.dataset.custody);

  const fr = t.closest("[data-finding]");
  if (fr) return openFinding(Number(fr.dataset.finding));
  const sr = t.closest("[data-savereview]");
  if (sr) {
    sr.disabled = true;
    try {
      await api(`/findings/${sr.dataset.savereview}`, { method: "PATCH", body: { review_status: $("#revStatus").value, review_notes: $("#revNotes").value } });
      toast("Review saved and sealed"); closeDrawer(); await LOAD.case();
    } catch (err) { toast(err.message, "bad"); sr.disabled = false; }
    return;
  }
  const gp = t.closest("[data-gotopid], [data-tlpid]");
  if (gp) {
    e.preventDefault();
    const pid = Number(gp.dataset.gotopid ?? gp.dataset.tlpid);
    state.caseTab = "processes"; state.procView = "list"; state.procQuery = String(pid);
    closeDrawer(); await loadCaseTab(); renderCase();
    const p = state.processes.find(x => x.pid === pid);
    if (p) openProcess(p.id);
    return;
  }
  const pr = t.closest("[data-proc]");
  if (pr) return openProcess(Number(pr.dataset.proc));
  const pv = t.closest("[data-procview]");
  if (pv) { state.procView = pv.dataset.procview; if (pv.dataset.procview === "tree") state.procQuery = ""; return tabProcesses(); }
  const ne = t.closest("[data-netext]");
  if (ne) { state.netExternalOnly = ne.dataset.netext === "1"; return tabNetwork(); }
  const kb = t.closest("[data-key]");
  if (kb) { openKeyModal(kb.dataset.key); return; }
  const uk = t.closest("[data-unkey]");
  if (uk) {
    e.preventDefault();
    try { await api(`/evidence/${uk.dataset.unkey}/key`, { method: "DELETE" }); toast("Key removed"); await LOAD.case(); } catch (err) { toast(err.message, "bad"); }
    return;
  }
  const tf = t.closest("[data-txnflag]");
  if (tf) { state.txnFlagged = tf.dataset.txnflag === "1"; return refreshTab("transactions", tabTransactions); }
  const ac = t.closest("[data-artcat]");
  if (ac) { const k = ac.dataset.artcat; state.artCats.has(k) ? state.artCats.delete(k) : state.artCats.add(k); return refreshTab("artefacts", tabArtefacts); }
  const ar = t.closest("[data-art]");
  if (ar) return openArtefact(Number(ar.dataset.art));
  const dl = t.closest("[data-detlevel]");
  if (dl) { const l = dl.dataset.detlevel; state.detLevels.has(l) ? state.detLevels.delete(l) : state.detLevels.add(l); return refreshTab("logs", tabLogs); }
  const dr = t.closest("[data-det]");
  if (dr) return openDetection(Number(dr.dataset.det));
  const tk = t.closest("[data-tlkind]");
  if (tk) { const k = tk.dataset.tlkind; state.tlKinds.has(k) ? state.tlKinds.delete(k) : state.tlKinds.add(k); return refreshTab("timeline", tabTimeline); }

  if (t.closest("#integrityVerify")) {
    try { await api("/integrity/seal", { method: "POST" }); await loadIntegrity(); renderIntegrity(); toast(state.integrity.ok ? "Chain verified: intact" : "Chain problems found", state.integrity.ok ? "ok" : "bad"); }
    catch (err) { toast(err.message, "bad"); }
    return;
  }
  if (t.closest("#anchorCheck")) {
    const seq = Number($("#anchorSeq").value), hash = $("#anchorHash").value.trim();
    if (!seq || !hash) return toast("Enter the entry number and the hash from the report", "bad");
    try { state.anchorResult = await api("/integrity/anchor", { method: "POST", body: { seq, hash } }); renderIntegrity(); }
    catch (err) { toast(err.message, "bad"); }
  }
});

document.addEventListener("change", async e => {
  const t = e.target;
  if (t.id === "evFilter") { state.evFilter = t.value; await loadCaseTab(); return renderCase(); }
  if (t.id === "showDismissed") { state.showDismissed = t.checked; return refreshTab("findings", tabFindings); }
  if (t.dataset.importto !== undefined && t.value) return importCollection(t.dataset.importto, Number(t.value));
  if (t.dataset.addto !== undefined && t.value) {
    const caseId = Number(t.value), path = t.dataset.addto;
    go("case", { caseId });
    await new Promise(r => setTimeout(r, 300));
    return openEvidenceModal(path);
  }
});

const debounced = {};
function debounce(key, fn, ms = 300) { clearTimeout(debounced[key]); debounced[key] = setTimeout(fn, ms); }
document.addEventListener("input", e => {
  const t = e.target;
  if (t.id === "caseSearch") { state.caseQuery = t.value; debounce("cs", () => { if (state.page !== "cases") return; renderCases(); const i = $("#caseSearch"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }); }
  if (t.id === "procSearch") {
    state.procQuery = t.value;
    if (state.procView === "tree" && t.value) state.procView = "list";
    debounce("ps", () => { if (!onTab("processes")) return; tabProcesses(); const i = $("#procSearch"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); });
  }
  if (t.id === "txnSearch") { state.txnQuery = t.value; debounce("txn", () => refreshTab("transactions", tabTransactions, "txnSearch"), 400); }
  if (t.id === "artSearch") { state.artQuery = t.value; debounce("art", () => refreshTab("artefacts", tabArtefacts, "artSearch"), 400); }
  if (t.id === "detSearch") { state.detQuery = t.value; debounce("det", () => refreshTab("logs", tabLogs, "detSearch"), 400); }
  if (t.id === "tlSearch") { state.tlQuery = t.value; debounce("tl", () => refreshTab("timeline", tabTimeline, "tlSearch"), 400); }
});
document.addEventListener("keydown", e => { if (e.key === "Escape") { closeModal(); closeDrawer(); } });

/* ---- theme ------------------------------------------------------------- */
function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("elucetic-theme", next); } catch (e) { /* ignore */ }
  syncThemeButton();
}
function syncThemeButton() {
  const light = document.documentElement.dataset.theme === "light";
  $("#themeToggle").innerHTML = `${light ? ICON.moon : ICON.sun}<span>${light ? "Dark theme" : "Light theme"}</span>`;
}

/* ---- routing & boot ---------------------------------------------------- */
// The URL hash mirrors the page, so Back/Forward and bookmarks work.
function route() {
  const h = location.hash.slice(1);
  const m = h.match(/^case\/(\d+)$/);
  if (m) {
    if (state.page !== "case" || state.caseId !== Number(m[1])) go("case", { caseId: Number(m[1]) });
  } else {
    const page = RENDER[h] && h !== "case" ? h : "dashboard";
    if (state.page !== page) go(page);
  }
}
window.addEventListener("hashchange", route);

(async function boot() {
  syncThemeButton();
  await Promise.all([checkHealth(), loadCases().catch(() => {}), loadInbox()]);
  state.page = null;
  route();
  schedulePoll();
})();
