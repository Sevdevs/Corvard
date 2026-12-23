"""Case report: the document an examiner can stand behind. It carries the
authority for the work, the evidence inventory with hashes, the findings and
their reasons, the methodology with tool versions (so the work can be
reproduced), the full chain of custody, and a chain anchor anyone can later
check against the custody chain.

The case is read once into plain values (`report_context`), then drawn three
ways: a self-contained HTML page, a PDF (the same page laid out for A4 by
WeasyPrint) and a Word document (python-docx) that the examiner can edit."""

from __future__ import annotations

import datetime as dt
import html
import io
import re

from sqlalchemy import select

from . import __version__, integrity
from .db import session_scope
from .forensics.models import Finding, TimelineEvent
from .forensics.rules import TIER_LABEL
from .models import Artifact, AuditEvent, AuditSeal, Case, EvidenceItem, Job

TIER_COLOR = {"P1": "#e0245e", "P2": "#f0892b", "P3": "#d4a21a", "P4": "#8a8798"}
BASIS = {"consent": "Owner's consent", "court_order": "Court order / warrant", "employer_policy": "Employer policy",
         "contract": "Contract / engagement letter", "incident_response": "Incident response mandate", "other": "Other"}
MONEY_KEYS = {"amount", "total", "limit", "total_paid", "sum", "first_amount"}
ANALYSIS_KINDS = ("memory_analysis", "logs_analysis", "disk_analysis", "triage_analysis", "fraud_analysis")


# The Elucetic wing, as in the apps' top bar.
_MARK_SVG = ("<svg viewBox=\"-2 0 122 122\" fill=\"#fff\" aria-hidden=\"true\"><path d=\"M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z\"/><path d=\"M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z\"/><path d=\"M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z\"/><path d=\"M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z\"/><path d=\"M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z\"/></svg>")


def e(v) -> str:
    return html.escape("" if v is None else str(v))


def _fmt(ts) -> str:
    if not ts:
        return "—"
    if isinstance(ts, str):
        ts = dt.datetime.fromisoformat(ts)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _size(n: int) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.2f} {u}"
        n /= 1024
    return str(n)


def _detail_rows(d: dict) -> list[tuple[str, str]]:
    """The finding's evidence fields worth printing. Process findings get their
    named fields; any other finding (logs, artefacts, fraud) shows its short
    scalar details, so the reader sees the payee, rows, computer and so on."""
    rows: list[tuple[str, object]] = []
    if d.get("pid") is not None:
        rows.append(("Process", f"{d.get('process', '')} (PID {d['pid']})"))
    elif d.get("process"):
        rows.append(("Process", d["process"]))
    for k, label in (("ppid", "Parent PID"), ("path", "Path"), ("cmdline", "Command line"),
                     ("decoded", "Decoded command"), ("remote", "Remote")):
        if d.get(k) not in (None, ""):
            rows.append((label, d[k]))
    if not rows:
        for k, v in d.items():
            if len(rows) >= 12:
                break
            if isinstance(v, bool) or v in (None, ""):
                continue
            if isinstance(v, (int, float)) and k in MONEY_KEYS:
                rows.append((k.replace("_", " "), f"{v:,.2f}".replace(",", " ")))
            elif isinstance(v, float):
                rows.append((k.replace("_", " "), f"{v:,.6g}" if abs(v) < 1000 else f"{v:,.2f}"))
            elif isinstance(v, (str, int)):
                rows.append((k.replace("_", " "), v))
            elif isinstance(v, list) and v and len(v) <= 25 and all(isinstance(x, (str, int, float)) for x in v):
                rows.append((k.replace("_", " "), ", ".join(map(str, v))))
    return [(k, str(v)[:2000]) for k, v in rows]


def _key_event(ev: TimelineEvent) -> bool:
    """Key events stay short: critical/high log alerts and payments flagged P1/P2."""
    d = ev.details or {}
    if ev.kind == "log_alert":
        return d.get("level") in ("critical", "high")
    if ev.kind == "transaction":
        return any(str(f)[:2] in ("P1", "P2") for f in d.get("flags", []))
    return True


def _method(j: Job, item: EvidenceItem | None, artifacts: list[Artifact]) -> dict | None:
    """One methodology section as plain text: what ran, on what, with which
    versions, and the fingerprint of every output."""
    meta = (item.meta or {}) if item else {}
    name = item.label if item else str(j.evidence_id)
    out = {"artifacts": [(a.path, a.tool, a.sha256) for a in artifacts], "notes_label": "Notes", "notes": []}
    done = _fmt(j.finished_at)
    on = "the verified original, opened read-only in place" if meta.get("in_place") else "the verified working copy"

    if j.kind == "fraud_analysis":
        fr = meta.get("fraud", {})
        if not fr:
            return None  # an employee-list job; the transaction job that follows is reported
        bf = fr.get("benford") or {}
        line1 = (f"Elucetic fraud tests on {on} · completed {done} · "
                 f"{fr.get('transactions', 0)} transactions, {fr.get('payees', 0)} payees, "
                 f"total paid {fr.get('total_paid', 0):,.2f} · {fr.get('flagged', 0)} transaction(s) flagged")
        if fr.get("employees"):
            line1 += f" · checked against {fr['employees']} employee bank account(s)"
        benford = (f" (MAD {bf.get('mad')}, {bf.get('verdict')}, n={bf.get('n')})" if bf
                   else " (not run: fewer than 300 amounts)")
        line2 = ("Columns read: " + ", ".join(f"{k} = '{v}'" for k, v in fr.get("columns", {}).items()) + ". "
                 "Tests: duplicate payments, payments split under approval limits, round amounts, weekend postings, "
                 f"Benford's law{benford}, sequential invoice numbers, large first payments to new payees, "
                 "shared and employee bank accounts.")
        return {**out, "title": f"{name}: transaction analysis", "lines": [line1, line2], "notes": fr.get("warnings", [])}

    if j.kind in ("disk_analysis", "triage_analysis"):
        sy, lg = meta.get("system", {}), meta.get("logs", {})
        host = sy.get("hostname") or ("data drive" if sy.get("data_drive") else "unknown host")
        if sy.get("domain"):
            host += f" ({sy['domain']})"
        parts = [f"Dissect {sy.get('dissect') or ''} on {on}", f"completed {done}", host]
        if sy.get("os_version"):
            parts.append(sy["os_version"])
        if sy.get("timezone"):
            parts.append(f"time zone {sy['timezone']}")
        if sy.get("ips"):
            parts.append("IPs " + ", ".join(sy["ips"]))
        arts = ", ".join(f"{k} {v}" for k, v in sy.get("artefacts", {}).items() if v) or "none"
        if sy.get("event_logs"):
            logs = (f"{sy['event_logs']} event log(s) scanned with Hayabusa {lg.get('hayabusa') or ''}"
                    + (f" (rules {lg['rules']})" if lg.get("rules") else "")
                    + f": {lg.get('detections', 0)} rule matches.")
        else:
            logs = "No event logs were present."
        what = "disk image" if j.kind == "disk_analysis" else "triage collection"
        return {**out, "title": f"{name}: {what} analysis",
                "lines": [" · ".join(parts), f"Artefacts extracted: {arts}. {logs}"], "notes": sy.get("warnings", [])}

    if j.kind == "logs_analysis":
        lg = meta.get("logs", {})
        lv = lg.get("levels", {})
        line = (f"Hayabusa {lg.get('hayabusa') or ''}" + (f" with rules {lg['rules']}" if lg.get("rules") else "")
                + f" (Sigma and Hayabusa detection rules) on {on} · completed {done} · "
                f"{lg.get('files', 0)} log file(s), {lg.get('detections', 0)} rule matches ("
                + ", ".join(f"{lv.get(k, 0)} {k}" for k in ("critical", "high", "medium", "low", "informational")) + ")")
        if lg.get("first_event"):
            line += f" · events {lg['first_event'][:19]} to {lg['last_event'][:19]} UTC"
        return {**out, "title": f"{name}: Windows event log analysis", "lines": [line], "notes": lg.get("warnings", [])}

    mem = meta.get("memory", {})
    osinfo = mem.get("os", {})
    os_line = " ".join(x for x in (
        f"Windows NT {osinfo.get('NtMajorVersion', '')}.{osinfo.get('NtMinorVersion', '')}" if osinfo.get("NtMajorVersion") else "",
        f"build lab {osinfo['NtBuildLab']}" if osinfo.get("NtBuildLab") else "") if x)
    line = f"Volatility 3 {mem.get('volatility') or ''} on {on} · completed {done}"
    if os_line:
        line += f" · {os_line}"
    return {**out, "title": f"{name}: memory analysis", "lines": [line],
            "notes_label": "Plugin warnings", "notes": mem.get("warnings", [])}


KEY_EVENTS = 80


def _inventory_note(items: list[EvidenceItem]) -> str:
    """How the evidence was handled, true for the evidence in this case."""
    placed = [bool((i.meta or {}).get("in_place")) for i in items]
    copied = ("Each original was hashed as it was read, copied to a working copy, and the copy re-hashed to prove it "
              "identical. Analysis used only the read-only working copy; originals were never modified.")
    in_place = ("was not copied: the original was hashed where it is and analysed directly over a read-only connection, "
                "so it could not be modified. It can be re-verified against the recorded hash at any time.")
    if not any(placed):
        return copied
    if all(placed):
        return "The evidence " + in_place
    return ("Evidence marked \"analysed in place\" " + in_place + " Every other original was hashed as it was read, copied to "
            "a working copy, and the copy re-hashed to prove it identical; its analysis used only that read-only working copy.")


def _choose_events(events: list) -> tuple[list, int]:
    """The events to print, in time order: every finding and the capture first,
    then as many alerts and payments as fit. Also how many were left out."""
    if len(events) <= KEY_EVENTS:
        return events, 0
    first = [ev for ev in events if ev.kind in ("finding", "acquisition")][:KEY_EVENTS]
    rest = [ev for ev in events if ev.kind not in ("finding", "acquisition")][:KEY_EVENTS - len(first)]
    keep = {id(ev) for ev in first + rest}
    return [ev for ev in events if id(ev) in keep], len(events) - len(keep)


def report_context(case_id: int) -> dict:
    """Everything the report prints, read in one session as plain values."""
    with session_scope() as s:
        c = s.get(Case, case_id)
        items = s.scalars(select(EvidenceItem).where(EvidenceItem.case_id == case_id).order_by(EvidenceItem.received_at)).all()
        findings = s.scalars(select(Finding).where(Finding.case_id == case_id,
                                                   Finding.review_status.in_(("open", "confirmed")))
                             .order_by(Finding.score.desc(), Finding.id)).all()
        dismissed = s.scalars(select(Finding).where(Finding.case_id == case_id,
                                                    Finding.review_status.in_(("benign", "false_positive")))).all()
        custody = s.execute(select(AuditEvent, AuditSeal.seq).outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
                            .where(AuditEvent.case_id == case_id).order_by(AuditEvent.id)).all()
        key_events = [ev for ev in s.scalars(select(TimelineEvent).where(
                          TimelineEvent.case_id == case_id,
                          TimelineEvent.kind.in_(("finding", "acquisition", "log_alert", "transaction"))).order_by(TimelineEvent.ts))
                      if _key_event(ev)]
        key_events, more_events = _choose_events(key_events)
        jobs = s.scalars(select(Job).where(Job.case_id == case_id, Job.kind.in_(ANALYSIS_KINDS),
                                           Job.status == "completed").order_by(Job.finished_at)).all()
        label = {i.id: i.label for i in items}

        # One section per evidence item and analysis: the latest run. Earlier
        # runs stay in the chain of custody, and the section says how many.
        latest: dict[tuple, Job] = {}
        runs: dict[tuple, int] = {}
        for j in jobs:
            latest[(j.evidence_id, j.kind)] = j
            runs[(j.evidence_id, j.kind)] = runs.get((j.evidence_id, j.kind), 0) + 1
        method = []
        for key, j in sorted(latest.items(), key=lambda kv: kv[1].finished_at or dt.datetime.min):
            arts = s.scalars(select(Artifact).where(Artifact.job_id == j.id).order_by(Artifact.path)).all()
            m = _method(j, next((i for i in items if i.id == j.evidence_id), None), arts)
            if m:
                if runs[key] > 1:
                    m["lines"].append(f"Latest of {runs[key]} runs on this evidence; every run is recorded in the chain of custody.")
                method.append(m)

        chain = integrity.verify_chain()
        anchor = integrity.head()
        return {
            "version": __version__,
            "generated": _fmt(dt.datetime.now(dt.timezone.utc)),
            "case": {
                "number": c.number, "title": c.title, "client": c.client or "—", "investigator": c.investigator,
                "authorised_by": c.authorised_by,
                "basis": BASIS.get(c.authority_basis, c.authority_basis) + (f" · ref {c.authority_ref}" if c.authority_ref else ""),
                "scope": c.scope,
                "status": f"{c.status} · opened {_fmt(c.created_at)}" + (f" · closed {_fmt(c.closed_at)}" if c.closed_at else ""),
            },
            "items": [{
                "label": i.label, "kind": i.kind, "in_place": bool((i.meta or {}).get("in_place")), "device": i.source_device or "device not recorded",
                "file": i.original_name, "size": _size(i.size) if i.size else "—",
                "sha256": i.sha256 or "pending", "md5": i.md5 or "pending",
                "acquired_by": (i.acquired_by or "—") + (f" · {i.acquisition_tool}" if i.acquisition_tool else ""),
                "acquired": _fmt(i.acquired_at), "received": _fmt(i.received_at),
                "verified": _fmt(i.last_verified_at) + (" ✓" if i.last_verify_ok else (" ✗" if i.last_verify_ok is False else "")),
            } for i in items],
            "tiers": {t: sum(1 for f in findings if f.tier == t) for t in ("P1", "P2", "P3", "P4")},
            "findings": [{
                "tier": f.tier, "tier_label": TIER_LABEL.get(f.tier, ""), "title": f.title,
                "meta": f"{label.get(f.evidence_id, '')} · rule {f.rule} · score {f.score}"
                        + (f" · reviewed: {f.review_status}" if f.review_status != "open" else ""),
                "description": f.description or "", "reasons": list(f.reasons or []),
                "details": _detail_rows(f.details or {}), "note": f.review_notes or "",
            } for f in findings],
            "inventory_note": _inventory_note(items),
            "events_note": (f"{more_events} further event(s) are not printed here; the complete timeline is in the case in "
                            "Elucetic.") if more_events else "",
            "dismissed": len(dismissed),
            "events": [(_fmt(ev.ts), label.get(ev.evidence_id, ""), ev.summary) for ev in key_events],
            "method": method,
            "custody": [(seq, _fmt(ev.at), ev.action, ev.actor or "", str(ev.details or "")) for ev, seq in custody],
            "integrity": {
                "status": ("intact" if chain["ok"] else f"{chain['problem_count']} problem(s) detected")
                          + f" — {chain['entries']} sealed record(s) verified",
                "key": chain["key_fingerprint"],
                "anchor": f"entry #{anchor['seq']} · {anchor['hash']}" if anchor else "no sealed entries",
            },
        }


# ---- HTML and PDF ---------------------------------------------------------------

def _css_string(v: str) -> str:
    return '"' + re.sub(r'[\\"\n\r]', " ", v) + '"'


def render_html(ctx: dict, *, toolbar: bool = False) -> str:
    c = ctx["case"]
    summary_cards = "".join(
        f'<div class="card"><b style="color:{TIER_COLOR[t]}">{n}</b><span>{t} · {TIER_LABEL[t]}</span></div>'
        for t, n in ctx["tiers"].items())

    ev_rows = "".join(f"""
    <tr><td><b>{e(i['label'])}</b><div class="muted">{e(i['kind'])} · {e(i['device'])}</div></td>
        <td>{e(i['file'])}<div class="muted">{e(i['size'])}{' · analysed in place' if i['in_place'] else ''}</div></td>
        <td class="mono small">SHA-256 {e(i['sha256'])}<br>MD5 {e(i['md5'])}</td>
        <td class="small">{e(i['acquired_by'])}
          <div class="muted">acquired {e(i['acquired'])}<br>received {e(i['received'])}<br>verified {e(i['verified'])}</div></td></tr>"""
                      for i in ctx["items"]) or '<tr><td colspan="4" class="muted">No evidence registered.</td></tr>'

    def finding_block(f):
        rows = "".join(f"<tr><td>{e(k)}</td><td class='mono'>{e(v)}</td></tr>" for k, v in f["details"])
        return f"""
        <div class="finding">
          <div class="fhead"><span class="pill" style="background:{TIER_COLOR.get(f['tier'], '#888')}">{e(f['tier'])} · {e(f['tier_label'])}</span>
            <h3>{e(f['title'])}</h3></div>
          <div class="fmeta">{e(f['meta'])}</div>
          <p>{e(f['description'])}</p>
          <ul class="why">{"".join(f"<li>{e(r)}</li>" for r in f['reasons'])}</ul>
          {f'<table class="kv">{rows}</table>' if rows else ""}
          {f'<p class="muted"><b>Examiner note:</b> {e(f["note"])}</p>' if f["note"] else ""}
        </div>"""

    findings_html = "".join(finding_block(f) for f in ctx["findings"]) or '<p class="muted">No open findings.</p>'
    dismissed_html = (f'<p class="muted">{ctx["dismissed"]} finding(s) were reviewed and dismissed as benign or false '
                      f'positives; they are recorded in the chain of custody.</p>') if ctx["dismissed"] else ""

    tl_rows = "".join(f"<tr><td class='mono small'>{e(ts)}</td><td>{e(ev)}</td><td>{e(summary)}</td></tr>"
                      for ts, ev, summary in ctx["events"]) or \
        '<tr><td colspan="3" class="muted">No timeline events yet.</td></tr>'

    method_html = "".join(f"""
        <h3>{e(m['title'])}</h3>
        {"".join(f'<p class="muted">{e(line)}</p>' for line in m['lines'])}
        <table><tr><th>Output</th><th>Produced by</th><th>SHA-256</th></tr>{"".join(
            f"<tr><td class='mono small'>{e(p)}</td><td class='small'>{e(t)}</td><td class='mono small'>{e(h)}</td></tr>"
            for p, t, h in m['artifacts'])}</table>
        {f'<p class="muted">{e(m["notes_label"])}:</p><ul class="why">' + "".join(f"<li>{e(w)}</li>" for w in m['notes']) + "</ul>" if m['notes'] else ""}"""
                          for m in ctx["method"]) or '<p class="muted">No completed analyses.</p>'

    cust_rows = "".join(f"<tr><td class='mono small'>{seq or '—'}</td><td class='mono small'>{e(at)}</td>"
                        f"<td><b>{e(action)}</b>{f' · {e(actor)}' if actor else ''}<div class='muted small'>{e(details)}</div></td></tr>"
                        for seq, at, action, actor, details in ctx["custody"])

    it = ctx["integrity"]
    footer = _css_string(f"{c['number']} · Forensic Examination Report")
    bar = ('<div class="toolbar noprint"><a href="report.pdf">Download PDF</a><a href="report.docx">Download Word</a>'
           '<span>Or print this page (Ctrl+P).</span></div>') if toolbar else ""

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(c['number'])} — {e(c['title'])}</title>
<style>
  :root {{ --ink:#1b1928; --weak:#5d5872; --line:#e2dfec; --brand:#5c38f0; }}
  * {{ box-sizing:border-box; }}
  body {{ font:14px/1.6 -apple-system,"Segoe UI",Roboto,"DejaVu Sans",sans-serif; color:var(--ink); max-width:960px; margin:0 auto; padding:40px 28px; }}
  h1 {{ font-size:26px; margin:0 0 4px; }} h2 {{ font-size:18px; margin:34px 0 12px; border-bottom:2px solid var(--brand); padding-bottom:6px; }}
  h3 {{ font-size:15px; margin:14px 0 4px; }}
  .brandbar {{ display:flex; align-items:center; gap:12px; border-bottom:1px solid var(--line); padding-bottom:16px; }}
  .mark {{ width:34px; height:34px; border-radius:9px; background:linear-gradient(135deg,#8a6bff,#5531e0); flex:none; display:flex; align-items:center; justify-content:center; }}
  .mark svg {{ width:20px; height:20px; }}
  .brandco {{ font-size:12px; font-weight:600; color:var(--brand); letter-spacing:.02em; }}
  .muted {{ color:var(--weak); }} .small {{ font-size:12px; }}
  .cards {{ display:flex; gap:10px; margin:14px 0; }}
  .card {{ flex:1; border:1px solid var(--line); border-radius:10px; padding:12px; text-align:center; }}
  .card b {{ display:block; font-size:26px; }} .card span {{ font-size:12px; color:var(--weak); }}
  .pill {{ color:#fff; padding:2px 10px; border-radius:20px; font-size:12px; font-weight:600; white-space:nowrap; }}
  table {{ width:100%; border-collapse:collapse; margin:8px 0; }}
  td,th {{ border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; font-size:13px; }}
  th {{ background:#f7f6fb; font-weight:600; }}
  thead, tr:first-child th {{ break-after:avoid; }}
  tr {{ break-inside:avoid; }}
  table.kv td:first-child {{ width:160px; color:var(--weak); }}
  .finding {{ border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:12px 0; break-inside:avoid; }}
  .fhead {{ display:flex; align-items:center; gap:10px; }} .fhead h3 {{ margin:0; }}
  .fmeta {{ color:var(--weak); font-size:12px; margin:4px 0 6px; }}
  .mono {{ font-family:ui-monospace,Consolas,"DejaVu Sans Mono",monospace; word-break:break-all; overflow-wrap:anywhere; }}
  ul.why {{ margin:6px 0; padding-left:18px; font-size:12.5px; color:var(--weak); }}
  .anchor {{ background:#f7f6fb; border:1px solid var(--line); border-radius:10px; padding:12px 14px; break-inside:avoid; }}
  .toolbar {{ display:flex; gap:10px; align-items:center; margin:0 0 20px; font-size:13px; }}
  .toolbar a {{ background:var(--brand); color:#fff; text-decoration:none; padding:7px 14px; border-radius:8px; font-weight:600; }}
  .toolbar span {{ color:var(--weak); }}
  @page {{ size:A4; margin:16mm 14mm 18mm;
    @bottom-left {{ content:{footer}; font:8pt sans-serif; color:#5d5872; }}
    @bottom-right {{ content:"Page " counter(page) " of " counter(pages); font:8pt sans-serif; color:#5d5872; }} }}
  @media print {{
    body {{ padding:0; max-width:none; font-size:10pt; }}
    td,th {{ font-size:9pt; padding:4px 6px; }} .small {{ font-size:8pt; }} ul.why {{ font-size:9pt; }}
    h2 {{ break-after:avoid; font-size:14pt; }} h3 {{ break-after:avoid; }}
    .noprint {{ display:none; }}
    .pill, th, .anchor, .mark {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
  }}
</style></head><body>
{bar}
<div class="brandbar"><div class="mark">{_MARK_SVG}</div><div>
  <div class="brandco">Elucetic · Forensics</div><h1>Forensic Examination Report</h1>
  <div class="muted">{e(c['number'])} · {e(c['title'])} · generated {e(ctx['generated'])}</div></div></div>

<h2>Case and authority</h2>
<table class="kv">
  <tr><td>Case number</td><td>{e(c['number'])}</td></tr>
  <tr><td>Title</td><td>{e(c['title'])}</td></tr>
  <tr><td>Client</td><td>{e(c['client'])}</td></tr>
  <tr><td>Examiner</td><td>{e(c['investigator'])}</td></tr>
  <tr><td>Authorised by</td><td>{e(c['authorised_by'])}</td></tr>
  <tr><td>Legal basis</td><td>{e(c['basis'])}</td></tr>
  <tr><td>Scope</td><td>{e(c['scope'])}</td></tr>
  <tr><td>Status</td><td>{e(c['status'])}</td></tr>
</table>

<h2>Summary</h2>
<p>{len(ctx['items'])} evidence item(s) examined; {len(ctx['findings'])} open finding(s), ranked by how urgently they warrant
investigation. Findings are leads for the examiner, each with the reasons it was raised; they are not conclusions
on their own.</p>
<div class="cards">{summary_cards}</div>

<h2>Evidence inventory</h2>
<p class="muted small">{e(ctx['inventory_note'])}</p>
<table><tr><th>Item</th><th>File</th><th>Hashes</th><th>Acquisition</th></tr>{ev_rows}</table>

<h2>Findings</h2>
{findings_html}
{dismissed_html}

<h2>Key events</h2>
<table><tr><th style="width:190px">Time (UTC)</th><th style="width:170px">Evidence</th><th>Event</th></tr>{tl_rows}</table>
{f'<p class="muted small">{e(ctx["events_note"])}</p>' if ctx["events_note"] else ""}

<h2>Methodology and tools</h2>
<p class="muted">Elucetic {e(ctx['version'])}. Every tool output below was fingerprinted with SHA-256 when produced, and the
manifest sealed into the chain of custody, so the analysis itself can be re-verified.</p>
{method_html}

<h2>Chain of custody</h2>
<table><tr><th style="width:60px">Seal</th><th style="width:190px">Time (UTC)</th><th>Action</th></tr>{cust_rows}</table>

<h2>Integrity</h2>
<div class="anchor">
  <p><b>Custody chain:</b> {e(it['status'])} · key fingerprint <span class="mono">{e(it['key'])}</span></p>
  <p><b>Chain anchor:</b> <span class="mono">{e(it['anchor'])}</span></p>
  <p class="muted small">Every custody record is sealed into a keyed hash chain. To confirm later that nothing recorded up to
  this report has been altered, enter the anchor under Integrity in Elucetic.</p>
</div>
<p class="muted small" style="margin-top:28px">Prepared with Elucetic {e(ctx['version'])} · {e(ctx['generated'])}</p>
</body></html>"""


def build_case_report(case_id: int, *, toolbar: bool = False) -> str:
    return render_html(report_context(case_id), toolbar=toolbar)


def _no_fetch(url, *args, **kwargs):
    # The report holds text taken from evidence. It is escaped, but the PDF
    # renderer still never fetches anything: no network, no local files.
    raise ValueError(f"report renderer does not load external resources ({url[:60]})")


def build_case_pdf(case_id: int) -> bytes:
    from weasyprint import HTML

    return HTML(string=render_html(report_context(case_id)), url_fetcher=_no_fetch).write_pdf()


# ---- Word ------------------------------------------------------------------------

_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")


def _t(v) -> str:
    """Text Word can hold: evidence text can carry control characters."""
    return _XML_BAD.sub("\N{REPLACEMENT CHARACTER}", "" if v is None else str(v))


def build_case_docx(case_id: int) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    ctx = report_context(case_id)
    c = ctx["case"]
    rgb = lambda h: RGBColor.from_string(h.lstrip("#").upper())  # noqa: E731
    BRAND, WEAK, LINE = rgb("#5c38f0"), rgb("#5d5872"), "E2DFEC"
    MONO = "Consolas"

    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.left_margin = sec.right_margin = Cm(1.8)
    sec.top_margin, sec.bottom_margin = Cm(1.6), Cm(1.8)

    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    normal.paragraph_format.space_after = Pt(4)
    for name, size in (("Heading 1", 14), ("Heading 2", 11.5)):
        st = doc.styles[name]
        st.font.name, st.font.size, st.font.bold = "Calibri", Pt(size), True
        st.font.color.rgb = BRAND if name == "Heading 1" else rgb("#1b1928")
        rf = st.element.rPr.rFonts
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            rf.attrib.pop(qn(attr), None)  # theme fonts would override the font set above
        st.paragraph_format.space_before = Pt(16 if name == "Heading 1" else 10)
        st.paragraph_format.space_after = Pt(6 if name == "Heading 1" else 3)
        st.paragraph_format.keep_with_next = True

    def shade(cell, fill):
        pr = cell._tc.get_or_add_tcPr()
        sh = OxmlElement("w:shd")
        sh.set(qn("w:val"), "clear"), sh.set(qn("w:color"), "auto"), sh.set(qn("w:fill"), fill)
        pr.append(sh)

    def borders(table):
        tbl_pr = table._tbl.tblPr
        b = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement(f"w:{edge}")
            el.set(qn("w:val"), "single"), el.set(qn("w:sz"), "4"), el.set(qn("w:color"), LINE)
            b.append(el)
        tbl_pr.append(b)

    def fix_widths(t, widths):
        # Word reads the cell widths, LibreOffice and Google Docs the table grid:
        # set both, and a fixed layout so long hashes wrap instead of widening.
        lay = OxmlElement("w:tblLayout")
        lay.set(qn("w:type"), "fixed")
        t._tbl.tblPr.append(lay)
        for col, w in zip(t.columns, widths):
            col.width = Cm(w)
        for row in t.rows:
            for cell, w in zip(row.cells, widths):
                cell.width = Cm(w)

    def para(text="", *, size=None, color=None, bold=False, mono=False, style=None, after=None, container=None):
        p = (container or doc).add_paragraph(style=style)
        if text != "":
            run(p, text, size=size, color=color, bold=bold, mono=mono)
        if after is not None:
            p.paragraph_format.space_after = Pt(after)
        return p

    def run(p, text, *, size=None, color=None, bold=False, mono=False):
        r = p.add_run(_t(text))
        r.bold = bold
        if size:
            r.font.size = Pt(size)
        if color is not None:
            r.font.color.rgb = color
        if mono:
            r.font.name = MONO
            r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO)
        return r

    def table(header, rows, widths, *, mono_cols=(), small_cols=(), kv=False):
        t = doc.add_table(rows=0, cols=len(widths))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        borders(t)
        if header:
            cells = t.add_row().cells
            for cell, h in zip(cells, header):
                shade(cell, "F7F6FB")
                cell.paragraphs[0].paragraph_format.space_after = Pt(0)
                run(cell.paragraphs[0], h, bold=True, size=9)
            tr_pr = t.rows[0]._tr.get_or_add_trPr()
            th = OxmlElement("w:tblHeader")
            th.set(qn("w:val"), "true")
            tr_pr.append(th)
        for row in rows:
            cells = t.add_row().cells
            for i, (cell, value) in enumerate(zip(cells, row)):
                lines = value if isinstance(value, list) else [value]
                cell.paragraphs[0].paragraph_format.space_after = Pt(0)
                for n, ln in enumerate(lines):
                    p = cell.paragraphs[0] if n == 0 else cell.add_paragraph()
                    p.paragraph_format.space_after = Pt(0)
                    color = WEAK if (kv and i == 0) or n > 0 else None
                    run(p, ln, size=7.5 if i in mono_cols or i in small_cols else 9, mono=i in mono_cols, color=color)
        fix_widths(t, widths)
        doc.add_paragraph().paragraph_format.space_after = Pt(2)
        return t

    # footer: case number and page x of y
    fp = sec.footer.paragraphs[0]
    run(fp, f"{c['number']} · Forensic Examination Report · Page ", size=8, color=WEAK)
    for field in ("PAGE", None, "NUMPAGES"):
        if field is None:
            run(fp, " of ", size=8, color=WEAK)
            continue
        r = run(fp, "", size=8, color=WEAK)
        for kind, text in (("begin", None), (None, field), ("end", None)):
            if kind:
                el = OxmlElement("w:fldChar")
                el.set(qn("w:fldCharType"), kind)
            else:
                el = OxmlElement("w:instrText")
                el.set(qn("xml:space"), "preserve")
                el.text = text
            r._element.append(el)

    # title block
    para("ELUCETIC · FORENSICS", size=9, color=BRAND, bold=True, after=0)
    para("Forensic Examination Report", size=22, bold=True, after=2)
    para(f"{c['number']} · {c['title']} · generated {ctx['generated']}", color=WEAK, after=10)

    doc.add_heading("Case and authority", level=1)
    table(None, [("Case number", c["number"]), ("Title", c["title"]), ("Client", c["client"]),
                 ("Examiner", c["investigator"]), ("Authorised by", c["authorised_by"]), ("Legal basis", c["basis"]),
                 ("Scope", c["scope"]), ("Status", c["status"])], (4.2, 13.2), kv=True)

    doc.add_heading("Summary", level=1)
    para(f"{len(ctx['items'])} evidence item(s) examined; {len(ctx['findings'])} open finding(s), ranked by how urgently "
         "they warrant investigation. Findings are leads for the examiner, each with the reasons it was raised; they "
         "are not conclusions on their own.")
    st = doc.add_table(rows=1, cols=4)
    borders(st)
    fix_widths(st, (4.35,) * 4)
    for cell, (t_, n) in zip(st.rows[0].cells, ctx["tiers"].items()):
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        run(p, str(n), size=20, bold=True, color=rgb(TIER_COLOR[t_]))
        p2 = cell.add_paragraph()
        p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run(p2, f"{t_} · {TIER_LABEL[t_]}", size=8.5, color=WEAK)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)

    doc.add_heading("Evidence inventory", level=1)
    para(ctx["inventory_note"], size=9, color=WEAK)
    if ctx["items"]:
        table(("Item", "File", "Hashes", "Acquisition"),
              [([i["label"], f"{i['kind']} · {i['device']}"], [i["file"], i["size"] + (" · analysed in place" if i["in_place"] else "")],
                [f"SHA-256 {i['sha256']}", f"MD5 {i['md5']}"],
                [i["acquired_by"], f"acquired {i['acquired']}", f"received {i['received']}", f"verified {i['verified']}"])
               for i in ctx["items"]], (3.4, 3.4, 6.0, 4.6), mono_cols=(2,), small_cols=(3,))
    else:
        para("No evidence registered.", color=WEAK)

    doc.add_heading("Findings", level=1)
    if not ctx["findings"]:
        para("No open findings.", color=WEAK)
    for f in ctx["findings"]:
        h = doc.add_heading(level=2)
        r = run(h, f" {f['tier']} · {f['tier_label']} ", size=9, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
        r_pr = r._element.get_or_add_rPr()
        sh = OxmlElement("w:shd")
        sh.set(qn("w:val"), "clear"), sh.set(qn("w:color"), "auto"), sh.set(qn("w:fill"), TIER_COLOR.get(f["tier"], "#888888").lstrip("#"))
        r_pr.append(sh)
        run(h, "  " + f["title"])
        para(f["meta"], size=8.5, color=WEAK, after=2)
        if f["description"]:
            para(f["description"], after=2)
        for reason in f["reasons"]:
            p = para(reason, size=9, color=WEAK, style="List Bullet", after=0)
            p.paragraph_format.keep_with_next = True
        if f["details"]:
            doc.paragraphs[-1].paragraph_format.space_after = Pt(4)
            table(None, f["details"], (4.2, 13.2), mono_cols=(1,), kv=True)
        if f["note"]:
            p = para(after=6)
            run(p, "Examiner note: ", bold=True, size=9, color=WEAK)
            run(p, f["note"], size=9, color=WEAK)
    if ctx["dismissed"]:
        para(f"{ctx['dismissed']} finding(s) were reviewed and dismissed as benign or false positives; they are "
             "recorded in the chain of custody.", color=WEAK)

    doc.add_heading("Key events", level=1)
    if ctx["events"]:
        table(("Time (UTC)", "Evidence", "Event"), [list(map(str, ev)) for ev in ctx["events"]],
              (3.6, 3.6, 10.2), small_cols=(0,))
        if ctx["events_note"]:
            para(ctx["events_note"], size=9, color=WEAK)
    else:
        para("No timeline events yet.", color=WEAK)

    doc.add_heading("Methodology and tools", level=1)
    para(f"Elucetic {ctx['version']}. Every tool output below was fingerprinted with SHA-256 when produced, and the manifest "
         "sealed into the chain of custody, so the analysis itself can be re-verified.", color=WEAK)
    if not ctx["method"]:
        para("No completed analyses.", color=WEAK)
    for m in ctx["method"]:
        doc.add_heading(m["title"], level=2)
        for line in m["lines"]:
            para(line, size=9, color=WEAK)
        if m["artifacts"]:
            table(("Output", "Produced by", "SHA-256"), m["artifacts"], (5.4, 4.0, 8.0), mono_cols=(0, 2), small_cols=(1,))
        if m["notes"]:
            para(f"{m['notes_label']}:", size=9, color=WEAK, after=0)
            for w in m["notes"]:
                para(w, size=9, color=WEAK, style="List Bullet", after=0)

    doc.add_heading("Chain of custody", level=1)
    table(("Seal", "Time (UTC)", "Action"),
          [(str(seq or "—"), at, [action + (f" · {actor}" if actor else "")] + ([details] if details else []))
           for seq, at, action, actor, details in ctx["custody"]], (1.4, 3.6, 12.4), small_cols=(0, 1))

    doc.add_heading("Integrity", level=1)
    it = ctx["integrity"]
    box = doc.add_table(rows=1, cols=1)
    borders(box)
    fix_widths(box, (17.4,))
    cell = box.rows[0].cells[0]
    shade(cell, "F7F6FB")
    p = cell.paragraphs[0]
    run(p, "Custody chain: ", bold=True)
    run(p, f"{it['status']} · key fingerprint ")
    run(p, it["key"], mono=True, size=8.5)
    p = cell.add_paragraph()
    run(p, "Chain anchor: ", bold=True)
    run(p, it["anchor"], mono=True, size=8.5)
    p = cell.add_paragraph()
    run(p, "Every custody record is sealed into a keyed hash chain. To confirm later that nothing recorded up to this "
           "report has been altered, enter the anchor under Integrity in Elucetic.", size=8.5, color=WEAK)
    para()
    para(f"Prepared with Elucetic {ctx['version']} · {ctx['generated']}", size=8.5, color=WEAK)

    props = doc.core_properties
    props.title = _t(f"{c['number']} — {c['title']}")
    props.subject = "Forensic Examination Report"
    props.author = _t(c["investigator"])
    props.comments = _t(f"Prepared with Elucetic {ctx['version']}. Chain anchor {it['anchor']}")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
