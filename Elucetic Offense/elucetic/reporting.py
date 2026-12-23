"""Report generation.

Turns a scan's findings into a client-ready report: a self-contained HTML
page (view / print to PDF) and an editable Word document. Both are built from
plain dicts so this module is pure and testable without a database.
"""

from __future__ import annotations

import base64
import datetime as dt
import html
import io
from pathlib import Path

from .config import local_zone

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RGB = {
    "critical": "F0466B", "high": "FF7A45", "medium": "F2B63B", "low": "3BA7E0", "info": "8D88A3",
}
# Findings in these review states are kept out of the main body (shown only in
# a short note), because a client report shouldn't lead with dismissed noise.
_HIDDEN_REVIEW = {"false_positive", "resolved"}


def _branding(data: dict) -> dict:
    """Normalised white-label branding, with Elucetic defaults. Kept here (not in
    config) so this module stays pure and testable from plain dicts."""
    b = dict(data.get("branding") or {})
    accent = str(b.get("accent") or "5c38f0").lstrip("#") or "5c38f0"
    return {
        "company": (b.get("company") or "Elucetic").strip() or "Elucetic",
        "accent": accent,
        "logo_path": b.get("logo_path") or None,
        "contact": (b.get("contact") or "").strip(),
    }


# The Elucetic "W", shown when no company logo is set.
_MARK_SVG = ("<svg viewBox=\"-2 0 122 122\" fill=\"#fff\" aria-hidden=\"true\"><path d=\"M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z\"/><path d=\"M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z\"/><path d=\"M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z\"/><path d=\"M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z\"/><path d=\"M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z\"/></svg>")


def _logo_data_uri(logo_path) -> str | None:
    if not logo_path:
        return None
    try:
        p = Path(logo_path)
        raw = p.read_bytes()
    except OSError:
        return None
    ext = p.suffix.lower().lstrip(".") or "png"
    mime = {"svg": "svg+xml", "jpg": "jpeg"}.get(ext, ext)
    return f"data:image/{mime};base64,{base64.b64encode(raw).decode()}"


def _fmt(ts: str | None) -> str:
    if not ts:
        return "—"
    try:
        at = dt.datetime.fromisoformat(ts)
    except ValueError:
        return ts
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    at = at.astimezone(local_zone())
    offset = at.strftime("%z")
    return at.strftime("%d %b %Y, %H:%M") + (f" (UTC{offset[:3]}:{offset[3:5]})" if offset.strip("+-0") else " (UTC)")


def _reportable(findings: list[dict]) -> list[dict]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    rows = [f for f in findings if f.get("review_status") not in _HIDDEN_REVIEW]
    return sorted(rows, key=lambda f: (order.get(f.get("severity"), 9), f.get("target", "")))


def _counts(findings: list[dict]) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in _reportable(findings):
        c[f.get("severity", "info")] = c.get(f.get("severity", "info"), 0) + 1
    return c


def _summary_sentence(counts: dict[str, int], target: str) -> str:
    urgent = counts["critical"] + counts["high"]
    total = sum(counts.values())
    if total == 0:
        return f"The assessment of {target} did not surface any reportable findings."
    if urgent == 0:
        return (f"The assessment of {target} surfaced {total} finding(s), none rated high or critical. "
                "The items below are lower-risk hardening opportunities.")
    return (f"The assessment of {target} surfaced {total} finding(s), including {urgent} rated high or "
            "critical that warrant prompt attention.")


def _screenshots(screenshot_dir: str | None) -> list[Path]:
    if not screenshot_dir:
        return []
    d = Path(screenshot_dir)
    if not d.is_dir():
        return []
    return sorted(p for p in d.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg"))[:30]


# ---- HTML ---------------------------------------------------------------

TIER_RGB = {"P1": "F0466B", "P2": "F28B3B", "P3": "D9A21B", "P4": "8A8AA0"}
FIX_FIRST_LIMIT = 25


def _fix_first_html(data: dict, e) -> str:
    items = [f for f in (data.get("priorities") or []) if f.get("priority")]
    if not items:
        return ""
    rows = []
    for f in items[:FIX_FIRST_LIMIT]:
        p = f["priority"]
        reasons = "".join(f"<li>{e(r)}</li>" for r in p.get("reasons", []))
        rows.append(
            f'<tr><td><span class="pill" style="background:#{TIER_RGB.get(p["tier"], "888")}">'
            f'{e(p["tier"])} · {e(p["label"])}</span></td>'
            f'<td><b>{e(f.get("title", ""))}</b><div class="mono muted" style="font-size:12px">'
            f'{e(f.get("matched_at") or f.get("target", ""))}</div><ul class="why">{reasons}</ul></td></tr>')
    more = len(items) - FIX_FIRST_LIMIT
    return (
        "<h2>Fix first</h2>"
        "<p class='muted'>Ranked by evidence of exploitation, not just severity: exploited by Elucetic with "
        "Metasploit, listed in CISA's Known Exploited Vulnerabilities catalog, verified by an OWASP ZAP active "
        "scan, or likely to be exploited according to FIRST EPSS.</p>"
        f"<table class='ff'><tr><th style='width:150px'>Priority</th><th>Finding and why</th></tr>{''.join(rows)}</table>"
        + (f"<p class='muted'>{more} further open finding(s) are listed under Findings.</p>" if more > 0 else ""))


def _integrity_lines(data: dict) -> list[tuple[str, str]]:
    i = data.get("integrity")
    if not i:
        return []
    if i.get("error"):
        return [("Integrity", f"could not be checked when this report was generated ({i['error']})")]
    h = i.get("head") or {}
    chain = (f"intact — {i.get('chain_entries', 0)} sealed audit entries verified"
             if i.get("chain_ok") else f"{i.get('chain_problems', 0)} problem(s) detected in the audit chain")
    if not i.get("evidence_recorded"):
        ev = "no evidence manifest recorded for this scan"
    elif i.get("evidence_ok"):
        ev = f"{i.get('evidence_files', 0)} file(s) verified unchanged · manifest SHA-256 {i.get('evidence_manifest')}"
    else:
        ev = f"{i.get('evidence_problems', 0)} problem(s): artifacts changed since recording"
    return [
        ("Audit chain", chain),
        ("Chain anchor", f"entry #{h.get('seq', '—')} · {h.get('hash', '—')}"),
        ("Key fingerprint", i.get("key_fingerprint", "—")),
        ("Scan evidence", ev),
    ]


def _integrity_html(data: dict, e) -> str:
    lines = _integrity_lines(data)
    if not lines:
        return ""
    rows = "".join(f'<tr><td>{e(k)}</td><td class="mono" style="word-break:break-all">{e(v)}</td></tr>'
                   for k, v in lines)
    return (
        "<h2>Evidence integrity</h2>"
        f'<table class="kv">{rows}</table>'
        "<p class='muted' style='font-size:12px'>Elucetic seals every audit event into a keyed hash chain and "
        "fingerprints every scan artifact with SHA-256. To confirm later that nothing recorded up to this "
        "report has been altered, enter the chain anchor above under Settings → Evidence integrity.</p>")


def _compliance_html(data: dict, e) -> str:
    from .compliance import POPIA_C7

    c = data.get("compliance") or {}
    if not c.get("mapped"):
        return ""
    owasp_rows = "".join(
        f'<tr><td class="mono">{e(o["id"])}</td><td>{e(o["name"])}</td>'
        f'<td style="text-align:right">{o["count"]}</td></tr>' for o in c.get("owasp", []))
    iso_items = ", ".join(f'{e(i["id"])} {e(i["name"])} ({i["count"]})' for i in c.get("iso27001", []))
    popia = c.get("popia", 0)
    popia_html = (
        f"<p><b>POPIA — {e(POPIA_C7)}:</b> {popia} open finding(s) could put personal information at "
        "risk, engaging the duty to secure its integrity and confidentiality by appropriate technical "
        "measures.</p>" if popia else
        "<p><b>POPIA:</b> no open finding maps to a direct personal-information security risk.</p>")
    return (
        "<h2>Compliance mapping</h2>"
        f"<p class='muted'>{c['mapped']} open finding(s) mapped to OWASP Top 10 (2021), CWE and "
        "ISO/IEC 27001:2022 controls. An aid to triage and reporting, not a formal audit.</p>"
        "<table class='kv'><tr><th style='width:70px'>OWASP</th><th>Category</th>"
        f"<th style='text-align:right;width:60px'>Count</th></tr>{owasp_rows}</table>"
        + (f"<p style='font-size:13px'><b>ISO/IEC 27001:2022 controls engaged:</b> {iso_items}</p>"
           if iso_items else "")
        + popia_html)


def build_html(data: dict) -> str:
    scan = data["scan"]
    eng = data.get("engagement") or {}
    findings = data.get("findings") or []
    assets = data.get("assets") or []
    counts = _counts(findings)
    rows = _reportable(findings)
    hidden = len(findings) - len(rows)
    e = html.escape
    gen = _fmt(data.get("generated_at"))
    brand = _branding(data)
    logo = _logo_data_uri(brand["logo_path"])

    def sev_pill(s):
        return f'<span class="pill" style="background:#{SEV_RGB.get(s, "888")}">{e(s)}</span>'

    bars = "".join(
        f'<div class="bar"><span>{e(s)}</span><b style="color:#{SEV_RGB[s]}">{counts[s]}</b></div>'
        for s in SEVERITIES
    )
    finding_blocks = []
    for f in rows:
        meta = " · ".join(x for x in [
            f.get("engine"), f.get("cve"), (f"CVSS {f['cvss']}" if f.get("cvss") else ""),
            f.get("severity_source"),
        ] if x)
        # References come from the tools' templates: only web addresses become links.
        refs = "".join(f'<li><a href="{e(r)}">{e(r)}</a></li>' if str(r).lower().startswith(("http://", "https://"))
                       else f"<li>{e(r)}</li>" for r in (f.get("references") or []))
        c = f.get("compliance") or {}
        comp_bits = []
        if c.get("owasp"):
            comp_bits.append(f'{e(c["owasp"]["id"])} {e(c["owasp"]["name"])}')
        if c.get("cwe"):
            comp_bits.append(", ".join(e(x) for x in c["cwe"]))
        if c.get("iso27001"):
            comp_bits.append("ISO " + ", ".join(e(i["id"]) for i in c["iso27001"]))
        if c.get("popia"):
            comp_bits.append("<b>POPIA Condition 7</b>")
        comp_row = (f'<tr><td>Compliance</td><td>{" · ".join(comp_bits)}</td></tr>' if comp_bits else "")
        finding_blocks.append(f"""
        <div class="finding">
          <div class="fhead">{sev_pill(f.get("severity", "info"))}<h3>{e(f.get("title", ""))}</h3></div>
          <div class="fmeta">{e(meta)}</div>
          <table class="kv">
            <tr><td>Affected</td><td>{e(f.get("target", ""))}</td></tr>
            <tr><td>Location</td><td class="mono">{e(f.get("matched_at", "") or "—")}</td></tr>
            {comp_row}
          </table>
          {f'<p>{e(f.get("description", ""))}</p>' if f.get("description") else ""}
          {f'<div class="evi"><b>Evidence</b><pre>{e(f.get("evidence", "")[:4000])}</pre></div>' if f.get("evidence") else ""}
          {f'<div class="refs"><b>References</b><ul>{refs}</ul></div>' if refs else ""}
        </div>""")

    asset_rows = "".join(
        f'<tr><td class="mono">{e(a.get("value", ""))}</td><td>{e(a.get("kind", ""))}</td>'
        f'<td>{e(", ".join(a.get("sources", [])))}</td>'
        f'<td>{"in scope" if a.get("in_scope") else "out of scope"}</td></tr>'
        for a in assets[:200]
    )

    shots = ""
    for p in _screenshots((data.get("outputs") or {}).get("screenshot_dir")):
        try:
            b64 = base64.b64encode(p.read_bytes()).decode()
            shots += f'<figure><img src="data:image/{"png" if p.suffix.lower() == ".png" else "jpeg"};base64,{b64}"><figcaption>{e(p.name)}</figcaption></figure>'
        except OSError:
            continue

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{e(brand["company"])} report — {e(scan.get("target", ""))}</title>
<style>
  :root {{ --ink:#1b1928; --weak:#5d5872; --line:#e2dfec; --brand:#{e(brand["accent"])}; }}
  * {{ box-sizing:border-box; }}
  body {{ font:14px/1.6 -apple-system,Segoe UI,Roboto,sans-serif; color:var(--ink); max-width:900px; margin:0 auto; padding:40px 28px; }}
  h1 {{ font-size:26px; margin:0 0 4px; }} h2 {{ font-size:18px; margin:34px 0 12px; border-bottom:2px solid var(--brand); padding-bottom:6px; }}
  h3 {{ font-size:15px; margin:0; }}
  .brandbar {{ display:flex; align-items:center; gap:12px; border-bottom:1px solid var(--line); padding-bottom:16px; }}
  .mark {{ width:34px; height:34px; border-radius:9px; background:linear-gradient(135deg,#8a6bff,#5531e0); display:flex; align-items:center; justify-content:center; }}
  .mark svg {{ width:20px; height:20px; }}
  .logo {{ max-height:44px; max-width:220px; }}
  .brandco {{ font-size:12px; font-weight:600; color:var(--brand); letter-spacing:.02em; }}
  .muted {{ color:var(--weak); }}
  .summary {{ display:flex; gap:10px; margin:14px 0; }}
  .bar {{ flex:1; border:1px solid var(--line); border-radius:8px; padding:10px; text-align:center; }}
  .bar span {{ display:block; font-size:12px; text-transform:capitalize; color:var(--weak); }} .bar b {{ font-size:22px; }}
  .pill {{ color:#fff; padding:2px 10px; border-radius:20px; font-size:12px; text-transform:capitalize; font-weight:600; }}
  table {{ width:100%; border-collapse:collapse; margin:8px 0; }}
  td,th {{ border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; font-size:13px; }}
  table.kv td:first-child {{ width:120px; color:var(--weak); }}
  .finding {{ border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:12px 0; page-break-inside:avoid; }}
  .fhead {{ display:flex; align-items:center; gap:10px; }} .fmeta {{ color:var(--weak); font-size:12px; margin:4px 0 8px; }}
  .evi pre {{ background:#f7f6fb; border:1px solid var(--line); border-radius:8px; padding:10px; white-space:pre-wrap; word-break:break-all; font-size:12px; }}
  .mono {{ font-family:ui-monospace,Consolas,monospace; }}
  figure {{ margin:10px 0; }} img {{ max-width:100%; border:1px solid var(--line); border-radius:8px; }} figcaption {{ font-size:12px; color:var(--weak); }}
  ul.why {{ margin:6px 0 0; padding-left:18px; font-size:12.5px; color:var(--weak); }}
  table.ff td {{ vertical-align:top; }}
  @media print {{ body {{ padding:0; }} h2 {{ page-break-after:avoid; }} }}
</style></head><body>
<div class="brandbar">{f'<img class="logo" src="{logo}" alt="{e(brand["company"])}">' if logo else f'<div class="mark">{_MARK_SVG}</div>'}<div>
  <div class="brandco">{e(brand["company"])}</div><h1>Security Assessment Report</h1>
  <div class="muted">{e(scan.get("target", ""))} · generated {e(gen)}{f' · {e(brand["contact"])}' if brand["contact"] else ""}</div></div></div>

<h2>Engagement</h2>
<table class="kv">
  <tr><td>Client</td><td>{e(eng.get("client_name", "—"))}</td></tr>
  <tr><td>Authorised by</td><td>{e(eng.get("authorized_by", "—"))}</td></tr>
  <tr><td>Scope</td><td class="mono">{e(", ".join(eng.get("scope", [])))}</td></tr>
  <tr><td>Window</td><td>{e(eng.get("start_date") or "—")} → {e(eng.get("end_date") or "open-ended")}</td></tr>
</table>

<h2>Scan</h2>
<table class="kv">
  <tr><td>Target</td><td>{e(scan.get("target", ""))}</td></tr>
  <tr><td>Tools</td><td>{e(", ".join(scan.get("engines", [])))}</td></tr>
  <tr><td>Started</td><td>{e(_fmt(scan.get("started_at")))}</td></tr>
  <tr><td>Finished</td><td>{e(_fmt(scan.get("finished_at")))}</td></tr>
  <tr><td>Result</td><td>{e(scan.get("status", ""))}</td></tr>
</table>

<h2>Executive summary</h2>
<p>{e(_summary_sentence(counts, scan.get("target", "")))}</p>
<div class="summary">{bars}</div>
{f'<p class="muted">{hidden} finding(s) marked as false positive or resolved are excluded from the body.</p>' if hidden else ""}

{_fix_first_html(data, e)}

{_compliance_html(data, e)}

<h2>Findings</h2>
{"".join(finding_blocks) if finding_blocks else "<p class='muted'>No reportable findings.</p>"}

<h2>Appendix: assets observed</h2>
<table><tr><th>Asset</th><th>Kind</th><th>Seen by</th><th>Scope</th></tr>{asset_rows or '<tr><td colspan=4 class="muted">None recorded.</td></tr>'}</table>
{f"<h2>Appendix: screenshots</h2>{shots}" if shots else ""}
{_integrity_html(data, e)}
<p class="muted" style="margin-top:40px;font-size:11px;border-top:1px solid var(--line);padding-top:10px">
Prepared by {e(brand["company"])}{f' · {e(brand["contact"])}' if brand["contact"] else ""} · generated with Elucetic {e(data.get("version", ""))}</p>
</body></html>"""


# ---- Re-test / verification report (HTML) -------------------------------

def build_retest_html(data: dict) -> str:
    """A verification report: what a re-scan changed versus the previous scan —
    new findings, findings still open, and findings now fixed."""
    scan = data["scan"]
    eng = data.get("engagement") or {}
    diff = data.get("diff") or {}
    e = html.escape
    brand = _branding(data)
    logo = _logo_data_uri(brand["logo_path"])
    prev = diff.get("previous_scan")
    totals = diff.get("totals") or {"new": 0, "fixed": 0, "still_open": 0}

    def pill(s):
        return f'<span class="pill" style="background:#{SEV_RGB.get(s, "888")}">{e(s)}</span>'

    def section(title, items, empty):
        if not items:
            return f"<h2>{e(title)}</h2><p class='muted'>{e(empty)}</p>"
        rows = "".join(
            f'<tr><td>{pill(f.get("severity", "info"))}</td><td>{e(f.get("title", ""))}</td>'
            f'<td class="mono">{e(f.get("matched_at", "") or f.get("target", ""))}</td></tr>'
            for f in items
        )
        return (f"<h2>{e(title)} ({len(items)})</h2>"
                f"<table><tr><th>Severity</th><th>Finding</th><th>Location</th></tr>{rows}</table>")

    baseline = (f'previous scan {e(prev["id"][:8])} on {e(_fmt(prev.get("finished_at") or prev.get("created_at")))}'
                if prev else "no previous scan — every current finding is new")

    skipped = diff.get("not_retested") or {"total": 0, "engines": []}
    unchecked = (f'<h2>Not checked this time</h2><p>{skipped["total"]} earlier finding(s) came from tools that did not '
                 f'run to the end in this scan ({e(", ".join(skipped["engines"]))}). They are not counted as fixed; '
                 'run those tools again to confirm them.</p>' if skipped["total"] else "")

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{e(brand["company"])} re-test — {e(scan.get("target", ""))}</title>
<style>
  :root {{ --ink:#1b1928; --weak:#5d5872; --line:#e2dfec; --brand:#{e(brand["accent"])};
           --new:#F0466B; --open:#F2B63B; --fixed:#2fa36b; }}
  * {{ box-sizing:border-box; }}
  body {{ font:14px/1.6 -apple-system,Segoe UI,Roboto,sans-serif; color:var(--ink); max-width:900px; margin:0 auto; padding:40px 28px; }}
  h1 {{ font-size:26px; margin:0 0 4px; }} h2 {{ font-size:18px; margin:30px 0 10px; border-bottom:2px solid var(--brand); padding-bottom:6px; }}
  .brandbar {{ display:flex; align-items:center; gap:12px; border-bottom:1px solid var(--line); padding-bottom:16px; }}
  .mark {{ width:34px; height:34px; border-radius:9px; background:linear-gradient(135deg,#8a6bff,#5531e0); display:flex; align-items:center; justify-content:center; }}
  .mark svg {{ width:20px; height:20px; }}
  .logo {{ max-height:44px; max-width:220px; }} .brandco {{ font-size:12px; font-weight:600; color:var(--brand); }}
  .muted {{ color:var(--weak); }}
  .cards {{ display:flex; gap:10px; margin:16px 0; }}
  .card {{ flex:1; border:1px solid var(--line); border-radius:10px; padding:14px; text-align:center; }}
  .card b {{ display:block; font-size:30px; }} .card span {{ font-size:13px; color:var(--weak); }}
  .pill {{ color:#fff; padding:2px 10px; border-radius:20px; font-size:12px; text-transform:capitalize; font-weight:600; }}
  table {{ width:100%; border-collapse:collapse; margin:8px 0; }}
  td,th {{ border:1px solid var(--line); padding:7px 9px; text-align:left; font-size:13px; vertical-align:top; }}
  .mono {{ font-family:ui-monospace,Consolas,monospace; word-break:break-all; }}
  table.kv td:first-child {{ width:140px; color:var(--weak); }}
  @media print {{ body {{ padding:0; }} h2 {{ page-break-after:avoid; }} }}
</style></head><body>
<div class="brandbar">{f'<img class="logo" src="{logo}" alt="{e(brand["company"])}">' if logo else f'<div class="mark">{_MARK_SVG}</div>'}<div>
  <div class="brandco">{e(brand["company"])}</div><h1>Re-test / Verification Report</h1>
  <div class="muted">{e(scan.get("target", ""))} · generated {e(_fmt(data.get("generated_at")))} · baseline: {baseline}</div></div></div>

<h2>Engagement</h2>
<table><tr><td>Client</td><td>{e(eng.get("client_name", "—"))}</td></tr>
  <tr><td>Scope</td><td class="mono">{e(", ".join(eng.get("scope", [])))}</td></tr></table>

<div class="cards">
  <div class="card"><b style="color:var(--new)">{totals["new"]}</b><span>new</span></div>
  <div class="card"><b style="color:var(--open)">{totals["still_open"]}</b><span>still open</span></div>
  <div class="card"><b style="color:var(--fixed)">{totals["fixed"]}</b><span>fixed</span></div>
</div>

{section("New findings", diff.get("new") or [], "No new findings since the previous scan.")}
{section("Still open", diff.get("still_open") or [], "Nothing carried over from the previous scan.")}
{section("Fixed since last scan", diff.get("fixed") or [], "No previously reported findings were resolved.")}
{unchecked}
{_integrity_html(data, e)}

<p class="muted" style="margin-top:40px;font-size:11px;border-top:1px solid var(--line);padding-top:10px">
Prepared by {e(brand["company"])}{f' · {e(brand["contact"])}' if brand["contact"] else ""} · generated with Elucetic {e(data.get("version", ""))}</p>
</body></html>"""


# ---- DOCX ---------------------------------------------------------------

def build_docx(data: dict) -> bytes:
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor

    scan = data["scan"]
    eng = data.get("engagement") or {}
    findings = data.get("findings") or []
    assets = data.get("assets") or []
    counts = _counts(findings)
    rows = _reportable(findings)

    brand = _branding(data)

    doc = Document()
    if brand["logo_path"]:
        try:
            doc.add_picture(str(brand["logo_path"]), width=Inches(1.8))
        except Exception:
            pass  # a bad/missing logo must never break the report
    doc.add_paragraph().add_run(brand["company"]).bold = True
    doc.add_heading("Security Assessment Report", level=0)
    byline = f"{scan.get('target', '')} · generated {_fmt(data.get('generated_at'))}"
    if brand["contact"]:
        byline += f" · {brand['contact']}"
    doc.add_paragraph().add_run(byline).italic = True

    def kv_table(pairs):
        t = doc.add_table(rows=0, cols=2)
        t.style = "Light Grid Accent 1"
        for k, v in pairs:
            cells = t.add_row().cells
            cells[0].text, cells[1].text = k, str(v)

    doc.add_heading("Engagement", level=1)
    kv_table([("Client", eng.get("client_name", "—")), ("Authorised by", eng.get("authorized_by", "—")),
              ("Scope", ", ".join(eng.get("scope", []))),
              ("Window", f"{eng.get('start_date') or '—'} → {eng.get('end_date') or 'open-ended'}")])

    doc.add_heading("Scan", level=1)
    kv_table([("Target", scan.get("target", "")), ("Tools", ", ".join(scan.get("engines", []))),
              ("Started", _fmt(scan.get("started_at"))), ("Finished", _fmt(scan.get("finished_at"))),
              ("Result", scan.get("status", ""))])

    doc.add_heading("Executive summary", level=1)
    doc.add_paragraph(_summary_sentence(counts, scan.get("target", "")))
    st = doc.add_table(rows=1, cols=5)
    st.style = "Light Grid Accent 1"
    for i, s in enumerate(SEVERITIES):
        st.rows[0].cells[i].text = f"{s}: {counts[s]}"

    prio = [f for f in (data.get("priorities") or []) if f.get("priority")]
    if prio:
        doc.add_heading("Fix first", level=1)
        doc.add_paragraph("Ranked by evidence of exploitation, not just severity: exploited by Elucetic with "
                          "Metasploit, listed in CISA's Known Exploited Vulnerabilities catalog, verified by an "
                          "OWASP ZAP active scan, or likely to be exploited according to FIRST EPSS.")
        for f in prio[:FIX_FIRST_LIMIT]:
            p = f["priority"]
            para = doc.add_paragraph()
            tier = para.add_run(f"{p['tier']} · {p['label']}  ")
            tier.bold = True
            try:
                tier.font.color.rgb = RGBColor.from_string(TIER_RGB.get(p["tier"], "000000"))
            except (ValueError, KeyError):
                pass
            para.add_run(f.get("title", "")).bold = True
            for r in p.get("reasons", []):
                doc.add_paragraph(r, style="List Bullet")
        if len(prio) > FIX_FIRST_LIMIT:
            doc.add_paragraph(f"{len(prio) - FIX_FIRST_LIMIT} further open finding(s) are listed under Findings.")

    comp = data.get("compliance") or {}
    if comp.get("mapped"):
        from .compliance import POPIA_C7

        doc.add_heading("Compliance mapping", level=1)
        doc.add_paragraph(f"{comp['mapped']} open finding(s) mapped to OWASP Top 10 (2021), CWE and "
                          "ISO/IEC 27001:2022 controls. An aid to triage and reporting, not a formal audit.")
        kv_table([(o["id"], f"{o['name']} — {o['count']}") for o in comp.get("owasp", [])])
        if comp.get("iso27001"):
            doc.add_paragraph("ISO/IEC 27001:2022 controls engaged: "
                              + ", ".join(f"{i['id']} {i['name']} ({i['count']})" for i in comp["iso27001"]))
        popia = comp.get("popia", 0)
        pp = doc.add_paragraph()
        if popia:
            pp.add_run(f"POPIA — {POPIA_C7}: ").bold = True
            pp.add_run(f"{popia} open finding(s) could put personal information at risk, engaging the duty "
                       "to secure its integrity and confidentiality by appropriate technical measures.")
        else:
            pp.add_run("POPIA: ").bold = True
            pp.add_run("no open finding maps to a direct personal-information security risk.")

    doc.add_heading("Findings", level=1)
    if not rows:
        doc.add_paragraph("No reportable findings.")
    for f in rows:
        h = doc.add_heading(level=2)
        run = h.add_run(f"[{f.get('severity', 'info').upper()}] {f.get('title', '')}")
        try:
            run.font.color.rgb = RGBColor.from_string(SEV_RGB.get(f.get("severity"), "000000"))
        except (ValueError, KeyError):
            pass
        meta = " · ".join(x for x in [f.get("engine"), f.get("cve"),
                                      (f"CVSS {f['cvss']}" if f.get("cvss") else ""), f.get("severity_source")] if x)
        if meta:
            # Italic lives on the run, not the paragraph; setting it on the
            # paragraph is a silent no-op.
            doc.add_paragraph().add_run(meta).italic = True
        doc.add_paragraph(f"Affected: {f.get('target', '')}")
        if f.get("matched_at"):
            doc.add_paragraph(f"Location: {f.get('matched_at')}")
        fc = f.get("compliance") or {}
        if fc.get("mapped"):
            bits = []
            if fc.get("owasp"):
                bits.append(f'{fc["owasp"]["id"]} {fc["owasp"]["name"]}')
            if fc.get("cwe"):
                bits.append(", ".join(fc["cwe"]))
            if fc.get("iso27001"):
                bits.append("ISO " + ", ".join(i["id"] for i in fc["iso27001"]))
            if fc.get("popia"):
                bits.append("POPIA Condition 7")
            doc.add_paragraph(f"Compliance: {' · '.join(bits)}")
        if f.get("description"):
            doc.add_paragraph(f.get("description"))
        if f.get("evidence"):
            ev = doc.add_paragraph(f.get("evidence", "")[:3000])
            ev.runs[0].font.name = "Consolas"
            ev.runs[0].font.size = Pt(9)
        for r in (f.get("references") or [])[:10]:
            doc.add_paragraph(r, style="List Bullet")

    doc.add_heading("Appendix: assets observed", level=1)
    at = doc.add_table(rows=1, cols=4)
    at.style = "Light Grid Accent 1"
    for i, head in enumerate(("Asset", "Kind", "Seen by", "Scope")):
        at.rows[0].cells[i].text = head
    for a in assets[:200]:
        c = at.add_row().cells
        c[0].text, c[1].text = a.get("value", ""), a.get("kind", "")
        c[2].text = ", ".join(a.get("sources", []))
        c[3].text = "in scope" if a.get("in_scope") else "out of scope"

    for shot in _screenshots((data.get("outputs") or {}).get("screenshot_dir")):
        try:
            doc.add_picture(str(shot), width=Inches(6.2))
        except Exception:
            continue

    ilines = _integrity_lines(data)
    if ilines:
        doc.add_heading("Evidence integrity", level=1)
        kv_table(ilines)
        doc.add_paragraph("Elucetic seals every audit event into a keyed hash chain and fingerprints every scan "
                          "artifact with SHA-256. To confirm later that nothing recorded up to this report has "
                          "been altered, enter the chain anchor above under Settings → Evidence integrity.")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
