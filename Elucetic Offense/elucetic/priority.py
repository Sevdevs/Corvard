"""Exploitability-first prioritisation.

A scanner's severity says how bad a flaw *could* be. This module ranks
findings by evidence that it *will* be, or already has been, exploited:

1. Elucetic's own verification of this issue on this target. A Metasploit
   module that confirmed it is proof of exploitation. A ZAP active scan that
   confirmed it verified serious vulnerabilities at the location, which is
   strong evidence but not exploitation, and is weighted as such.
2. CISA's Known Exploited Vulnerabilities catalog: exploited in the wild.
3. FIRST's EPSS: probability of exploitation in the next 30 days.
4. Severity / CVSS, as the baseline.

The tier comes from plain rules, not from an opaque number, so every ranking
can be explained to a client line by line:

* P1 Fix now  - Metasploit confirmed exploitation, or the CVE is in KEV.
* P2 Fix soon - critical or high severity, EPSS >= 10%, or verified by a
                ZAP active scan.
* P3 Plan     - medium severity, or EPSS >= 1%.
* P4 Track    - everything else still open.

Findings triaged as false positive, resolved or accepted risk are left out.
The numeric score only orders findings within a tier.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import select

from . import intel
from .models import ExploitRun, Finding

TIERS = {"P1": "Fix now", "P2": "Fix soon", "P3": "Plan", "P4": "Track"}
TIER_ORDER = {t: i for i, t in enumerate(TIERS)}
SEV_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
SEV_BASE = {"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 0}
EXCLUDED_REVIEW = frozenset({"false_positive", "resolved", "accepted_risk"})
EPSS_P2 = 0.10
EPSS_P3 = 0.01
TOOL_NAMES = {"metasploit": "Metasploit", "zap": "OWASP ZAP"}


def _pct(p: float) -> str:
    """0.9534 -> '95.3%', 0.00042 -> '0.04%', 0.99999 -> '99.999%'."""
    v = p * 100
    if 99.9 <= v < 100:  # keep "99.997%" from rounding up to a false "100.0%"
        return f"{v:.3f}".rstrip("0").rstrip(".") + "%"
    return f"{v:.1f}%" if v >= 1 else f"{v:.2f}%"


def _day(ts: str | None) -> str:
    return (ts or "")[:10]


def assess(finding: dict, intel_by_cve: dict[str, dict], exploits: dict | None) -> dict | None:
    """Priority for one finding (a finding_out dict). ``exploits`` is the
    summary for its finding_key from :func:`_exploit_evidence`. Returns None
    for findings that have been triaged out."""
    if finding.get("review_status") in EXCLUDED_REVIEW:
        return None
    sev = finding.get("severity") or "info"
    cvss = finding.get("cvss")
    cves = intel.extract_cves(finding.get("cve"))
    known = [intel_by_cve[c] for c in cves if c in intel_by_cve]
    kev = [k for k in known if k.get("in_kev")]
    ransomware = any(k.get("kev_ransomware") for k in kev)
    scored = [k for k in known if k.get("epss") is not None]
    top_epss = max(scored, key=lambda k: k["epss"]) if scored else None
    epss = top_epss["epss"] if top_epss else None
    confirmed = (exploits or {}).get("confirmed") or {}
    attempted = (exploits or {}).get("not_confirmed") or {}
    exploited = confirmed.get("metasploit")   # proof of exploitation
    verified = confirmed.get("zap")           # active scan verified issues here

    def where(run):
        w = "on this finding" if run["finding_id"] == finding.get("id") else "on an earlier sighting of this issue"
        return w + (f", {_day(run['finished_at'])}" if run.get("finished_at") else "")

    score = SEV_BASE.get(sev, 0)
    if isinstance(cvss, (int, float)):
        score = max(score, round(cvss * 4))
    reasons: list[str] = []

    if exploited:
        score += 35
        reasons.append(f"Exploitation confirmed by Metasploit ({exploited['action']}) {where(exploited)}")
    if verified:
        score += 20
        reasons.append(f"OWASP ZAP's {verified['action'] or 'active scan'} verified serious vulnerabilities at "
                       f"this location {where(verified)}")
    for k in kev:
        line = f"{k['cve']} is on CISA's Known Exploited Vulnerabilities list"
        if k.get("kev_date_added"):
            line += f" (added {k['kev_date_added']})"
        if k.get("kev_ransomware"):
            line += "; known to be used in ransomware campaigns"
        reasons.append(line)
    if kev:
        score += 25 + (5 if ransomware else 0)
    if top_epss:
        score += round(20 * epss)
        line = f"EPSS: {_pct(epss)} chance {top_epss['cve']} is exploited in the next 30 days"
        if top_epss.get("epss_percentile") is not None:
            line += f" (higher than {_pct(top_epss['epss_percentile'])} of scored CVEs)"
        reasons.append(line)
    reasons.append(f"Severity {sev}" + (f", CVSS {cvss}" if isinstance(cvss, (int, float)) else ""))
    if finding.get("review_status") == "confirmed":
        score += 5
        reasons.append("Confirmed as a real issue by a reviewer")
    if attempted and not confirmed:
        tool = next(iter(attempted.values()))["tool"]
        reasons.append(f"A verification attempt with {TOOL_NAMES.get(tool, tool)} did not confirm "
                       "it; that is not proof the issue is safe")

    if exploited or kev:
        tier = "P1"
    elif sev in ("critical", "high") or verified or (epss is not None and epss >= EPSS_P2):
        tier = "P2"
    elif sev == "medium" or (epss is not None and epss >= EPSS_P3):
        tier = "P3"
    else:
        tier = "P4"

    return {
        "tier": tier, "label": TIERS[tier], "score": min(100, score), "reasons": reasons,
        "signals": {
            "exploit_confirmed": bool(exploited), "scan_verified": bool(verified),
            "kev": bool(kev), "ransomware": ransomware,
            "epss": epss, "epss_percentile": top_epss.get("epss_percentile") if top_epss else None,
            "cves": cves,
        },
    }


def _exploit_evidence(s, keys: set[str]) -> dict[str, dict]:
    """Per finding_key: the latest confirmed and latest not-confirmed run *for
    each tool*, across every sighting of the issue (a confirmation on last
    week's scan still counts for today's identical finding). Kept per tool so
    a later ZAP run can never mask an earlier Metasploit confirmation."""
    out: dict[str, dict] = {}
    keys_l = sorted(k for k in keys if k)
    for i in range(0, len(keys_l), 500):
        rows = s.execute(
            select(Finding.finding_key, ExploitRun.finding_id, ExploitRun.tool, ExploitRun.action,
                   ExploitRun.verdict, ExploitRun.finished_at)
            .join(Finding, Finding.id == ExploitRun.finding_id)
            .where(Finding.finding_key.in_(keys_l[i:i + 500]), ExploitRun.status == "completed",
                   ExploitRun.verdict.in_(("confirmed", "not_confirmed")))
            .order_by(ExploitRun.finished_at)
        )
        for key, fid, tool, action, verdict, finished in rows:
            if finished is not None and finished.tzinfo is None:
                finished = finished.replace(tzinfo=dt.timezone.utc)
            out.setdefault(key, {}).setdefault(verdict, {})[tool] = {   # ordered: latest wins
                "finding_id": fid, "tool": tool, "action": action,
                "finished_at": finished.isoformat() if finished else None,
            }
    return out


def attach(s, findings: list[dict]) -> list[dict]:
    """Add a ``priority`` entry to each finding dict (None when triaged out).
    Three queries regardless of how many findings."""
    cves = [c for f in findings for c in intel.extract_cves(f.get("cve"))]
    intel_by_cve = intel.lookup(s, cves)
    exploits = _exploit_evidence(s, {f.get("finding_key") for f in findings})
    for f in findings:
        f["priority"] = assess(f, intel_by_cve, exploits.get(f.get("finding_key")))
    return findings


def rank_key(f: dict):
    p = f.get("priority") or {}
    return (TIER_ORDER.get(p.get("tier"), 9), -(p.get("score") or 0),
            SEV_ORDER.get(f.get("severity"), 9), -(f.get("id") or 0))
