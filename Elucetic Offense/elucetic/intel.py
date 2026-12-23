"""Exploitability intelligence: CISA KEV and FIRST EPSS, cached locally.

Two outside signals answer "is anyone actually exploiting this?":

* CISA's Known Exploited Vulnerabilities (KEV) catalog: CVEs with reliable
  evidence of exploitation in the wild (and, where known, ransomware use).
* FIRST's Exploit Prediction Scoring System (EPSS): a daily probability that
  a CVE will be exploited in the next 30 days.

Both are cached in ``threat_intel`` so prioritisation keeps working offline. A
fetch that fails, or returns something that doesn't look like the feed, is
recorded against the source and never wipes what was cached before.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import urllib.parse
import urllib.request
from typing import Callable

from sqlalchemy import select

from . import __version__
from .config import get_settings
from .db import session_scope
from .models import Finding, IntelSource, ThreatIntel, utcnow

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
EPSS_BATCH = 100  # the API's page size; one request per 100 CVEs

Fetcher = Callable[[str, float], object]


def extract_cves(text: str | None) -> list[str]:
    """Distinct CVE ids in a finding's ``cve`` field, upper-case, in order."""
    out: list[str] = []
    for m in CVE_RE.findall(text or ""):
        c = m.upper()
        if c not in out:
            out.append(c)
    return out


def _get_json(url: str, timeout: float):
    req = urllib.request.Request(url, headers={
        "User-Agent": f"Elucetic/{__version__} (+exploitability-intel)",
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-configured URL)
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _date(value) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        return None


def _float(value) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 1.0 else None


def _aware(ts: dt.datetime | None) -> dt.datetime | None:
    if ts is not None and ts.tzinfo is None:
        return ts.replace(tzinfo=dt.timezone.utc)
    return ts


def _rows_for(s, cves) -> dict[str, ThreatIntel]:
    """Cached rows for these CVEs, in IN-list chunks small enough for SQLite."""
    cves = sorted(set(cves))
    out: dict[str, ThreatIntel] = {}
    for i in range(0, len(cves), 500):
        for r in s.scalars(select(ThreatIntel).where(ThreatIntel.cve.in_(cves[i:i + 500]))):
            out[r.cve] = r
    return out


def _source(s, name: str) -> IntelSource:
    src = s.get(IntelSource, name)
    if src is None:
        src = IntelSource(name=name)
        s.add(src)
    return src


def _mark_attempt(name: str) -> None:
    with session_scope() as s:
        _source(s, name).last_attempt_at = utcnow()


def _mark_failure(name: str, error: str) -> None:
    with session_scope() as s:
        _source(s, name).last_error = error[:2000]


# ---- KEV ------------------------------------------------------------------

def _parse_kev(data) -> tuple[dict[str, dict], str]:
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("response is not the KEV catalog (no 'vulnerabilities' list)")
    entries: dict[str, dict] = {}
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip().upper()
        if not CVE_RE.fullmatch(cve):
            continue
        entries[cve] = {
            "kev_name": str(v.get("vulnerabilityName") or "")[:300],
            "kev_date_added": _date(v.get("dateAdded")),
            "kev_due_date": _date(v.get("dueDate")),
            "kev_ransomware": str(v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        }
    if not entries:
        raise ValueError("KEV catalog contained no usable entries")
    return entries, str(data.get("catalogVersion") or "")[:60]


def refresh_kev(fetch: Fetcher | None = None) -> dict:
    fetch = fetch or _get_json  # resolved per call, so tests can substitute it
    settings = get_settings()
    _mark_attempt("kev")
    try:
        entries, version = _parse_kev(fetch(settings.kev_url, settings.intel_timeout_seconds))
    except Exception as exc:  # network, HTTP, JSON or shape: record, keep the cache
        msg = f"{type(exc).__name__}: {exc}"
        _mark_failure("kev", msg)
        return {"ok": False, "error": msg}

    now = utcnow()
    with session_scope() as s:
        existing = {r.cve: r for r in s.scalars(select(ThreatIntel))}
        # A CVE that left the catalog (rare, but CISA does correct it) is no
        # longer reported as known-exploited.
        for cve, row in existing.items():
            if row.in_kev and cve not in entries:
                row.in_kev, row.kev_ransomware = False, False
                row.kev_name, row.kev_date_added, row.kev_due_date = "", None, None
                row.updated_at = now
        for cve, fields in entries.items():
            row = existing.get(cve)
            if row is None:
                row = ThreatIntel(cve=cve)
                s.add(row)
            row.in_kev = True
            for k, v in fields.items():
                setattr(row, k, v)
            row.updated_at = now
        src = _source(s, "kev")
        src.last_success_at, src.last_error = now, ""
        src.entries, src.version = len(entries), version
    return {"ok": True, "entries": len(entries), "version": version}


# ---- EPSS -----------------------------------------------------------------

def _cves_in_findings(s) -> list[str]:
    out: set[str] = set()
    for value in s.scalars(select(Finding.cve).where(Finding.cve != "").distinct()):
        out.update(extract_cves(value))
    return sorted(out)


def refresh_epss(cves: list[str] | None = None, fetch: Fetcher | None = None,
                 force: bool = False) -> dict:
    """Fetch EPSS for ``cves`` (default: every CVE in any finding) whose score
    is missing or older than ``intel_max_age_hours``."""
    fetch = fetch or _get_json
    settings = get_settings()
    cutoff = utcnow() - dt.timedelta(hours=settings.intel_max_age_hours)
    with session_scope() as s:
        wanted = sorted({c.upper() for c in cves}) if cves is not None else _cves_in_findings(s)
        known = _rows_for(s, wanted)
        todo = [c for c in wanted if force or c not in known
                or known[c].epss_checked_at is None or _aware(known[c].epss_checked_at) < cutoff]
    if not todo:
        return {"ok": True, "requested": 0, "scored": 0}

    _mark_attempt("epss")
    results: dict[str, dict] = {}
    try:
        for i in range(0, len(todo), EPSS_BATCH):
            batch = todo[i:i + EPSS_BATCH]
            query = urllib.parse.urlencode({"cve": ",".join(batch), "limit": EPSS_BATCH}, safe=",")
            data = fetch(f"{settings.epss_url}?{query}", settings.intel_timeout_seconds)
            if not isinstance(data, dict) or str(data.get("status", "")).upper() != "OK" \
                    or not isinstance(data.get("data"), list):
                raise ValueError("response is not an EPSS API result")
            for item in data["data"]:
                cve = str((item or {}).get("cve") or "").upper()
                if cve in batch:
                    results[cve] = {"epss": _float(item.get("epss")),
                                    "epss_percentile": _float(item.get("percentile")),
                                    "epss_date": _date(item.get("date"))}
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"
        _mark_failure("epss", msg)
        return {"ok": False, "error": msg, "requested": len(todo), "scored": len(results)}

    now = utcnow()
    with session_scope() as s:
        rows = _rows_for(s, todo)
        for cve in todo:
            row = rows.get(cve)
            if row is None:
                row = ThreatIntel(cve=cve)
                s.add(row)
            # A CVE EPSS doesn't score yet is still marked as checked, so it
            # isn't re-requested on every tick.
            for k, v in results.get(cve, {"epss": None, "epss_percentile": None, "epss_date": None}).items():
                setattr(row, k, v)
            row.epss_checked_at = row.updated_at = now
        src = _source(s, "epss")
        src.last_success_at, src.last_error = now, ""
        src.entries = s.query(ThreatIntel).filter(ThreatIntel.epss.is_not(None)).count()
    return {"ok": True, "requested": len(todo), "scored": len(results)}


# ---- orchestration --------------------------------------------------------

def refresh_all(force: bool = False, fetch: Fetcher | None = None) -> dict:
    """KEV when stale (or forced), then EPSS for every CVE that needs it."""
    settings = get_settings()
    if not settings.intel_enabled:
        return {"enabled": False}
    out: dict = {"enabled": True}
    with session_scope() as s:
        kev = s.get(IntelSource, "kev")
        last = _aware(kev.last_success_at) if kev else None
    stale = last is None or last < utcnow() - dt.timedelta(hours=settings.intel_max_age_hours)
    out["kev"] = refresh_kev(fetch) if (force or stale) else {"ok": True, "skipped": "fresh"}
    out["epss"] = refresh_epss(fetch=fetch, force=force)
    return out


def status() -> dict:
    settings = get_settings()

    def iso(ts):
        ts = _aware(ts)
        return ts.isoformat() if ts else None

    with session_scope() as s:
        sources = {}
        for name in ("kev", "epss"):
            src = s.get(IntelSource, name)
            sources[name] = {
                "last_attempt_at": iso(src.last_attempt_at) if src else None,
                "last_success_at": iso(src.last_success_at) if src else None,
                "last_error": (src.last_error if src else "") or "",
                "entries": src.entries if src else 0,
                "version": (src.version if src else "") or "",
            }
        in_findings = _cves_in_findings(s)
        rows = _rows_for(s, in_findings).values()
        scored = sum(1 for r in rows if r.epss is not None)
        kev_hits = sum(1 for r in rows if r.in_kev)
    return {
        "enabled": settings.intel_enabled,
        "sources": sources,
        "finding_cves": len(in_findings),
        "finding_cves_scored": scored,
        "finding_cves_in_kev": kev_hits,
        "max_age_hours": settings.intel_max_age_hours,
    }


def lookup(s, cves: list[str]) -> dict[str, dict]:
    """Cached intel for these CVEs, as plain dicts keyed by CVE."""
    if not cves:
        return {}
    out = {}
    for r in _rows_for(s, cves).values():
        out[r.cve] = {
            "cve": r.cve, "in_kev": bool(r.in_kev), "kev_name": r.kev_name,
            "kev_date_added": r.kev_date_added.isoformat() if r.kev_date_added else None,
            "kev_due_date": r.kev_due_date.isoformat() if r.kev_due_date else None,
            "kev_ransomware": bool(r.kev_ransomware),
            "epss": r.epss, "epss_percentile": r.epss_percentile,
            "epss_date": r.epss_date.isoformat() if r.epss_date else None,
        }
    return out
