"""HTTP API."""

from __future__ import annotations

import asyncio
import csv
import datetime as dt
import io
import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from . import __version__, audit
from .config import get_settings
from .db import get_session, session_scope
from .engines import ENGINE_CLASSES, all_engines, get_engine
from .models import (
    EXPLOIT_ACTIVE,
    REVIEW_STATUSES,
    SCAN_ACTIVE,
    SEVERITIES,
    Asset,
    AuditEvent,
    Engagement,
    EngineRun,
    ExploitRun,
    Finding,
    Scan,
    Schedule,
)
from .scope import is_ip, is_loopback, is_valid_target, matching_engagements, normalize_target
from .webauth import normalize_auth, redact_text, redacted_options

router = APIRouter(prefix="/api")
MAX_ACTIVE_SCANS = 20


def _client_active_scans(s: Session, engagement_id: int | None) -> int:
    if engagement_id is None:
        return 0
    return s.scalar(
        select(func.count()).select_from(Scan)
        .where(Scan.status.in_(SCAN_ACTIVE), Scan.engagement_id == engagement_id)
    ) or 0


# ---- serialisers ----------------------------------------------------------

def _download_name(prefix: str, target: str, scan_id: str) -> str:
    """A safe download filename. The target can be a URL or host containing
    ``:`` / ``/`` (and must never reach a Content-Disposition header raw), so
    reduce it to a slug of filename-safe characters."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", target or "").strip("-.") or "scan"
    return f"{prefix}-{slug[:60]}-{scan_id[:8]}"


def _iso(value):
    if not value:
        return None
    # Timestamps are stored in UTC; some backends hand them back without a
    # zone, which browsers would then misread as local time.
    if isinstance(value, dt.datetime) and value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.isoformat()


def engagement_out(e: Engagement) -> dict:
    return {
        "id": e.id, "client_name": e.client_name, "authorized_by": e.authorized_by,
        "scope": e.scope or [], "start_date": _iso(e.start_date), "end_date": _iso(e.end_date),
        "notes": e.notes, "active": e.active, "created_at": _iso(e.created_at),
    }


def run_out(r: EngineRun) -> dict:
    return {
        "id": r.id, "engine": r.engine, "stage": r.stage, "status": r.status,
        "progress": r.progress, "progress_label": r.progress_label, "command": r.command,
        "error": r.error, "findings_count": r.findings_count, "tool_version": r.tool_version,
        "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
    }


def scan_out(s: Scan, with_runs: bool = True) -> dict:
    out = {
        "id": s.id, "target": s.target, "engines": s.engines,
        "options": redacted_options(s.options),
        "status": s.status, "progress": s.progress, "error": s.error,
        "cancel_requested": s.cancel_requested, "engagement_id": s.engagement_id,
        "created_at": _iso(s.created_at), "started_at": _iso(s.started_at),
        "finished_at": _iso(s.finished_at),
    }
    if with_runs:
        out["runs"] = [run_out(r) for r in s.runs]
        out["findings_count"] = sum(r.findings_count or 0 for r in s.runs)
    return out


def finding_out(f: Finding) -> dict:
    return {
        "id": f.id, "scan_id": f.scan_id, "engine": f.engine, "target": f.target,
        "title": f.title, "severity": f.severity, "severity_source": f.severity_source,
        "cvss": f.cvss, "cve": f.cve, "category": f.category, "description": f.description,
        "evidence": f.evidence, "matched_at": f.matched_at, "references": f.references or [],
        "review_status": f.review_status, "review_notes": f.review_notes,
        "fingerprint": f.fingerprint, "finding_key": f.finding_key,
        "first_seen": _iso(f.first_seen), "created_at": _iso(f.created_at),
    }


# ---- system ---------------------------------------------------------------

@router.get("/system/health")
async def health():
    settings = get_settings()
    report = {"version": __version__, "database": False, "queue": False, "worker": False, "detail": {}}
    try:
        with session_scope() as s:
            # What stopping Elucetic now would interrupt; its Stop and Update
            # buttons say so.
            report["jobs_active"] = sum(
                s.scalar(select(func.count()).select_from(m).where(m.status.in_(states))) or 0
                for m, states in ((Scan, SCAN_ACTIVE), (ExploitRun, EXPLOIT_ACTIVE)))
        report["database"] = True
    except Exception as exc:
        report["detail"]["database"] = str(exc).splitlines()[0][:200]
    if settings.task_always_eager:
        report["queue"] = report["worker"] = True
        return report

    def _queue_checks():
        import redis

        r = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=1, socket_timeout=1)
        r.ping()
        from .worker import celery_app

        return bool(celery_app.control.ping(timeout=1.0))

    try:
        report["worker"] = await asyncio.to_thread(_queue_checks)
        report["queue"] = True
        if not report["worker"]:
            report["detail"]["worker"] = "No worker answered. If this lasts more than a minute, start Offense again from Elucetic Home."
    except Exception as exc:
        report["detail"]["queue"] = str(exc).splitlines()[0][:200]
    return report


@router.get("/engines")
async def engines():
    settings = get_settings()

    def _probe():
        out = []
        for e in all_engines():
            path, version = e.locate(settings.tools_dir)
            out.append({
                "id": e.id, "name": e.name, "category": e.category, "description": e.description,
                "homepage": e.homepage, "stage": e.stage, "domain_only": e.domain_only,
                "available": path is not None, "version": version, "path": str(path) if path else None,
            })
        return out

    return await asyncio.to_thread(_probe)


# ---- engagements ----------------------------------------------------------

class EngagementIn(BaseModel):
    client_name: str = Field(min_length=1, max_length=200)
    authorized_by: str = Field(min_length=1, max_length=200)
    scope: list[str] = Field(min_length=1, max_length=200)
    start_date: dt.date | None = None
    end_date: dt.date | None = None
    notes: str = Field(default="", max_length=4000)


class EngagementPatch(BaseModel):
    active: bool | None = None
    end_date: dt.date | None = None
    notes: str | None = Field(default=None, max_length=4000)
    scope: list[str] | None = None


def _clean_scope(entries: list[str]) -> list[str]:
    import ipaddress

    cleaned = []
    for raw in entries:
        entry = (raw or "").strip().lower()
        if not entry:
            continue
        candidate = entry[2:] if entry.startswith("*.") else entry
        ok = is_valid_target(candidate)
        if not ok:
            try:
                ipaddress.ip_network(candidate, strict=False)
                ok = True
            except ValueError:
                ok = False
        if not ok:
            raise HTTPException(422, f"Not a valid scope entry: {raw!r}. Use a domain, *.domain, IP or CIDR.")
        cleaned.append(entry)
    if not cleaned:
        raise HTTPException(422, "An engagement needs at least one scope entry.")
    return sorted(set(cleaned))


@router.get("/engagements")
def list_engagements(s: Session = Depends(get_session)):
    rows = s.scalars(select(Engagement).order_by(Engagement.created_at.desc())).all()
    return [engagement_out(e) for e in rows]


@router.post("/engagements", status_code=201)
def create_engagement(body: EngagementIn, s: Session = Depends(get_session)):
    if body.start_date and body.end_date and body.end_date < body.start_date:
        raise HTTPException(422, "End date is before start date.")
    e = Engagement(
        client_name=body.client_name.strip(), authorized_by=body.authorized_by.strip(),
        scope=_clean_scope(body.scope), start_date=body.start_date, end_date=body.end_date,
        notes=body.notes,
    )
    s.add(e)
    s.flush()
    audit.record(s, "engagement created", entity="engagement", entity_id=str(e.id),
                 details=f"{e.client_name}: {', '.join(e.scope)} (authorised by {e.authorized_by})")
    return engagement_out(e)


@router.patch("/engagements/{eid}")
def update_engagement(eid: int, body: EngagementPatch, s: Session = Depends(get_session)):
    e = s.get(Engagement, eid)
    if e is None:
        raise HTTPException(404, "Engagement not found.")
    changes = []
    if body.active is not None and body.active != e.active:
        e.active = body.active
        changes.append("activated" if body.active else "deactivated")
    if body.end_date is not None:
        if e.start_date and body.end_date < e.start_date:
            raise HTTPException(422, "End date is before start date.")
        e.end_date = body.end_date
        changes.append(f"end date {body.end_date}")
    if body.notes is not None:
        e.notes = body.notes
    if body.scope is not None:
        e.scope = _clean_scope(body.scope)
        changes.append("scope: " + ", ".join(e.scope))
    audit.record(s, "engagement updated", entity="engagement", entity_id=str(e.id), details="; ".join(changes))
    return engagement_out(e)


# ---- scans ----------------------------------------------------------------

class ScanIn(BaseModel):
    target: str = Field(min_length=1, max_length=300)
    engines: list[str] = Field(min_length=1)
    options: dict[str, dict] = Field(default_factory=dict)
    acknowledge_intrusive: bool = False


def _in_container() -> bool:
    return Path("/.dockerenv").exists()


def _validate_scan(body: ScanIn, s: Session) -> dict:
    """Shared by preflight and submit. Returns a report; never raises for
    user-correctable problems (they go in ``errors``)."""
    errors, warnings = [], []
    target = body.target.strip()
    if not is_valid_target(target):
        errors.append("Enter a single host name, IP address or URL.")
    unknown = [e for e in body.engines if e not in ENGINE_CLASSES]
    if unknown:
        errors.append("Unknown engine(s): " + ", ".join(unknown))
    engines = [e for e in ENGINE_CLASSES if e in body.engines]  # canonical order
    clean_options: dict = {}
    for eid in engines:
        try:
            clean_options[eid] = get_engine(eid).validate_options(body.options.get(eid) or {})
        except ValueError as exc:
            errors.append(str(exc))
    if clean_options.get("nuclei", {}).get("include_intrusive") and not body.acknowledge_intrusive:
        errors.append("Intrusive Nuclei templates need your explicit acknowledgement.")
    if body.options.get("auth"):
        try:
            # Store the normalised header list; the engines and the redactor
            # both read options["auth"]["headers"].
            headers = normalize_auth(body.options.get("auth"))
            if headers:
                clean_options["auth"] = {"headers": headers}
        except ValueError as exc:
            errors.append(str(exc))
    if is_ip(target):
        for eid in engines:
            if ENGINE_CLASSES[eid].domain_only:
                warnings.append(f"{ENGINE_CLASSES[eid].name} needs a domain and will be skipped for an IP target.")
    if is_loopback(target) and _in_container():
        warnings.append("This address is Offense's own container, not this PC. To test this PC, use its network "
                        "address (such as 192.168.1.20) and add that to the engagement's scope.")
    matches = matching_engagements(s, target) if is_valid_target(target) else []
    if is_valid_target(target) and not matches:
        errors.append("No active engagement covers this target today.")
    return {
        "target": target, "host": normalize_target(target), "engines": engines,
        "options": clean_options, "engagements": [engagement_out(e) for e in matches],
        "authorized": bool(matches), "errors": errors, "warnings": warnings,
        "ready": not errors,
    }


@router.post("/scans/preflight")
async def preflight(body: ScanIn, s: Session = Depends(get_session)):
    report = _validate_scan(body, s)
    settings = get_settings()

    def _probe():
        out = []
        for eid in report["engines"]:
            e = get_engine(eid)
            path, version = e.locate(settings.tools_dir)
            out.append({"id": eid, "name": e.name, "available": path is not None, "version": version})
        return out

    report["engine_status"] = await asyncio.to_thread(_probe)
    missing = [e["name"] for e in report["engine_status"] if not e["available"]]
    if missing:
        report["warnings"].append("Not installed (will be reported as failed): " + ", ".join(missing))
    return report


def _spawn_scan(report: dict, s: Session, *, source: str = "scan submission") -> Scan:
    """Create the scan row, its engine runs and the audit record from a
    validated, authorised report. Callers must have confirmed
    report['authorized'] and no report['errors'] first. Shared by the manual
    submit path and the scheduler, so both go through the same gate."""
    scan = Scan(
        target=report["target"], engines=report["engines"], options=report["options"],
        engagement_id=report["engagements"][0]["id"],
    )
    s.add(scan)
    s.flush()
    for eid in report["engines"]:
        s.add(EngineRun(scan_id=scan.id, engine=eid, stage=ENGINE_CLASSES[eid].stage))
    audit.record(s, source, decision="allowed", entity="scan", entity_id=scan.id,
                 target=scan.target, details=f"engines: {', '.join(scan.engines)}; engagement #{scan.engagement_id}")
    return scan


def _queue_run(scan_id: str) -> str | None:
    """Hand a committed scan to the worker. Returns the task id, or None (and
    marks the scan failed) when the queue is unreachable."""
    from .worker import run_scan

    try:
        task = run_scan.delay(scan_id)
    except Exception as exc:
        with session_scope() as s2:
            sc = s2.get(Scan, scan_id)
            if sc is not None:
                sc.status, sc.error = "failed", f"Could not queue the scan (is Redis running?): {str(exc)[:200]}"
        return None
    task_id = getattr(task, "id", "") or ""
    with session_scope() as s2:
        sc = s2.get(Scan, scan_id)
        if sc is not None:
            sc.task_id = task_id
    return task_id


class RescanIn(BaseModel):
    acknowledge_intrusive: bool = False


@router.post("/scans/{scan_id}/rescan", status_code=201)
def rescan(scan_id: str, body: RescanIn, s: Session = Depends(get_session)):
    """Run a scan again exactly as it was. The options come from the stored
    scan, because what the API shows has the login details taken out. Goes
    through every check a new scan does."""
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return create_scan(ScanIn(target=scan.target, engines=scan.engines, options=scan.options or {},
                              acknowledge_intrusive=body.acknowledge_intrusive), s)


@router.post("/scans", status_code=201)
def create_scan(body: ScanIn, s: Session = Depends(get_session)):
    report = _validate_scan(body, s)
    if not is_valid_target(report["target"]):
        raise HTTPException(422, "Enter a single host name, IP address or URL.")
    if not report["authorized"]:
        audit.record(s, "scan submission", decision="denied", entity="scan", target=report["target"],
                     details="Target outside every active engagement")
        s.commit()  # keep the denial on record even though the request fails
        raise HTTPException(403, "Scan denied: no active engagement covers this target.")
    if report["errors"]:
        raise HTTPException(422, " ".join(report["errors"]))
    active = s.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(SCAN_ACTIVE)))
    if active >= MAX_ACTIVE_SCANS:
        raise HTTPException(429, "Too many scans queued or running. Wait for some to finish.")
    eng_id = report["engagements"][0]["id"]
    cap = get_settings().max_active_scans_per_client
    if cap and _client_active_scans(s, eng_id) >= cap:
        raise HTTPException(429, "This client already has the maximum number of scans queued or running.")

    scan = _spawn_scan(report, s)
    s.commit()  # the worker must be able to see the row before it gets the task
    scan_id = scan.id
    if _queue_run(scan_id) is None:
        raise HTTPException(503, "The task queue is unavailable, so the scan was not started. Start Offense again from Elucetic Home.")
    with session_scope() as s2:
        sc = s2.get(Scan, scan_id)
        return scan_out(sc) if sc is not None else {"id": scan_id}


def _recent_scans(s: Session, limit: int) -> list[Scan]:
    """Newest scans with their engine runs loaded in one extra query, rather
    than one lazy query per scan when scan_out() reads ``scan.runs``."""
    return s.scalars(
        select(Scan).options(selectinload(Scan.runs)).order_by(Scan.created_at.desc()).limit(limit)
    ).all()


@router.get("/scans")
def list_scans(limit: int = Query(100, le=500), s: Session = Depends(get_session)):
    return [scan_out(r) for r in _recent_scans(s, limit)]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, s: Session = Depends(get_session)):
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return scan_out(scan)


# ---- schedules (recurring scans) -----------------------------------------

class ScheduleIn(BaseModel):
    target: str = Field(min_length=1, max_length=300)
    engines: list[str] = Field(min_length=1)
    options: dict[str, dict] = Field(default_factory=dict)
    interval_hours: int = Field(default=168, ge=1, le=8760)  # 1 hour .. 1 year
    start_now: bool = False


class SchedulePatch(BaseModel):
    active: bool | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=8760)


def schedule_out(sch: Schedule) -> dict:
    return {
        "id": sch.id, "target": sch.target, "engines": sch.engines,
        "options": redacted_options(sch.options),
        "interval_hours": sch.interval_hours, "active": sch.active,
        "engagement_id": sch.engagement_id,
        "last_run_at": _iso(sch.last_run_at), "next_run_at": _iso(sch.next_run_at),
        "created_at": _iso(sch.created_at),
    }


@router.get("/schedules")
def list_schedules(s: Session = Depends(get_session)):
    rows = s.scalars(select(Schedule).order_by(Schedule.created_at.desc())).all()
    return [schedule_out(r) for r in rows]


@router.post("/schedules", status_code=201)
def create_schedule(body: ScheduleIn, s: Session = Depends(get_session)):
    # Validate target/engines and confirm it is authorised *now*; the scheduler
    # re-checks at every run, so a later lapse simply stops future scans.
    report = _validate_scan(
        ScanIn(target=body.target, engines=body.engines, options=body.options), s)
    if not is_valid_target(report["target"]):
        raise HTTPException(422, "Enter a single host name, IP address or URL.")
    if not report["authorized"]:
        raise HTTPException(403, "No active engagement covers this target.")
    if report["errors"]:
        raise HTTPException(422, " ".join(report["errors"]))
    from .models import utcnow

    first = utcnow() if body.start_now else utcnow() + dt.timedelta(hours=body.interval_hours)
    sch = Schedule(
        target=report["target"], engines=report["engines"], options=report["options"],
        interval_hours=body.interval_hours, engagement_id=report["engagements"][0]["id"],
        next_run_at=first,
    )
    s.add(sch)
    s.flush()
    audit.record(s, "schedule created", decision="allowed", entity="schedule", entity_id=str(sch.id),
                 target=sch.target, details=f"every {sch.interval_hours}h; engines: {', '.join(sch.engines)}")
    s.commit()
    return schedule_out(sch)


@router.patch("/schedules/{schedule_id}")
def patch_schedule(schedule_id: int, body: SchedulePatch, s: Session = Depends(get_session)):
    sch = s.get(Schedule, schedule_id)
    if sch is None:
        raise HTTPException(404, "Schedule not found.")
    if body.active is not None:
        sch.active = body.active
    if body.interval_hours is not None and body.interval_hours != sch.interval_hours:
        from .models import utcnow
        from .scheduler import _aware

        sch.interval_hours = body.interval_hours
        base = _aware(sch.last_run_at or sch.created_at)
        sch.next_run_at = max(utcnow(), base + dt.timedelta(hours=body.interval_hours))
    audit.record(s, "schedule updated", decision="allowed", entity="schedule", entity_id=str(sch.id),
                 target=sch.target, details=f"active={sch.active}; every {sch.interval_hours}h")
    s.commit()
    return schedule_out(sch)


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: int, s: Session = Depends(get_session)):
    sch = s.get(Schedule, schedule_id)
    if sch is None:
        raise HTTPException(404, "Schedule not found.")
    audit.record(s, "schedule deleted", decision="allowed", entity="schedule", entity_id=str(sch.id),
                 target=sch.target)
    s.delete(sch)
    s.commit()


@router.post("/scans/{scan_id}/stop")
def stop_scan(scan_id: str, s: Session = Depends(get_session)):
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    if scan.status not in SCAN_ACTIVE:
        return scan_out(scan)
    scan.cancel_requested = True
    if scan.status == "queued":
        from .models import utcnow

        scan.status, scan.finished_at, scan.error = "stopped", utcnow(), "Stopped before it started."
        for r in scan.runs:
            r.status = "stopped"
        if scan.task_id:
            try:
                from .worker import celery_app

                celery_app.control.revoke(scan.task_id)
            except Exception:
                pass
    audit.record(s, "scan stop requested", entity="scan", entity_id=scan.id, target=scan.target)
    return scan_out(scan)


@router.get("/scans/{scan_id}/runs/{run_id}/log", response_class=PlainTextResponse)
def run_log(scan_id: str, run_id: int, lines: int = Query(200, le=2000), s: Session = Depends(get_session)):
    run = s.get(EngineRun, run_id)
    if run is None or run.scan_id != scan_id:
        raise HTTPException(404, "Run not found.")
    path = get_settings().runs_dir / scan_id / run.engine / "console.log"
    if not path.is_file():
        return ""
    return redact_text("\n".join(_tail_log_lines(path, lines)), _auth_headers(run.scan))


def _auth_headers(scan: Scan | None) -> list[str]:
    try:
        return normalize_auth((scan.options or {}).get("auth")) if scan is not None else []
    except ValueError:
        return []


def _scan_findings(scan: Scan, s: Session) -> list[dict]:
    """A scan's findings for a report or export. Findings stored before 2.16
    could hold the login a scan used; it never leaves Elucetic."""
    headers = _auth_headers(scan)
    out = [finding_out(f) for f in s.scalars(
        select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.id)).all()]
    for f in out if headers else ():
        for k in ("title", "description", "evidence", "matched_at"):
            f[k] = redact_text(f[k], headers)
    return out


def _scan_assets(scan: Scan, eng: Engagement | None, findings: list[dict], s: Session) -> list[dict]:
    """The assets that belong in this scan's report. Elucetic keeps one asset
    list for all clients, and a report goes to one of them: only hosts inside
    this scan's own engagement, or that this scan itself reported on."""
    from .scope import engagement_is_current, target_matches

    def aware(value):
        return value.replace(tzinfo=dt.timezone.utc) if value and value.tzinfo is None else value

    own = {normalize_target(scan.target)} | {normalize_target(f["target"]) for f in findings}
    # Nmap and dnsx name the addresses behind a host in their evidence.
    for f in findings:
        if f["engine"] in ("nmap", "dnsx"):
            words = (normalize_target(w.split("/")[0]) for w in (f["evidence"] or "").split())
            own.update(w for w in words if is_ip(w))
    if eng is not None:
        scopes = list(eng.scope or [])
    else:
        scopes = [sc for e in s.scalars(select(Engagement).where(Engagement.active.is_(True))).all()
                  if engagement_is_current(e) for sc in (e.scope or [])]
    began = aware(scan.started_at or scan.created_at)
    ended = aware(scan.finished_at)
    out = []
    for a in s.scalars(select(Asset).order_by(Asset.last_seen.desc())):
        if aware(a.last_seen) < began or (ended and aware(a.first_seen) > ended):
            continue  # not seen by this scan
        host = normalize_target(a.value)
        in_scope = any(target_matches(a.value, sc) for sc in scopes)
        if host in own or (eng is not None and in_scope):
            out.append({"value": a.value, "kind": a.kind, "sources": a.sources or [], "in_scope": in_scope})
            if len(out) >= 1000:
                break
    return out


def _log_lines(text: str) -> list[str]:
    return [ln for ln in text.replace("\r", "\n").splitlines() if ln.strip()]


def _tail_log_lines(path: Path, n: int, block: int = 64 * 1024) -> list[str]:
    """The last ``n`` non-blank console lines, reading back from the end of
    the file only as far as needed. The log viewer polls this every couple of
    seconds while a scan runs, and tools such as ffuf rewrite a progress line
    many times a second, so the whole log can run to megabytes.

    Same result as splitting the whole file: a block that starts mid-line (or
    mid-character) only ever affects its first line, and that line is dropped
    because we stop once we hold *more* than ``n`` lines."""
    if n <= 0:  # unbounded request: keep the old whole-file behaviour
        return _log_lines(path.read_text(encoding="utf-8", errors="replace"))
    with path.open("rb") as fh:
        fh.seek(0, 2)
        pos = fh.tell()
        data = b""
        while True:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            out = _log_lines(data.decode("utf-8", errors="replace"))
            if pos == 0 or len(out) > n:
                return out[-n:]
            block *= 2


def _csv_safe(value):
    """Scanned systems control much of a finding's text. A cell starting with
    = + - @ (or a tab or carriage return) would run as a formula when the
    export is opened in Excel or LibreOffice, so it is prefixed with an
    apostrophe, which spreadsheets show as plain text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@router.get("/scans/{scan_id}/export")
def export_scan(scan_id: str, format: str = Query("json", pattern="^(json|csv)$"), s: Session = Depends(get_session)):
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    findings = _scan_findings(scan, s)
    name = _download_name("elucetic", scan.target, scan_id)
    if format == "json":
        body = json.dumps({"elucetic_version": __version__, "scan": scan_out(scan), "findings": findings}, indent=2)
        return Response(body, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    buf = io.StringIO()
    cols = ["severity", "title", "target", "engine", "cve", "cvss", "matched_at", "review_status", "description", "evidence"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for f in findings:
        w.writerow({k: _csv_safe(f.get(k)) for k in cols})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


def _report_data(scan: Scan, s: Session) -> dict:
    findings = _scan_findings(scan, s)
    eng = s.get(Engagement, scan.engagement_id) if scan.engagement_id else None
    assets = _scan_assets(scan, eng, findings, s)
    cfg = get_settings()
    shots = cfg.runs_dir / scan.id / "gowitness" / "screenshots"
    from .priority import attach, rank_key

    attach(s, findings)
    priorities = sorted((f for f in findings if f["priority"]), key=rank_key)
    from . import compliance

    compliance.attach(findings)
    return {
        "scan": scan_out(scan), "engagement": engagement_out(eng) if eng else None,
        "findings": findings, "assets": assets, "version": __version__,
        "priorities": priorities,
        "compliance": compliance.summary(findings),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "outputs": {"screenshot_dir": str(shots)},
        "branding": {
            "company": cfg.report_company,
            "accent": cfg.report_accent,
            "logo_path": str(cfg.report_logo) if cfg.report_logo else None,
            "contact": cfg.report_contact,
        },
    }


def _report_integrity(scan: Scan, fmt: str, s: Session) -> dict:
    """Log the report's issuance, seal the chain, and capture what the report
    prints: the chain head (an external anchor for later checks), the chain
    and evidence verification at generation time, and the key fingerprint.
    Never lets an integrity problem stop a report from being produced."""
    from .integrity import head, key_fingerprint, seal_pending, verify_chain, verify_evidence

    try:
        audit.record(s, "report generated", entity="scan", entity_id=scan.id, target=scan.target,
                     details=f"format {fmt}")
        s.commit()  # the sealer runs in its own transaction and must see this row
        seal_pending()
        chain = verify_chain()
        ev = verify_evidence(scan_id=scan.id)
        return {
            "head": head(), "key_fingerprint": key_fingerprint(),
            "chain_ok": chain["ok"], "chain_entries": chain["entries"], "chain_problems": chain["problem_count"],
            "evidence_recorded": ev.get("recorded", False), "evidence_ok": ev.get("ok"),
            "evidence_files": ev.get("files", 0), "evidence_manifest": ev.get("manifest_sha256"),
            "evidence_problems": len(ev.get("problems") or []),
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def _previous_scan(scan: Scan, s: Session) -> Scan | None:
    """The most recent finished scan of the same target before this one — the
    baseline a re-test is measured against. Prefers the same engagement."""
    stmt = select(Scan).where(
        Scan.id != scan.id,
        Scan.target == scan.target,
        # A scan that failed, was stopped or was cut off is no baseline: what
        # it didn't get round to checking would all look new.
        Scan.status.in_(("completed", "partial")),
        Scan.created_at < scan.created_at,
    )
    if scan.engagement_id:
        stmt = stmt.where(Scan.engagement_id == scan.engagement_id)
    return s.scalars(stmt.order_by(Scan.created_at.desc())).first()


def _diff_data(scan: Scan, s: Session) -> dict:
    from .diffing import diff_findings

    prev = _previous_scan(scan, s)
    cur_f = [finding_out(f) for f in s.scalars(
        select(Finding).where(Finding.scan_id == scan.id)).all()]
    prev_f = [finding_out(f) for f in s.scalars(
        select(Finding).where(Finding.scan_id == prev.id)).all()] if prev else []
    # Only a tool that ran to the end this time can show that something is gone.
    # Without this, a re-test with fewer tools would report issues as fixed.
    checked = {r.engine for r in scan.runs if r.status == "completed"}
    not_retested = [f for f in prev_f if f["engine"] not in checked]
    diff = diff_findings(cur_f, [f for f in prev_f if f["engine"] in checked])
    diff["not_retested"] = {"total": len(not_retested), "engines": sorted({f["engine"] for f in not_retested})}
    diff["previous_scan"] = (
        {"id": prev.id, "created_at": _iso(prev.created_at), "finished_at": _iso(prev.finished_at)}
        if prev else None
    )
    return diff


@router.get("/scans/{scan_id}/diff")
def scan_diff(scan_id: str, s: Session = Depends(get_session)):
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return _diff_data(scan, s)


@router.get("/scans/{scan_id}/report")
def scan_report(scan_id: str, format: str = Query("html", pattern="^(html|docx|retest)$"),
                s: Session = Depends(get_session)):
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    data = _report_data(scan, s)
    data["integrity"] = _report_integrity(scan, format, s)
    name = _download_name("elucetic-report", scan.target, scan_id)
    if format == "retest":
        from .reporting import build_retest_html

        data["diff"] = _diff_data(scan, s)
        return HTMLResponse(build_retest_html(data))
    if format == "html":
        from .reporting import build_html

        # Viewable inline (open in a tab, then print to PDF).
        return HTMLResponse(build_html(data))
    from .reporting import build_docx

    return Response(
        build_docx(data),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{name}.docx"'},
    )


@router.get("/stream")
async def stream():
    """Server-sent events: pushes the scan list whenever anything changes."""

    async def events():
        last, idle = None, 0
        while True:
            def _snapshot():
                # Runs every second for every open tab: 2 queries, not 51.
                with session_scope() as s:
                    return [scan_out(r) for r in _recent_scans(s, 50)]

            try:
                data = json.dumps(await asyncio.to_thread(_snapshot))
            except Exception:
                data = None
            if data is not None and data != last:
                last, idle = data, 0
                yield f"event: scans\ndata: {data}\n\n"
            else:
                idle += 1
                if idle >= 15:
                    idle = 0
                    yield ": keep-alive\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---- findings -------------------------------------------------------------

class ReviewIn(BaseModel):
    review_status: str
    review_notes: str | None = Field(default=None, max_length=4000)


class BulkReviewIn(ReviewIn):
    ids: list[int] = Field(min_length=1, max_length=5000)


def _latest_sightings():
    """Ids of the latest sighting of every distinct issue across all scans."""
    return select(func.max(Finding.id)).group_by(Finding.fingerprint)


@router.get("/findings")
def list_findings(
    scan_id: str | None = None,
    severity: str | None = None,
    review_status: str | None = None,
    engine: str | None = None,
    q: str | None = None,
    limit: int = Query(500, le=5000),
    s: Session = Depends(get_session),
):
    # Without a scan, each issue is shown once: its latest sighting, chosen
    # before any filter. Filtering first would bring an older sighting (still
    # "open") back as soon as the latest one was triaged.
    stmt = select(Finding).where(Finding.scan_id == scan_id if scan_id else Finding.id.in_(_latest_sightings()))
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity.split(",")))
    if review_status:
        stmt = stmt.where(Finding.review_status.in_(review_status.split(",")))
    if engine:
        stmt = stmt.where(Finding.engine == engine)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(Finding.title).like(like), func.lower(Finding.target).like(like),
                              func.lower(Finding.cve).like(like)))
    # Rank by severity in SQL so that when the result is capped at ``limit``
    # the most severe findings are kept, not merely the most recent. The
    # Python sort below then guarantees a stable worst-first page.
    sev_rank = case(
        *[(Finding.severity == sev, i) for i, sev in enumerate(SEVERITIES)], else_=len(SEVERITIES)
    )
    order = {sev: i for i, sev in enumerate(SEVERITIES)}
    rows = s.scalars(stmt.order_by(sev_rank.asc(), Finding.created_at.desc()).limit(limit)).all()
    rows.sort(key=lambda f: (order.get(f.severity, 9), -f.id))
    from . import compliance
    from .priority import attach

    if scan_id:
        out = [finding_out(f) for f in rows]
        for f in out:
            f["sightings"] = 1
    else:
        counts: dict[str, int] = {}
        prints = [f.fingerprint for f in rows]
        for i in range(0, len(prints), 500):
            counts.update(s.execute(select(Finding.fingerprint, func.count())
                                    .where(Finding.fingerprint.in_(prints[i:i + 500]))
                                    .group_by(Finding.fingerprint)).all())
        out = [finding_out(f) for f in rows]
        for f in out:
            f["sightings"] = counts.get(f["fingerprint"], 1)

    return compliance.attach(attach(s, out))


def _latest_results(s: Session) -> dict[str, set[str]]:
    """Per scan id, the tools whose results in it are the latest for that
    target: the current state of every target, so an issue fixed since an
    older scan doesn't linger. Judged per tool: a quick Nmap-only scan says
    nothing about what Nuclei found last week, so it must not hide it."""
    seen: set[tuple[str, str]] = set()
    out: dict[str, set[str]] = {}
    for scan_id, target, engine in s.execute(
        select(Scan.id, Scan.target, EngineRun.engine).join(EngineRun, EngineRun.scan_id == Scan.id)
        .where(Scan.status.in_(("completed", "partial")), EngineRun.status == "completed")
        .order_by(Scan.created_at.desc())
    ):
        if (target, engine) not in seen:
            seen.add((target, engine))
            out.setdefault(scan_id, set()).add(engine)
    return out


def _current_findings(s: Session, scan_id: str | None) -> tuple[list[Finding], int]:
    """Findings of one scan, or the latest results of every target, and how
    many scans they come from."""
    if scan_id:
        return list(s.scalars(select(Finding).where(Finding.scan_id == scan_id))), 1
    latest = _latest_results(s)
    ids, rows = list(latest), []
    for i in range(0, len(ids), 500):
        rows += [f for f in s.scalars(select(Finding).where(Finding.scan_id.in_(ids[i:i + 500])))
                 if f.engine in latest[f.scan_id]]
    # Found through two targets (a site and its www name), it is still one issue.
    newest: dict[str, Finding] = {}
    for f in rows:
        if f.fingerprint not in newest or f.id > newest[f.fingerprint].id:
            newest[f.fingerprint] = f
    return list(newest.values()), len(ids)


@router.get("/priorities")
def priorities(scan_id: str | None = None, limit: int = Query(50, ge=1, le=1000),
               s: Session = Depends(get_session)):
    """Open findings ranked by exploitability: confirmed by Elucetic, known
    exploited (CISA KEV), likely to be exploited (EPSS), then severity.
    Without scan_id, covers each tool's latest finished run on every target."""
    from . import intel
    from .priority import TIERS, attach, rank_key

    rows, scans = _current_findings(s, scan_id)
    findings = [finding_out(f) for f in rows]
    attach(s, findings)
    ranked = sorted((f for f in findings if f["priority"]), key=rank_key)
    counts = {t: 0 for t in TIERS}
    for f in ranked:
        counts[f["priority"]["tier"]] += 1
    st = intel.status()
    return {
        "scope": "scan" if scan_id else "latest result per target and tool",
        "scans": scans, "counts": counts, "total": len(ranked), "items": ranked[:limit],
        "intel": {"enabled": st["enabled"], "kev_last_success_at": st["sources"]["kev"]["last_success_at"],
                  "epss_last_success_at": st["sources"]["epss"]["last_success_at"]},
    }


@router.get("/compliance")
def compliance_summary(scan_id: str | None = None, s: Session = Depends(get_session)):
    """Compliance roll-up (OWASP Top 10, ISO 27001, POPIA) over open findings.
    Without scan_id, covers each tool's latest finished run on every target."""
    from . import compliance

    rows, _ = _current_findings(s, scan_id)
    findings = [finding_out(f) for f in rows if f.review_status == "open"]
    compliance.attach(findings)
    out = compliance.summary(findings)
    out["scope"] = "scan" if scan_id else "latest result per target and tool"
    out["findings"] = len(findings)
    return out


# ---- exploitability intelligence ------------------------------------------

@router.get("/intel/status")
def intel_status():
    from .intel import status

    return status()


@router.post("/intel/refresh")
def intel_refresh():
    """Re-fetch CISA KEV and FIRST EPSS now. Runs on the worker; in inline
    (test/dev) mode it runs here and returns the result."""
    from .worker import intel_tick

    try:
        res = intel_tick.delay(True)
    except Exception as exc:
        raise HTTPException(503, f"Could not queue the refresh (is Redis running?): {str(exc)[:200]}")
    if get_settings().task_always_eager:
        return {"queued": False, "result": res.result}
    return {"queued": True}


# ---- tamper-evident evidence ----------------------------------------------

class AnchorIn(BaseModel):
    seq: int = Field(ge=1)
    hash: str = Field(min_length=1, max_length=200)


@router.get("/integrity")
def integrity_status():
    """Re-derive the whole audit chain and report what, if anything, broke."""
    from .integrity import verify_chain

    return verify_chain()


@router.post("/integrity/seal")
def integrity_seal():
    from .integrity import head, seal_pending

    return {"sealed": seal_pending(), "head": head()}


@router.post("/integrity/anchor")
def integrity_anchor(body: AnchorIn):
    """Check a chain head printed in an earlier report against the chain."""
    from .integrity import verify_anchor

    return verify_anchor(body.seq, body.hash)


@router.get("/scans/{scan_id}/evidence")
def scan_evidence(scan_id: str, s: Session = Depends(get_session)):
    from .integrity import verify_evidence

    if s.get(Scan, scan_id) is None:
        raise HTTPException(404, "Scan not found.")
    return verify_evidence(scan_id=scan_id)


@router.get("/exploit/runs/{run_id}/evidence")
def exploit_evidence(run_id: str, s: Session = Depends(get_session)):
    from .integrity import verify_evidence

    if s.get(ExploitRun, run_id) is None:
        raise HTTPException(404, "Exploit run not found.")
    return verify_evidence(exploit_run_id=run_id)


@router.get("/findings/summary")
def findings_summary(s: Session = Depends(get_session)):
    rows = s.execute(
        select(Finding.severity, Finding.review_status, func.count())
        .where(Finding.id.in_(_latest_sightings()))  # count each issue once, as the findings page does
        .group_by(Finding.severity, Finding.review_status)
    ).all()
    by_sev = {sev: 0 for sev in SEVERITIES}
    by_status = {st: 0 for st in REVIEW_STATUSES}
    for sev, st, n in rows:
        if st not in ("false_positive", "resolved"):
            by_sev[sev] = by_sev.get(sev, 0) + n
        by_status[st] = by_status.get(st, 0) + n
    return {"by_severity": by_sev, "by_review_status": by_status,
            "scans_total": s.scalar(select(func.count()).select_from(Scan)) or 0}


def _check_review(status: str):
    if status not in REVIEW_STATUSES:
        raise HTTPException(422, f"review_status must be one of: {', '.join(REVIEW_STATUSES)}")


@router.patch("/findings/bulk")
def bulk_review(body: BulkReviewIn, s: Session = Depends(get_session)):
    _check_review(body.review_status)
    rows = s.scalars(select(Finding).where(Finding.id.in_(body.ids))).all()
    for f in rows:
        f.review_status = body.review_status
        if body.review_notes is not None:
            f.review_notes = body.review_notes
    audit.record(s, "findings bulk review", entity="finding", details=f"{len(rows)} → {body.review_status}")
    return {"updated": len(rows)}


@router.get("/findings/{fid}")
def get_finding(fid: int, s: Session = Depends(get_session)):
    from . import compliance
    from .priority import attach

    f = s.get(Finding, fid)
    if f is None:
        raise HTTPException(404, "Finding not found.")
    out = {**finding_out(f), "sightings": 1}
    return compliance.attach(attach(s, [out]))[0]


@router.patch("/findings/{fid}")
def review_finding(fid: int, body: ReviewIn, s: Session = Depends(get_session)):
    _check_review(body.review_status)
    f = s.get(Finding, fid)
    if f is None:
        raise HTTPException(404, "Finding not found.")
    f.review_status = body.review_status
    if body.review_notes is not None:
        f.review_notes = body.review_notes
    audit.record(s, "finding reviewed", entity="finding", entity_id=str(f.id), target=f.target,
                 details=body.review_status)
    return finding_out(f)


# ---- exploit (operator-driven; suggestions only in this build) ------------

@router.get("/exploit/plan")
def exploit_plan(scan_id: str | None = None, s: Session = Depends(get_session)):
    from .exploit import plan_for_findings
    from .scope import engagement_is_current, target_matches

    stmt = select(Finding).where(Finding.scan_id == scan_id if scan_id else Finding.id.in_(_latest_sightings()))
    findings = [finding_out(f) for f in s.scalars(stmt.order_by(Finding.id)).all()]
    current = [e for e in s.scalars(select(Engagement).where(Engagement.active.is_(True))).all()
               if engagement_is_current(e)]
    # An exploit action is only ever offered for a target still inside an
    # active engagement, exactly like a scan.
    in_scope = [f for f in findings
                if any(target_matches(f["target"], sc) for e in current for sc in (e.scope or []))]
    from .exploit_exec import get_executor

    tools_dir = get_settings().tools_dir
    return {
        "plan": plan_for_findings(in_scope),
        "tools": {t: get_executor(t).locate(tools_dir) is not None for t in ("metasploit", "zap")},
        "executable": True,
        "note": ("Exploitation is operator-driven. Elucetic only suggests; you launch each action by hand "
                 "(POST /api/exploit/launch). Every action is re-checked against the engagement scope "
                 "when it fires, runs against the finding's own target only, and never escalates or "
                 "runs automatically."),
    }


def exploit_run_out(r: ExploitRun) -> dict:
    return {
        "id": r.id, "finding_id": r.finding_id, "scan_id": r.scan_id,
        "engagement_id": r.engagement_id, "tool": r.tool, "action": r.action,
        "target": r.target, "risk": r.risk, "status": r.status, "verdict": r.verdict,
        "command": r.command, "output": r.output, "error": r.error,
        "cancel_requested": r.cancel_requested,
        "created_at": _iso(r.created_at), "started_at": _iso(r.started_at),
        "finished_at": _iso(r.finished_at),
    }


class ExploitLaunch(BaseModel):
    finding_id: int
    suggestion_index: int = 0
    acknowledge_intrusive: bool = False


@router.post("/exploit/launch", status_code=201)
def exploit_launch(body: ExploitLaunch, s: Session = Depends(get_session)):
    from .exploit import suggest_for_finding

    finding = s.get(Finding, body.finding_id)
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    # The target comes from the finding, never from the request: an operator
    # chooses which suggestion to run, not what to run it against.
    if not matching_engagements(s, finding.target):
        audit.record(s, "exploit launch", decision="denied", entity="exploit",
                     target=finding.target, details="Target outside every active engagement")
        s.commit()
        raise HTTPException(403, "Denied: no active engagement covers this finding's target.")

    suggestions = suggest_for_finding(finding_out(finding))
    if not suggestions:
        raise HTTPException(422, "Elucetic has no exploit suggestion for this finding.")
    if not (0 <= body.suggestion_index < len(suggestions)):
        raise HTTPException(422, "No such suggestion for this finding.")
    choice = suggestions[body.suggestion_index]
    if choice.get("tool") not in ("metasploit", "zap"):
        raise HTTPException(422, "That suggestion is not something Elucetic can launch.")
    if choice.get("risk") == "intrusive" and not body.acknowledge_intrusive:
        raise HTTPException(422, "This action is intrusive and needs your explicit acknowledgement.")

    active = s.scalar(select(func.count()).select_from(ExploitRun).where(ExploitRun.status.in_(EXPLOIT_ACTIVE)))
    if active >= MAX_ACTIVE_SCANS:
        raise HTTPException(429, "Too many exploit actions queued or running. Wait for some to finish.")

    # The URL (for ZAP) or host (for Metasploit) is derived from the finding.
    target = finding.matched_at if (choice["tool"] == "zap" and finding.matched_at) else finding.target
    eng = matching_engagements(s, finding.target)[0]
    run = ExploitRun(
        finding_id=finding.id, scan_id=finding.scan_id, engagement_id=eng.id,
        tool=choice["tool"], action=choice["action"], target=target,
        risk=choice.get("risk", "caution"),
    )
    s.add(run)
    s.flush()
    audit.record(s, "exploit queued", decision="allowed", entity="exploit", entity_id=run.id,
                 target=target, details=f"{choice['tool']}: {choice['action']}; finding #{finding.id}")
    s.commit()

    run_id = run.id
    from .worker import run_exploit as run_exploit_task
    try:
        task = run_exploit_task.delay(run_id)
        run.task_id = getattr(task, "id", "") or ""
        s.commit()
    except Exception as exc:
        run.status, run.error = "failed", f"Could not queue (is Redis running?): {str(exc)[:200]}"
        s.commit()
    # In eager mode the task has already run in its own session; reflect any
    # terminal state it reached. In normal mode this is a no-op (still queued).
    s.refresh(run)
    return exploit_run_out(run)


@router.get("/exploit/runs")
def exploit_runs(scan_id: str | None = None, finding_id: int | None = None,
                 s: Session = Depends(get_session)):
    stmt = select(ExploitRun).order_by(ExploitRun.created_at.desc()).limit(500)
    if scan_id:
        stmt = stmt.where(ExploitRun.scan_id == scan_id)
    if finding_id:
        stmt = stmt.where(ExploitRun.finding_id == finding_id)
    return [exploit_run_out(r) for r in s.scalars(stmt).all()]


@router.get("/exploit/runs/{run_id}")
def exploit_run_detail(run_id: str, s: Session = Depends(get_session)):
    r = s.get(ExploitRun, run_id)
    if r is None:
        raise HTTPException(404, "Exploit run not found.")
    return exploit_run_out(r)


@router.post("/exploit/runs/{run_id}/stop")
def exploit_run_stop(run_id: str, s: Session = Depends(get_session)):
    r = s.get(ExploitRun, run_id)
    if r is None:
        raise HTTPException(404, "Exploit run not found.")
    if r.status in EXPLOIT_ACTIVE:
        r.cancel_requested = True
        audit.record(s, "exploit stop requested", entity="exploit", entity_id=r.id, target=r.target)
    return exploit_run_out(r)


# ---- queue (backend for the queue UI) -------------------------------------

@router.get("/queue")
def queue_status(s: Session = Depends(get_session)):
    """A live view of the work queue: running and queued scans (oldest first,
    so position is meaningful), plus active exploit runs, capacity and
    per-client load. The queue UI reads this."""
    settings = get_settings()
    active_scans = s.scalars(
        select(Scan).where(Scan.status.in_(SCAN_ACTIVE)).order_by(Scan.created_at)
    ).all()
    running = [sc for sc in active_scans if sc.status == "running"]
    queued = [sc for sc in active_scans if sc.status == "queued"]

    def row(sc, position=None):
        d = {"id": sc.id, "target": sc.target, "status": sc.status,
             "progress": sc.progress, "engagement_id": sc.engagement_id,
             "worker_id": sc.worker_id or None, "created_at": _iso(sc.created_at),
             "started_at": _iso(sc.started_at)}
        if position is not None:
            d["position"] = position
        return d

    per_client: dict[int, int] = {}
    for sc in active_scans:
        if sc.engagement_id is not None:
            per_client[sc.engagement_id] = per_client.get(sc.engagement_id, 0) + 1

    exploit_active = s.scalars(
        select(ExploitRun).where(ExploitRun.status.in_(EXPLOIT_ACTIVE)).order_by(ExploitRun.created_at)
    ).all()

    return {
        "running": [row(sc) for sc in running],
        "queued": [row(sc, i + 1) for i, sc in enumerate(queued)],
        "exploit_active": [exploit_run_out(r) for r in exploit_active],
        "capacity": {
            "max_active_scans": MAX_ACTIVE_SCANS,
            "active": len(active_scans),
            "max_active_scans_per_client": settings.max_active_scans_per_client or None,
            "per_client": per_client,
        },
    }


# ---- integrations (Slack / webhook / email / Jira / ADO) ------------------

@router.get("/integrations")
def integrations_status():
    from .notify import configured_integrations

    s = get_settings()
    return {
        "configured": configured_integrations(s),
        "notify_min_severity": s.notify_min_severity,
        "notify_on_status": [x.strip() for x in s.notify_on_status.split(",") if x.strip()],
    }


@router.get("/settings")
def settings_overview():
    from .notify import configured_integrations

    s = get_settings()
    return {
        "integrations": configured_integrations(s),
        "notify": {
            "min_severity": s.notify_min_severity,
            "on_status": [x.strip() for x in s.notify_on_status.split(",") if x.strip()],
        },
        "branding": {
            "company": s.report_company,
            "accent": s.report_accent,
            "contact": s.report_contact,
            "logo_set": bool(s.report_logo),
        },
        "scale": {
            "max_active_scans": MAX_ACTIVE_SCANS,
            "max_active_scans_per_client": s.max_active_scans_per_client or None,
            "scan_stale_seconds": s.scan_stale_seconds,
        },
    }


@router.post("/integrations/test")
def integrations_test():
    from .notify import configured_integrations, send_test

    s = get_settings()
    if not any(configured_integrations(s).values()):
        raise HTTPException(422, "No integrations are configured. Set the relevant ELUCETIC_* settings first.")
    return {"results": send_test(s)}


# ---- assets & audit -------------------------------------------------------

@router.get("/assets")
def list_assets(q: str | None = None, s: Session = Depends(get_session)):
    stmt = select(Asset).order_by(Asset.last_seen.desc()).limit(2000)
    if q:
        stmt = stmt.where(func.lower(Asset.value).like(f"%{q.lower()}%"))
    rows = s.scalars(stmt).all()
    engagements = s.scalars(select(Engagement).where(Engagement.active.is_(True))).all()
    from .scope import engagement_is_current, target_matches

    current = [e for e in engagements if engagement_is_current(e)]
    return [
        {
            "id": a.id, "value": a.value, "kind": a.kind, "sources": a.sources or [],
            "services": a.services or [], "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen),
            "in_scope": any(target_matches(a.value, sc) for e in current for sc in (e.scope or [])),
        }
        for a in rows
    ]


@router.get("/audit")
def list_audit(limit: int = Query(300, le=2000), s: Session = Depends(get_session)):
    rows = s.scalars(select(AuditEvent).order_by(AuditEvent.at.desc(), AuditEvent.id.desc()).limit(limit)).all()
    return [
        {"id": r.id, "at": _iso(r.at), "action": r.action, "decision": r.decision, "entity": r.entity,
         "entity_id": r.entity_id, "target": r.target, "details": r.details}
        for r in rows
    ]
