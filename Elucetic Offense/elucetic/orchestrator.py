"""Scan execution: runs a scan's engines stage by stage inside a worker.

Stage 1 engines (subfinder, Nmap, httpx) run in parallel. Stage 2 engines
(Nuclei, ffuf) then run in parallel against the live web services httpx found.
Every tool is a separate process supervised by engines.base.run_process, so
cancellation, time limits and progress behave identically for all of them."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import shlex
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from . import audit
from .config import get_settings
from .db import _storable, session_scope
from .engines import get_engine
from .engines.base import EngineContext, EngineResult, EngineSkip, run_process
from .models import Asset, EngineRun, ExploitRun, Finding, Scan, utcnow
from .scope import is_ip, matching_engagements, normalize_target
from .webauth import normalize_auth, redact_command, redact_text

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

RUN_TERMINAL = ("completed", "failed", "skipped", "stopped", "timed_out", "interrupted")
# How often a running tool checks whether its scan was stopped. Each check is
# a database round-trip per running engine, so this trades a little stop
# latency (at most this long) for half the polling load of the old 0.5s.
CANCEL_POLL_SECONDS = 1.0
# A tool can work for many minutes without printing progress. As long as its
# process is being supervised the scan is alive, so say so this often.
HEARTBEAT_SECONDS = 30.0
# Bound IN (...) lists so SQLite's variable limit is never hit.
_IN_CHUNK = 500


def _cancel_requested(scan_id: str) -> bool:
    with session_scope() as s:
        # Read the one flag rather than loading the whole Scan row (its JSON
        # options and engine list) on every poll.
        flag = s.scalar(select(Scan.cancel_requested).where(Scan.id == scan_id))
        return flag is None or bool(flag)


def _heartbeat(scan_id: str) -> None:
    with session_scope() as s:
        s.execute(update(Scan).where(Scan.id == scan_id).values(heartbeat_at=utcnow()))


def _chunks(items: list, size: int = _IN_CHUNK):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _refresh_scan_progress(s, scan: Scan) -> None:
    runs = list(scan.runs)
    if not runs:
        return
    total = sum(100 if r.status in RUN_TERMINAL else r.progress for r in runs)
    pct = int(total / len(runs))
    # Never claim 100% until the scan is actually finalised.
    scan.progress = max(scan.progress, min(99, pct)) if scan.status == "running" else pct


def _worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


def _update_run(run_id: int, **fields) -> None:
    with session_scope() as s:
        run = s.get(EngineRun, run_id)
        if run is None:
            return
        for k, v in fields.items():
            setattr(run, k, v)
        # Every progress write is also the scan's heartbeat, so a long-running
        # engine keeps the scan from looking orphaned to the reaper.
        if run.scan is not None:
            run.scan.heartbeat_at = utcnow()
        _refresh_scan_progress(s, run.scan)


def _key(*parts: str) -> str:
    return hashlib.sha256("|".join(p.lower().strip() for p in parts).encode("utf-8", "replace")).hexdigest()


def persist_results(scan_id: str, run_id: int, engine_id: str, result: EngineResult) -> int:
    """Store findings (deduplicated within the scan, triage carried forward
    from earlier scans of the same issue) and upsert discovered assets."""
    for attempt in range(5):
        try:
            return _persist_results_once(scan_id, run_id, engine_id, result)
        except IntegrityError:
            # Engines in the same stage (and the other scan running) persist in
            # parallel, so another engine can insert the same asset between our
            # lookup and our commit. The failed attempt was rolled back in full,
            # so the next one sees the committed row and merges into it.
            time.sleep(0.05 * attempt)
    return _persist_results_once(scan_id, run_id, engine_id, result)


def _persist_results_once(scan_id: str, run_id: int, engine_id: str, result: EngineResult) -> int:
    # All lookups are batched up front (a handful of queries per engine run)
    # instead of two queries and a flush per finding plus one per asset —
    # katana alone can report a thousand crawled URLs as assets.
    stored = 0
    with session_scope() as s:
        prepared = []
        for f in result.findings:
            finding_key = _key(f.target, engine_id, f.check_id)
            prepared.append((f, finding_key, _key(finding_key, f.matched_at, f.title)))

        seen: set[str] = set()
        for chunk in _chunks(list({fp for _, _, fp in prepared})):
            seen.update(s.scalars(
                select(Finding.fingerprint).where(Finding.scan_id == scan_id, Finding.fingerprint.in_(chunk))
            ))
        # Every earlier sighting of each finding key, oldest first: only the
        # fields needed to carry first_seen and triage forward.
        priors: dict[str, list[tuple]] = {}
        for chunk in _chunks(list({k for _, k, _ in prepared})):
            rows = s.execute(
                select(Finding.finding_key, Finding.first_seen, Finding.review_status, Finding.review_notes)
                .where(Finding.finding_key.in_(chunk))
                .order_by(Finding.created_at, Finding.id)
            )
            for key, first, status, notes in rows:
                priors.setdefault(key, []).append((first, status, notes))

        for f, finding_key, fingerprint in prepared:
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            prior = priors.setdefault(finding_key, [])
            first_seen = prior[0][0] if prior else utcnow()
            triaged = [p for p in prior if p[1] != "open"]
            review_status, review_notes = (triaged[-1][1], triaged[-1][2]) if triaged else ("open", "")
            # Later findings in this same batch see this one as a prior sighting.
            prior.append((first_seen, review_status, review_notes))
            s.add(
                Finding(
                    scan_id=scan_id,
                    engine=engine_id,
                    target=f.target[:300],
                    title=f.title[:500],
                    severity=f.severity,
                    severity_source=f.severity_source[:200],
                    cvss=f.cvss,
                    cve=f.cve[:200],
                    category=f.category[:60],
                    description=f.description,
                    evidence=f.evidence,
                    matched_at=f.matched_at[:1000],
                    references=f.references,
                    finding_key=finding_key,
                    fingerprint=fingerprint,
                    review_status=review_status,
                    review_notes=review_notes,
                    first_seen=first_seen,
                )
            )
            stored += 1

        assets = []
        for a in result.assets:
            value = _storable(a.value).strip().lower().rstrip("/")[:500]
            if value:
                assets.append((a, value))
        by_value: dict[str, Asset] = {}
        for chunk in _chunks(list({v for _, v in assets})):
            for asset in s.scalars(select(Asset).where(Asset.value.in_(chunk))):
                by_value[asset.value] = asset
        for a, value in assets:
            asset = by_value.get(value)
            if asset is None:
                asset = Asset(value=value, kind=a.kind, sources=[], services=[])
                s.add(asset)
                by_value[value] = asset
            if a.source not in (asset.sources or []):
                asset.sources = [*(asset.sources or []), a.source]
            if a.service and a.service not in (asset.services or []):
                asset.services = [*(asset.services or []), a.service][-50:]
            asset.last_seen = utcnow()
        run = s.get(EngineRun, run_id)
        if run is not None:
            run.findings_count = (run.findings_count or 0) + stored
    return stored


def _run_engine(scan_id: str, run_id: int, engine_id: str, target: str, options: dict,
                workdir: Path, upstream: dict) -> dict:
    settings = get_settings()
    engine = get_engine(engine_id)
    host = normalize_target(target)
    ip = is_ip(target)

    if engine.domain_only and ip:
        _update_run(run_id, status="skipped", progress=100, finished_at=utcnow(),
                    progress_label="Skipped", error=f"{engine.name} needs a domain name, not an IP address.")
        return {}
    if engine.needs_web and upstream.get("live_urls") == []:
        # httpx ran successfully and found nothing listening. Firing thousands
        # of requests at a dead address only burns minutes on timeouts.
        _update_run(run_id, status="skipped", progress=100, finished_at=utcnow(), progress_label="Skipped",
                    error=f"httpx found no live web service on this target, so there was nothing for {engine.name} to test.")
        return {}
    if _cancel_requested(scan_id):
        _update_run(run_id, status="stopped", finished_at=utcnow(), progress_label="Stopped")
        return {}

    exe, version = engine.locate(settings.tools_dir)
    if exe is None:
        _update_run(run_id, status="failed", progress=100, finished_at=utcnow(), progress_label="Not installed",
                    error=f"{engine.name} was not found. Install it into the tools folder or onto PATH.")
        return {}

    run_dir = workdir / engine_id
    run_dir.mkdir(parents=True, exist_ok=True)
    tool_target, tool_host = target, host
    if host == "localhost":
        # ProjectDiscovery tools resolve names with their own DNS client,
        # which on Windows can't resolve "localhost" at all ("no address
        # found for host"). Hand every tool the loopback address instead.
        tool_host = "127.0.0.1"
        tool_target = target.replace("localhost", "127.0.0.1", 1)
    try:
        auth_headers = normalize_auth(options.get("auth"))
    except ValueError as exc:
        _update_run(run_id, status="failed", progress=100, finished_at=utcnow(),
                    progress_label="Bad auth", error=f"Authentication settings rejected: {exc}")
        return {}
    ctx = EngineContext(
        target=tool_target, host=tool_host, is_ip=ip, options=options.get(engine_id) or {},
        workdir=run_dir, wordlist=settings.wordlist, upstream=upstream,
        auth_headers=auth_headers,
    )
    try:
        cmd = engine.build_command(ctx, exe)
    except EngineSkip as exc:
        _update_run(run_id, status="skipped", progress=100, finished_at=utcnow(),
                    progress_label="Skipped", error=exc.reason)
        return {}
    except ValueError as exc:
        _update_run(run_id, status="failed", progress=100, finished_at=utcnow(), error=str(exc))
        return {}

    _update_run(run_id, status="running", started_at=utcnow(),
                command=shlex.join(redact_command(cmd, auth_headers)),
                tool_version=version or "", progress_label="Starting")

    state = {"pct": 0, "label": "Running", "last_write": 0.0}

    def on_line(line: str):
        parsed = engine.parse_progress(line)
        if not parsed:
            return
        pct, label = parsed
        if pct is not None:
            state["pct"] = max(state["pct"], min(99, pct))
        state["label"] = label
        now = time.monotonic()
        if now - state["last_write"] >= 1.0:  # bound DB writes on chatty tools
            state["last_write"] = now
            _update_run(run_id, progress=state["pct"], progress_label=state["label"][:200])

    beat = {"at": time.monotonic()}

    def should_cancel() -> bool:
        if time.monotonic() - beat["at"] >= HEARTBEAT_SECONDS:
            beat["at"] = time.monotonic()
            _heartbeat(scan_id)
        return _cancel_requested(scan_id)

    outcome = run_process(
        cmd,
        cwd=run_dir,
        log_path=run_dir / "console.log",
        on_line=on_line,
        should_cancel=should_cancel,
        timeout_seconds=settings.engine_timeout_seconds,
        cancel_poll=CANCEL_POLL_SECONDS,
        on_start=lambda pid: _update_run(run_id, pid=pid),
    )

    # Parse whatever the tool wrote, even after a stop or timeout, so partial
    # results are kept.
    try:
        result = engine.parse_results(ctx)
    except Exception as exc:  # malformed tool output must not kill the scan
        result = EngineResult()
        parse_error = f"Could not parse {engine.name} output: {exc}"
    else:
        parse_error = ""
    # Before anything is stored: findings go into reports, exports and tickets.
    for f in result.findings if auth_headers else ():
        for attr in ("title", "description", "evidence", "matched_at"):
            setattr(f, attr, redact_text(getattr(f, attr), auth_headers))
    stored = persist_results(scan_id, run_id, engine_id, result)

    if outcome.reason == "cancelled":
        status, error, label = "stopped", "", "Stopped"
    elif outcome.reason == "timed_out":
        status, error, label = "timed_out", f"Exceeded the {settings.engine_timeout_seconds}s time limit; partial results kept.", "Timed out"
    elif outcome.return_code not in (0, None) and stored == 0 and not engine.produced_valid_output(ctx):
        status, label = "failed", "Failed"
        error = redact_text("\n".join(outcome.tail[-15:]), auth_headers) or f"{engine.name} exited with code {outcome.return_code}."
    else:
        status, error, label = "completed", parse_error, f"Done · {stored} finding{'s' if stored != 1 else ''}"
    _update_run(run_id, status=status, error=error[:4000], progress=100, progress_label=label,
                finished_at=utcnow(), pid=None)
    return result.outputs if status == "completed" else {}


def execute_scan(scan_id: str) -> None:
    settings = get_settings()
    with session_scope() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return
        if scan.cancel_requested:
            scan.status, scan.finished_at = "stopped", utcnow()
            scan.error = "Stopped before it started."
            return
        # Re-check authorisation at execution time: the engagement may have
        # been deactivated or expired while the scan was queued.
        if not matching_engagements(s, scan.target):
            scan.status, scan.finished_at = "failed", utcnow()
            scan.error = "Blocked: no active engagement covers this target any more."
            audit.record(s, "scan blocked at execution", decision="denied", entity="scan",
                         entity_id=scan.id, target=scan.target)
            return
        # Claim it in one step, so a scan queued twice still runs once.
        claimed = s.execute(update(Scan).where(Scan.id == scan_id, Scan.status == "queued")
                            .values(status="running")).rowcount
        if not claimed:
            return
        s.refresh(scan)
        scan.status, scan.started_at = "running", utcnow()
        scan.worker_id, scan.heartbeat_at = _worker_id(), utcnow()
        audit.record(s, "scan started", decision="allowed", entity="scan", entity_id=scan.id,
                     target=scan.target, details=", ".join(scan.engines))
        target, options = scan.target, dict(scan.options or {})
        plan = [(r.id, r.engine, r.stage) for r in scan.runs]

    workdir = settings.runs_dir / scan_id
    workdir.mkdir(parents=True, exist_ok=True)
    upstream: dict = {}
    try:
        for stage in sorted({p[2] for p in plan}):
            stage_runs = [p for p in plan if p[2] == stage]
            if _cancel_requested(scan_id):
                for run_id, _, _ in stage_runs:
                    _update_run(run_id, status="stopped", progress_label="Stopped", finished_at=utcnow())
                continue
            snapshot = dict(upstream)
            with ThreadPoolExecutor(max_workers=len(stage_runs), thread_name_prefix=f"elucetic-{scan_id[:6]}") as pool:
                futures = [
                    pool.submit(_run_engine, scan_id, run_id, engine_id, target, options, workdir, snapshot)
                    for run_id, engine_id, _ in stage_runs
                ]
                for fut, (run_id, _, _) in zip(futures, stage_runs):
                    try:
                        upstream.update(fut.result() or {})
                    except Exception as exc:  # one engine must not stop the others, but say what happened
                        _update_run(run_id, status="failed", progress=100, finished_at=utcnow(), pid=None,
                                    progress_label="Failed", error=f"{type(exc).__name__}: {exc}"[:4000])
    finally:
        finalize_scan(scan_id)


def finalize_scan(scan_id: str) -> None:
    with session_scope() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status not in ("running", "queued"):
            return
        for r in scan.runs:  # anything left non-terminal by a crash
            if r.status not in RUN_TERMINAL:
                r.status, r.finished_at = ("stopped" if scan.cancel_requested else "failed"), utcnow()
        statuses = [r.status for r in scan.runs]
        if scan.cancel_requested:
            scan.status, scan.error = "stopped", "Stopped by user. Results gathered so far were kept."
        elif statuses and all(st in ("completed", "skipped") for st in statuses) and "completed" in statuses:
            scan.status, scan.error = "completed", ""
        elif "completed" in statuses:
            scan.status = "partial"
            scan.error = "Some engines did not finish: " + ", ".join(
                f"{r.engine} ({r.status})" for r in scan.runs if r.status not in ("completed", "skipped")
            )
        else:
            scan.status = "failed"
            scan.error = "; ".join(f"{r.engine}: {(r.error or r.status).splitlines()[0][:200]}" for r in scan.runs)
        scan.progress = 100 if scan.status == "completed" else scan.progress
        scan.finished_at = utcnow()
        audit.record(s, f"scan {scan.status}", entity="scan", entity_id=scan.id, target=scan.target,
                     details=scan.error[:500])

    # Fingerprint everything the tools wrote and seal it into the audit chain.
    # Best-effort: an evidence problem must never change the scan's outcome.
    try:
        from .integrity import record_evidence, seal_pending

        record_evidence(scan_id=scan_id)
        seal_pending()
    except Exception:
        pass

    # Notify configured integrations (Slack/webhook/email/Jira/ADO). Outside
    # the session, and best-effort: a failing sink must never affect the scan.
    try:
        from .notify import dispatch_scan_complete

        dispatch_scan_complete(scan_id)
    except Exception:
        pass


def _kill_local_runs(scan: Scan, host: str) -> None:
    """Kill leftover tool processes for a reclaimed scan, but only on the host
    that was running it (PIDs are meaningless on any other machine)."""
    owner_host = (scan.worker_id or "").split(":", 1)[0]
    if owner_host and owner_host != host:
        return
    for r in scan.runs:
        if r.pid and psutil is not None:
            try:
                p = psutil.Process(r.pid)
                if r.engine in p.name().lower():  # PIDs get reused; confirm it's ours
                    for c in p.children(recursive=True):
                        c.kill()
                    p.kill()
            except psutil.Error:
                pass


class SleepWatch:
    """Notices that the PC was asleep. While it sleeps nothing runs, heartbeats
    included, so right after it wakes every running scan looks abandoned. The
    wall clock has then jumped ahead of the monotonic one, or far more time has
    passed than there should be between two checks."""

    def __init__(self, interval: float = 60.0, tolerance: float = 60.0):
        self.interval, self.tolerance = interval, tolerance
        self.last: tuple[float, float] | None = None

    def just_woke(self, wall: float | None = None, mono: float | None = None) -> bool:
        wall = time.time() if wall is None else wall
        mono = time.monotonic() if mono is None else mono
        last, self.last = self.last, (wall, mono)
        if last is None:
            return False
        return (wall - last[0]) - (mono - last[1]) > self.tolerance or mono - last[1] > self.interval + 2 * self.tolerance


def reap_stale_scans(now: dt.datetime | None = None) -> int:
    """Mark as interrupted any scan whose worker has gone silent for longer
    than ``scan_stale_seconds``. This is the heartbeat-based reaper that makes
    horizontal scaling safe: a scan that is still heartbeating on a live worker
    is never touched, so starting or restarting a worker can't clobber another
    worker's in-flight scans. Runs periodically (beat) and once at startup.

    A queued scan has no worker, so silence means nothing: it may simply be
    waiting behind other scans, however long those take. It is never marked
    interrupted. If no scan is running and it still hasn't been picked up, its
    message may have been lost, so it is handed to the queue again."""
    settings = get_settings()
    now = now or utcnow()
    cutoff = now - dt.timedelta(seconds=settings.scan_stale_seconds)
    host = socket.gethostname()
    count, waiting, alive = 0, [], False
    with session_scope() as s:
        scans = s.scalars(select(Scan).where(Scan.status.in_(("running", "queued")))).all()
        for scan in scans:
            # A fresh scan with no heartbeat yet falls back to started/created
            # time, so a worker that died immediately is still reclaimed.
            pulse = scan.heartbeat_at or scan.started_at or scan.created_at
            if pulse is not None and pulse.tzinfo is None:
                pulse = pulse.replace(tzinfo=dt.timezone.utc)
            if scan.status == "queued":
                if pulse is None or pulse <= cutoff:
                    waiting.append(scan.id)
                continue
            if pulse is not None and pulse > cutoff:
                alive = True
                continue  # still alive on some worker
            _kill_local_runs(scan, host)
            for r in scan.runs:
                if r.status not in RUN_TERMINAL:
                    r.status, r.finished_at, r.pid = "interrupted", utcnow(), None
            scan.status, scan.finished_at = "interrupted", utcnow()
            scan.error = "The worker stopped before this scan finished. Results gathered so far were kept."
            audit.record(s, "scan interrupted", entity="scan", entity_id=scan.id, target=scan.target,
                         details="reaped: worker heartbeat went stale")
            count += 1
    count += _reap_exploit_runs(now)
    if waiting and not alive:
        _requeue(waiting)
    return count


def _requeue(scan_ids: list[str]) -> None:
    """Queue waiting scans again. Harmless if the first message still arrives:
    execute_scan claims a scan before running it, so it can only run once."""
    from .worker import run_scan

    for scan_id in scan_ids:
        _heartbeat(scan_id)  # not again until another stale period has passed
        try:
            run_scan.delay(scan_id)
        except Exception:  # the queue is unreachable; try again next time
            return


def _reap_exploit_runs(now: dt.datetime) -> int:
    """An exploit action can run for TIMEOUT_SECONDS at most. One still marked
    running well after that lost its worker (Elucetic was stopped, or crashed)."""
    from .exploit_exec import TIMEOUT_SECONDS

    cutoff, count = now - dt.timedelta(seconds=TIMEOUT_SECONDS + 120), 0
    with session_scope() as s:
        for run in s.scalars(select(ExploitRun).where(ExploitRun.status == "running")):
            began = run.started_at or run.created_at
            if began.tzinfo is None:
                began = began.replace(tzinfo=dt.timezone.utc)
            if began <= cutoff:
                run.status, run.finished_at, run.pid = "interrupted", utcnow(), None
                run.error = "The worker stopped before this action finished. Launch it again if you still need it."
                audit.record(s, "exploit interrupted", entity="exploit", entity_id=run.id, target=run.target,
                             details="reaped: ran past its time limit")
                count += 1
    return count


def recover_orphans() -> int:
    """Called when a worker starts. Delegates to the heartbeat reaper so a
    starting worker only reclaims genuinely stale scans, never ones another
    live worker is actively running."""
    return reap_stale_scans()
