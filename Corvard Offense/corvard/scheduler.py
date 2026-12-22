"""Recurring scans.

``run_due_schedules`` is called on a timer (by the Celery beat tick, or inline
in tests). For each schedule that is due it re-runs the *same* validation and
authorisation path a manual scan goes through, so a schedule can never outlive
its engagement: when the authorisation lapses, the run is recorded as skipped
instead of going ahead.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select

from .db import session_scope
from .models import SCAN_ACTIVE, Scan, Schedule, utcnow


def run_due_schedules(now: dt.datetime | None = None) -> list[dict]:
    """Fire every active schedule whose next run is due. Returns a list of
    {schedule_id, scan_id, queued} for the scans started."""
    from . import audit
    from .api import (
        MAX_ACTIVE_SCANS,
        ScanIn,
        _client_active_scans,
        _queue_run,
        _spawn_scan,
        _validate_scan,
    )
    from .config import get_settings

    now = now or utcnow()
    fired: list[dict] = []
    with session_scope() as s:
        due = s.scalars(
            select(Schedule)
            .where(Schedule.active.is_(True), Schedule.next_run_at <= now)
            .order_by(Schedule.next_run_at)
        ).all()
        for sch in due:
            active = s.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(SCAN_ACTIVE)))
            if active >= MAX_ACTIVE_SCANS:
                break  # at capacity — leave next_run as-is and retry next tick

            # Advance the clock before doing anything else, so a crash mid-run
            # can never double-fire the same occurrence.
            sch.last_run_at = now
            sch.next_run_at = now + dt.timedelta(hours=max(1, sch.interval_hours))

            report = _validate_scan(
                ScanIn(target=sch.target, engines=sch.engines, options=sch.options or {}), s)
            if not report["authorized"] or report["errors"]:
                reason = "; ".join(report["errors"]) or "no active engagement covers this target"
                audit.record(s, "scheduled scan", decision="denied", entity="schedule",
                             entity_id=str(sch.id), target=sch.target, details=f"skipped: {reason}")
                s.commit()
                continue

            # Per-client fairness: if this client is already at its cap, leave
            # the clock advanced (so we don't hammer it) and try next tick.
            cap = get_settings().max_active_scans_per_client
            eng_id = report["engagements"][0]["id"]
            if cap and _client_active_scans(s, eng_id) >= cap:
                audit.record(s, "scheduled scan", decision="deferred", entity="schedule",
                             entity_id=str(sch.id), target=sch.target,
                             details="skipped this tick: client at per-client scan cap")
                s.commit()
                continue

            scan = _spawn_scan(report, s, source="scheduled scan")
            s.commit()  # worker must see the row before the task
            scan_id = scan.id
            queued = _queue_run(scan_id) is not None
            fired.append({"schedule_id": sch.id, "scan_id": scan_id, "queued": queued})
    return fired
