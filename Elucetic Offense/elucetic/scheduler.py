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


RETRY_AFTER = dt.timedelta(minutes=15)


def _aware(value: dt.datetime) -> dt.datetime:
    return value.replace(tzinfo=dt.timezone.utc) if value.tzinfo is None else value


def next_run(planned: dt.datetime, interval_hours: int, now: dt.datetime) -> dt.datetime:
    """The next occurrence after now, keeping the schedule's own rhythm: a
    weekly 09:00 scan that ran at noon, because the PC was off, is due at 09:00
    again next time. Occurrences missed in between run once, not once each."""
    step = dt.timedelta(hours=max(1, interval_hours))
    planned = _aware(planned)
    missed = max(0, (now - planned) // step)
    return planned + step * (missed + 1)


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
            select(Schedule.id)
            .where(Schedule.active.is_(True), Schedule.next_run_at <= now)
            .order_by(Schedule.next_run_at)
        ).all()
        for sid in due:
            active = s.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(SCAN_ACTIVE)))
            if active >= MAX_ACTIVE_SCANS:
                break  # at capacity — leave next_run as-is and retry next tick
            sch = s.get(Schedule, sid)
            if sch is None or not sch.active:
                continue

            # Advance the clock before doing anything else, so a crash mid-run
            # can never double-fire the same occurrence.
            previous, target = sch.last_run_at, sch.target
            sch.last_run_at = now
            sch.next_run_at = next_run(sch.next_run_at, sch.interval_hours, now)
            s.commit()
            try:
                report = _validate_scan(
                    ScanIn(target=sch.target, engines=sch.engines, options=sch.options or {}), s)
                if not report["authorized"] or report["errors"]:
                    reason = "; ".join(report["errors"]) or "no active engagement covers this target"
                    audit.record(s, "scheduled scan", decision="denied", entity="schedule",
                                 entity_id=str(sch.id), target=sch.target, details=f"skipped: {reason}")
                    s.commit()
                    continue

                # Per-client fairness: if this client is already at its cap,
                # come back in a while rather than miss the whole interval.
                cap = get_settings().max_active_scans_per_client
                eng_id = report["engagements"][0]["id"]
                if cap and _client_active_scans(s, eng_id) >= cap:
                    sch.last_run_at = previous
                    sch.next_run_at = now + RETRY_AFTER
                    audit.record(s, "scheduled scan", decision="deferred", entity="schedule",
                                 entity_id=str(sch.id), target=sch.target,
                                 details="client at per-client scan cap; trying again in 15 minutes")
                    s.commit()
                    continue

                scan = _spawn_scan(report, s, source="scheduled scan")
                s.commit()  # worker must see the row before the task
                scan_id = scan.id
                queued = _queue_run(scan_id) is not None
                fired.append({"schedule_id": sid, "scan_id": scan_id, "queued": queued})
            except Exception as exc:
                # One schedule that can't run must not keep the others from running.
                s.rollback()
                audit.record(s, "scheduled scan", decision="failed", entity="schedule", entity_id=str(sid),
                             target=target, details=f"{type(exc).__name__}: {exc}"[:500])
                s.commit()
    return fired
