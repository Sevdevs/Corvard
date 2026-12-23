"""Small helpers for job lifecycle bookkeeping."""

from __future__ import annotations

from .db import session_scope
from .models import Job, utcnow


def start(job_id: str, step: str = "") -> None:
    with session_scope() as s:
        j = s.get(Job, job_id)
        j.status, j.started_at, j.step, j.progress = "running", utcnow(), step, 0


def progress(job_id: str, pct: int, step: str | None = None) -> None:
    with session_scope() as s:
        j = s.get(Job, job_id)
        j.progress = max(0, min(100, int(pct)))
        if step is not None:
            j.step = step[:200]


def finish(job_id: str, step: str = "done") -> None:
    with session_scope() as s:
        j = s.get(Job, job_id)
        j.status, j.progress, j.step, j.finished_at = "completed", 100, step, utcnow()


def fail(job_id: str, error: str) -> None:
    with session_scope() as s:
        j = s.get(Job, job_id)
        j.status, j.error, j.finished_at = "failed", error[:4000], utcnow()


def recover_orphans() -> int:
    """Called when the worker starts. A job still marked running was cut off
    when the worker stopped (shutdown, crash, PC restart): mark it failed so
    the investigator can see it and run it again, instead of it spinning
    forever."""
    from sqlalchemy import select

    from . import audit

    n = 0
    with session_scope() as s:
        for j in s.scalars(select(Job).where(Job.status == "running")):
            j.status, j.finished_at = "failed", utcnow()
            j.error = "Interrupted: Elucetic stopped while this was running. Run it again."
            audit.record(s, f"{j.kind.replace('_', ' ')} interrupted", case_id=j.case_id, entity="job",
                         entity_id=j.id, details="worker restarted while the job was running")
            n += 1
    return n
