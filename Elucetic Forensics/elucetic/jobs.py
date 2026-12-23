"""Small helpers for job lifecycle bookkeeping."""

from __future__ import annotations

from sqlalchemy import select, update

from .db import session_scope
from .models import EvidenceItem, Job, utcnow


def claim(job_id: str) -> bool:
    """Take a queued job, in one step. False if it was taken already: a job can
    reach the queue twice (it is handed over again when the worker starts), but
    must only run once."""
    with session_scope() as s:
        return bool(s.execute(update(Job).where(Job.id == job_id, Job.status == "queued")
                              .values(status="running", started_at=utcnow())).rowcount)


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
        _intake_failed(s, j)


def _intake_failed(s, j: Job) -> None:
    """Evidence whose intake didn't finish is marked failed too, so it can be
    tried again rather than wait in "intake" forever."""
    item = s.get(EvidenceItem, j.evidence_id) if j.kind == "intake" and j.evidence_id else None
    if item is not None and item.status == "intake":
        item.status, item.error = "failed", j.error


def ended(job_id: str) -> bool:
    with session_scope() as s:
        return s.scalar(select(Job.status).where(Job.id == job_id)) not in ("queued", "running")


def recover_orphans() -> int:
    """Called when the worker starts. A job still marked running was cut off
    when the worker stopped (shutdown, crash, PC restart): mark it failed so
    the investigator can see it and run it again, instead of it spinning
    forever."""
    from . import audit

    n = 0
    with session_scope() as s:
        for j in s.scalars(select(Job).where(Job.status == "running")):
            j.status, j.finished_at = "failed", utcnow()
            j.error = "Interrupted: Elucetic stopped while this was running. Run it again."
            _intake_failed(s, j)
            audit.record(s, f"{j.kind.replace('_', ' ')} interrupted", case_id=j.case_id, entity="job",
                         entity_id=j.id, details="worker restarted while the job was running")
            n += 1
    return n
