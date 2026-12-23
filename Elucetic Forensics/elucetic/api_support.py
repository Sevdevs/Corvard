"""Job creation shared by the API and the worker (intake can chain analysis)."""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import jobs
from .db import session_scope
from .models import Case, EvidenceItem, Job


def next_case_number(s: Session) -> str:
    year = dt.datetime.now(dt.timezone.utc).year
    prefix = f"WF-{year}-"
    n = s.scalar(select(func.count()).select_from(Case).where(Case.number.like(f"{prefix}%"))) or 0
    while True:
        n += 1
        num = f"{prefix}{n:04d}"
        if not s.scalar(select(Case.id).where(Case.number == num)):
            return num


def _create_job(case_id: int, evidence_id: str, kind: str) -> str:
    with session_scope() as s:
        job = Job(case_id=case_id, evidence_id=evidence_id, kind=kind)
        s.add(job)
        s.flush()
        return job.id


def _send(job_id: str, task: str, *args) -> str:
    """Hand a job to the worker. If the queue can't take it, the job says so
    instead of waiting for something that will never come."""
    from . import worker
    from .config import get_settings

    if get_settings().task_always_eager:
        getattr(worker, task).delay(job_id, *args)
        return job_id
    try:
        getattr(worker, task).delay(job_id, *args)
    except Exception as exc:  # noqa: BLE001
        jobs.fail(job_id, f"The work queue is not reachable, so this did not start ({str(exc)[:200]}). "
                          "Start Forensics again from Elucetic Home, then try again.")
    return job_id


def queue_intake(case_id: int, evidence_id: str, analyse_after: bool) -> str:
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        item.meta = {**(item.meta or {}), "analyse_after": bool(analyse_after)}  # for a second try
    return _send(_create_job(case_id, evidence_id, "intake"), "intake", evidence_id, analyse_after)


def queue_reverify(case_id: int, evidence_id: str) -> str:
    return _send(_create_job(case_id, evidence_id, "reverify"), "reverify", evidence_id)


def requeue_waiting() -> int:
    """When the worker starts: hand over every job still waiting, in case its
    message was lost. One that is in the queue as well still runs once."""
    with session_scope() as s:
        waiting = [(j.id, j.kind, j.evidence_id, i.kind, bool((i.meta or {}).get("analyse_after")))
                   for j, i in s.execute(select(Job, EvidenceItem).join(EvidenceItem, EvidenceItem.id == Job.evidence_id)
                                         .where(Job.status == "queued").order_by(Job.created_at)).all()]
    for job_id, kind, evidence_id, ev_kind, analyse_after in waiting:
        if kind == "intake":
            _send(job_id, "intake", evidence_id, analyse_after)
        elif kind == "reverify":
            _send(job_id, "reverify", evidence_id)
        elif ev_kind in ANALYSERS:
            _send(job_id, ANALYSERS[ev_kind][1], evidence_id)
    return len(waiting)


# Evidence kind -> (job kind, Celery task name). Adding a kind is adding a line.
ANALYSERS = {
    "memory": ("memory_analysis", "analyse_memory"),
    "logs": ("logs_analysis", "analyse_logs"),
    "disk": ("disk_analysis", "analyse_target"),
    "triage": ("triage_analysis", "analyse_target"),
    "transactions": ("fraud_analysis", "analyse_fraud"),
    "employees": ("fraud_analysis", "analyse_fraud"),
}


def analysable(kind: str) -> bool:
    return kind in ANALYSERS


def queue_analysis(evidence_id: str) -> str:
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, kind = item.case_id, item.kind
    job_kind, task = ANALYSERS[kind]
    return _send(_create_job(case_id, evidence_id, job_kind), task, evidence_id)


def queue_memory_analysis(evidence_id: str) -> str:  # kept for callers of the phase-1 name
    return queue_analysis(evidence_id)
