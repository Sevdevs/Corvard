"""Job creation shared by the API and the worker (intake can chain analysis)."""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.orm import Session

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


def queue_intake(case_id: int, evidence_id: str, analyse_after: bool) -> str:
    from .worker import intake

    job_id = _create_job(case_id, evidence_id, "intake")
    intake.delay(job_id, evidence_id, analyse_after)
    return job_id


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
    from . import worker

    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, kind = item.case_id, item.kind
    job_kind, task = ANALYSERS[kind]
    job_id = _create_job(case_id, evidence_id, job_kind)
    getattr(worker, task).delay(job_id, evidence_id)
    return job_id


def queue_memory_analysis(evidence_id: str) -> str:  # kept for callers of the phase-1 name
    return queue_analysis(evidence_id)
