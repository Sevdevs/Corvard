"""Celery application and tasks.

    python -m celery -An elucetic.worker worker --pool=threads --concurrency=2 -l info

Threads pool: the heavy lifting happens in external tool processes (Volatility)
and in file I/O, both of which release the GIL."""

from __future__ import annotations

from celery import Celery
from celery.signals import worker_ready

from .config import get_settings
from .db import init_db

settings = get_settings()

celery_app = Celery("elucetic_platform", broker=settings.redis_url)
celery_app.conf.update(
    task_ignore_result=True,
    worker_prefetch_multiplier=1,
    task_acks_late=False,
    broker_connection_retry_on_startup=True,
    task_always_eager=settings.task_always_eager,
    task_eager_propagates=True,
    worker_hijack_root_logger=False,
    beat_schedule={"elucetic-seal-tick": {"task": "elucetic.seal_tick", "schedule": 60.0}},
)


@celery_app.task(name="elucetic.intake")
def intake(job_id: str, evidence_id: str, analyse_after: bool = False) -> None:
    from .evidence import run_intake

    result = run_intake(job_id, evidence_id)
    if analyse_after and "error" not in result:
        from .api_support import queue_analysis

        queue_analysis(evidence_id)


@celery_app.task(name="elucetic.reverify")
def reverify(job_id: str, evidence_id: str) -> None:
    """Re-hash large evidence in the background (hours for a disk image)."""
    from . import jobs
    from .evidence import EvidenceError
    from .evidence import reverify as run

    jobs.start(job_id, "re-hashing")
    try:
        r = run(evidence_id, job_id=job_id)
    except EvidenceError as exc:
        jobs.fail(job_id, str(exc))
        return
    if r["ok"] is False:
        jobs.fail(job_id, r["detail"])
    else:
        jobs.finish(job_id, r["detail"])


@celery_app.task(name="elucetic.analyse_memory")
def analyse_memory(job_id: str, evidence_id: str) -> None:
    from .forensics.analyze import run_memory_analysis

    run_memory_analysis(job_id, evidence_id)


@celery_app.task(name="elucetic.analyse_logs")
def analyse_logs(job_id: str, evidence_id: str) -> None:
    from .forensics.logs import run_logs_analysis

    run_logs_analysis(job_id, evidence_id)


@celery_app.task(name="elucetic.analyse_target")
def analyse_target(job_id: str, evidence_id: str) -> None:
    from .forensics.disk import run_target_analysis

    run_target_analysis(job_id, evidence_id)


@celery_app.task(name="elucetic.analyse_fraud")
def analyse_fraud(job_id: str, evidence_id: str) -> None:
    from .forensics.fraud_job import run_fraud_analysis

    run_fraud_analysis(job_id, evidence_id)


@celery_app.task(name="elucetic.seal_tick")
def seal_tick() -> None:
    from .integrity import seal_pending

    seal_pending()


@worker_ready.connect
def _on_ready(**_):
    init_db()
    from .integrity import seal_pending
    from .jobs import recover_orphans

    recover_orphans()

    seal_pending()
