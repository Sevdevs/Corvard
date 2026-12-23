"""Celery application and tasks.

Start a worker with:
    python -m celery -An elucetic.worker worker --pool=threads --concurrency=2 -l info

The threads pool is used because the heavy lifting happens in the external
tool processes; it is also the pool that works reliably on Windows."""

from __future__ import annotations

from celery import Celery
from celery.signals import worker_ready

from .config import get_settings
from .db import init_db

settings = get_settings()

celery_app = Celery("elucetic", broker=settings.redis_url)
celery_app.conf.update(
    task_ignore_result=True,
    worker_prefetch_multiplier=1,
    task_acks_late=False,
    broker_connection_retry_on_startup=True,
    task_always_eager=settings.task_always_eager,
    task_eager_propagates=True,
    worker_hijack_root_logger=False,
    # Beat checks for due recurring scans every minute. Run beat in its own
    # service (docker compose) so multiple workers never double-fire it.
    beat_schedule={
        "elucetic-schedule-tick": {"task": "elucetic.schedule_tick", "schedule": 60.0},
        # Reclaim scans whose worker went silent, so horizontal scaling is safe.
        "elucetic-reap-tick": {"task": "elucetic.reap_tick", "schedule": 60.0},
        # Seal new audit events into the tamper-evident chain.
        "elucetic-seal-tick": {"task": "elucetic.seal_tick", "schedule": 60.0},
        # Refresh CISA KEV / FIRST EPSS when older than intel_max_age_hours.
        "elucetic-intel-tick": {"task": "elucetic.intel_tick", "schedule": 6 * 3600.0},
    },
)


@celery_app.task(name="elucetic.run_scan")
def run_scan(scan_id: str) -> None:
    from .orchestrator import execute_scan

    execute_scan(scan_id)


@celery_app.task(name="elucetic.run_exploit")
def run_exploit(run_id: str) -> None:
    from .exploit_runner import run_exploit as _run

    _run(run_id)


_sleep_watch = None


@celery_app.task(name="elucetic.reap_tick")
def reap_tick() -> None:
    global _sleep_watch
    from .orchestrator import SleepWatch, reap_stale_scans

    if _sleep_watch is None:
        _sleep_watch = SleepWatch()
    if _sleep_watch.just_woke():
        print("[elucetic] this PC was asleep: giving running scans a moment to report in.")
        return
    reaped = reap_stale_scans()
    if reaped:
        print(f"[elucetic] reaper reclaimed {reaped} stale scan(s).")


@celery_app.task(name="elucetic.schedule_tick")
def schedule_tick() -> None:
    from .scheduler import run_due_schedules

    fired = run_due_schedules()
    if fired:
        print(f"[elucetic] scheduler started {len(fired)} scan(s): "
              f"{', '.join(f['scan_id'][:8] for f in fired)}")


@celery_app.task(name="elucetic.seal_tick")
def seal_tick() -> None:
    from .integrity import seal_pending

    seal_pending()


@celery_app.task(name="elucetic.intel_tick")
def intel_tick(force: bool = False) -> dict:
    from .intel import refresh_all

    result = refresh_all(force=force)
    for name in ("kev", "epss"):
        r = result.get(name) or {}
        if r and not r.get("ok", True):
            print(f"[elucetic] {name} refresh failed (cached data kept): {r.get('error')}")
    return result


@worker_ready.connect
def _on_worker_ready(**_):
    from .orchestrator import recover_orphans

    init_db()
    recovered = recover_orphans()
    if recovered:
        print(f"[elucetic] Marked {recovered} orphaned scan(s) as interrupted.")
    try:
        from .integrity import seal_pending

        sealed = seal_pending()
        if sealed:
            print(f"[elucetic] Sealed {sealed} audit event(s) into the evidence chain.")
    except Exception as exc:
        print(f"[elucetic] Could not seal the audit log: {exc}")
    # Fetch threat intel in the background rather than delaying readiness.
    try:
        intel_tick.delay()
    except Exception:
        pass
