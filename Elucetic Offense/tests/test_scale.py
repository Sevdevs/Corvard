"""Horizontal-scale safety: the heartbeat reaper, per-client fairness cap,
and the queue endpoint."""

import datetime as dt

from sqlalchemy import select

from elucetic.db import session_scope
from elucetic.models import Scan, utcnow


def _mk_scan(target="target.test", status="running", heartbeat_age=None, engagement_id=None):
    with session_scope() as s:
        sc = Scan(target=target, engines=["nmap"], options={}, status=status,
                  engagement_id=engagement_id)
        if heartbeat_age is not None:
            sc.heartbeat_at = utcnow() - dt.timedelta(seconds=heartbeat_age)
            sc.started_at = sc.heartbeat_at
        s.add(sc)
        s.flush()
        return sc.id


def test_reaper_reclaims_stale_but_spares_live_scans(app_client):
    from elucetic.orchestrator import reap_stale_scans

    fresh = _mk_scan(heartbeat_age=5)      # heartbeating -> alive
    stale = _mk_scan(heartbeat_age=10_000)  # silent for hours -> orphaned

    reaped = reap_stale_scans()
    assert reaped >= 1
    with session_scope() as s:
        assert s.get(Scan, fresh).status == "running"
        assert s.get(Scan, stale).status == "interrupted"


def test_reaper_reclaims_scan_that_never_heartbeat(app_client):
    from elucetic.orchestrator import reap_stale_scans

    # No heartbeat, started long ago: a worker that died on launch.
    orphan = _mk_scan(status="running", heartbeat_age=None)
    with session_scope() as s:
        s.get(Scan, orphan).started_at = utcnow() - dt.timedelta(seconds=10_000)
    reap_stale_scans()
    with session_scope() as s:
        assert s.get(Scan, orphan).status == "interrupted"


def test_per_client_cap_blocks_extra_scans(app_client, monkeypatch):
    import elucetic.api as api

    # A dedicated engagement with a unique target, so the engagement matched
    # for this client is unambiguous in the shared test session.
    target = "cap-client.test"
    eng = app_client.post("/api/engagements", json={
        "client_name": "Cap Client", "authorized_by": "Tester", "scope": [target]}).json()
    try:
        # Cap this client at one active scan.
        capped = api.get_settings().model_copy(update={"max_active_scans_per_client": 1})
        monkeypatch.setattr(api, "get_settings", lambda: capped)
        # Occupy the one slot with a queued scan for this engagement.
        _mk_scan(target=target, status="queued", engagement_id=eng["id"])
        r = app_client.post("/api/scans", json={"target": target, "engines": ["nmap"]})
        assert r.status_code == 429, r.text
    finally:
        with session_scope() as s:
            for sc in s.scalars(select(Scan).where(Scan.target == target)).all():
                sc.status = "stopped"
        app_client.patch(f"/api/engagements/{eng['id']}", json={"active": False})


def test_queue_endpoint_lists_running_and_queued(app_client, engagement, invocations):
    r1 = _mk_scan(status="running", engagement_id=engagement["id"])
    r2 = _mk_scan(status="queued", engagement_id=engagement["id"])
    q = app_client.get("/api/queue").json()
    ids_running = {x["id"] for x in q["running"]}
    ids_queued = {x["id"] for x in q["queued"]}
    assert r1 in ids_running
    assert r2 in ids_queued
    assert all("position" in x for x in q["queued"])
    assert q["capacity"]["max_active_scans"] == api_max()
    with session_scope() as s:
        for sc in s.scalars(select(Scan).where(Scan.status.in_(("running", "queued")))).all():
            sc.status = "stopped"


def api_max():
    from elucetic.api import MAX_ACTIVE_SCANS
    return MAX_ACTIVE_SCANS
