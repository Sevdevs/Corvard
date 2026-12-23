import datetime as dt

from elucetic import scheduler
from elucetic.db import session_scope
from elucetic.models import Schedule


def _engagement(app_client, scope):
    r = app_client.post("/api/engagements", json={
        "client_name": "Sched", "authorized_by": "Tester", "scope": [scope]})
    assert r.status_code == 201, r.text
    return r.json()


def _scans_for(app_client, target):
    return [sc for sc in app_client.get("/api/scans").json() if sc["target"] == target]


def test_schedule_crud(app_client):
    _engagement(app_client, "sched-crud.test")
    r = app_client.post("/api/schedules", json={
        "target": "sched-crud.test", "engines": ["httpx"], "interval_hours": 24})
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert r.json()["active"] is True and r.json()["interval_hours"] == 24
    assert any(x["id"] == sid for x in app_client.get("/api/schedules").json())
    assert app_client.patch(f"/api/schedules/{sid}", json={"active": False}).json()["active"] is False
    assert app_client.delete(f"/api/schedules/{sid}").status_code == 204
    assert all(x["id"] != sid for x in app_client.get("/api/schedules").json())


def test_schedule_rejects_unauthorised_target(app_client):
    r = app_client.post("/api/schedules", json={"target": "nope-unauth.test", "engines": ["httpx"]})
    assert r.status_code == 403


def test_due_schedule_fires_and_advances(app_client):
    _engagement(app_client, "sched-fire.test")
    sid = app_client.post("/api/schedules", json={
        "target": "sched-fire.test", "engines": ["httpx"], "interval_hours": 24, "start_now": True}).json()["id"]
    fired = scheduler.run_due_schedules(now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5))
    assert any(f["schedule_id"] == sid for f in fired)
    assert len(_scans_for(app_client, "sched-fire.test")) >= 1
    with session_scope() as s:
        assert s.get(Schedule, sid).last_run_at is not None   # clock advanced
    # Advanced ~24h out, so this schedule is no longer due.
    assert all(f["schedule_id"] != sid for f in scheduler.run_due_schedules())


def test_expired_engagement_skips_scheduled_scan(app_client):
    eng = _engagement(app_client, "sched-expiry.test")
    sid = app_client.post("/api/schedules", json={
        "target": "sched-expiry.test", "engines": ["httpx"], "start_now": True}).json()["id"]
    # Authorisation lapses after the schedule was created.
    app_client.patch(f"/api/engagements/{eng['id']}", json={"active": False})
    with session_scope() as s:
        s.get(Schedule, sid).next_run_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)
    fired = scheduler.run_due_schedules()
    assert all(f["schedule_id"] != sid for f in fired)          # the lapsed schedule did not fire
    assert _scans_for(app_client, "sched-expiry.test") == []    # and no scan was started
