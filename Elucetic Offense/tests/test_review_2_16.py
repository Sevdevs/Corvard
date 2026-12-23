"""Problems found in the full review for 2.16: each test fails on 2.15."""

import datetime as dt
from types import SimpleNamespace

import pytest

from elucetic import config, notify, orchestrator, reporting, scheduler, scope, webauth
from elucetic.api import _current_findings, _report_data
from elucetic.db import session_scope
from elucetic.engines.base import AssetData, Engine, EngineContext, EngineResult, FindingData
from elucetic.engines import get_engine
from elucetic.models import AuditEvent, Engagement, EngineRun, ExploitRun, Finding, Scan, Schedule, utcnow


def _eng(client, name, scopes, **kw):
    r = client.post("/api/engagements", json={"client_name": name, "authorized_by": "T", "scope": scopes, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _scan(target, eng_id, engines, findings=(), assets=(), auth=None, created=None):
    """A finished scan with the given (engine, FindingData) results."""
    with session_scope() as s:
        sc = Scan(target=target, engines=list(engines), engagement_id=eng_id, status="completed",
                  options={"auth": {"headers": auth}} if auth else {}, started_at=utcnow(), created_at=created or utcnow())
        s.add(sc)
        s.flush()
        runs = {}
        for e in engines:
            r = EngineRun(scan_id=sc.id, engine=e, status="completed")
            s.add(r)
            s.flush()
            runs[e] = r.id
        sid = sc.id
    for e in engines:
        orchestrator.persist_results(sid, runs[e], e, EngineResult(
            findings=[f for en, f in findings if en == e], assets=[a for en, a in assets if en == e]))
    with session_scope() as s:
        s.get(Scan, sid).finished_at = utcnow()
    return sid


def _f(target, check, sev="high", **kw):
    return FindingData(title=kw.pop("title", check), severity=sev, target=target, check_id=check, **kw)


def test_report_never_lists_another_clients_assets(app_client):
    a, b = _eng(app_client, "Client A", ["alpha.test"]), _eng(app_client, "Client B", ["beta.test"])
    _scan("beta.test", b["id"], ["httpx"], assets=[("httpx", AssetData("secret.beta.test", "domain", "httpx"))])
    sid = _scan("alpha.test", a["id"], ["nmap", "httpx"],
                findings=[("nmap", _f("alpha.test", "port:tcp/443", evidence="192.0.2.10:443/tcp https nginx"))],
                assets=[("httpx", AssetData("https://www.alpha.test/", "url", "httpx")),
                        ("nmap", AssetData("192.0.2.10", "ip", "nmap"))])
    # Seen again by client B's scan, after A's scan began.
    _scan("beta.test", b["id"], ["httpx"], assets=[("httpx", AssetData("secret.beta.test", "domain", "httpx"))])
    with session_scope() as s:
        data = _report_data(s.get(Scan, sid), s)
    values = {x["value"]: x["in_scope"] for x in data["assets"]}
    assert values == {"https://www.alpha.test": True, "192.0.2.10": False}
    html = app_client.get(f"/api/scans/{sid}/report?format=html").text
    assert "secret.beta.test" not in html and "www.alpha.test" in html


def test_quick_scan_does_not_hide_open_criticals(app_client):
    e = _eng(app_client, "Latest", ["latest.test"])
    old = utcnow() - dt.timedelta(days=7)
    first = _scan("latest.test", e["id"], ["nmap", "nuclei"], created=old, findings=[
        ("nuclei", _f("latest.test", "cve-x", "critical", title="Open critical")),
        ("nmap", _f("latest.test", "port:tcp/21", "low", title="Old port"))])
    second = _scan("latest.test", e["id"], ["nmap"], findings=[("nmap", _f("latest.test", "port:tcp/22", "info", title="New port"))])
    with session_scope() as s:
        rows, _ = _current_findings(s, None)
        mine = {(f.title, f.scan_id) for f in rows if f.scan_id in (first, second)}
    assert mine == {("Open critical", first), ("New port", second)}
    assert any(i["title"] == "Open critical" for i in app_client.get("/api/priorities?limit=1000").json()["items"])


def test_login_details_are_taken_out_of_findings(app_client, engagement, monkeypatch):
    nuclei = type(get_engine("nuclei"))
    secret, token = "s3ss10n-abcdef", "tok.en.value.123"

    def leaky(self, ctx):
        return EngineResult(findings=[_f("target.test", "leak", evidence=f"Reproduce: curl -H 'Cookie: sid={secret}; a=1' "
                                         f"-H 'Authorization: Bearer {token}'", matched_at=f"http://target.test/?t={token}")])
    monkeypatch.setattr(nuclei, "parse_results", leaky)
    r = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nuclei"],
                                            "options": {"auth": {"cookie": f"sid={secret}; a=1", "bearer": token}}})
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    pages = [app_client.get(f"/api/findings?scan_id={sid}").text, app_client.get(f"/api/scans/{sid}/export").text,
             app_client.get(f"/api/scans/{sid}/report?format=html").text]
    for page in pages:
        assert "Reproduce: curl" in page
        assert secret not in page and token not in page


def test_old_findings_are_redacted_on_the_way_out(app_client):
    e = _eng(app_client, "Old", ["oldleak.test"])
    sid = _scan("oldleak.test", e["id"], ["nuclei"], auth=["X-Api-Key: supersecretkey"],
                findings=[("nuclei", _f("oldleak.test", "x", evidence="-H 'X-Api-Key: supersecretkey'"))])
    for path in ("export?format=json", "export?format=csv", "report?format=html"):
        body = app_client.get(f"/api/scans/{sid}/{path}").text
        assert "supersecretkey" not in body and "X-Api-Key" in body


def test_redact_text_leaves_short_values_alone():
    assert webauth.redact_text("status 1 of 12", ["Cookie: a=1; b=12"]) == "status 1 of 12"


@pytest.fixture()
def offset(monkeypatch):
    def set_(minutes):
        monkeypatch.setattr(config.get_settings(), "utc_offset_minutes", minutes)
    return set_


def test_engagement_days_follow_the_pc(offset, monkeypatch):
    class Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return dt.datetime(2026, 12, 31, 22, 30, tzinfo=dt.timezone.utc).astimezone(tz)
    monkeypatch.setattr(scope, "dt", SimpleNamespace(datetime=Clock, date=dt.date))
    ends, starts = Engagement(active=True, end_date=dt.date(2026, 12, 31)), Engagement(active=True, start_date=dt.date(2027, 1, 1))
    offset(120)   # 00:30 on 1 January in South Africa
    assert not scope.engagement_is_current(ends) and scope.engagement_is_current(starts)
    offset(0)
    assert scope.engagement_is_current(ends) and not scope.engagement_is_current(starts)


def test_report_times_say_their_zone(offset):
    offset(120)
    assert reporting._fmt("2026-12-23T14:00:00+00:00") == "23 Dec 2026, 16:00 (UTC+02:00)"
    assert reporting._fmt("2026-12-23T14:00:00") == "23 Dec 2026, 16:00 (UTC+02:00)"
    offset(0)
    assert reporting._fmt("2026-12-23T14:00:00+00:00") == "23 Dec 2026, 14:00 (UTC)"


def test_schedule_keeps_its_rhythm():
    t = dt.datetime(2026, 12, 1, 9, 0, tzinfo=dt.timezone.utc)
    h = lambda n: dt.timedelta(hours=n)  # noqa: E731
    assert scheduler.next_run(t, 24, t + dt.timedelta(minutes=1)) == t + h(24)
    assert scheduler.next_run(t, 24, t + h(24 * 3 + 5)) == t + h(24 * 4)
    assert scheduler.next_run(t, 24, t + h(24)) == t + h(48)


def test_one_broken_schedule_does_not_block_the_rest(app_client, monkeypatch):
    _eng(app_client, "S1", ["sched-a.test", "sched-b.test"])
    ids = [app_client.post("/api/schedules", json={"target": t, "engines": ["httpx"], "start_now": True}).json()["id"]
           for t in ("sched-a.test", "sched-b.test")]
    from elucetic import api
    real = api._validate_scan

    def broken(body, s):
        if body.target == "sched-a.test":
            raise RuntimeError("boom")
        return real(body, s)
    monkeypatch.setattr(api, "_validate_scan", broken)
    fired = scheduler.run_due_schedules(now=utcnow() + dt.timedelta(seconds=5))
    assert ids[1] in [f["schedule_id"] for f in fired] and ids[0] not in [f["schedule_id"] for f in fired]
    with session_scope() as s:
        assert s.query(AuditEvent).filter_by(entity="schedule", entity_id=str(ids[0]), decision="failed").count() == 1


def test_schedule_at_the_client_cap_comes_back_soon(app_client, monkeypatch):
    _eng(app_client, "Cap", ["sched-cap.test"])
    sid = app_client.post("/api/schedules", json={"target": "sched-cap.test", "engines": ["httpx"], "start_now": True}).json()["id"]
    from elucetic import api
    monkeypatch.setattr(config.get_settings(), "max_active_scans_per_client", 1)
    monkeypatch.setattr(api, "_client_active_scans", lambda *_: 1)
    now = utcnow() + dt.timedelta(seconds=5)
    assert sid not in [f["schedule_id"] for f in scheduler.run_due_schedules(now=now)]
    with session_scope() as s:
        sch = s.get(Schedule, sid)
        assert scheduler._aware(sch.next_run_at) == now + dt.timedelta(minutes=15) and sch.last_run_at is None


def test_sleep_is_not_mistaken_for_dead_workers():
    w = orchestrator.SleepWatch()
    assert not w.just_woke(wall=1000, mono=10)
    assert not w.just_woke(wall=1060, mono=70)
    assert w.just_woke(wall=1060 + 28800, mono=130)        # clock jumped: asleep for 8 hours
    assert not w.just_woke(wall=1120 + 28800, mono=190)    # and back to normal
    assert w.just_woke(wall=1120 + 30000, mono=1390)       # no check for 20 minutes


def test_slow_tool_is_not_remembered_as_missing(tmp_path, monkeypatch):
    import subprocess
    exe = tmp_path / "nmap"
    exe.write_text("#!/bin/sh\necho 'Nmap version 7.95'\n")
    exe.chmod(0o755)
    e, real = get_engine("nmap"), subprocess.run

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("nmap", 15)
    monkeypatch.setattr("elucetic.engines.base.subprocess.run", slow)
    assert e._probe_version(exe) is None
    monkeypatch.setattr("elucetic.engines.base.subprocess.run", real)
    assert e._probe_version(exe) == "7.95"


def test_ipv6_targets(tmp_path):
    ctx = EngineContext(target="2001:db8::1", host="2001:db8::1", is_ip=True, options={}, workdir=tmp_path, wordlist=tmp_path)
    assert ctx.base_urls() == ["https://[2001:db8::1]", "http://[2001:db8::1]"]
    assert get_engine("sslyze")._https_endpoints(ctx) == ["[2001:db8::1]:443"]
    cmd = get_engine("nmap").build_command(ctx, tmp_path / "nmap")
    assert "-6" in cmd and cmd[-1] == "2001:db8::1"


def test_recurring_issue_gets_one_ticket(app_client, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "_http_post", lambda url, *a: sent.append(url) or 201)
    s = SimpleNamespace(jira_url="https://j.test", jira_user="u", jira_token="t", jira_project="P", notify_timeout_seconds=1,
                        ado_org_url="https://a.test", ado_project="P", ado_pat="p")
    f = [{"id": 1, "key": "k" * 64, "severity": "high", "title": "T", "target": "x", "matched_at": "", "cve": "", "description": ""}]
    assert notify._open_jira(s, f + f) == 1 and notify._open_jira(s, f) == 0
    assert notify._open_ado(s, f) == 1 and notify._open_ado(s, f) == 0
    assert len(sent) == 2


def test_failed_ticket_is_tried_again(app_client, monkeypatch):
    f = [{"id": 1, "key": "z" * 64, "severity": "high", "title": "T", "target": "x", "matched_at": "", "cve": "", "description": ""}]
    s = SimpleNamespace(jira_url="https://j.test", jira_user="u", jira_token="t", jira_project="P", notify_timeout_seconds=1)
    monkeypatch.setattr(notify, "_http_post", lambda *a: 500)
    assert notify._open_jira(s, f) == 0
    monkeypatch.setattr(notify, "_http_post", lambda *a: 201)
    assert notify._open_jira(s, f) == 1


def test_exploit_action_that_crashes_ends_as_failed(app_client, engagement, monkeypatch):
    from elucetic import exploit_runner

    with session_scope() as s:
        run = ExploitRun(tool="metasploit", action="auxiliary/x", target="target.test", engagement_id=engagement["id"])
        s.add(run)
        s.flush()
        rid = run.id

    def boom(*a, **k):
        raise OSError("cannot start")
    monkeypatch.setattr(exploit_runner, "run_process", boom)
    monkeypatch.setattr(exploit_runner, "get_executor", lambda t: SimpleNamespace(
        locate=lambda d: "/x", build_command=lambda *a: ["x"]))
    exploit_runner.run_exploit(rid)
    r = app_client.get(f"/api/exploit/runs/{rid}").json()
    assert r["status"] == "failed" and "cannot start" in r["error"]


def test_health_counts_running_work(app_client, engagement):
    before = app_client.get("/api/system/health").json()["jobs_active"]
    with session_scope() as s:
        sc = Scan(target="target.test", engines=["nmap"], status="running")
        s.add(sc)
        s.flush()
        sid = sc.id
    assert app_client.get("/api/system/health").json()["jobs_active"] == before + 1
    with session_scope() as s:
        s.get(Scan, sid).status = "completed"


def test_engagement_end_before_start_is_refused(app_client):
    e = _eng(app_client, "Dates", ["dates.test"], start_date="2027-01-10")
    assert app_client.patch(f"/api/engagements/{e['id']}", json={"end_date": "2027-01-09"}).status_code == 422


def test_loopback_target_warns_inside_docker(app_client, monkeypatch):
    from elucetic import api
    _eng(app_client, "Loop", ["localhost", "127.0.0.0/8"])
    monkeypatch.setattr(api, "_in_container", lambda: True)
    w = app_client.post("/api/scans/preflight", json={"target": "http://localhost:8080", "engines": ["httpx"]}).json()["warnings"]
    assert any("not this PC" in x for x in w)


def test_only_web_references_become_links():
    data = {"scan": {"target": "x", "engines": [], "runs": []}, "findings": [{
        "severity": "high", "title": "T", "target": "x", "engine": "nuclei", "review_status": "open",
        "references": ["javascript:alert(1)", "https://ok.test/a"]}], "assets": [], "version": "x"}
    html = reporting.build_html(data)
    assert 'href="javascript' not in html and 'href="https://ok.test/a"' in html


def test_issue_found_through_two_targets_is_listed_once(app_client):
    e = _eng(app_client, "Twice", ["twice.test"])
    ids = {_scan(t, e["id"], ["nuclei"], findings=[("nuclei", _f("twice.test", "dup", title="Seen twice"))])
           for t in ("twice.test", "www.twice.test")}
    with session_scope() as s:
        assert len([f for f in _current_findings(s, None)[0] if f.scan_id in ids]) == 1
