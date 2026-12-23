"""Failures the fake tools and SQLite used to hide: scans that wait or go
quiet, odd tool output, triage across scans, rescans and re-tests."""

import datetime as dt

import pytest
from sqlalchemy import select, update

from elucetic.db import session_scope
from elucetic.engines.base import AssetData, EngineResult, FindingData
from elucetic.models import EngineRun, ExploitRun, Finding, Scan, utcnow


def _scan(target, status="completed", engines=("nuclei",), age_minutes=0, run_status="completed", **kw):
    with session_scope() as s:
        when = utcnow() - dt.timedelta(minutes=age_minutes)
        sc = Scan(target=target, engines=list(engines), options=kw.pop("options", {}), status=status, created_at=when, **kw)
        s.add(sc)
        s.flush()
        for e in engines:
            s.add(EngineRun(scan_id=sc.id, engine=e, stage=3, status=run_status))
        return sc.id


def _store(scan_id, engine, *findings, assets=()):
    from elucetic.orchestrator import persist_results

    with session_scope() as s:
        run_id = s.scalar(select(EngineRun.id).where(EngineRun.scan_id == scan_id, EngineRun.engine == engine))
    return persist_results(scan_id, run_id, engine, EngineResult(findings=list(findings), assets=list(assets)))


def _f(target, title="Weak thing", check="weak", **kw):
    return FindingData(title=title, severity="high", target=target, check_id=check, matched_at=f"http://{target}/", **kw)


def _status(scan_id):
    with session_scope() as s:
        return s.get(Scan, scan_id).status


@pytest.fixture()
def requeued(monkeypatch):
    from elucetic import worker

    sent = []
    monkeypatch.setattr(worker.run_scan, "delay", lambda sid: sent.append(sid))
    with session_scope() as s:  # scans other tests left running would count as a live worker
        s.execute(update(Scan).where(Scan.status.in_(("queued", "running"))).values(status="stopped"))
    yield sent
    with session_scope() as s:
        s.execute(update(Scan).where(Scan.status.in_(("queued", "running"))).values(status="stopped"))


def test_a_scan_waiting_its_turn_is_never_interrupted(app_client, requeued):
    from elucetic.orchestrator import reap_stale_scans

    _scan("busy.test", status="running", run_status="running", heartbeat_at=utcnow(), worker_id="other:1")
    waiting = _scan("waiting.test", status="queued", run_status="pending", age_minutes=90)
    reap_stale_scans()
    assert _status(waiting) == "queued" and waiting not in requeued


def test_a_lost_queued_scan_is_queued_again_once(app_client, requeued):
    from elucetic.orchestrator import reap_stale_scans

    lost = _scan("lost.test", status="queued", run_status="pending", age_minutes=90)
    fresh = _scan("fresh.test", status="queued", run_status="pending")
    reap_stale_scans()
    reap_stale_scans()
    assert _status(lost) == "queued"
    assert requeued.count(lost) == 1 and fresh not in requeued


def test_a_quiet_tool_keeps_its_scan_alive(app_client, monkeypatch, tmp_path):
    from elucetic import orchestrator as o

    sid = _scan("quiet.test", status="running", run_status="running", heartbeat_at=utcnow() - dt.timedelta(hours=1))

    def quiet(cmd, *, should_cancel, **kw):
        should_cancel()
        from elucetic.engines.base import ProcessOutcome

        return ProcessOutcome(0, "completed", [])

    monkeypatch.setattr(o, "run_process", quiet)
    monkeypatch.setattr(o, "HEARTBEAT_SECONDS", 0.0)
    beats = []
    monkeypatch.setattr(o, "_heartbeat", lambda s: beats.append(s))
    with session_scope() as s:
        rid = s.scalar(select(EngineRun.id).where(EngineRun.scan_id == sid))
    o._run_engine(sid, rid, "nuclei", "quiet.test", {}, tmp_path, {"live_urls": ["http://quiet.test"]})
    assert beats == [sid]
    with session_scope() as s:
        s.get(Scan, sid).status = "completed"


def test_an_exploit_action_that_lost_its_worker_is_released(app_client):
    from elucetic.orchestrator import reap_stale_scans

    with session_scope() as s:
        old = ExploitRun(tool="zap", action="x", target="t.test", status="running", started_at=utcnow() - dt.timedelta(hours=2))
        new = ExploitRun(tool="zap", action="x", target="t.test", status="running", started_at=utcnow())
        s.add_all([old, new])
        s.flush()
        a, b = old.id, new.id
    reap_stale_scans()
    with session_scope() as s:
        assert s.get(ExploitRun, a).status == "interrupted" and s.get(ExploitRun, b).status == "running"
        s.get(ExploitRun, b).status = "completed"


def test_odd_tool_output_is_kept(app_client):
    sid = _scan("odd.test")
    n = _store(sid, "nuclei", _f("odd.test", title="a\x00b \ud800", evidence="bin\x00ary", references=["x\x00y"], severity_source="s" * 900),
               assets=[AssetData("odd.test", "domain", "nuclei", service="ngi\x00nx")])
    assert n == 1
    row = app_client.get(f"/api/findings?scan_id={sid}").json()[0]
    assert row["title"].startswith("a\ufffdb") and row["evidence"] == "bin\ufffdary" and len(row["severity_source"]) == 200


def test_an_engine_that_breaks_says_why(app_client, engagement, monkeypatch):
    from elucetic import orchestrator as o

    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(o, "persist_results", boom)
    r = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap"]}).json()
    run = app_client.get(f"/api/scans/{r['id']}").json()["runs"][0]
    assert run["status"] == "failed" and "disk full" in run["error"]


def test_triaging_an_issue_removes_it_from_the_open_list(app_client):
    old, new = _scan("triage.test", age_minutes=60), _scan("triage.test")
    _store(old, "nuclei", _f("triage.test"))
    _store(new, "nuclei", _f("triage.test"))

    def listed(status):
        return [f for f in app_client.get(f"/api/findings?q=triage.test&review_status={status}").json()]

    before = app_client.get("/api/findings/summary").json()["by_review_status"]["open"]
    row, = listed("open")
    assert row["scan_id"] == new and row["sightings"] == 2
    app_client.patch(f"/api/findings/{row['id']}", json={"review_status": "false_positive"})
    assert listed("open") == []
    assert len(listed("false_positive")) == 1
    assert app_client.get("/api/findings/summary").json()["by_review_status"]["open"] == before - 1


def test_a_finding_of_an_older_scan_can_be_opened(app_client):
    old, new = _scan("older.test", age_minutes=60), _scan("older.test")
    _store(old, "nuclei", _f("older.test"))
    _store(new, "nuclei", _f("older.test"))
    fid = app_client.get(f"/api/findings?scan_id={old}").json()[0]["id"]
    got = app_client.get(f"/api/findings/{fid}").json()
    assert got["scan_id"] == old and got["priority"] and "compliance" in got
    assert app_client.get("/api/findings/99999999").status_code == 404


def test_rescan_keeps_the_login_and_the_options(app_client, engagement):
    first = app_client.post("/api/scans", json={
        "target": "target.test", "engines": ["httpx"], "options": {"httpx": {"ports": "8443"}, "auth": {"cookie": "session=abc"}}}).json()
    again = app_client.post(f"/api/scans/{first['id']}/rescan", json={})
    assert again.status_code == 201, again.text
    with session_scope() as s:
        a, b = s.get(Scan, first["id"]), s.get(Scan, again.json()["id"])
        assert a.options == b.options and b.options["auth"]["headers"] == ["Cookie: session=abc"]
    assert "abc" not in again.text


def test_rescan_with_intrusive_templates_asks_again(app_client, engagement):
    first = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nuclei"], "acknowledge_intrusive": True,
                                                "options": {"nuclei": {"include_intrusive": True}}}).json()
    assert app_client.post(f"/api/scans/{first['id']}/rescan", json={}).status_code == 422
    assert app_client.post(f"/api/scans/{first['id']}/rescan", json={"acknowledge_intrusive": True}).status_code == 201


def test_a_retest_with_fewer_tools_does_not_claim_fixes(app_client):
    old = _scan("retest.test", engines=("nuclei", "nmap"), age_minutes=60)
    _store(old, "nuclei", _f("retest.test"))
    _store(old, "nmap", _f("retest.test", title="Open port", check="p"))
    new = _scan("retest.test", engines=("nmap",))
    d = app_client.get(f"/api/scans/{new}/diff").json()
    assert [f["title"] for f in d["fixed"]] == ["Open port"]
    assert d["not_retested"] == {"total": 1, "engines": ["nuclei"]}
    page = app_client.get(f"/api/scans/{new}/report?format=retest").text
    assert "Not checked this time" in page


def test_a_failed_scan_is_not_a_baseline(app_client):
    good = _scan("base.test", age_minutes=60)
    _scan("base.test", status="failed", age_minutes=30, run_status="failed")
    new = _scan("base.test")
    assert app_client.get(f"/api/scans/{new}/diff").json()["previous_scan"]["id"] == good


def test_gowitness_gets_the_login_with_its_own_flag(tmp_path):
    from pathlib import Path

    from elucetic.engines import get_engine
    from elucetic.engines.base import EngineContext

    ctx = EngineContext(target="t.test", host="t.test", is_ip=False, options={}, workdir=tmp_path, wordlist=Path("x"),
                        upstream={"live_urls": ["http://t.test"]}, auth_headers=["Cookie: a=b"])
    cmd = get_engine("gowitness").build_command(ctx, Path("gowitness"))
    assert cmd[cmd.index("Cookie: a=b") - 1] == "--chrome-header"


def test_bad_requests_are_refused_not_crashes(app_client):
    r = app_client.post("/api/scans", content='{"x": "\\ud83d", "target": "\\ud83d"}', headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and all("input" not in e for e in r.json()["detail"])


@pytest.mark.parametrize("target,host,is_ip,where", [
    ("web.test", "web.test", False, ["-u", "web.test", "-ports", "80,443"]),
    ("10.0.0.5", "10.0.0.5", True, ["-u", "10.0.0.5", "-ports", "80,443"]),
    ("intranet", "intranet", False, ["-u", "intranet:80,intranet:443"]),
    ("http://web.test:9000/app", "web.test", False, ["-u", "web.test", "-ports", "9000,80,443"]),
    ("nas:9000", "nas", False, ["-u", "nas:9000,nas:80,nas:443"]),
    ("https://web.test:443", "web.test", False, ["-u", "web.test", "-ports", "80,443"]),
])
def test_httpx_probes_the_name_and_port_that_were_typed(tmp_path, target, host, is_ip, where):
    from pathlib import Path

    from elucetic.engines import get_engine
    from elucetic.engines.base import EngineContext

    ctx = EngineContext(target=target, host=host, is_ip=is_ip, options={"ports": "80,443"}, workdir=tmp_path, wordlist=Path("x"))
    cmd = get_engine("httpx").build_command(ctx, Path("httpx"))
    assert cmd[1:1 + len(where)] == where and cmd[1 + len(where)] == "-json"


@pytest.mark.parametrize("value,port", [
    ("host", None), ("host:81", 81), ("http://host:9000/x", 9000), ("http://host", None),
    ("::1", None), ("[::1]:8765", 8765), ("[::1]", None), ("http://host:99999", None), ("host:abc", None), ("", None),
])
def test_target_port(value, port):
    from elucetic.scope import target_port

    assert target_port(value) == port


def _ffuf(tmp_path, *results):
    import json
    from pathlib import Path

    from elucetic.engines import get_engine
    from elucetic.engines.base import EngineContext

    rows = [{"url": "http://t.test" + p, "status": st, "length": ln, "words": w, "lines": 1} for p, st, ln, w in results]
    (tmp_path / "ffuf.json").write_text(json.dumps({"results": rows}))
    ctx = EngineContext(target="t.test", host="t.test", is_ip=False, options={}, workdir=tmp_path, wordlist=Path("x"))
    return [f.title for f in get_engine("ffuf").parse_results(ctx).findings]


def test_a_site_that_refuses_everything_has_no_hidden_paths(tmp_path):
    assert _ffuf(tmp_path, ("/elucetic-nx-b/elucetic-nx-41c", 403, 64, 7), ("/.git/HEAD", 403, 64, 7), ("/api/v1", 403, 64, 7),
                 ("/admin/login", 200, 64, 7), ("/server", 403, 80, 7)) == ["/admin/login [200]", "/server [403]"]


def test_a_catch_all_page_that_repeats_the_address_is_not_a_finding(tmp_path):
    assert _ffuf(tmp_path, ("/elucetic-nx-a", 200, 70, 9), ("/elucetic-nx-c.php", 200, 74, 9), ("/.env", 200, 62, 9),
                 ("/login", 200, 400, 31)) == ["/login [200]"]


def test_refusing_every_dot_path_says_nothing_about_other_paths(tmp_path):
    assert _ffuf(tmp_path, ("/.elucetic-nx-5t", 403, 64, 7), ("/.git/HEAD", 403, 64, 7), ("/admin", 403, 64, 7)) == ["/admin [403]"]


def test_ffuf_asks_for_made_up_paths_before_the_wordlist(tmp_path):
    from pathlib import Path

    from elucetic.engines import get_engine
    from elucetic.engines.base import EngineContext

    words = tmp_path / "list.txt"
    words.write_bytes(b"admin\ncaf\xe9\n")
    ctx = EngineContext(target="t.test", host="t.test", is_ip=False, options={}, workdir=tmp_path, wordlist=words,
                        upstream={"live_urls": ["http://t.test"]})
    get_engine("ffuf").build_command(ctx, Path("ffuf"))
    sent = (tmp_path / "ffuf-words.txt").read_bytes()
    assert sent.startswith(b"elucetic-nx-") and sent.endswith(b"admin\ncaf\xe9\n")
