import json
import os
import threading
import time

from fastapi.testclient import TestClient

ALL = ["subfinder", "nmap", "httpx", "nuclei", "ffuf"]


def _by_engine(findings, engine):
    return [f for f in findings if f["engine"] == engine]


# ---- security -------------------------------------------------------------

def test_mutations_require_the_local_token(app_client):
    from elucetic.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765") as bare:
        r = bare.post("/api/engagements", json={"client_name": "x", "authorized_by": "y", "scope": ["a.test"]})
        assert r.status_code == 403


def test_requests_for_other_hosts_are_rejected(app_client):
    r = app_client.get("/api/engagements", headers={"Host": "evil.example:8765"})
    assert r.status_code == 403


def test_other_websites_cannot_reach_the_api(app_client):
    for site in ("cross-site", "same-site"):
        assert app_client.get("/api/engagements", headers={"Sec-Fetch-Site": site}).status_code == 403
    for site in ("same-origin", "none"):
        assert app_client.get("/api/engagements", headers={"Sec-Fetch-Site": site}).status_code == 200
    assert app_client.get("/healthz", headers={"Sec-Fetch-Site": "same-site"}).status_code == 200


def test_csv_cells_cannot_become_spreadsheet_formulas():
    from elucetic.api import _csv_safe

    for evil in ("=HYPERLINK(\"http://x\")", "+1+1", "-2+3", "@SUM(A1)", "\tx", "\rx"):
        assert _csv_safe(evil).startswith("'"), evil
    assert _csv_safe("Open port 443") == "Open port 443" and _csv_safe(None) is None and _csv_safe(7.5) == 7.5


def test_out_of_scope_scan_is_denied_and_audited(app_client, engagement):
    r = app_client.post("/api/scans", json={"target": "not-in-scope.test", "engines": ["nmap"]})
    assert r.status_code == 403
    events = app_client.get("/api/audit").json()
    assert events[0]["decision"] == "denied" and events[0]["target"] == "not-in-scope.test"


def test_intrusive_nuclei_needs_acknowledgement(app_client, engagement):
    body = {"target": "target.test", "engines": ["nuclei"], "options": {"nuclei": {"include_intrusive": True}}}
    assert app_client.post("/api/scans", json=body).status_code == 422


# ---- full pipeline --------------------------------------------------------

def test_full_scan_runs_every_engine_and_chains_httpx_into_nuclei_and_ffuf(app_client, engagement, invocations):
    r = app_client.post("/api/scans", json={"target": "target.test", "engines": ALL})
    assert r.status_code == 201, r.text
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()

    assert scan["status"] == "completed", scan
    assert scan["progress"] == 100
    assert {run["engine"]: run["status"] for run in scan["runs"]} == {e: "completed" for e in ALL}
    assert all(run["tool_version"] for run in scan["runs"])

    findings = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    nmap = {f["title"]: f for f in _by_engine(findings, "nmap")}
    assert nmap["Open port 6379/tcp: redis"]["severity"] == "medium"
    assert "Open port 8081/tcp: blackice-icecap" not in nmap  # closed port ignored

    cve = next(f for f in _by_engine(findings, "nuclei") if f["cve"])
    assert cve["severity"] == "critical" and cve["cvss"] == 9.8 and cve["cve"] == "CVE-2021-41773"

    ffuf = {f["title"]: f["severity"] for f in _by_engine(findings, "ffuf")}
    assert ffuf["/.git/HEAD [200]"] == "high"
    assert ffuf["/admin [403]"] == "info"  # exists, but forbidden
    assert ffuf["/about [200]"] == "info"
    assert ffuf["/.env [301]"] == "info"  # a redirect doesn't prove the file exists

    assert findings[0]["severity"] == "critical"  # sorted worst first

    # Stage 2 must have been fed httpx's live URLs.
    calls = [json.loads(l) for l in invocations.read_text().splitlines() if l]
    nuclei_args = next(c["args"] for c in calls if c["tool"] == "nuclei")
    assert "https://target.test" in nuclei_args and "http://target.test" in nuclei_args

    assets = {a["value"]: a for a in app_client.get("/api/assets").json()}
    assert assets["api.target.test"]["in_scope"] is True
    assert "https://target.test" in assets


def test_sslyze_nonzero_exit_with_clean_report_completes_not_failed(app_client, engagement, monkeypatch):
    # Regression (seen live on rakazo): sslyze exits 1 when a server isn't
    # compliant with its default TLS policy, even though the scan ran and the
    # TLS is clean. The run must complete with zero findings, not fail.
    monkeypatch.setenv("ELUCETIC_FAKE_SSLYZE", "clean_noncompliant")
    r = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "sslyze"]})
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    runs = {run["engine"]: run for run in scan["runs"]}
    assert runs["sslyze"]["status"] == "completed", runs["sslyze"]
    assert runs["sslyze"]["findings_count"] == 0
    assert scan["status"] == "completed"


def test_scan_diff_against_previous_scan(app_client, engagement, invocations):
    s1 = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "nuclei"]}).json()
    s2 = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "nuclei"]}).json()
    # First scan has no baseline, so every finding is "new".
    d1 = app_client.get(f"/api/scans/{s1['id']}/diff").json()
    assert d1["previous_scan"] is None
    assert d1["totals"]["new"] >= 1 and d1["totals"]["still_open"] == 0
    # Second scan's baseline is the first; identical fake output carries over.
    d2 = app_client.get(f"/api/scans/{s2['id']}/diff").json()
    assert d2["previous_scan"]["id"] == s1["id"]
    assert d2["totals"]["new"] == 0 and d2["totals"]["fixed"] == 0
    assert d2["totals"]["still_open"] >= 1


def test_retest_report_renders(app_client, engagement, invocations):
    app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "nuclei"]})
    s2 = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "nuclei"]}).json()
    r = app_client.get(f"/api/scans/{s2['id']}/report?format=retest")
    assert r.status_code == 200 and "Re-test / Verification Report" in r.text


def test_authenticated_scan_sends_headers_but_redacts_the_secret(app_client, engagement, invocations):
    auth = {"bearer": "super-secret-token", "cookie": "session=abc123"}
    r = app_client.post("/api/scans", json={
        "target": "target.test", "engines": ["httpx", "nuclei"], "options": {"auth": auth}})
    assert r.status_code == 201, r.text
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()

    # The headers reached the tools.
    calls = [json.loads(l) for l in invocations.read_text().splitlines() if l]
    httpx_args = next(c["args"] for c in calls if c["tool"] == "httpx")
    assert "Authorization: Bearer super-secret-token" in httpx_args
    assert "Cookie: session=abc123" in httpx_args

    # ...but the secret is nowhere in what the API echoes or stores.
    body = json.dumps(scan)
    assert "super-secret-token" not in body and "abc123" not in body
    assert scan["options"]["auth"] == {"headers": ["Authorization", "Cookie"], "header_count": 2}
    for run in scan["runs"]:
        assert "super-secret-token" not in (run["command"] or "")
        assert "abc123" not in (run["command"] or "")


def test_scan_with_malformed_auth_is_rejected(app_client, engagement):
    r = app_client.post("/api/scans", json={
        "target": "target.test", "engines": ["httpx"],
        "options": {"auth": {"cookie": "a=1\r\nX-Injected: 1"}}})
    assert r.status_code == 422, r.text


def test_settings_overview_exposes_no_secrets(app_client):
    data = app_client.get("/api/settings").json()
    assert set(data) == {"integrations", "notify", "branding", "scale"}
    assert set(data["integrations"]) == {"slack", "webhook", "email", "jira", "ado"}
    assert data["branding"]["company"]  # default "Elucetic"
    assert "accent" in data["branding"] and "logo_set" in data["branding"]
    assert data["scale"]["max_active_scans"] >= 1


def test_integrations_status_and_test_without_config(app_client):
    status = app_client.get("/api/integrations").json()
    assert status["configured"] == {k: False for k in ("slack", "webhook", "email", "jira", "ado")}
    # Nothing configured -> the test endpoint refuses rather than silently no-op.
    assert app_client.post("/api/integrations/test").status_code == 422


def test_download_name_is_filename_safe():
    from elucetic.api import _download_name

    name = _download_name("elucetic", "https://app.example.com:8443/a/b", "abcdef1234567890")
    assert "/" not in name and ":" not in name and '"' not in name
    assert name.startswith("elucetic-") and name.endswith("-abcdef12")
    # A target that slugs to nothing still yields a usable name.
    assert _download_name("elucetic", "", "xy").startswith("elucetic-scan-")
    assert _download_name("elucetic", "///", "xy").startswith("elucetic-scan-")


def test_findings_list_keeps_most_severe_when_capped(app_client, engagement, invocations):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ALL}).json()
    # Capped at one row: it must be the most severe finding, which proves the
    # severity ranking is applied before the limit, not after it.
    one = app_client.get(f"/api/findings?scan_id={scan['id']}&limit=1").json()
    assert len(one) == 1 and one[0]["severity"] == "critical"


def test_ip_target_skips_subfinder_but_completes(app_client, engagement):
    r = app_client.post("/api/scans", json={"target": "10.0.0.5", "engines": ["subfinder", "nmap"]})
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    runs = {run["engine"]: run["status"] for run in scan["runs"]}
    assert runs == {"subfinder": "skipped", "nmap": "completed"}
    assert scan["status"] == "completed"


def test_missing_tool_marks_scan_partial_not_hung(app_client, engagement):
    tools = os.environ["ELUCETIC_TOOLS_DIR"]
    hidden = os.path.join(tools, "ffuf.hidden")
    os.rename(os.path.join(tools, "ffuf"), hidden)
    try:
        r = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap", "ffuf"]})
        scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    finally:
        os.rename(hidden, os.path.join(tools, "ffuf"))
    runs = {run["engine"]: run for run in scan["runs"]}
    assert runs["ffuf"]["status"] == "failed" and "not found" in runs["ffuf"]["error"]
    assert scan["status"] == "partial"


def test_triage_decision_carries_to_the_same_issue_in_a_later_scan(app_client, engagement):
    first = app_client.post("/api/scans", json={"target": "target.test", "engines": ["ffuf"]}).json()
    f = next(x for x in app_client.get(f"/api/findings?scan_id={first['id']}").json() if x["title"].startswith("/about"))
    app_client.patch(f"/api/findings/{f['id']}", json={"review_status": "false_positive", "review_notes": "marketing page"})

    second = app_client.post("/api/scans", json={"target": "target.test", "engines": ["ffuf"]}).json()
    again = next(x for x in app_client.get(f"/api/findings?scan_id={second['id']}").json() if x["title"].startswith("/about"))
    assert again["review_status"] == "false_positive" and again["review_notes"] == "marketing page"
    assert again["first_seen"] == f["first_seen"]


def test_bulk_review(app_client, engagement):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap"]}).json()
    ids = [f["id"] for f in app_client.get(f"/api/findings?scan_id={scan['id']}").json()]
    r = app_client.patch("/api/findings/bulk", json={"ids": ids, "review_status": "accepted_risk"})
    assert r.json()["updated"] == len(ids) > 0


def test_export_csv_and_json(app_client, engagement):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap"]}).json()
    csv_body = app_client.get(f"/api/scans/{scan['id']}/export?format=csv").text
    assert csv_body.splitlines()[0].startswith("severity,title")
    data = app_client.get(f"/api/scans/{scan['id']}/export?format=json").json()
    assert data["scan"]["id"] == scan["id"] and data["findings"]


def test_run_log_is_readable(app_client, engagement):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap"]}).json()
    run = scan["runs"][0] if scan.get("runs") else app_client.get(f"/api/scans/{scan['id']}").json()["runs"][0]
    text = app_client.get(f"/api/scans/{scan['id']}/runs/{run['id']}/log").text
    assert "Connect Scan Timing" in text and "\x1b" not in text


# ---- lifecycle ------------------------------------------------------------

def _queued_scan(target="target.test", engines=("nmap",)):
    from elucetic.db import session_scope
    from elucetic.engines import ENGINE_CLASSES
    from elucetic.models import Engagement, EngineRun, Scan
    from sqlalchemy import select

    with session_scope() as s:
        eng = s.scalars(select(Engagement).where(Engagement.active.is_(True))).first()
        scan = Scan(target=target, engines=list(engines), options={}, engagement_id=eng.id)
        s.add(scan)
        s.flush()
        for e in engines:
            s.add(EngineRun(scan_id=scan.id, engine=e, stage=ENGINE_CLASSES[e].stage))
        return scan.id


def test_stop_kills_running_tools_and_keeps_scan_stopped(app_client, engagement):
    from elucetic.orchestrator import execute_scan

    scan_id = _queued_scan(engines=("nmap", "nuclei"))
    os.environ["FAKE_SLOW"] = "3"
    try:
        t = threading.Thread(target=execute_scan, args=(scan_id,))
        t.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            if app_client.get(f"/api/scans/{scan_id}").json()["status"] == "running":
                break
            time.sleep(0.1)
        time.sleep(0.5)
        app_client.post(f"/api/scans/{scan_id}/stop")
        t.join(timeout=20)
    finally:
        os.environ.pop("FAKE_SLOW", None)
    assert not t.is_alive()
    scan = app_client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "stopped"
    assert all(r["status"] in ("stopped", "completed") for r in scan["runs"])


def test_engagement_revoked_while_queued_blocks_execution(app_client, engagement):
    from elucetic.orchestrator import execute_scan

    scan_id = _queued_scan()
    for e in app_client.get("/api/engagements").json():
        app_client.patch(f"/api/engagements/{e['id']}", json={"active": False})
    execute_scan(scan_id)
    scan = app_client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "failed" and "no active engagement" in scan["error"].lower()
    assert all(r["status"] == "pending" for r in scan["runs"])  # no tool ever ran


def test_orphaned_running_scan_is_recovered(app_client, engagement):
    from elucetic.db import session_scope
    from elucetic.models import Scan
    from elucetic.orchestrator import recover_orphans

    import datetime as dt
    from elucetic.models import utcnow

    scan_id = _queued_scan()
    with session_scope() as s:
        sc = s.get(Scan, scan_id)
        sc.status = "running"
        # Simulate a worker that died: last heartbeat is well past the stale
        # window, so the heartbeat-based reaper reclaims it.
        sc.started_at = sc.heartbeat_at = utcnow() - dt.timedelta(seconds=10_000)
    assert recover_orphans() >= 1
    assert app_client.get(f"/api/scans/{scan_id}").json()["status"] == "interrupted"


def test_health_reports_version(app_client):
    data = app_client.get("/api/system/health").json()
    from elucetic import __version__

    assert data["version"] == __version__ and data["database"] is True


def test_index_injects_token_and_version(app_client):
    html = app_client.get("/").text
    from elucetic import __version__
    from elucetic.main import CSRF_TOKEN

    assert CSRF_TOKEN in html and __version__ in html


def test_unreachable_web_target_skips_nuclei_and_ffuf(app_client, engagement, invocations):
    os.environ["FAKE_HTTPX_EMPTY"] = "1"
    os.environ["FAKE_NMAP_FILTERED"] = "1"
    try:
        r = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap", "httpx", "nuclei", "ffuf"]})
        scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    finally:
        os.environ.pop("FAKE_HTTPX_EMPTY", None)
        os.environ.pop("FAKE_NMAP_FILTERED", None)
    runs = {run["engine"]: run for run in scan["runs"]}
    assert runs["nuclei"]["status"] == "skipped" and "no live web service" in runs["nuclei"]["error"]
    assert runs["ffuf"]["status"] == "skipped"
    calls = [json.loads(l)["tool"] for l in invocations.read_text().splitlines() if l]
    assert "nuclei" not in calls and "ffuf" not in calls  # never launched
    findings = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    assert any("unreachable" in f["title"] for f in findings)


def test_localhost_is_handed_to_tools_as_loopback_ip(app_client, invocations):
    r = app_client.post("/api/engagements", json={"client_name": "Lab", "authorized_by": "Me", "scope": ["localhost"]})
    eid = r.json()["id"]
    try:
        app_client.post("/api/scans", json={"target": "localhost", "engines": ["httpx", "nuclei"]})
    finally:
        app_client.patch(f"/api/engagements/{eid}", json={"active": False})
    calls = [json.loads(l) for l in invocations.read_text().splitlines() if l]
    httpx_args = next(c["args"] for c in calls if c["tool"] == "httpx")
    assert httpx_args[httpx_args.index("-u") + 1] == "127.0.0.1"
    nuclei_args = next(c["args"] for c in calls if c["tool"] == "nuclei")
    assert "-nmhe" in nuclei_args  # httpx confirmed it live, so don't give up on errors


def test_without_httpx_stage_two_tries_both_schemes(app_client, engagement, invocations):
    app_client.post("/api/scans", json={"target": "target.test", "engines": ["nuclei"]})
    calls = [json.loads(l) for l in invocations.read_text().splitlines() if l]
    args = next(c["args"] for c in calls if c["tool"] == "nuclei")
    assert "https://target.test" in args and "http://target.test" in args


def test_report_shows_the_elucetic_mark_without_a_company_logo(app_client, engagement):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ["nmap"]}).json()
    html = app_client.get(f"/api/scans/{scan['id']}/report?format=html").text
    assert '<div class="mark"><svg' in html and 'viewBox="-2 0 122 122"' in html
    assert "{_MARK_SVG}" not in html
