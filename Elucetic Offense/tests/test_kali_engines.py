"""The Kali-sourced engines: whatweb, nikto, wafw00f.

Each is scope-gated like every other engine (it runs only through the
orchestrator, which checks the engagement), parses its tool's real output
shape, and keeps its findings honest about severity."""

from pathlib import Path

import pytest

from elucetic.engines import ENGINE_CLASSES, get_engine
from elucetic.engines.base import EngineContext, EngineSkip


def ctx(tmp_path, **kw):
    d = dict(target="target.test", host="target.test", is_ip=False, options={},
             workdir=tmp_path, wordlist=Path("wordlists/common.txt"),
             upstream={"live_urls": ["https://target.test"]})
    d.update(kw)
    return EngineContext(**d)


def run_fake(engine_id, tmp_path, **ctxkw):
    """Build the command, run the fake binary it names, then parse."""
    import json
    import os
    import subprocess

    c = ctx(tmp_path, **ctxkw)
    e = get_engine(engine_id)
    tools = Path(os.environ["ELUCETIC_TOOLS_DIR"])
    exe, _ = e.locate(tools)
    assert exe is not None, f"fake {engine_id} not found"
    cmd = e.build_command(c, exe)
    subprocess.run(cmd, cwd=tmp_path, capture_output=True, check=False)
    return e.parse_results(c), cmd


# ---- registry ------------------------------------------------------------

def test_kali_engines_registered_with_sane_stages():
    assert {"whatweb", "wafw00f", "nikto"} <= set(ENGINE_CLASSES)
    assert ENGINE_CLASSES["whatweb"].stage == 2
    assert ENGINE_CLASSES["wafw00f"].stage == 2
    assert ENGINE_CLASSES["nikto"].stage == 3  # after the crawl, with the other scanners
    for eid in ("whatweb", "wafw00f", "nikto"):
        assert ENGINE_CLASSES[eid].needs_web is True


def test_web_engines_fall_back_to_guessing_when_no_httpx(tmp_path):
    # httpx is stage 1; if it found nothing (or didn't run), these stage 2/3
    # web engines still guess http/https like nuclei and ffuf do, rather than
    # silently skipping — so the operator who selected them gets a real result.
    for eid in ("whatweb", "wafw00f", "nikto"):
        c = ctx(tmp_path, target="10.0.0.5", host="10.0.0.5", is_ip=True, upstream={"live_urls": []})
        cmd = get_engine(eid).build_command(c, Path(eid))
        assert any("10.0.0.5" in a for a in cmd)


# ---- whatweb -------------------------------------------------------------

def test_whatweb_parses_tech_and_version_disclosure(tmp_path):
    result, cmd = run_fake("whatweb", tmp_path)
    assert "--log-json=" + str(tmp_path / "whatweb.json") in cmd
    titles = [f.title for f in result.findings]
    assert any(t.startswith("Technologies detected") for t in titles)
    assert any("Version disclosed: X-Powered-By" in t for t in titles)
    tech = next(f for f in result.findings if f.title.startswith("Technologies"))
    assert "nginx 1.24.0" in tech.evidence and "jQuery 1.7.2" in tech.evidence
    assert "Title" not in tech.evidence  # request-only plugins are filtered out
    assert all(f.severity == "info" for f in result.findings)
    assert any(a.kind == "url" for a in result.assets)


def test_whatweb_refuses_intrusive_aggression(tmp_path):
    c = ctx(tmp_path, options={"aggression": 4})
    cmd = get_engine("whatweb").build_command(c, Path("whatweb"))
    assert "--aggression=1" in cmd  # 4 (intrusive) is forced back to stealthy


# ---- wafw00f -------------------------------------------------------------

def test_wafw00f_reports_detected_firewall(tmp_path):
    result, _ = run_fake("wafw00f", tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert "Cloudflare" in f.title and f.severity == "info"


def test_wafw00f_reports_absence_without_overclaiming(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_WAFW00F_NONE", "1")
    result, _ = run_fake("wafw00f", tmp_path)
    f = result.findings[0]
    assert f.title == "No web application firewall detected"
    assert "does not mean the site is unprotected" in f.description


# ---- nikto ---------------------------------------------------------------

def test_nikto_parses_and_grades_findings(tmp_path):
    result, cmd = run_fake("nikto", tmp_path)
    assert "-ssl" in cmd  # https target
    by_title = {f.title: f for f in result.findings}
    # A missing header is only informational...
    header = next(f for f in result.findings if "X-Frame-Options" in f.title)
    assert header.severity == "info"
    # ...a default admin account with shell access is raised to medium...
    account = next(f for f in result.findings if "Default account" in f.title)
    assert account.severity == "medium"
    assert account.cve == "CVE-2017-0001"  # pulled from the message
    # ...and a backup file is a real but minor finding.
    backup = next(f for f in result.findings if "backup" in f.title.lower())
    assert backup.severity == "low"
    assert all(f.severity_source == "Nikto (Elucetic heuristic)" for f in result.findings)


def test_nikto_empty_output_is_not_a_failure(tmp_path):
    (tmp_path / "nikto.json").write_text('{"host":"target.test","vulnerabilities":[]}', encoding="utf-8")
    c = ctx(tmp_path)
    assert get_engine("nikto").produced_valid_output(c) is True
    assert get_engine("nikto").parse_results(c).findings == []


# ---- end to end, through the API (scope-gated like every other engine) ----

def test_kali_engines_run_through_a_scoped_scan(app_client, engagement):
    r = app_client.post("/api/scans", json={
        "target": "target.test", "engines": ["httpx", "whatweb", "wafw00f", "nikto"]})
    assert r.status_code == 201, r.text
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["status"] == "completed", scan
    assert {run["engine"]: run["status"] for run in scan["runs"]} == {
        "httpx": "completed", "whatweb": "completed", "wafw00f": "completed", "nikto": "completed"}
    findings = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    engines = {f["engine"] for f in findings}
    assert {"whatweb", "wafw00f", "nikto"} <= engines
    # The default-admin finding nikto raised is one the operator should see first.
    nikto = [f for f in findings if f["engine"] == "nikto"]
    assert any(f["severity"] == "medium" and "Default account" in f["title"] for f in nikto)


def test_kali_engine_cannot_be_pointed_out_of_scope(app_client, engagement):
    r = app_client.post("/api/scans", json={"target": "not-in-scope.test", "engines": ["whatweb"]})
    assert r.status_code == 403  # the scope gate covers the new engines too
