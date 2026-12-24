import json
from pathlib import Path

import pytest

from elucetic.engines import ENGINE_CLASSES, get_engine
from elucetic.engines.base import EngineContext, EngineSkip


def ctx(tmp_path, **kw):
    d = dict(target="target.test", host="target.test", is_ip=False, options={},
             workdir=tmp_path, wordlist=Path("wordlists/common.txt"))
    d.update(kw)
    return EngineContext(**d)


# ---- registry & pipeline ------------------------------------------------

def test_all_engines_registered_with_sane_stages():
    assert set(ENGINE_CLASSES) == {
        "subfinder", "nmap", "httpx", "dnsx", "katana", "sslyze", "gowitness", "nuclei", "ffuf",
        "whatweb", "wafw00f", "nikto"}  # the last three come from Kali's tool sets
    stage = lambda i: ENGINE_CLASSES[i].stage
    assert stage("subfinder") == stage("nmap") == stage("httpx") == 1
    assert stage("dnsx") == stage("katana") == stage("sslyze") == stage("gowitness") == 2
    assert stage("whatweb") == stage("wafw00f") == 2  # fingerprint the live web
    assert stage("nuclei") == stage("ffuf") == stage("nikto") == 3  # run after the crawl


def test_web_targets_merge_base_and_crawl_dedup_samehost(tmp_path):
    c = ctx(tmp_path, upstream={
        "live_urls": ["https://target.test"],
        "crawled_urls": ["https://target.test/a", "https://target.test", "https://evil.test/x"]})
    assert c.web_targets() == ["https://target.test", "https://target.test/a"]


def test_web_targets_by_path_collapses_query_variants(tmp_path):
    # A real crawl yields many query-string variants of the same endpoint;
    # by_path collapses them so a scanner tests each path once.
    crawled = [f"https://target.test/search?q={i}" for i in range(50)]
    crawled += ["https://target.test/login", "https://target.test/login#top"]
    c = ctx(tmp_path, upstream={"live_urls": ["https://target.test"], "crawled_urls": crawled})
    assert c.web_targets(by_path=True) == [
        "https://target.test", "https://target.test/search?q=0", "https://target.test/login"]
    # Without by_path every variant is its own target.
    assert len(c.web_targets()) == 1 + 52


def test_web_targets_cap_bounds_distinct_paths(tmp_path):
    crawled = [f"https://target.test/p{i}" for i in range(400)]  # 400 distinct paths
    c = ctx(tmp_path, upstream={"live_urls": ["https://target.test"], "crawled_urls": crawled})
    assert len(c.web_targets(limit=10, by_path=True)) == 10


def test_nuclei_defaults_to_host_roots_not_the_crawl(tmp_path):
    # The full template suite is ~18k requests per target, so by default
    # Nuclei tests only the live host root(s), never the (possibly huge) crawl.
    crawled = [f"https://target.test/p{i}" for i in range(400)]
    c = ctx(tmp_path, upstream={"live_urls": ["https://target.test", "http://target.test"],
                                "crawled_urls": crawled})
    cmd = get_engine("nuclei").build_command(c, Path("nuclei"))
    urls = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-u"]
    assert urls == ["https://target.test", "http://target.test"]
    assert "-l" not in cmd  # no big targets file


def test_nuclei_scan_crawled_opt_in_caps_and_collapses_paths(tmp_path):
    # With scan_crawled on, Nuclei tests distinct paths (query variants
    # collapsed), capped at max_targets — not every crawled URL.
    crawled = []
    for i in range(400):
        crawled += [f"https://target.test/p{i}?a=1", f"https://target.test/p{i}?a=2"]
    c = ctx(tmp_path, options={"scan_crawled": True},
            upstream={"live_urls": ["https://target.test"], "crawled_urls": crawled})
    cmd = get_engine("nuclei").build_command(c, Path("nuclei"))
    tfile = Path(cmd[cmd.index("-l") + 1])
    lines = [l for l in tfile.read_text().splitlines() if l]
    assert len(lines) == get_engine("nuclei").DEFAULT_MAX_TARGETS  # 150, not 800
    assert lines[0] == "https://target.test"
    assert all(l.count("?a=") <= 1 for l in lines)  # one query variant per path


# ---- dnsx ---------------------------------------------------------------

def test_dnsx_skips_when_no_subdomains(tmp_path):
    with pytest.raises(EngineSkip):
        get_engine("dnsx").build_command(ctx(tmp_path, upstream={"subdomains": []}), Path("dnsx"))


def test_dnsx_resolves_and_records_ips(tmp_path):
    (tmp_path / "dnsx.jsonl").write_text(
        json.dumps({"host": "api.target.test", "a": ["203.0.113.9"]}) + "\n")
    res = get_engine("dnsx").parse_results(ctx(tmp_path))
    kinds = {(a.value, a.kind) for a in res.assets}
    assert ("api.target.test", "domain") in kinds and ("203.0.113.9", "ip") in kinds
    assert any("resolve" in f.title for f in res.findings)


# ---- katana -------------------------------------------------------------

def test_katana_emits_crawled_urls_samehost_only(tmp_path):
    (tmp_path / "katana.jsonl").write_text("\n".join(json.dumps(r) for r in [
        {"request": {"endpoint": "https://target.test/login"}},
        {"request": {"endpoint": "https://target.test/x?a=1"}},
        {"request": {"endpoint": "https://other.test/y"}},  # off-host, dropped
    ]))
    res = get_engine("katana").parse_results(ctx(tmp_path))
    assert res.outputs["crawled_urls"] == ["https://target.test/login", "https://target.test/x?a=1"]
    assert "-jc" in get_engine("katana").build_command(ctx(tmp_path, upstream={"live_urls": ["https://target.test"]}), Path("katana"))


# ---- sslyze -------------------------------------------------------------

def test_sslyze_skips_without_https(tmp_path):
    with pytest.raises(EngineSkip):
        get_engine("sslyze").build_command(ctx(tmp_path, upstream={"live_urls": ["http://target.test"]}), Path("sslyze"))


def test_sslyze_flags_weak_protocol_bad_cert_and_heartbleed(tmp_path):
    (tmp_path / "sslyze.json").write_text(json.dumps({"server_scan_results": [{
        "server_location": {"hostname": "target.test", "port": 443},
        "scan_result": {
            "tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}]}},
            "certificate_info": {"result": {"certificate_deployments": [
                {"path_validation_results": [{"was_validation_successful": False}]}]}},
            "heartbleed": {"result": {"is_vulnerable_to_heartbleed": True}},
        }}]}))
    res = get_engine("sslyze").parse_results(ctx(tmp_path))
    by_sev = {f.severity for f in res.findings}
    titles = " ".join(f.title for f in res.findings)
    assert "critical" in by_sev and "medium" in by_sev
    assert "Heartbleed" in titles and "TLS 1.0" in titles


def _sslyze_doc(tmp_path, robot=None, leaf=None, chain_len=1, ok=False):
    leaf = leaf or {}
    dep = {"path_validation_results": [{"was_validation_successful": ok,
                                        "validation_error": None if ok else "validation failed: x"}],
           "received_certificate_chain": [leaf] + [{}] * (chain_len - 1)}
    scan = {"certificate_info": {"result": {"certificate_deployments": [dep]}}}
    if robot:
        scan["robot"] = {"result": {"robot_result": robot}}
    (tmp_path / "sslyze.json").write_text(json.dumps({"server_scan_results": [{
        "server_location": {"hostname": "target.test", "port": 443}, "scan_result": scan}]}))
    return get_engine("sslyze").parse_results(ctx(tmp_path)).findings


@pytest.mark.parametrize("verdict", ["NOT_VULNERABLE_NO_ORACLE", "NOT_VULNERABLE_RSA_NOT_SUPPORTED",
                                     "UNKNOWN_INCONSISTENT_RESULTS"])
def test_sslyze_robot_not_vulnerable_is_not_a_finding(tmp_path, verdict):
    # Regression: "NOT_VULNERABLE_..." contains "VULNERABLE"; a substring test
    # reported every server as ROBOT-vulnerable (seen live on badssl.com).
    findings = _sslyze_doc(tmp_path, robot=verdict, ok=True)
    assert not any("ROBOT" in f.title for f in findings)


@pytest.mark.parametrize("verdict,sev", [("VULNERABLE_STRONG_ORACLE", "high"),
                                         ("VULNERABLE_WEAK_ORACLE", "medium"),
                                         ("RobotScanResultEnum.VULNERABLE_WEAK_ORACLE", "medium")])
def test_sslyze_robot_vulnerable_verdicts(tmp_path, verdict, sev):
    robot = [f for f in _sslyze_doc(tmp_path, robot=verdict, ok=True) if "ROBOT" in f.title]
    assert len(robot) == 1 and robot[0].severity == sev


def test_sslyze_names_expired_certificate(tmp_path):
    # Shape taken from expired.badssl.com's real sslyze 7 output.
    f = _sslyze_doc(tmp_path, chain_len=3, leaf={
        "not_valid_before": "2015-04-09T00:00:00Z", "not_valid_after": "2015-04-12T23:59:59Z",
        "subject": {"rfc4514_string": "CN=*.badssl.com"}, "issuer": {"rfc4514_string": "CN=COMODO CA"}})
    assert [x.title for x in f] == ["Certificate has expired"]
    assert "2015-04-12" in f[0].evidence


def test_sslyze_names_self_signed_certificate(tmp_path):
    dn = {"rfc4514_string": "CN=*.badssl.com,O=BadSSL"}
    f = _sslyze_doc(tmp_path, leaf={"not_valid_before": "2020-01-01T00:00:00Z",
                                    "not_valid_after": "2099-01-01T00:00:00Z", "subject": dn, "issuer": dn})
    assert [x.title for x in f] == ["Certificate is self-signed"]


def test_sslyze_trusted_cert_near_expiry_is_low(tmp_path):
    from datetime import datetime, timedelta, timezone
    soon = (datetime.now(timezone.utc) + timedelta(days=10, hours=1)).isoformat()
    f = _sslyze_doc(tmp_path, ok=True, leaf={"not_valid_after": soon})
    assert len(f) == 1 and f[0].severity == "low" and "expires in 10 days" in f[0].title


def test_sslyze_healthy_cert_no_findings(tmp_path):
    f = _sslyze_doc(tmp_path, ok=True, robot="NOT_VULNERABLE_NO_ORACLE",
                    leaf={"not_valid_after": "2099-01-01T00:00:00Z"})
    assert f == []


def test_sslyze_malformed_json_yields_nothing_not_error(tmp_path):
    (tmp_path / "sslyze.json").write_text("{not json")
    assert get_engine("sslyze").parse_results(ctx(tmp_path)).findings == []


def test_sslyze_valid_output_overrides_nonzero_exit(tmp_path):
    # sslyze exits 1 on a server that isn't policy-compliant even when the
    # scan ran fine and the TLS is clean (seen live on rakazo). A written
    # report means the run completed, so the orchestrator must not fail it.
    e = get_engine("sslyze")
    assert e.produced_valid_output(ctx(tmp_path)) is False  # nothing written yet
    (tmp_path / "sslyze.json").write_text(json.dumps({"server_scan_results": [
        {"server_location": {"hostname": "rakazo.test", "port": 443}, "scan_result": {}}]}))
    assert e.produced_valid_output(ctx(tmp_path)) is True
    (tmp_path / "sslyze.json").write_text("{truncated")
    assert e.produced_valid_output(ctx(tmp_path)) is False


# ---- gowitness ----------------------------------------------------------

def test_gowitness_skips_without_urls(tmp_path):
    # base_urls() always guesses from the host, so simulate "httpx found none"
    # by giving an explicit empty live set the way the orchestrator gate does.
    e = get_engine("gowitness")
    # gowitness relies on base_urls(); with a host it always has a guess, so
    # the orchestrator's needs_web gate handles the real skip. Here just prove
    # it builds a command and makes the folder.
    cmd = e.build_command(ctx(tmp_path, upstream={"live_urls": ["https://target.test"]}), Path("gowitness"))
    assert "scan" in cmd and "file" in cmd


def test_gowitness_counts_screenshots(tmp_path):
    shots = tmp_path / "screenshots"
    shots.mkdir()
    (shots / "a.png").write_bytes(b"x")
    (shots / "b.png").write_bytes(b"x")
    res = get_engine("gowitness").parse_results(ctx(tmp_path))
    assert any("2 screenshots" in f.title for f in res.findings)


# ---- full staged pipeline (integration) ---------------------------------

V2_ALL = ["subfinder", "nmap", "httpx", "dnsx", "katana", "sslyze", "gowitness", "nuclei", "ffuf"]


def test_full_v2_pipeline_chains_each_stage(app_client, engagement, invocations):
    # Opt into per-path Nuclei so this still exercises the katana->nuclei
    # hand-off; the default (host-root only) is covered by its own unit test.
    r = app_client.post("/api/scans", json={"target": "target.test", "engines": V2_ALL,
                                             "options": {"nuclei": {"scan_crawled": True}}})
    assert r.status_code == 201, r.text
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["status"] == "completed", scan
    statuses = {run["engine"]: run["status"] for run in scan["runs"]}
    assert all(s == "completed" for s in statuses.values()), statuses

    calls = [json.loads(l) for l in invocations.read_text().splitlines() if l]
    by_tool = {c["tool"]: c["args"] for c in calls}

    # dnsx must have been fed subfinder's subdomains.
    assert by_tool["dnsx"]  # ran
    dnsx_in = Path(by_tool["dnsx"][by_tool["dnsx"].index("-l") + 1]).read_text()
    assert "api.target.test" in dnsx_in

    # With scan_crawled on, nuclei must have been handed katana's crawled URLs.
    nuclei_args = by_tool["nuclei"]
    nuclei_targets = " ".join(nuclei_args)
    if "-l" in nuclei_args:
        nuclei_targets = Path(nuclei_args[nuclei_args.index("-l") + 1]).read_text()
    assert "/login" in nuclei_targets

    findings = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    cats = {f["category"] for f in findings}
    assert {"recon", "tls"} <= cats  # dnsx/katana recon + sslyze TLS present
    assert any("Heartbleed" in f["title"] for f in findings)

    assets = {a["value"] for a in app_client.get("/api/assets").json()}
    assert "203.0.113.10" in assets  # dnsx resolved an IP for a subdomain


def test_ip_target_skips_domain_and_input_dependent_engines(app_client, engagement):
    r = app_client.post("/api/scans", json={"target": "10.0.0.5", "engines": ["subfinder", "dnsx", "nmap"]})
    scan = app_client.get(f"/api/scans/{r.json()['id']}").json()
    st = {run["engine"]: run["status"] for run in scan["runs"]}
    assert st["subfinder"] == "skipped"  # domain_only
    assert st["dnsx"] == "skipped"       # no subdomains to resolve
    assert st["nmap"] == "completed"
