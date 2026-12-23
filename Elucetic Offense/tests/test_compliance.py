"""Compliance mapping: OWASP Top 10, CWE, ISO 27001, POPIA."""
from elucetic import compliance
from elucetic.db import session_scope
from elucetic.models import Finding


def c(**kw):
    base = {"title": "", "category": "", "description": "", "matched_at": "", "cve": ""}
    base.update(kw)
    return compliance.classify(base)


# ---- classification rules (pure) ------------------------------------------

def test_heartbleed_maps_to_crypto_cwe_iso_and_popia():
    r = c(title="Vulnerable to Heartbleed", cve="CVE-2014-0160")
    assert r["owasp"]["id"] == "A02"
    assert "CWE-125" in r["cwe"]
    assert any(i["id"] == "A.8.24" for i in r["iso27001"])
    assert r["popia"] and "Condition 7" in r["popia"]["condition"]


def test_sql_injection_is_injection_and_popia():
    r = c(title="SQL Injection in login form")
    assert r["owasp"]["id"] == "A03" and "CWE-89" in r["cwe"] and r["popia"]


def test_xss_is_injection():
    r = c(title="Reflected Cross-Site Scripting (XSS)")
    assert r["owasp"]["id"] == "A03" and "CWE-79" in r["cwe"]


def test_exposed_setup_page_is_misconfig_and_popia():
    r = c(title="DVWA Exposed Setup Page")
    assert r["owasp"]["id"] == "A05" and r["popia"]


def test_security_headers_is_misconfig_without_popia():
    r = c(title="Missing Content-Security-Policy header")
    assert r["owasp"]["id"] == "A05" and r["popia"] is None


def test_weak_tls_is_crypto_and_popia():
    r = c(title="Weak TLS protocol accepted: SSL 3.0")
    assert r["owasp"]["id"] == "A02" and r["popia"]


def test_cve_without_rule_falls_back_to_vulnerable_component():
    r = c(title="Acme HTTPd 1.2.3 end-of-life", cve="CVE-2021-41773")
    assert r["owasp"]["id"] == "A06" and "CWE-1395" in r["cwe"] and r["mapped"]
    assert r["popia"] is None


def test_recon_without_signal_is_unmapped():
    r = c(title="Open port 8080", category="recon")
    assert r["mapped"] is False and r["owasp"] is None and r["cwe"] == [] and r["popia"] is None


def test_summary_counts_owasp_and_popia():
    fs = [{"compliance": compliance.classify(x)} for x in (
        {"title": "Heartbleed", "cve": "CVE-2014-0160"},
        {"title": "SQL injection"},
        {"title": "Missing HSTS header"},
        {"title": "just a recon note"},
    )]
    s = compliance.summary(fs)
    assert s["mapped"] == 3 and s["popia"] == 2
    assert {o["id"] for o in s["owasp"]} >= {"A02", "A03", "A05"}
    assert any(i["id"] == "A.8.24" for i in s["iso27001"])


# ---- API + report integration ---------------------------------------------

def _scan(app_client, target="target.test", engines=("httpx", "sslyze")):
    r = app_client.post("/api/scans", json={"target": target, "engines": list(engines)})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _add_heartbleed(scan_id):
    with session_scope() as s:
        s.add(Finding(scan_id=scan_id, engine="sslyze", target="target.test",
                      title="Vulnerable to Heartbleed", severity="critical", cve="CVE-2014-0160",
                      category="tls", description="", evidence="", matched_at="target.test:443",
                      finding_key="hb-key", fingerprint="hb-fp"))
        s.commit()


def test_findings_api_attaches_compliance(app_client, engagement):
    sid = _scan(app_client)
    _add_heartbleed(sid)
    rows = app_client.get(f"/api/findings?scan_id={sid}").json()
    hb = next(f for f in rows if "Heartbleed" in f["title"])
    assert hb["compliance"]["owasp"]["id"] == "A02"
    assert hb["compliance"]["popia"] and "CWE-125" in hb["compliance"]["cwe"]


def test_compliance_endpoint_rolls_up(app_client, engagement):
    sid = _scan(app_client)
    _add_heartbleed(sid)
    summ = app_client.get(f"/api/compliance?scan_id={sid}").json()
    assert summ["popia"] >= 1
    assert any(o["id"] == "A02" for o in summ["owasp"])


def test_report_has_compliance_section(app_client, engagement):
    sid = _scan(app_client)
    _add_heartbleed(sid)
    body = app_client.get(f"/api/scans/{sid}/report?format=html").text
    assert "Compliance mapping" in body and "POPIA" in body and "A02" in body
