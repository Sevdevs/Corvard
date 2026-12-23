"""2.12: exploitability-first prioritisation and tamper-evident evidence.

Tests that tamper with the shared audit chain restore it exactly before they
finish, so the rest of the suite (in any order) still sees an intact chain."""

import datetime as dt
import os
import uuid

import pytest
from sqlalchemy import delete, select, text

from elucetic import integrity, intel
from elucetic.db import get_engine, session_scope
from elucetic.models import AuditEvent, AuditSeal, EvidenceFile, IntelSource, ThreatIntel
from elucetic.priority import assess


# ---- helpers --------------------------------------------------------------

def _kev_doc(*cves, ransomware=(), version="2026.12.11"):
    return {"catalogVersion": version, "dateReleased": "2026-12-11T00:00:00Z", "count": len(cves),
            "vulnerabilities": [{
                "cveID": c, "vendorProject": "v", "product": "p", "vulnerabilityName": f"{c} flaw",
                "dateAdded": "2024-01-02", "shortDescription": "", "requiredAction": "Patch",
                "dueDate": "2024-01-23", "knownRansomwareCampaignUse": "Known" if c in ransomware else "Unknown",
            } for c in cves]}


class FakeFeeds:
    """Stands in for the network: serves a KEV document and EPSS scores and
    records every URL requested."""

    def __init__(self, kev=None, epss=None):
        self.kev = kev if kev is not None else _kev_doc("CVE-2014-0160", ransomware=("CVE-2014-0160",))
        self.epss = epss or {}
        self.calls = []

    def __call__(self, url, timeout):
        self.calls.append(url)
        if "known_exploited" in url:
            if isinstance(self.kev, Exception):
                raise self.kev
            return self.kev
        from urllib.parse import parse_qs, urlsplit
        cves = parse_qs(urlsplit(url).query)["cve"][0].split(",")
        return {"status": "OK", "status-code": 200, "total": 0, "offset": 0, "limit": 100,
                "data": [{"cve": c, "epss": f"{self.epss[c][0]:.9f}", "percentile": f"{self.epss[c][1]:.9f}",
                          "date": "2026-12-10"} for c in cves if c in self.epss]}


def _intel_row(cve):
    with session_scope() as s:
        r = s.get(ThreatIntel, cve)
        return None if r is None else {"in_kev": r.in_kev, "ransomware": r.kev_ransomware, "epss": r.epss,
                                       "pct": r.epss_percentile, "checked": r.epss_checked_at}


def _scan(app_client, target="target.test", engines=("httpx", "sslyze")):
    r = app_client.post("/api/scans", json={"target": target, "engines": list(engines)})
    assert r.status_code == 201, r.text
    return app_client.get(f"/api/scans/{r.json()['id']}").json()


def _f(**kw):
    base = {"id": 1, "severity": "medium", "cvss": None, "cve": "", "review_status": "open", "finding_key": "k"}
    base.update(kw)
    return base


# ---- intel: CVE extraction and feeds ---------------------------------------

def test_extract_cves_normalises_and_dedupes():
    assert intel.extract_cves("cve-2021-41773, CVE-2021-41773 and CVE-2014-0160") == ["CVE-2021-41773", "CVE-2014-0160"]
    assert intel.extract_cves("") == [] and intel.extract_cves(None) == []


def test_kev_refresh_parses_catalog(app_client):
    feeds = FakeFeeds(kev=_kev_doc("CVE-2014-0160", "CVE-2021-41773", ransomware=("CVE-2021-41773",)))
    r = intel.refresh_kev(feeds)
    assert r == {"ok": True, "entries": 2, "version": "2026.12.11"}
    assert _intel_row("CVE-2021-41773")["in_kev"] and _intel_row("CVE-2021-41773")["ransomware"]
    assert _intel_row("CVE-2014-0160")["in_kev"] and not _intel_row("CVE-2014-0160")["ransomware"]
    with session_scope() as s:
        src = s.get(IntelSource, "kev")
        assert src.entries == 2 and src.last_error == "" and src.last_success_at is not None


def test_kev_failure_keeps_cache_and_records_error(app_client):
    intel.refresh_kev(FakeFeeds(kev=_kev_doc("CVE-2021-41773")))
    for bad in (OSError("network down"), {"not": "a catalog"}, {"vulnerabilities": []}):
        r = intel.refresh_kev(FakeFeeds(kev=bad))
        assert r["ok"] is False and r["error"]
        assert _intel_row("CVE-2021-41773")["in_kev"], "a failed fetch must never wipe the cache"
    with session_scope() as s:
        assert s.get(IntelSource, "kev").last_error


def test_cve_removed_from_kev_is_no_longer_flagged(app_client):
    intel.refresh_kev(FakeFeeds(kev=_kev_doc("CVE-2014-0160", "CVE-2021-41773")))
    intel.refresh_kev(FakeFeeds(kev=_kev_doc("CVE-2014-0160")))
    assert not _intel_row("CVE-2021-41773")["in_kev"]
    assert _intel_row("CVE-2014-0160")["in_kev"]


def test_epss_batches_parses_and_respects_freshness(app_client):
    cves = [f"CVE-2099-{10000 + i}" for i in range(150)]
    feeds = FakeFeeds(epss={cves[0]: (0.97, 0.999), cves[120]: (0.0004, 0.12)})
    r = intel.refresh_epss(cves, fetch=feeds, force=True)
    assert r == {"ok": True, "requested": 150, "scored": 2}
    assert len(feeds.calls) == 2, "150 CVEs must go in two requests of at most 100"
    assert all(len(u.split("cve=")[1].split("&")[0].split(",")) <= 100 for u in feeds.calls)
    assert _intel_row(cves[0])["epss"] == pytest.approx(0.97) and _intel_row(cves[0])["pct"] == pytest.approx(0.999)
    # Unscored CVEs are marked checked (not re-requested every tick).
    assert _intel_row(cves[5])["epss"] is None and _intel_row(cves[5])["checked"] is not None
    again = FakeFeeds()
    assert intel.refresh_epss(cves, fetch=again)["requested"] == 0 and again.calls == []
    assert intel.refresh_epss(cves, fetch=again, force=True)["requested"] == 150


def test_epss_error_response_is_recorded(app_client):
    def broken(url, timeout):
        return {"status": "error", "message": "rate limited"}

    r = intel.refresh_epss(["CVE-2099-99999"], fetch=broken, force=True)
    assert r["ok"] is False
    with session_scope() as s:
        assert "EPSS" in s.get(IntelSource, "epss").last_error


def test_refresh_all_respects_disable(app_client, monkeypatch):
    off = intel.get_settings().model_copy(update={"intel_enabled": False})
    monkeypatch.setattr(intel, "get_settings", lambda: off)
    feeds = FakeFeeds()
    assert intel.refresh_all(force=True, fetch=feeds) == {"enabled": False}
    assert feeds.calls == []


# ---- priority rules (pure) ------------------------------------------------

def test_tiers_follow_the_documented_rules():
    assert assess(_f(severity="info"), {}, None)["tier"] == "P4"
    assert assess(_f(severity="low"), {}, None)["tier"] == "P4"
    assert assess(_f(severity="medium"), {}, None)["tier"] == "P3"
    assert assess(_f(severity="high"), {}, None)["tier"] == "P2"
    assert assess(_f(severity="critical"), {}, None)["tier"] == "P2"
    epss = {"CVE-2099-10001": {"cve": "CVE-2099-10001", "in_kev": False, "epss": 0.05, "epss_percentile": 0.9}}
    assert assess(_f(severity="low", cve="CVE-2099-10001"), epss, None)["tier"] == "P3"
    epss["CVE-2099-10001"]["epss"] = 0.2
    assert assess(_f(severity="low", cve="CVE-2099-10001"), epss, None)["tier"] == "P2"
    kev = {"CVE-2099-10002": {"cve": "CVE-2099-10002", "in_kev": True, "kev_ransomware": True,
                          "kev_date_added": "2024-01-02", "epss": None}}
    p = assess(_f(severity="info", cve="CVE-2099-10002"), kev, None)
    assert p["tier"] == "P1" and p["signals"]["kev"] and p["signals"]["ransomware"]
    assert any("Known Exploited" in r and "ransomware" in r for r in p["reasons"])


def _run(tool, action="a", finding_id=1, finished="2026-12-11T10:00:00+00:00"):
    return {"finding_id": finding_id, "tool": tool, "action": action, "finished_at": finished}


def test_confirmed_exploit_is_p1_and_explained():
    ev = {"confirmed": {"metasploit": _run("metasploit", "auxiliary/scanner/ssl/openssl_heartbleed")}}
    p = assess(_f(severity="low"), {}, ev)
    assert p["tier"] == "P1" and p["signals"]["exploit_confirmed"]
    assert p["reasons"][0].startswith("Exploitation confirmed by Metasploit") and "on this finding" in p["reasons"][0]
    p2 = assess(_f(id=2, severity="low"), {}, ev)
    assert "earlier sighting" in p2["reasons"][0]


def test_unconfirmed_attempt_is_noted_but_does_not_lower_priority():
    ev = {"not_confirmed": {"zap": _run("zap", "active scan", finished=None)}}
    p = assess(_f(severity="high"), {}, ev)
    assert p["tier"] == "P2" and any("did not confirm" in r and "not proof" in r for r in p["reasons"])


def test_zap_verification_is_strong_evidence_but_not_exploitation():
    """A ZAP active scan confirms serious alerts at a URL (e.g. a missing
    header, an outdated server banner). That must not be reported as
    exploitation or forced to P1."""
    p = assess(_f(severity="low"), {}, {"confirmed": {"zap": _run("zap", "active scan")}})
    assert p["tier"] == "P2" and p["signals"]["scan_verified"] and not p["signals"]["exploit_confirmed"]
    assert p["reasons"][0].startswith("OWASP ZAP's active scan verified serious vulnerabilities at this location")
    q = assess(_f(severity="low"), {}, {"confirmed": {"zap": _run("zap", "spider + active scan")}})
    assert q["reasons"][0].startswith("OWASP ZAP's spider + active scan verified")
    assert not any("Exploitation confirmed" in r for r in p["reasons"])
    assert p["score"] == assess(_f(severity="low"), {}, None)["score"] + 20


def test_metasploit_proof_survives_a_later_zap_run():
    p = assess(_f(severity="medium"), {}, {"confirmed": {
        "metasploit": _run("metasploit", "x", finished="2026-12-01T00:00:00+00:00"),
        "zap": _run("zap", "active scan", finished="2026-12-11T00:00:00+00:00")}})
    assert p["tier"] == "P1" and p["reasons"][0].startswith("Exploitation confirmed by Metasploit")
    assert p["signals"]["exploit_confirmed"] and p["signals"]["scan_verified"]


def test_exploit_evidence_is_kept_per_tool(app_client, engagement):
    """Through the real query: a later ZAP confirmation on the same issue must
    not replace an earlier Metasploit one."""
    from elucetic.models import ExploitRun, Finding
    from elucetic.priority import _exploit_evidence

    scan = _scan(app_client, engines=("httpx", "nuclei"))
    with session_scope() as s:
        f = s.scalars(select(Finding).where(Finding.scan_id == scan["id"])).first()
        key = f.finding_key
        t = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
        for tool, verdict, days in (("metasploit", "confirmed", 0), ("zap", "confirmed", 5),
                                    ("zap", "not_confirmed", 3)):
            s.add(ExploitRun(finding_id=f.id, scan_id=scan["id"], tool=tool, action=f"{tool}-{verdict}",
                             target=f.target, status="completed", verdict=verdict,
                             finished_at=t + dt.timedelta(days=days)))
        s.flush()
        ev = _exploit_evidence(s, {key})[key]
    assert set(ev["confirmed"]) == {"metasploit", "zap"} and set(ev["not_confirmed"]) == {"zap"}
    rows = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    mine = next(r for r in rows if r["finding_key"] == key)
    assert mine["priority"]["tier"] == "P1" and mine["priority"]["signals"]["exploit_confirmed"]


def test_triaged_out_findings_are_excluded():
    for st in ("false_positive", "resolved", "accepted_risk"):
        assert assess(_f(review_status=st, severity="critical"), {}, None) is None
    assert assess(_f(review_status="confirmed"), {}, None)["score"] == assess(_f(), {}, None)["score"] + 5


def test_epss_reason_wording():
    i = {"CVE-2014-0160": {"cve": "CVE-2014-0160", "in_kev": False, "epss": 0.99999, "epss_percentile": 0.99997}}
    p = assess(_f(severity="critical", cve="CVE-2014-0160"), i, None)
    line = next(r for r in p["reasons"] if r.startswith("EPSS"))
    assert "99.999% chance CVE-2014-0160" in line and "higher than 99.997%" in line


# ---- priority through the API ---------------------------------------------

def test_scan_findings_carry_priority_and_kev_makes_p1(app_client, engagement):
    intel.refresh_kev(FakeFeeds(kev=_kev_doc("CVE-2014-0160", ransomware=("CVE-2014-0160",))))
    scan = _scan(app_client)
    rows = app_client.get(f"/api/findings?scan_id={scan['id']}").json()
    hb = next(f for f in rows if "CVE-2014-0160" in (f["cve"] or ""))
    assert hb["priority"]["tier"] == "P1" and hb["priority"]["signals"]["kev"]
    pr = app_client.get(f"/api/priorities?scan_id={scan['id']}").json()
    assert pr["items"][0]["id"] == hb["id"], "the known-exploited finding must rank first"
    assert pr["counts"]["P1"] >= 1 and pr["scope"] == "scan"


def test_confirmed_exploit_promotes_finding_to_p1(app_client, engagement):
    with session_scope() as s:  # no KEV signal, so only the exploit can make it P1
        s.execute(delete(ThreatIntel).where(ThreatIntel.cve == "CVE-2014-0160"))
    scan = _scan(app_client)
    hb = next(f for f in app_client.get(f"/api/findings?scan_id={scan['id']}").json()
              if "CVE-2014-0160" in (f["cve"] or ""))
    assert hb["priority"]["tier"] == "P2"
    plan = app_client.get(f"/api/exploit/plan?scan_id={scan['id']}").json()["plan"]
    row = next(r for r in plan if r["finding_id"] == hb["id"])
    idx = next(i for i, sg in enumerate(row["suggestions"])
               if sg["tool"] == "metasploit" and "heartbleed" in sg["action"])
    run = app_client.post("/api/exploit/launch", json={"finding_id": hb["id"], "suggestion_index": idx,
                                                       "acknowledge_intrusive": True}).json()
    assert run["verdict"] == "confirmed", run
    hb2 = next(f for f in app_client.get(f"/api/findings?scan_id={scan['id']}").json() if f["id"] == hb["id"])
    assert hb2["priority"]["tier"] == "P1" and hb2["priority"]["signals"]["exploit_confirmed"]
    # The confirmation carries to the next sighting of the same issue.
    later = _scan(app_client)
    hb3 = next(f for f in app_client.get(f"/api/findings?scan_id={later['id']}").json()
               if "CVE-2014-0160" in (f["cve"] or ""))
    assert hb3["priority"]["tier"] == "P1" and "earlier sighting" in hb3["priority"]["reasons"][0]


def test_cross_scan_priorities_use_latest_scan_per_target(app_client, engagement):
    target = f"prio-{uuid.uuid4().hex[:8]}.target.test"
    # httpx + nuclei: their findings carry this unique host, so triaging them
    # below can't carry forward onto other tests' findings. (The fake sslyze
    # always reports "target.test", which would share an issue identity.)
    old = _scan(app_client, target=target, engines=("httpx", "nuclei"))
    new = _scan(app_client, target=target, engines=("httpx", "nuclei"))
    new_findings = app_client.get(f"/api/findings?scan_id={new['id']}").json()
    assert new_findings and all(target in f["target"] for f in new_findings), "isolation precondition"

    def mine():
        pr = app_client.get("/api/priorities?limit=1000").json()
        assert pr["scope"] == "latest result per target and tool"
        return [f for f in pr["items"] if f["target"] == target or target in (f["matched_at"] or "")]

    assert mine() and all(f["scan_id"] == new["id"] for f in mine()), "older scans must not be listed"
    # Triage the latest sighting as a false positive: the identical, still-open
    # finding on the older scan must not resurface in its place.
    for f in new_findings:
        app_client.patch(f"/api/findings/{f['id']}", json={"review_status": "false_positive"})
    assert mine() == []
    assert app_client.get(f"/api/findings?scan_id={old['id']}").json(), "old findings still exist, just not listed"


def test_intel_endpoints(app_client, monkeypatch):
    feeds = FakeFeeds(kev=_kev_doc("CVE-2014-0160"), epss={"CVE-2014-0160": (0.9, 0.99)})
    monkeypatch.setattr(intel, "_get_json", feeds)
    r = app_client.post("/api/intel/refresh").json()
    assert r["queued"] is False and r["result"]["kev"]["ok"] is True
    st = app_client.get("/api/intel/status").json()
    assert st["enabled"] is True and st["sources"]["kev"]["entries"] == 1
    assert st["sources"]["kev"]["last_success_at"] and any("known_exploited" in u for u in feeds.calls)


# ---- audit chain ----------------------------------------------------------

def _record(action="test event", details="x"):
    from elucetic import audit

    with session_scope() as s:
        audit.record(s, action, entity="test", details=details)
        s.flush()
        return s.scalars(select(AuditEvent.id).order_by(AuditEvent.id.desc())).first()


def _seal_of(audit_id):
    with session_scope() as s:
        return s.scalar(select(AuditSeal.seq).where(AuditSeal.audit_id == audit_id))


def test_chain_seals_and_verifies(app_client):
    aid = _record()
    integrity.seal_pending()
    v = integrity.verify_chain()
    assert v["ok"] and v["pending"] == 0 and v["entries"] >= 1
    assert _seal_of(aid) == v["head"]["seq"]
    assert integrity.verify_anchor(v["head"]["seq"], v["head"]["hash"])["match"]


def test_altered_event_is_pinpointed_then_restored(app_client):
    aid = _record(details="original")
    integrity.seal_pending()
    seq = _seal_of(aid)
    with session_scope() as s:
        s.get(AuditEvent, aid).details = "rewritten"
    v = integrity.verify_chain()
    assert not v["ok"] and any(p["kind"] == "altered" and p["seq"] == seq for p in v["problems"])
    assert not v["key_mismatch_suspected"], "one edited row must not be blamed on the key"
    with session_scope() as s:
        s.get(AuditEvent, aid).details = "original"
    assert integrity.verify_chain()["ok"]


def test_deleted_seal_is_a_gap_then_restored(app_client):
    _record()
    aid = _record()
    _record()
    integrity.seal_pending()
    seq = _seal_of(aid)
    with session_scope() as s:
        seal = s.get(AuditSeal, seq)
        saved = dict(seq=seal.seq, audit_id=seal.audit_id, prev_hash=seal.prev_hash, hash=seal.hash,
                     sealed_at=seal.sealed_at)
        s.delete(seal)
    v = integrity.verify_chain()
    assert not v["ok"] and any(p["kind"] == "gap" and p["seq"] == seq + 1 for p in v["problems"])
    with session_scope() as s:
        s.add(AuditSeal(**saved))
    assert integrity.verify_chain()["ok"]


def test_deleted_event_is_detected_then_restored(app_client):
    aid = _record(details="to be removed")
    integrity.seal_pending()
    with session_scope() as s:
        ev = s.get(AuditEvent, aid)
        saved = dict(id=ev.id, at=ev.at, action=ev.action, decision=ev.decision, entity=ev.entity,
                     entity_id=ev.entity_id, target=ev.target, details=ev.details)
    with get_engine().begin() as conn:  # an attacker drops the FK check to remove it
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.execute(text("DELETE FROM audit_events WHERE id = :i"), {"i": aid})
            conn.exec_driver_sql("PRAGMA foreign_keys=ON")
        else:
            conn.execute(text("ALTER TABLE audit_seals DROP CONSTRAINT IF EXISTS audit_seals_audit_id_fkey"))
            conn.execute(text("DELETE FROM audit_events WHERE id = :i"), {"i": aid})
    v = integrity.verify_chain()
    assert not v["ok"] and any(p["kind"] == "deleted" and p["audit_id"] == aid for p in v["problems"])
    with session_scope() as s:
        s.add(AuditEvent(**saved))
    if get_engine().dialect.name != "sqlite":
        with get_engine().begin() as conn:
            conn.execute(text("ALTER TABLE audit_seals ADD CONSTRAINT audit_seals_audit_id_fkey "
                              "FOREIGN KEY (audit_id) REFERENCES audit_events (id)"))
    assert integrity.verify_chain()["ok"]


def test_wrong_key_cannot_validate_the_chain(app_client, monkeypatch):
    _record()
    integrity.seal_pending()
    monkeypatch.setattr(integrity, "_key", lambda: b"not-the-real-key-" * 4)
    v = integrity.verify_chain()
    assert not v["ok"] and v["problem_count"] == v["entries"]
    assert v["key_mismatch_suspected"] and "different evidence key" in v["hint"]


def test_anchor_detects_rewritten_history(app_client):
    _record()
    integrity.seal_pending()
    head = integrity.head()
    assert integrity.verify_anchor(head["seq"], head["hash"])["match"]
    assert not integrity.verify_anchor(head["seq"] + 10_000, head["hash"])["found"]
    assert not integrity.verify_anchor(head["seq"], "z" * 64)["match"]  # not hex: rejected cleanly
    with session_scope() as s:
        s.get(AuditSeal, head["seq"]).hash = "f" * 64
    r = integrity.verify_anchor(head["seq"], head["hash"])
    assert r["found"] and not r["match"] and "rewritten" in r["detail"]
    with session_scope() as s:
        s.get(AuditSeal, head["seq"]).hash = head["hash"]
    assert integrity.verify_chain()["ok"]


@pytest.mark.skipif("postgresql" not in os.environ.get("ELUCETIC_DATABASE_URL", ""),
                    reason="needs two concurrent writers; SQLite serialises them, so it cannot happen there")
def test_late_committed_event_is_sealed_next_pass_not_flagged(app_client):
    """An event with a lower id that commits after a higher one was sealed
    is appended to the chain on the next pass, never reported as tampering."""
    integrity.seal_pending()
    with session_scope() as s:
        low = AuditEvent(action="late", entity="test")
        s.add(low)
        s.flush()
        late_id = low.id
        _record(details="committed first")  # separate transaction, higher id
        integrity.seal_pending()            # seals the higher id; ours is uncommitted
    assert integrity.verify_chain()["ok"]
    assert integrity.seal_pending() >= 1 and _seal_of(late_id) is not None
    assert integrity.verify_chain()["ok"]


def test_key_file_is_private_and_stable(app_client):
    s = integrity.get_settings()
    if s.evidence_key:
        pytest.skip("key supplied via environment")
    integrity._key()
    path = s.data_dir / "evidence.key"
    assert path.is_file()
    if os.name != "nt":
        assert (path.stat().st_mode & 0o777) == 0o600
    first = integrity._key()
    integrity._key_cache.clear()
    assert integrity._key() == first
    assert len(integrity.key_fingerprint()) == 16


# ---- evidence files -------------------------------------------------------

def _evidence_files(scan_id):
    with session_scope() as s:
        return s.scalars(select(EvidenceFile).where(EvidenceFile.scan_id == scan_id)).all()


def test_scan_evidence_recorded_and_tampering_detected(app_client, engagement):
    scan = _scan(app_client, engines=("httpx", "nuclei", "gowitness"))
    files = _evidence_files(scan["id"])
    assert files and any(f.path.endswith(".png") for f in files)
    r = app_client.get(f"/api/scans/{scan['id']}/evidence").json()
    assert r["recorded"] and r["ok"] and r["sealed"] and r["files"] == len(files)

    runs = integrity.get_settings().runs_dir
    target = next(f for f in files if f.path.endswith("nuclei.jsonl"))
    p = runs / target.path
    original = p.read_bytes()
    p.write_bytes(original + b'{"forged": true}\n')
    r = app_client.get(f"/api/scans/{scan['id']}/evidence").json()
    assert not r["ok"] and any(x["kind"] == "modified" and x["path"] == target.path for x in r["problems"])

    # Re-hashing the row to match the forged file is caught by the sealed manifest.
    forged_sha, forged_size = integrity._hash_file(p)
    with session_scope() as s:
        row = s.get(EvidenceFile, target.id)
        saved = (row.sha256, row.bytes)
        row.sha256, row.bytes = forged_sha, forged_size
    r = app_client.get(f"/api/scans/{scan['id']}/evidence").json()
    assert not r["ok"] and any(x["kind"] == "records_altered" for x in r["problems"])

    with session_scope() as s:
        row = s.get(EvidenceFile, target.id)
        row.sha256, row.bytes = saved
    p.write_bytes(original)
    p.rename(p.with_suffix(".moved"))
    r = app_client.get(f"/api/scans/{scan['id']}/evidence").json()
    assert any(x["kind"] == "missing" for x in r["problems"])
    assert any(w["kind"] == "unrecorded" for w in r["warnings"])
    p.with_suffix(".moved").rename(p)
    assert app_client.get(f"/api/scans/{scan['id']}/evidence").json()["ok"]


def test_evidence_recording_is_idempotent(app_client, engagement):
    scan = _scan(app_client, engines=("httpx",))
    before = len(_evidence_files(scan["id"]))
    r = integrity.record_evidence(scan_id=scan["id"])
    assert r["recorded"] is False and len(_evidence_files(scan["id"])) == before


def test_exploit_evidence_excludes_zap_home(app_client, engagement):
    scan = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "ffuf"]}).json()
    plan = app_client.get(f"/api/exploit/plan?scan_id={scan['id']}").json()["plan"]
    fid, idx = next((r["finding_id"], i) for r in plan for i, sg in enumerate(r["suggestions"]) if sg["tool"] == "zap")
    run = app_client.post("/api/exploit/launch", json={"finding_id": fid, "suggestion_index": idx,
                                                       "acknowledge_intrusive": True}).json()
    ev = app_client.get(f"/api/exploit/runs/{run['id']}/evidence").json()
    assert ev["recorded"] and ev["ok"]
    with session_scope() as s:
        paths = s.scalars(select(EvidenceFile.path).where(EvidenceFile.exploit_run_id == run["id"])).all()
    assert any(p.endswith("zap.xml") for p in paths) and not any("/zaphome/" in p for p in paths)


def test_collect_skips_zap_home_but_keeps_the_report(tmp_path):
    (tmp_path / "zaphome" / "session").mkdir(parents=True)
    (tmp_path / "zaphome" / "config.xml").write_text("<config/>")
    (tmp_path / "zaphome" / "session" / "db.data").write_bytes(b"\0" * 64)
    (tmp_path / "zap.xml").write_text("<OWASPZAPReport/>")
    (tmp_path / "console.log").write_text("done")
    names = sorted(p.relative_to(tmp_path).as_posix() for p in integrity._collect(tmp_path))
    assert names == ["console.log", "zap.xml"]


# ---- reports and integrity endpoints ---------------------------------------

def test_reports_carry_fix_first_and_integrity(app_client, engagement):
    intel.refresh_kev(FakeFeeds(kev=_kev_doc("CVE-2014-0160")))
    scan = _scan(app_client)
    html = app_client.get(f"/api/scans/{scan['id']}/report?format=html").text
    assert "Fix first" in html and "Known Exploited Vulnerabilities" in html
    assert "Evidence integrity" in html and "Chain anchor" in html and "verified unchanged" in html
    head = integrity.head()
    assert f"entry #{head['seq']}" in html and head["hash"] in html, "the report must print the current head"
    assert app_client.post("/api/integrity/anchor", json={"seq": head["seq"], "hash": head["hash"]}).json()["match"]
    with session_scope() as s:  # issuing the report is itself on the record
        assert s.scalars(select(AuditEvent).where(AuditEvent.action == "report generated",
                                                  AuditEvent.entity_id == scan["id"])).first()
    docx = app_client.get(f"/api/scans/{scan['id']}/report?format=docx")
    assert docx.status_code == 200 and docx.content[:2] == b"PK"
    retest = app_client.get(f"/api/scans/{scan['id']}/report?format=retest").text
    assert "Evidence integrity" in retest


def test_integrity_endpoints(app_client):
    _record()
    r = app_client.post("/api/integrity/seal").json()
    assert r["sealed"] >= 1 and r["head"]["seq"] >= 1
    v = app_client.get("/api/integrity").json()
    assert v["ok"] and v["pending"] == 0 and v["head"] == {"seq": r["head"]["seq"], "hash": r["head"]["hash"]}
    bad = app_client.post("/api/integrity/anchor", json={"seq": 1, "hash": "nothex"}).json()
    assert bad["match"] is False
