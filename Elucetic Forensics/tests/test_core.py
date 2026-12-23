"""Core: cases and authority, evidence intake, verification, custody chain."""

import hashlib
import os
import stat

from sqlalchemy import select

from tests.conftest import CASE, put
from elucetic import integrity
from elucetic.config import get_settings
from elucetic.db import session_scope
from elucetic.models import AuditEvent, AuditSeal, EvidenceItem


def custody(app_client, evidence_id):
    return app_client.get(f"/api/evidence/{evidence_id}/custody").json()


def test_case_requires_authority(app_client):
    for missing in ("authorised_by", "scope", "investigator"):
        body = {**CASE, missing: ""}
        assert app_client.post("/api/cases", json=body).status_code == 422, missing
    assert app_client.post("/api/cases", json={**CASE, "authority_basis": "because"}).status_code == 422
    r = app_client.post("/api/cases", json=CASE)
    assert r.status_code == 201
    c = r.json()
    assert c["number"].startswith("WF-") and c["status"] == "open"
    rows = app_client.get(f"/api/cases/{c['id']}/custody").json()
    opened = [x for x in rows if x["action"] == "case opened"]
    assert opened and opened[0]["sealed_seq"], "case opening must be sealed into the chain"
    assert "J. Smith, CISO" in opened[0]["details"] and "IR-2026-14" in opened[0]["details"]


def test_case_numbers_are_unique(app_client):
    nums = {app_client.post("/api/cases", json=CASE).json()["number"] for _ in range(3)}
    assert len(nums) == 3


def test_mutations_need_the_local_token(app_client):
    r = app_client.post("/api/cases", json=CASE, headers={"X-Elucetic-Token": "nope"})
    assert r.status_code == 403
    r = app_client.get("/api/cases", headers={"Host": "evil.example"})
    assert r.status_code == 403


def test_other_websites_cannot_reach_the_api(app_client, case):
    """A link or image on another website (or another local app) must not
    reach the API, even for reads: building a report is recorded in custody."""
    before = len(app_client.get(f"/api/cases/{case['id']}/custody").json())
    for site in ("cross-site", "same-site"):
        r = app_client.get(f"/api/cases/{case['id']}/report.pdf", headers={"Sec-Fetch-Site": site})
        assert r.status_code == 403, site
    assert len(app_client.get(f"/api/cases/{case['id']}/custody").json()) == before
    for site in ("same-origin", "none"):  # Elucetic's own page, or a typed address
        assert app_client.get("/api/cases", headers={"Sec-Fetch-Site": site}).status_code == 200
    # The page itself and the health check stay reachable (Elucetic Home checks it).
    assert app_client.get("/healthz", headers={"Sec-Fetch-Site": "same-site"}).status_code == 200


def test_inbox_lists_files_and_refuses_escapes(app_client, case, inbox, tmp_path):
    put(inbox, "case1/disk-notes.txt", b"hello")
    files = {f["path"] for f in app_client.get("/api/inbox").json()["files"]}
    assert "case1/disk-notes.txt" in files
    outside = tmp_path / "secret.txt"
    outside.write_text("nope")
    os.symlink(outside, inbox / "link.txt")
    for bad in ("../secret.txt", "/etc/passwd", "link.txt", "case1/../../secret.txt", "missing.bin"):
        r = app_client.post(f"/api/cases/{case['id']}/evidence",
                            json={"inbox_path": bad, "label": "x", "kind": "file", "analyse": False})
        assert r.status_code == 422, bad
    assert "link.txt" not in {f["path"] for f in app_client.get("/api/inbox").json()["files"]}


def test_intake_hashes_copies_verifies_and_seals(app_client, case, inbox):
    data = os.urandom(3 * 1024 * 1024 + 17)
    put(inbox, "ws07/triage.zip", data)
    original = inbox / "ws07/triage.zip"
    mtime = original.stat().st_mtime_ns
    sha, md5 = hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": "ws07/triage.zip", "label": "WS-07 triage", "kind": "triage", "source_device": "WS-07",
        "acquired_by": "H. Jager", "acquisition_tool": "Velociraptor 0.77", "expected_sha256": sha, "analyse": False})
    assert r.status_code == 201, r.text
    item = app_client.get(f"/api/cases/{case['id']}/evidence").json()[-1]
    assert item["status"] == "ready" and item["sha256"] == sha and item["md5"] == md5 and item["size"] == len(data)
    assert item["meta"]["acquisition_hash_match"] is True
    copy = get_settings().evidence_dir / app_client_stored(item["id"])
    assert copy.read_bytes() == data
    assert not (copy.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)), "working copy must be read-only"
    assert original.read_bytes() == data and original.stat().st_mtime_ns == mtime, "original must be untouched"
    actions = [c["action"] for c in custody(app_client, item["id"])]
    assert actions == ["evidence registered", "evidence received", "acquisition hash matched", "working copy verified"]
    assert all(c["sealed_seq"] for c in custody(app_client, item["id"]))


def app_client_stored(evidence_id):
    with session_scope() as s:
        return s.get(EvidenceItem, evidence_id).stored_path


def test_acquisition_hash_mismatch_is_recorded(app_client, case, inbox):
    put(inbox, "mismatch.bin", b"actual bytes")
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": "mismatch.bin", "label": "Mismatch", "kind": "file", "expected_sha256": "a" * 64, "analyse": False})
    item_id = r.json()["id"]
    actions = [c["action"] for c in custody(app_client, item_id)]
    assert "acquisition hash MISMATCH" in actions
    with session_scope() as s:
        assert s.get(EvidenceItem, item_id).meta["acquisition_hash_match"] is False


def test_bad_expected_hash_rejected(app_client, case, inbox):
    put(inbox, "x.bin", b"x")
    r = app_client.post(f"/api/cases/{case['id']}/evidence",
                        json={"inbox_path": "x.bin", "label": "x", "kind": "file", "expected_sha256": "zz"})
    assert r.status_code == 422


def test_reverify_detects_a_modified_working_copy(app_client, case, inbox):
    put(inbox, "tamper.bin", b"original content")
    item_id = app_client.post(f"/api/cases/{case['id']}/evidence",
                              json={"inbox_path": "tamper.bin", "label": "Tamper test", "kind": "file", "analyse": False}).json()["id"]
    assert app_client.post(f"/api/evidence/{item_id}/verify").json()["ok"] is True
    copy = get_settings().evidence_dir / app_client_stored(item_id)
    copy.chmod(0o644)
    copy.write_bytes(b"tampered content")
    r = app_client.post(f"/api/evidence/{item_id}/verify").json()
    assert r["ok"] is False and "now" in r["detail"]
    assert custody(app_client, item_id)[-1]["action"] == "evidence verification FAILED"


def test_closed_case_refuses_new_evidence(app_client, case, inbox):
    put(inbox, "late.bin", b"late")
    assert app_client.patch(f"/api/cases/{case['id']}", json={"status": "closed"}).json()["status"] == "closed"
    r = app_client.post(f"/api/cases/{case['id']}/evidence",
                        json={"inbox_path": "late.bin", "label": "late", "kind": "file"})
    assert r.status_code == 409
    actions = [x["action"] for x in app_client.get(f"/api/cases/{case['id']}/custody").json()]
    assert "case closed" in actions


def test_chain_detects_an_altered_custody_record(app_client, case):
    integrity.seal_pending()
    with session_scope() as s:
        ev = s.scalars(select(AuditEvent).join(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
                       .where(AuditEvent.case_id == case["id"])).first()
        ev_id, original = ev.id, ev.details
        ev.details = original + " (edited)"
    try:
        r = app_client.get("/api/integrity").json()
        assert r["ok"] is False and any(p["kind"] == "altered" and p["audit_id"] == ev_id for p in r["problems"])
    finally:
        with session_scope() as s:
            s.get(AuditEvent, ev_id).details = original
    assert app_client.get("/api/integrity").json()["ok"] is True


def test_anchor_verification(app_client, case):
    integrity.seal_pending()
    head = integrity.head()
    assert app_client.post("/api/integrity/anchor", json=head).json()["match"] is True
    bad = {"seq": head["seq"], "hash": "0" * 64}
    assert app_client.post("/api/integrity/anchor", json=bad).json()["match"] is False
    assert app_client.post("/api/integrity/anchor", json={"seq": 1, "hash": "xyz"}).json()["found"] is False


def test_health_and_dashboard(app_client):
    h = app_client.get("/api/system/health").json()
    assert h["database"] is True and h["modules"]["forensics"] is True
    assert app_client.get("/healthz").json()["ok"] is True
    d = app_client.get("/api/dashboard").json()
    assert set(d["findings"]) == {"P1", "P2", "P3", "P4"}


def test_jobs_cut_off_by_a_restart_are_marked_failed(app_client, case, inbox):
    from elucetic import jobs
    from elucetic.models import Job

    put(inbox, "orphan.bin", b"orphan")
    item_id = app_client.post(f"/api/cases/{case['id']}/evidence",
                              json={"inbox_path": "orphan.bin", "label": "Orphan", "kind": "file", "analyse": False}).json()["id"]
    with session_scope() as s:
        j = Job(case_id=case["id"], evidence_id=item_id, kind="memory_analysis", status="running")
        s.add(j)
        s.flush()
        job_id = j.id
    assert jobs.recover_orphans() >= 1
    got = app_client.get(f"/api/jobs/{job_id}").json()
    assert got["status"] == "failed" and got["error"].startswith("Interrupted")
    assert "memory analysis interrupted" in [c["action"] for c in custody(app_client, item_id)]


def test_elucetic_collect_record_prefills_and_matches(app_client, case, inbox):
    import json as _json
    mem = os.urandom(8192)
    folder = f"Elucetic-Collections/WKS-1_{case['id']}"
    put(inbox, f"{folder}/memory.raw", mem)
    put(inbox, f"{folder}/notes.txt", b"not an output")
    sha = hashlib.sha256(mem).hexdigest()
    rec = {"tool": "Elucetic Collect", "version": "1.0.0", "examiner": "H. Jager", "case_reference": "WF-2026-0042",
           "host": {"hostname": "WKS-1", "os": "Windows 11 Pro"},
           "outputs": [{"file": "memory.raw", "kind": "memory", "sha256": sha.upper(), "md5": "x",
                        "method": "WinPmem driver (PTE mode)", "finished_utc": "2026-12-13T19:00:00Z"}]}
    put(inbox, f"{folder}/collection.json", _json.dumps(rec).encode())
    files = {f["path"]: f for f in app_client.get("/api/inbox").json()["files"]}
    hint = files[f"{folder}/memory.raw"]["collection"]
    assert hint["kind"] == "memory" and hint["sha256"] == sha and hint["examiner"] == "H. Jager"
    assert hint["hostname"] == "WKS-1" and hint["tool"] == "Elucetic Collect 1.0.0" and hint["case_reference"] == "WF-2026-0042"
    assert files[f"{folder}/notes.txt"]["collection"] is None, "only files the record lists"
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": f"{folder}/memory.raw", "label": "WKS-1 memory", "kind": "memory", "acquired_by": hint["examiner"],
        "acquisition_tool": hint["tool"], "expected_sha256": hint["sha256"], "analyse": False})
    item_id = r.json()["id"]
    assert "acquisition hash matched" in [c["action"] for c in custody(app_client, item_id)]


def test_broken_collection_record_is_ignored(app_client, inbox):
    put(inbox, "bad-col/memory.raw", b"x")
    put(inbox, "bad-col/collection.json", b"{not json")
    files = {f["path"]: f for f in app_client.get("/api/inbox").json()["files"]}
    assert files["bad-col/memory.raw"]["collection"] is None
