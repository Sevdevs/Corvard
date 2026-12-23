"""Evidence analysed in place: from the external evidence folder, or too large
for the evidence store. Hashed and sealed, never copied, and re-verified on
the original."""

import hashlib
import os

import pytest

from tests.conftest import memory_image, put
from tests.test_disk import evidence, job
from elucetic import evidence as ev_mod
from elucetic.config import get_settings


def files_in_store():
    root = get_settings().evidence_dir
    return {p.name for p in root.rglob("*") if p.is_file()}


def test_external_folder_is_listed_and_analysed_in_place(app_client, case, external):
    folder = external / f"WKS-07_{case['id']}"
    folder.mkdir()
    data = b"SCENARIO:clean\n" + os.urandom(8192)
    (folder / "memory.raw").write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    (folder / "collection.json").write_text(
        '{"tool": "Elucetic Collect", "version": "1.0.2", "examiner": "Heinz", "host": {"hostname": "WKS-07"},'
        f' "outputs": [{{"file": "memory.raw", "kind": "memory", "sha256": "{sha}"}}]}}')
    ib = app_client.get("/api/inbox").json()
    assert ib["external"] == str(external)
    f = next(x for x in ib["files"] if x["path"] == f"@external/WKS-07_{case['id']}/memory.raw")
    assert f["external"] and f["in_place"] and f["collection"]["sha256"] == sha

    before = files_in_store()
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": f["path"], "label": "WKS-07 memory", "kind": "memory", "expected_sha256": sha, "analyse": True})
    assert r.status_code == 201, r.text
    ev = r.json()["id"]
    item = evidence(app_client, case, ev)
    assert item["status"] == "ready" and item["sha256"] == sha
    assert item["meta"]["in_place"] and "external evidence folder" in item["meta"]["in_place_reason"]
    assert item["meta"]["acquisition_hash_match"] is True
    assert files_in_store() == before, "nothing was copied into the evidence store"
    assert job(app_client, case, "memory_analysis")["status"] == "completed", "analysed from the original"
    actions = [c["action"] for c in app_client.get(f"/api/evidence/{ev}/custody").json()]
    assert "evidence verified in place" in actions and "working copy verified" not in actions

    # Re-verified against the original; a disconnected drive is not tampering.
    assert app_client.post(f"/api/evidence/{ev}/verify").json()["ok"] is True
    moved = folder.with_name(folder.name + "-unplugged")
    folder.rename(moved)
    r = app_client.post(f"/api/evidence/{ev}/verify").json()
    assert r["ok"] is None and "not reachable" in r["detail"]
    assert evidence(app_client, case, ev)["last_verify_ok"] is True, "last real verdict kept"
    actions = [c["action"] for c in app_client.get(f"/api/evidence/{ev}/custody").json()]
    assert "evidence not reachable" in actions and "evidence verification FAILED" not in actions
    moved.rename(folder)
    # A changed original is caught.
    (folder / "memory.raw").write_bytes(data[:-1] + b"X")
    assert app_client.post(f"/api/evidence/{ev}/verify").json()["ok"] is False


def test_too_large_for_the_store_is_analysed_in_place(app_client, case, inbox, monkeypatch):
    name = memory_image(inbox, f"big-{case['id']}.raw", "clean")
    monkeypatch.setattr(ev_mod, "store_free", lambda: 100)
    f = next(x for x in app_client.get("/api/inbox").json()["files"] if x["path"] == name)
    assert f["in_place"] and not f["external"]
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": name, "label": "big", "kind": "memory", "analyse": False})
    item = evidence(app_client, case, r.json()["id"])
    assert item["meta"]["in_place"] and "larger" in item["meta"]["in_place_reason"]


def test_examiner_can_choose_in_place(app_client, case, inbox):
    name = put(inbox, f"choice-{case['id']}.bin", b"x" * 5000)
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": name, "label": "choice", "kind": "file", "in_place": True})
    item = evidence(app_client, case, r.json()["id"])
    assert item["meta"]["in_place"] and item["meta"]["in_place_reason"] == "the examiner chose to analyse it in place"
    # The default is still a verified copy.
    name2 = put(inbox, f"copy-{case['id']}.bin", b"y" * 5000)
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={"inbox_path": name2, "label": "copy", "kind": "file"})
    assert not evidence(app_client, case, r.json()["id"])["meta"].get("in_place")


@pytest.mark.parametrize("bad", ["@external/../inbox/x", "@external/", "@external//etc/passwd"])
def test_external_paths_cannot_escape(app_client, case, bad):
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={"inbox_path": bad, "label": "bad", "kind": "file"})
    assert r.status_code == 422


def test_large_reverify_runs_as_a_job(app_client, case, inbox, monkeypatch):
    from elucetic import api

    name = put(inbox, f"reverify-{case['id']}.bin", b"z" * 9000)
    ev = app_client.post(f"/api/cases/{case['id']}/evidence", json={"inbox_path": name, "label": "rv", "kind": "file"}).json()["id"]
    monkeypatch.setattr(api, "REVERIFY_IN_BACKGROUND", 1000)
    r = app_client.post(f"/api/evidence/{ev}/verify").json()
    assert r["queued"] and r["job_id"]
    j = next(x for x in app_client.get(f"/api/cases/{case['id']}/jobs").json() if x["id"] == r["job_id"])
    assert j["kind"] == "reverify" and j["status"] == "completed" and "matches" in j["step"]


def test_host_free_space_caps_the_store(monkeypatch, inbox):
    """Docker Desktop's volume reports the virtual disk's maximum; the host
    drive's real free space (from Elucetic.exe) wins when smaller, and shrinks
    as evidence is copied in."""
    s = get_settings()
    monkeypatch.setattr(ev_mod, "_STORE_BASELINE", [])
    monkeypatch.setattr(s, "store_reserve_bytes", 0)
    monkeypatch.setattr(s, "host_free_bytes", 50_000)
    assert ev_mod.store_free() == 50_000
    (s.evidence_dir / "grown.bin").write_bytes(b"x" * 20_000)
    try:
        assert ev_mod.store_free() == 30_000
        monkeypatch.setattr(s, "host_free_bytes", 0)
        assert ev_mod.store_free() > 30_000, "unknown host space: the volume's own figure"
    finally:
        (s.evidence_dir / "grown.bin").unlink()
