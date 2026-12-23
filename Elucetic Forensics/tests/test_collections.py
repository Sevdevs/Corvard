"""Collections from Elucetic Collect: found in the evidence folders and added to a
case in one go, with the details and hashes Elucetic Collect recorded."""

import hashlib
import json
import os

from tests.conftest import put


def _collection(root, folder, files, finished=True, extra_outputs=()):
    outputs = []
    for name, kind, data in files:
        put(root, f"{folder}/{name}", data)
        outputs.append({"file": name, "kind": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "md5": hashlib.md5(data).hexdigest(), "method": f"{kind} method",
                        "started_utc": "2026-12-14T10:00:00Z", "finished_utc": "2026-12-14T10:05:00Z"})
    outputs += list(extra_outputs)
    rec = {"tool": "Elucetic Collect", "version": "1.1.0", "examiner": "Heinz", "case_reference": "WF-2026-0001",
           "host": {"hostname": "WKS-07", "os": "Windows 11 Pro 10.0.26100"},
           "started_utc": "2026-12-14T10:00:00Z", "outputs": outputs, "warnings": ["27733 pages unreadable"]}
    if finished:
        rec["finished_utc"] = "2026-12-14T10:30:00Z"
    put(root, f"{folder}/collection.json", json.dumps(rec).encode())


def actions(client, ev_id):
    return [c["action"] for c in client.get(f"/api/evidence/{ev_id}/custody").json()]


def test_whole_collection_added_in_one_go(app_client, case, external):
    folder = f"WKS-07_{case['id']}A"
    mem = b"SCENARIO:clean\n" + os.urandom(4096)
    disk = os.urandom(8192)
    _collection(external, folder, [("memory.raw", "memory", mem), ("disk1.raw", "disk", disk)],
                extra_outputs=[{"file": "../../escape.raw", "kind": "memory", "sha256": "0" * 64},
                               {"file": "gone.raw", "kind": "triage", "sha256": "1" * 64}])
    cols = {c["folder"]: c for c in app_client.get("/api/collections").json()}
    col = cols[f"@external/{folder}"]
    assert col["hostname"] == "WKS-07" and col["examiner"] == "Heinz" and col["complete"]
    assert [o["file"] for o in col["outputs"]] == ["memory.raw", "disk1.raw", "gone.raw"], "unsafe names are ignored"
    assert col["new"] == 2 and not col["outputs"][2]["present"]

    r = app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": col["folder"], "analyse": False})
    assert r.status_code == 201, r.text
    got = r.json()
    assert sorted(a["label"] for a in got["added"]) == ["WKS-07 disk 1", "WKS-07 memory"]
    assert [s["file"] for s in got["skipped"]] == ["gone.raw"]
    for a in got["added"]:
        assert a["acquired_by"] == "Heinz" and a["acquisition_tool"] == "Elucetic Collect 1.1.0"
        assert a["source_device"].startswith("WKS-07 (Windows 11")
        assert a["acquired_at"].startswith("2026-12-14T10:05:00")
        acts = actions(app_client, a["id"])
        assert "acquisition hash matched" in acts and "evidence verified in place" in acts
    case_acts = [c["action"] for c in app_client.get(f"/api/cases/{case['id']}/custody").json()]
    assert "collection added" in case_acts

    col = {c["folder"]: c for c in app_client.get("/api/collections").json()}[f"@external/{folder}"]
    assert col["new"] == 0 and col["outputs"][0]["evidence"]["case_id"] == case["id"]
    again = app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": col["folder"]}).json()
    assert again["added"] == [] and all("already evidence" in s["why"] for s in again["skipped"][:2])


def test_collection_in_the_inbox_is_analysed(app_client, case, inbox):
    folder = f"Elucetic-Collections/WKS_{case['id']}"
    _collection(inbox, folder, [("memory.raw", "memory", b"SCENARIO:clean\n" + os.urandom(4096))])
    r = app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": folder})
    assert r.status_code == 201 and len(r.json()["added"]) == 1
    jobs = app_client.get(f"/api/cases/{case['id']}/jobs").json()
    assert any(j["kind"] == "memory_analysis" and j["status"] == "completed" for j in jobs)


def test_unfinished_or_unknown_collections_are_refused(app_client, case, inbox):
    folder = f"half_{case['id']}"
    _collection(inbox, folder, [("memory.raw", "memory", b"x" * 100)], finished=False)
    r = app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": folder})
    assert r.status_code == 409 and "hasn't finished" in r.json()["detail"]
    for bad in ["nope", "../", "@external/../../etc", "/etc"]:
        assert app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": bad}).status_code == 404


def test_closed_case_refuses_collections(app_client, case, inbox):
    folder = f"closed_{case['id']}"
    _collection(inbox, folder, [("memory.raw", "memory", b"y" * 100)])
    app_client.patch(f"/api/cases/{case['id']}", json={"status": "closed"})
    assert app_client.post(f"/api/cases/{case['id']}/collections", json={"folder": folder}).status_code == 409
