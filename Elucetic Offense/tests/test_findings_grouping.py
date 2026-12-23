"""The global findings page collapses repeat sightings; a scan view does not."""
from elucetic.db import session_scope
from elucetic.models import Finding


def _scan_id(app_client, target="target.test"):
    r = app_client.post("/api/scans", json={"target": target, "engines": ["httpx"]})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _add(scan_id, fingerprint, title="Repeat Finding"):
    with session_scope() as s:
        s.add(Finding(scan_id=scan_id, engine="httpx", target="target.test", title=title,
                      severity="high", cve="", category="", description="", evidence="",
                      matched_at="target.test/x", finding_key="rk", fingerprint=fingerprint))
        s.commit()


def test_global_findings_group_by_fingerprint(app_client, engagement):
    s1 = _scan_id(app_client)
    s2 = _scan_id(app_client)
    _add(s1, "dup-fp")
    _add(s2, "dup-fp")  # same concrete finding, later scan

    page = app_client.get("/api/findings").json()
    grp = [f for f in page if f["title"] == "Repeat Finding"]
    assert len(grp) == 1, "the same finding across two scans should collapse to one row"
    assert grp[0]["sightings"] == 2
    assert grp[0]["scan_id"] == s2, "the latest sighting is kept"


def test_scan_scoped_view_is_not_grouped(app_client, engagement):
    s1 = _scan_id(app_client)
    _add(s1, "fp-a", title="A")
    _add(s1, "fp-b", title="B")
    rows = app_client.get(f"/api/findings?scan_id={s1}").json()
    assert all(f["sightings"] == 1 for f in rows)
    assert {"A", "B"} <= {f["title"] for f in rows}
