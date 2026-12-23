"""Reviews survive a new analysis; values no real database would take are made storable."""

from sqlalchemy import select

from tests.test_memory import analyse, findings
from elucetic.db import session_scope
from elucetic.forensics.models import Finding, LogDetection, MemProcess
from elucetic.models import EvidenceItem


def _review(app_client, f, status, notes=""):
    r = app_client.patch(f"/api/findings/{f['id']}", json={"review_status": status, "review_notes": notes})
    assert r.status_code == 200, r.text


def test_reviews_survive_a_new_analysis(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "evil")
    before = findings(app_client, case)
    a, b = before[0], before[1]
    _review(app_client, a, "false_positive", "red team tool")
    _review(app_client, b, "confirmed", "matches the ticket")
    assert app_client.post(f"/api/evidence/{ev_id}/analyse").status_code == 202

    every = app_client.get(f"/api/cases/{case['id']}/findings?include_dismissed=true").json()
    now = {(f["rule"], f["title"], f["pid"]): f for f in every}
    ka, kb = ((f["rule"], f["title"], f["pid"]) for f in (a, b))
    assert (now[ka]["review_status"], now[ka]["review_notes"]) == ("false_positive", "red team tool")
    assert (now[kb]["review_status"], now[kb]["review_notes"]) == ("confirmed", "matches the ticket")
    assert len(every) == len(before) and sum(f["review_status"] != "open" for f in every) == 2
    assert a["title"] not in [f["title"] for f in findings(app_client, case) if f["pid"] == a["pid"] and f["rule"] == a["rule"]]
    last = [e for e in app_client.get(f"/api/cases/{case['id']}/custody").json() if e["action"] == "memory analysed"][-1]
    assert "2 earlier review decision(s) carried over" in last["details"]


def test_unstorable_values_are_kept_in_a_storable_form(app_client, case):
    with session_scope() as s:
        ev = EvidenceItem(case_id=case["id"], label="x", kind="memory", original_name="x", inbox_path="x")
        s.add(ev)
        s.flush()
        base = {"case_id": case["id"], "evidence_id": ev.id}
        p = MemProcess(**base, pid=3_407_872_003, ppid=4_294_967_295, handles=9_999_999_999, name="ev\x00il.exe" + "x" * 400,
                       cmdline="cmd \ud800")
        d = LogDetection(**base, level="high", rule_title="r", record_id=2**40, details={"a\x00": ["b\x00", {"c": "\udfff"}]})
        f = Finding(**base, rule="r", title="t" * 900, severity="high", tier="P2")
        s.add_all([p, d, f])
        s.flush()
        ids = p.id, d.id, f.id
    with session_scope() as s:
        p, d, f = s.get(MemProcess, ids[0]), s.get(LogDetection, ids[1]), s.get(Finding, ids[2])
        assert p.name.startswith("ev\ufffdil.exe") and len(p.name) == 260 and p.cmdline == "cmd \ufffd"
        assert p.ppid is None and p.handles is None and p.pid == 2**31 - 1
        assert d.record_id is None and d.details == {"a\ufffd": ["b\ufffd", {"c": "\ufffd"}]}
        assert len(f.title) == 300
        assert s.scalar(select(Finding.id).where(Finding.title == f.title)) == f.id


def test_dashboard_counts_open_cases_only(app_client, case, inbox):
    analyse(app_client, case, inbox, "evil")
    total = lambda: sum(app_client.get("/api/dashboard").json()["findings"].values())  # noqa: E731
    mine = len(findings(app_client, case))
    before = total()
    app_client.patch(f"/api/cases/{case['id']}", json={"status": "closed"})
    assert mine > 0 and total() == before - mine


def test_bad_requests_are_refused_not_crashes(app_client):
    r = app_client.post("/api/cases", content='{"x": "\\ud83d", "title": "\\ud83d"}', headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and all("input" not in e for e in r.json()["detail"])
