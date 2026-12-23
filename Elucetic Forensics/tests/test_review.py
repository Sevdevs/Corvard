"""Problems found in the full platform review: each of these failed before it."""

import datetime as dt
from types import SimpleNamespace

import pytest

from elucetic import evidence as ev_mod
from elucetic import jobs, reporting, worker
from elucetic.api_support import _create_job, requeue_waiting
from elucetic.config import get_settings
from elucetic.db import session_scope
from elucetic.forensics import fraud
from elucetic.models import EvidenceItem, Job
from tests.conftest import memory_image, put


def _add(client, case, name, **kw):
    r = client.post(f"/api/cases/{case['id']}/evidence", json={"inbox_path": name, "label": "item", "kind": "file", **kw})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _item(client, case, ev):
    return next(e for e in client.get(f"/api/cases/{case['id']}").json()["evidence"] if e["id"] == ev)


def _actions(client, ev):
    return [c["action"] for c in client.get(f"/api/evidence/{ev}/custody").json()]


# ---- jobs -------------------------------------------------------------------------

def test_interrupted_intake_can_be_tried_again(app_client, case, inbox):
    name = put(inbox, f"cut-{case['id']}.bin", b"q" * 3000)
    ev = _add(app_client, case, name)
    store = get_settings().evidence_dir / case["number"]
    with session_scope() as s:   # as if the PC went off half-way through the copy
        item = s.get(EvidenceItem, ev)
        item.status, item.stored_path, item.sha256 = "intake", "", ""
        s.add(Job(case_id=case["id"], evidence_id=ev, kind="intake", status="running"))
    part = store / f"{ev[:12]}_{name}.part"
    part.write_bytes(b"half")
    jobs.recover_orphans()
    ev_mod.clean_leftovers()
    assert not part.exists()
    item = _item(app_client, case, ev)
    assert item["status"] == "failed" and "Interrupted" in item["error"]
    assert app_client.post(f"/api/evidence/{ev}/retry").status_code == 202
    item = _item(app_client, case, ev)
    assert item["status"] == "ready" and item["error"] == "" and item["sha256"]
    assert "evidence intake retried" in _actions(app_client, ev)
    assert app_client.post(f"/api/evidence/{ev}/retry").status_code == 409, "only failed evidence"


def test_leftover_cleaning_never_touches_received_evidence(app_client, case, inbox):
    ev = _add(app_client, case, put(inbox, f"keep-{case['id']}.bin", b"k" * 3000))
    ev_mod.clean_leftovers()
    assert app_client.post(f"/api/evidence/{ev}/verify").json()["ok"] is True


def test_retry_when_the_file_is_gone_explains(app_client, case, inbox):
    name = put(inbox, f"gone-{case['id']}.bin", b"q")
    ev = _add(app_client, case, name)
    with session_scope() as s:
        s.get(EvidenceItem, ev).status = "failed"
    (inbox / name).unlink()
    r = app_client.post(f"/api/evidence/{ev}/retry")
    assert r.status_code == 409 and "not in the evidence inbox" in r.json()["detail"]


def test_a_job_runs_once_even_if_queued_twice(app_client, case, inbox):
    ev = _add(app_client, case, put(inbox, f"once-{case['id']}.bin", b"q" * 10))
    job_id = _create_job(case["id"], ev, "reverify")
    ran = []
    worker._run(job_id, lambda: ran.append(1) or jobs.finish(job_id))
    worker._run(job_id, lambda: ran.append(2))
    assert ran == [1]


@pytest.mark.parametrize("exc", [OSError("the drive went away"), RuntimeError("x"), None])
def test_no_job_stays_running_after_a_crash(app_client, case, inbox, exc):
    ev = _add(app_client, case, put(inbox, f"crash-{case['id']}.bin", b"q" * 10))
    job_id = _create_job(case["id"], ev, "reverify")

    def work():
        jobs.start(job_id, "x")
        if exc:
            raise exc
    worker._run(job_id, work)
    j = app_client.get(f"/api/jobs/{job_id}").json()
    assert j["status"] == "failed" and (str(exc) in j["error"] if exc else "without a result" in j["error"])
    assert "reverify failed" in _actions(app_client, ev)


def test_waiting_jobs_are_handed_over_again_at_start(app_client, case, inbox):
    ev = _add(app_client, case, put(inbox, f"wait-{case['id']}.bin", b"q" * 10))
    job_id = _create_job(case["id"], ev, "reverify")   # its message never reached the queue
    assert requeue_waiting() == 1
    assert app_client.get(f"/api/jobs/{job_id}").json()["status"] == "completed"


def test_unreachable_queue_is_reported(app_client, case, inbox, monkeypatch):
    monkeypatch.setattr(get_settings(), "task_always_eager", False)

    def down(*a):
        raise ConnectionError("redis is down")
    monkeypatch.setattr(worker.intake, "delay", down)
    ev = _add(app_client, case, put(inbox, f"noq-{case['id']}.bin", b"q" * 10))
    item = _item(app_client, case, ev)
    assert item["status"] == "failed" and "queue is not reachable" in item["error"]
    monkeypatch.undo()
    assert app_client.post(f"/api/evidence/{ev}/retry").status_code == 202
    assert _item(app_client, case, ev)["status"] == "ready"


def test_analysing_with_the_drive_unplugged_says_so(app_client, case, external):
    name = memory_image(external, f"ext-{case['id']}.raw", "clean")
    ev = _add(app_client, case, "@external/" + name, kind="memory", analyse=False)
    (external / name).rename(external / (name + ".away"))
    r = app_client.post(f"/api/evidence/{ev}/analyse")
    assert r.status_code == 409 and "connect the drive" in r.json()["detail"]
    (external / (name + ".away")).rename(external / name)
    assert app_client.post(f"/api/evidence/{ev}/analyse").status_code == 202


# ---- intake -----------------------------------------------------------------------

def test_a_file_still_being_written_is_not_sealed(app_client, case, inbox, monkeypatch):
    name = put(inbox, f"growing-{case['id']}.bin", b"q" * 5000)
    monkeypatch.setattr(ev_mod, "CHUNK", 1000)
    monkeypatch.setattr(ev_mod, "_PROGRESS_EVERY", 5000)
    real = ev_mod.jobs.progress

    def grow(job_id, pct, step=None):   # the capture writes on while Elucetic reads
        if step and "5000 B" in step or step and "4.9 KB" in step:
            with open(inbox / name, "ab") as fh:
                fh.write(b"more")
                fh.flush()
            put(inbox, "grown.flag", b"1")
        real(job_id, pct, step)
    monkeypatch.setattr(ev_mod.jobs, "progress", grow)
    stat = ev_mod.Path.stat
    monkeypatch.setattr(ev_mod.Path, "stat", lambda self, **k: SimpleNamespace(
        st_size=stat(self, **k).st_size + 1, st_mode=stat(self, **k).st_mode) if self.name == name and (inbox / "grown.flag").exists() else stat(self, **k))
    ev = _add(app_client, case, name)
    monkeypatch.undo()
    (inbox / "grown.flag").unlink(missing_ok=True)
    item = _item(app_client, case, ev)
    assert item["status"] == "failed" and "changed while it was being read" in item["error"]


def test_copy_stops_when_the_store_fills_up(app_client, case, inbox, monkeypatch):
    name = put(inbox, f"full-{case['id']}.bin", b"q" * 50_000)
    monkeypatch.setattr(ev_mod, "CHUNK", 1000)
    monkeypatch.setattr(ev_mod, "_PROGRESS_EVERY", 1000)
    free = iter([10**9] + [5] * 3 + [0] * 100)
    monkeypatch.setattr(ev_mod, "store_free", lambda: next(free))
    ev = _add(app_client, case, name)
    item = _item(app_client, case, ev)
    assert item["status"] == "failed" and "running out of space" in item["error"]
    assert not list(get_settings().evidence_dir.rglob(f"{ev[:12]}_*")), "no half copy is left behind"


def test_free_space_counts_only_what_came_after_the_measurement(monkeypatch):
    import os
    s = get_settings()
    monkeypatch.setattr(s, "store_reserve_bytes", 0)
    monkeypatch.setattr(s, "host_free_bytes", 50_000)
    monkeypatch.setattr(s, "host_free_at", 2_000_000_000)
    a, b = s.evidence_dir / "before.bin", s.evidence_dir / "after.bin"
    try:
        for p, t in ((a, 1_999_999_000), (b, 2_000_000_100)):
            p.write_bytes(b"x" * 20_000)
            os.utime(p, (t, t))
        assert ev_mod.store_free() == 30_000
    finally:
        a.unlink(), b.unlink()


def test_odd_collection_record_does_not_break_the_inbox(app_client, inbox):
    import json
    put(inbox, "odd/memory.raw", b"x")
    put(inbox, "odd/collection.json", json.dumps({"host": "WKS-1", "outputs": [{"file": "memory.raw", "kind": "memory"}]}).encode())
    r = app_client.get("/api/inbox")
    assert r.status_code == 200
    assert next(f for f in r.json()["files"] if f["path"] == "odd/memory.raw")["collection"]["hostname"] == ""


def test_health_answers_when_the_database_is_down(app_client):
    from elucetic.api import health

    class Down:
        def scalar(self, *_):
            raise ConnectionError("no database")

        def rollback(self):
            pass
    assert health(Down())["database"] is False


# ---- report -----------------------------------------------------------------------

def test_report_says_truthfully_how_evidence_was_handled(app_client, case, inbox, external):
    a = _add(app_client, case, "@external/" + memory_image(external, f"rep-{case['id']}.raw", "clean"), kind="memory")
    html = reporting.build_case_report(case["id"])
    assert "was not copied" in html and "Analysis used only the read-only working copy" not in html
    assert "on the verified original, opened read-only in place" in html
    _add(app_client, case, put(inbox, f"rep-{case['id']}.bin", b"z" * 10))
    html = reporting.build_case_report(case["id"])
    assert "Every other original" in html and "analysed in place" in html
    assert reporting.build_case_docx(case["id"])[:2] == b"PK" and a


def test_report_says_when_events_are_left_out():
    t = dt.datetime(2026, 1, 1)
    evs = [SimpleNamespace(kind="log_alert", ts=t + dt.timedelta(minutes=i)) for i in range(200)]
    evs.append(SimpleNamespace(kind="finding", ts=t + dt.timedelta(days=9)))
    chosen, left = reporting._choose_events(evs)
    assert len(chosen) == 80 and left == 121 and chosen[-1].kind == "finding"
    assert [e.ts for e in chosen] == sorted(e.ts for e in chosen)
    assert reporting._choose_events(evs[:5]) == (evs[:5], 0)


# ---- fraud -----------------------------------------------------------------------

def test_row_numbers_are_those_of_the_file(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("ACME payments\n\nDate,Payee,Amount,Description\n2026-01-05,A,10,\"two\nlines\"\n\n2026-01-06,B,20,x\n")
    txns, _, _ = fraud.load_transactions(p)
    assert [(t.payee, t.row) for t in txns] == [("A", 4), ("B", 6)]   # what a spreadsheet shows
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws["A1"], ws["A3"], ws["B3"], ws["C3"] = "ACME", "Date", "Payee", "Amount"
    ws["A4"], ws["B4"], ws["C4"] = dt.datetime(2026, 1, 5), "A", 10
    ws["A9"], ws["B9"], ws["C9"] = dt.datetime(2026, 1, 6), "B", 20
    wb.save(tmp_path / "a.xlsx")
    assert [t.row for t in fraud.load_transactions(tmp_path / "a.xlsx")[0]] == [4, 9]


def test_employee_accounts_match_across_notations(tmp_path):
    p = tmp_path / "p.csv"
    p.write_text("Date,Payee,Amount,Account Number\n2026-01-05,Ghost Ltd,10,0062001234567\n2026-01-06,Other,20,N/A\n"
                 "2026-01-07,Third,20,N/A\n2026-01-08,Fourth,20,0\n2026-01-09,Fifth,20,0\n")
    txns, _, _ = fraud.load_transactions(p)
    found, _ = fraud.evaluate(txns, [{"name": "Bob", "account": "62001234567.0", "id": ""}, {"name": "Eve", "account": "N/A", "id": ""}])
    rules = [f["rule"].split(":")[0] for f in found]
    assert rules.count("employee_account") == 1 and "shared_account" not in rules
    assert fraud._account_text(62001234567.0) == "62001234567" and fraud._account_text(None) == ""


def test_payees_without_latin_letters_stay_apart():
    t = dt.datetime(2026, 1, 5)
    txns = [fraud.Txn(1, t, 100.0, "Компания", reference="A1"), fraud.Txn(2, t, 100.0, "公司", reference="A2")]
    found, summary = fraud.evaluate(txns)
    assert summary["payees"] == 2 and not found


@pytest.mark.parametrize("raw,want", [("\u22121 234,50", -1234.5), ("\u2013500", -500.0)])
def test_typographic_minus(raw, want):
    assert fraud.parse_amount(raw) == want
