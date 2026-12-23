"""Event-log analysis with Hayabusa: real recorded output, replayed by a fake binary."""

import io
import json
import os
import shutil
import subprocess
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from tests.conftest import HB_ARGS, put
from elucetic.config import get_settings
from elucetic.forensics import hayabusa
from elucetic.forensics.logs import LogsError, unpack_evtx

SAMPLE = Path(__file__).with_name("data") / "hayabusa-sample.jsonl"
RAW = [json.loads(line) for line in SAMPLE.read_text().splitlines()]


def add_logs(app_client, case, inbox, name, data=b"ElfFile\x00" + os.urandom(2048)):
    put(inbox, name, data)
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": name, "label": f"Logs {name}", "kind": "logs", "source_device": "DC1", "analyse": True})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def job(app_client, case, kind="logs_analysis"):
    return next(j for j in app_client.get(f"/api/cases/{case['id']}/jobs").json() if j["kind"] == kind)


def last_args():
    return json.loads(HB_ARGS.read_text().splitlines()[-1])


def test_single_evtx_becomes_ranked_findings_detections_and_timeline(app_client, case, inbox):
    ev_id = add_logs(app_client, case, inbox, f"security-{case['id']}.evtx")
    j = job(app_client, case)
    assert j["status"] == "completed", j["error"]

    args = last_args()
    assert args[0] == "dfir-timeline" and "-f" in args and "-b" in args and "-O" in args and "-w" in args
    assert args[args.index("-p") + 1] == "verbose" and args[args.index("-t") + 1] == "jsonl"

    det = app_client.get(f"/api/cases/{case['id']}/detections?limit=500").json()
    assert det["total"] == len(RAW)
    assert det["levels"] == {lv: sum(1 for r in RAW if r["Level"] == lv)
                             for lv in ("critical", "high", "medium", "low", "informational")}
    order = [d["level"] for d in det["detections"]]
    assert order == sorted(order, key=hayabusa.LEVEL_ORDER.index), "worst first"
    assert det["detections"][0]["ts"].endswith("+00:00")

    # one finding per (rule, computer) among non-informational matches
    groups = Counter((r["RuleID"], r["Computer"]) for r in RAW if r["Level"] != "informational")
    fs = [f for f in app_client.get(f"/api/cases/{case['id']}/findings").json() if f["evidence_id"] == ev_id]
    assert len(fs) == len(groups)
    tiers = {f["severity"]: f["tier"] for f in fs}
    assert tiers == {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
    crit = next(f for f in fs if f["severity"] == "critical")
    assert crit["title"].startswith(next(r["RuleTitle"] for r in RAW if r["RuleID"] == crit["details"]["rule_id"]))
    assert crit["details"]["computer"] in crit["title"] and crit["details"]["log_files"]
    biggest = max(groups.values())
    assert max(f["details"]["matches"] for f in fs) == biggest
    tactics = {t for f in fs for t in f["details"]["mitre_tactics"]}
    assert "Privilege Escalation" in tactics and "PrivEsc" not in tactics and "Persistence" in tactics
    assert any(r.startswith("MITRE ATT&CK: ") for f in fs for r in f["reasons"])

    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    meta = item["meta"]["logs"]
    assert meta["hayabusa"] == "4.4.0" and meta["rules"] == "abc1234" and meta["files"] == 1
    assert meta["detections"] == len(RAW) and meta["findings"] == len(groups)
    assert set(meta["computers"]) == {r["Computer"] for r in RAW}

    tl = app_client.get(f"/api/cases/{case['id']}/timeline?kind=log_alert,log_event&evidence_id={ev_id}").json()
    kinds = Counter(e["kind"] for e in tl["events"])
    assert kinds["log_event"] == sum(1 for r in RAW if r["Level"] == "informational")
    assert kinds["log_alert"] == len(RAW) - kinds["log_event"]

    detail = app_client.get(f"/api/jobs/{j['id']}").json()
    assert len(detail["artifacts"]) == 1 and detail["artifacts"][0]["tool"] == "hayabusa 4.4.0"
    assert app_client.get(f"/api/jobs/{j['id']}/verify").json()["ok"] is True
    actions = [c["action"] for c in app_client.get(f"/api/evidence/{ev_id}/custody").json()]
    assert "event logs analysed" in actions and "analysis artifacts recorded" in actions


def test_zip_of_logs_is_unpacked_safely_and_cleaned_up(app_client, case, inbox):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Logs/Security.evtx", b"x" * 100)
        z.writestr("Other/Security.evtx", b"y" * 100)        # same name: must not overwrite
        z.writestr("../../escape/System.evtx", b"z" * 100)   # path traversal: flattened
        z.writestr("readme.txt", b"ignored")
    ev_id = add_logs(app_client, case, inbox, f"triage-{case['id']}.zip", buf.getvalue())
    j = job(app_client, case)
    assert j["status"] == "completed", j["error"]
    args = last_args()
    assert "-d" in args
    workdir = Path(args[args.index("-d") + 1])
    assert not workdir.exists(), "unpacked copies are removed after analysis"
    assert not (get_settings().runs_dir.parent / "escape").exists()
    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    assert item["meta"]["logs"]["files"] == 3


def test_unpack_guards(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("x/Sec.evtx", b"1")
        zf.writestr("y/Sec.evtx", b"2")
        zf.writestr("C:\\Windows\\..\\..\\App.EVTX", b"3")
    names = unpack_evtx(z, tmp_path / "out")
    assert names == ["Sec.evtx", "Sec_2.evtx", "App.EVTX"]
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == sorted(names)
    empty = tmp_path / "b.zip"
    with zipfile.ZipFile(empty, "w") as zf:
        zf.writestr("notes.txt", b"x")
    with pytest.raises(LogsError, match="no .evtx"):
        unpack_evtx(empty, tmp_path / "out2")
    bad = tmp_path / "c.zip"
    bad.write_bytes(b"not a zip")
    with pytest.raises(LogsError, match="damaged"):
        unpack_evtx(bad, tmp_path / "out3")


def test_size_cap(tmp_path, monkeypatch):
    z = tmp_path / "big.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.evtx", b"1" * 4000)
    monkeypatch.setattr(get_settings(), "logs_max_extract_bytes", 1000)
    with pytest.raises(LogsError, match="split it"):
        unpack_evtx(z, tmp_path / "o")


@pytest.mark.parametrize("name,expect", [
    ("broken-{}.evtx", "Failed to parse evtx file"),
    ("notes-{}.txt", "must be an .evtx file or a .zip"),
])
def test_failures_are_clear_and_audited(app_client, case, inbox, name, expect):
    add_logs(app_client, case, inbox, name.format(case["id"]))
    j = job(app_client, case)
    assert j["status"] == "failed" and expect in j["error"]
    actions = [c["action"] for c in app_client.get(f"/api/cases/{case['id']}/custody").json()]
    assert "event log analysis failed" in actions


def test_no_detections_is_a_clean_result(app_client, case, inbox):
    ev_id = add_logs(app_client, case, inbox, f"quiet-{case['id']}.evtx")
    assert job(app_client, case)["status"] == "completed"
    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    assert item["meta"]["logs"]["detections"] == 0


def test_informational_cap_keeps_alerts(app_client, case, inbox, monkeypatch):
    monkeypatch.setattr(get_settings(), "logs_info_cap", 3)
    ev_id = add_logs(app_client, case, inbox, f"capped-{case['id']}.evtx")
    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    info = sum(1 for r in RAW if r["Level"] == "informational")
    assert item["meta"]["logs"]["warnings"] and str(info - 3) in item["meta"]["logs"]["warnings"][0]
    det = app_client.get(f"/api/cases/{case['id']}/detections?evidence_id={ev_id}&limit=500").json()
    assert det["total"] == len(RAW) - info + 3


def test_reanalysis_replaces(app_client, case, inbox):
    ev_id = add_logs(app_client, case, inbox, f"again-{case['id']}.evtx")
    n = app_client.get(f"/api/cases/{case['id']}/detections?evidence_id={ev_id}").json()["total"]
    assert app_client.post(f"/api/evidence/{ev_id}/analyse").status_code == 202
    assert app_client.get(f"/api/cases/{case['id']}/detections?evidence_id={ev_id}").json()["total"] == n


def test_detection_filters(app_client, case, inbox):
    add_logs(app_client, case, inbox, f"filters-{case['id']}.evtx")
    crit = app_client.get(f"/api/cases/{case['id']}/detections?level=critical").json()
    assert crit["total"] == sum(1 for r in RAW if r["Level"] == "critical")
    comp = RAW[0]["Computer"]
    by = app_client.get(f"/api/cases/{case['id']}/detections", params={"computer": comp}).json()
    assert by["total"] == sum(1 for r in RAW if r["Computer"] == comp)
    q = app_client.get(f"/api/cases/{case['id']}/detections", params={"q": "log cleared"}).json()
    assert q["total"] == sum(1 for r in RAW if r["RuleTitle"] == "Log Cleared")


def test_tactic_expansion_and_level_spellings(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text(json.dumps({"Timestamp": "2024-01-01T00:00:00Z", "RuleTitle": "T", "Level": "crit", "Computer": "C",
                             "MitreTactics": ["LatMov", "Unknown"], "Details": "-"}) + "\n" + "not json\n")
    rows = hayabusa.parse(p)
    assert rows[0]["level"] == "critical" and rows[0]["mitre_tactics"] == ["Lateral Movement", "Unknown"]
    assert rows[0]["details"] == {} and len(rows) == 1


@pytest.mark.skipif(not os.environ.get("ELUCETIC_REAL_HAYABUSA"), reason="set ELUCETIC_REAL_HAYABUSA=path to run the real binary")
def test_real_hayabusa_matches_the_parser(tmp_path, monkeypatch):
    """Runs the real Hayabusa against real attack logs (EVTX-ATTACK-SAMPLES)."""
    binary, rules, samples = os.environ["ELUCETIC_REAL_HAYABUSA"], os.environ["ELUCETIC_REAL_RULES"], os.environ["ELUCETIC_REAL_EVTX"]
    monkeypatch.setattr(get_settings(), "hayabusa_path", binary)
    monkeypatch.setattr(get_settings(), "hayabusa_rules_dir", Path(rules))
    assert hayabusa.version().startswith("4.")
    out = tmp_path / "real.jsonl"
    hayabusa.run(Path(samples), out, directory=True)
    rows = hayabusa.parse(out)
    raw_lines = [ln for ln in out.read_text().splitlines() if ln.strip()]
    assert rows and len(rows) == len(raw_lines), "every line Hayabusa wrote is understood"
    assert {r["level"] for r in rows} <= set(hayabusa.LEVEL_ORDER)
    assert all(r["ts"] is not None for r in rows)
    fs = hayabusa.findings([r for r in rows if r["level"] != "informational"])
    assert any(f["tier"] == "P1" for f in fs)
    unknown = {t for r in rows for t in r["mitre_tactics"] if t not in hayabusa.TACTICS.values()}
    assert not unknown, f"tactic abbreviations not expanded: {unknown}"


def test_report_covers_event_logs(app_client, case, inbox):
    add_logs(app_client, case, inbox, f"report-{case['id']}.evtx")
    html = app_client.get(f"/api/cases/{case['id']}/report").text
    assert "Windows event log analysis" in html and "Hayabusa 4.4.0 with rules abc1234" in html
    crit_title = next(r["RuleTitle"] for r in RAW if r["Level"] == "critical")
    assert crit_title in html
    low_only = {r["RuleTitle"] for r in RAW if r["Level"] == "low"} - {r["RuleTitle"] for r in RAW if r["Level"] != "low"}
    key = html.split("<h2>Key events</h2>")[1].split("<h2>")[0]
    assert not any(f"[low] {t}" in key for t in low_only), "low alerts stay out of key events"
    assert "[critical]" in key
