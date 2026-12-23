"""Forensics: memory analysis, detection rules, timeline, report."""

import re

import pytest

from tests.conftest import memory_image
from elucetic.forensics import rules
from elucetic.forensics.analyze import merge_processes


def analyse(app_client, case, inbox, scenario, name=None):
    name = name or f"{scenario}-{case['id']}.raw"
    memory_image(inbox, name, scenario)
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": name, "label": f"{scenario} memory", "kind": "memory", "source_device": "WS-07",
        "acquired_by": "H. Jager", "acquisition_tool": "WinPmem 4.0", "analyse": True})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def findings(app_client, case):
    return app_client.get(f"/api/cases/{case['id']}/findings").json()


def evidence(app_client, case, ev_id):
    return next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)


def by_rule(fs):
    out = {}
    for f in fs:
        out.setdefault(f["rule"], []).append(f)
    return out


def test_attacked_machine_produces_the_expected_findings(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "evil")
    jobs = app_client.get(f"/api/cases/{case['id']}/jobs").json()
    assert {j["kind"]: j["status"] for j in jobs} == {"intake": "completed", "memory_analysis": "completed"}
    fs = findings(app_client, case)
    r = by_rule(fs)

    hidden = r["hidden_process"]
    assert len(hidden) == 1 and hidden[0]["details"]["process"] == "evil.exe" and hidden[0]["tier"] == "P1"
    assert r["injected_pe"][0]["pid"] == 2000 and r["injected_pe"][0]["tier"] == "P1"
    assert r["injected_code"][0]["pid"] == 3300 and r["injected_code"][0]["tier"] == "P2"
    assert r["injected_code_jit"][0]["pid"] == 4000 and r["injected_code_jit"][0]["tier"] == "P3"
    assert r["multiple_singleton"][0]["details"]["pids"] == [636, 3500]
    assert {f["pid"] for f in r["unexpected_parent"]} == {3300, 3500}
    assert r["masquerade_name"][0]["details"]["imitates"] == "svchost.exe"
    assert {f["pid"] for f in r["system_binary_wrong_path"]} == {3300, 3500}
    office = r["office_spawned_shell"][0]
    assert office["pid"] == 3100 and office["tier"] == "P1", "Word → PowerShell with an internet connection is P1"
    ps = r["suspicious_powershell"][0]
    assert "DownloadString" in ps["details"]["decoded"]
    assert any("hidden window" in x for x in ps["reasons"])
    assert {f["pid"] for f in r["lolbin_network"]} == {3100, 4200}
    assert {f["pid"] for f in r["user_writable_path"]} == {3300, 3400, 3500}
    # nothing on the legitimate processes
    legit = {4, 340, 512, 620, 636, 800, 900, 4000}
    flagged = {f["pid"] for f in fs if f["rule"] not in ("injected_code_jit", "multiple_singleton")}
    assert not (flagged & legit), flagged & legit
    # ranking: P1 first, scores descending within a tier
    order = [f["tier"] for f in fs]
    assert order == sorted(order, key="P1P2P3P4".index)

    procs = {p["pid"]: p for p in app_client.get(f"/api/cases/{case['id']}/processes").json()}
    assert procs[4444]["hidden"] is True and procs[4444]["flag"] == "P1"
    assert procs[4300]["hidden"] is False, "a process that exited is not hidden"
    assert 13 not in procs, "garbage scan hits must not become processes"
    assert procs[3100]["cmdline"].startswith("powershell.exe -nop")
    assert procs[3300]["path"] == "C:\\Users\\Public\\svchost.exe"

    conns = app_client.get(f"/api/cases/{case['id']}/connections").json()
    ext = {(c["pid"], c["foreign_addr"]) for c in conns if c["external"]}
    assert (3100, "185.220.101.4") in ext and (800, "0.0.0.0") not in ext

    inj = app_client.get(f"/api/cases/{case['id']}/injections?pid=2000").json()
    assert inj[0]["has_mz"] and inj[0]["protection"] == "PAGE_EXECUTE_READWRITE"

    tl = app_client.get(f"/api/cases/{case['id']}/timeline").json()["events"]
    ts = [e["ts"] for e in tl]
    assert ts == sorted(ts)
    kinds = {e["kind"] for e in tl}
    assert {"process_start", "process_exit", "network", "finding", "acquisition"} <= kinds
    assert any(e["kind"] == "process_start" and e["details"].get("hidden") for e in tl)

    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    mem = item["meta"]["memory"]
    assert mem["volatility"] == "2.28.2" and mem["os"]["NtMajorVersion"] == "10"
    assert len(mem["warnings"]) == 1 and "1 implausible scan hit" in mem["warnings"][0]
    job = next(j for j in jobs if j["kind"] == "memory_analysis")
    detail = app_client.get(f"/api/jobs/{job['id']}").json()
    assert len(detail["artifacts"]) == 7 and all(len(a["sha256"]) == 64 for a in detail["artifacts"])
    assert app_client.get(f"/api/jobs/{job['id']}/verify").json()["ok"] is True
    actions = [c["action"] for c in app_client.get(f"/api/evidence/{ev_id}/custody").json()]
    assert "memory analysed" in actions and "analysis artifacts recorded" in actions


def test_clean_machine_raises_nothing(app_client, case, inbox):
    analyse(app_client, case, inbox, "clean")
    assert findings(app_client, case) == []


def test_non_windows_image_fails_with_a_clear_reason(app_client, case, inbox):
    analyse(app_client, case, inbox, "notwindows")
    job = next(j for j in app_client.get(f"/api/cases/{case['id']}/jobs").json() if j["kind"] == "memory_analysis")
    assert job["status"] == "failed" and "Windows kernel" in job["error"]
    actions = [x["action"] for x in app_client.get(f"/api/cases/{case['id']}/custody").json()]
    assert "memory analysis failed" in actions


def test_older_volatility_plugin_names_fall_back(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "oldvol")
    assert by_rule(findings(app_client, case))["injected_pe"], "malfind must still run under its old name"
    item = evidence(app_client, case, ev_id)
    assert item["meta"]["memory"]["plugins"]["malfind"] == "windows.malfind"


def test_a_failing_optional_plugin_is_a_warning_not_a_failure(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "nonetscan")
    item = evidence(app_client, case, ev_id)
    mem = item["meta"]["memory"]
    assert mem["connections"] == 0 and any("netscan" in w for w in mem["warnings"])
    assert by_rule(findings(app_client, case))["hidden_process"]


def test_reanalysis_replaces_rather_than_duplicates(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "evil")
    first = len(findings(app_client, case))
    assert app_client.post(f"/api/evidence/{ev_id}/analyse").status_code == 202
    assert len(findings(app_client, case)) == first
    assert len({p["pid"] for p in app_client.get(f"/api/cases/{case['id']}/processes").json()}) == \
        len(app_client.get(f"/api/cases/{case['id']}/processes").json())


def test_analysis_needs_verified_memory_evidence(app_client, case, inbox):
    from tests.conftest import put
    put(inbox, f"notes-{case['id']}.txt", b"text")
    ev = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": f"notes-{case['id']}.txt", "label": "notes", "kind": "file", "analyse": False}).json()
    assert app_client.post(f"/api/evidence/{ev['id']}/analyse").status_code == 409


def test_review_dismisses_a_finding_and_is_audited(app_client, case, inbox):
    analyse(app_client, case, inbox, "evil")
    jit = by_rule(findings(app_client, case))["injected_code_jit"][0]
    r = app_client.patch(f"/api/findings/{jit['id']}", json={"review_status": "benign", "review_notes": "Chrome V8 JIT"})
    assert r.json()["review_status"] == "benign"
    assert jit["id"] not in {f["id"] for f in findings(app_client, case)}
    assert jit["id"] in {f["id"] for f in app_client.get(f"/api/cases/{case['id']}/findings?include_dismissed=true").json()}
    actions = [x for x in app_client.get(f"/api/cases/{case['id']}/custody").json() if x["action"] == "finding reviewed"]
    assert "Chrome V8 JIT" in actions[-1]["details"]
    assert app_client.patch(f"/api/findings/{jit['id']}", json={"review_status": "maybe"}).status_code == 422


def test_case_report_contains_everything_and_its_anchor_verifies(app_client, case, inbox):
    ev_id = analyse(app_client, case, inbox, "evil")
    html = app_client.get(f"/api/cases/{case['id']}/report").text
    for section in ("Case and authority", "Evidence inventory", "Findings", "Key events", "Methodology and tools",
                    "Chain of custody", "Integrity"):
        assert section in html, section
    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev_id)
    assert item["sha256"] in html and item["md5"] in html
    assert "Process hidden from the active process list" in html and "J. Smith, CISO" in html
    assert "Volatility 3 2.28.2" in html and "report generated" in html
    m = re.search(r"entry #(\d+) · ([0-9a-f]{64})", html)
    assert m
    assert app_client.post("/api/integrity/anchor", json={"seq": int(m.group(1)), "hash": m.group(2)}).json()["match"]


# ---- rule units -------------------------------------------------------------

def test_name_distance():
    assert rules._osa("scvhost.exe", "svchost.exe") == 1
    assert rules._osa("lsas.exe", "lsass.exe") == 1
    assert rules._osa("svch0st.exe", "svchost.exe") == 1
    assert rules._osa("iexplore.exe", "explorer.exe") > 1


def test_path_normalisation():
    assert "\\windows\\system32\\" in rules._norm_path("\\SystemRoot\\System32\\smss.exe")
    assert rules._norm_path("\\Device\\HarddiskVolume3\\Windows\\System32\\x.exe").startswith("c:\\windows\\system32")
    assert "\\windows\\system32\\" in rules._norm_path("\\??\\C:\\Windows\\system32\\csrss.exe")


@pytest.mark.parametrize("pid,name,ok", [(4, "System", True), (13, "x.exe", False), (0, "x.exe", False),
                                         (8, "\x01bad", False), (8, "", False)])
def test_plausibility_filter(pid, name, ok):
    assert rules._plausible({"pid": pid, "name": name}) is ok


def test_pid_reuse_never_makes_a_later_process_the_parent():
    import datetime as dt
    t = lambda m: dt.datetime(2026, 12, 10, 8, m, tzinfo=dt.timezone.utc)  # noqa: E731
    procs = [
        {"pid": 700, "ppid": 4, "name": "explorer.exe", "create_time": t(30), "exit_time": None, "path": "",
         "cmdline": "", "in_pslist": True, "in_psscan": True},  # reused PID 700, created AFTER the child
        {"pid": 800, "ppid": 700, "name": "svchost.exe", "create_time": t(5), "exit_time": None,
         "path": "C:\\Windows\\System32\\svchost.exe", "cmdline": "", "in_pslist": True, "in_psscan": True},
    ]
    assert not [f for f in rules.evaluate(procs, [], []) if f["rule"] == "unexpected_parent"]


def test_merge_drops_implausible_scan_only_hits():
    good = {"PID": 8, "PPID": 4, "ImageFileName": "a.exe", "CreateTime": None, "ExitTime": None}
    junk = {"PID": 13, "PPID": 0, "ImageFileName": "\x01\x02", "CreateTime": None, "ExitTime": None}
    dropped = []
    procs = merge_processes([good], [good, junk], [], [], dropped)
    assert [p["pid"] for p in procs] == [8] and [d["pid"] for d in dropped] == [13]


def test_merge_handles_missing_and_absent_values():
    rows = [{"PID": 8, "PPID": 4, "ImageFileName": "a.exe", "CreateTime": None, "ExitTime": None}]
    procs = merge_processes(rows, rows, [], [])
    assert len(procs) == 1 and procs[0]["in_pslist"] and procs[0]["in_psscan"]


# ---- tuned on the live test (a 32 GB Windows 11 capture) ---------------------

def _t(h, m, s=0):
    import datetime as dt
    return dt.datetime(2026, 12, 14, h, m, s, tzinfo=dt.timezone.utc)


def _proc(pid, name, created, *, pslist=True, ppid=1860, cmdline="", path=""):
    return {"pid": pid, "ppid": ppid, "name": name, "create_time": created, "exit_time": None, "path": path,
            "cmdline": cmdline, "in_pslist": pslist, "in_psscan": True}


def _regions(pid, name, n, mz=False):
    return [{"pid": pid, "process": name, "start": hex(0x10000 * (i + 1)), "has_mz": mz and i == 0} for i in range(n)]


def test_process_started_during_capture_is_smear_not_hiding():
    procs = [_proc(1860, "svchost.exe", _t(0, 1), ppid=4),
             _proc(30252, "SoftLandingTas", _t(0, 29, 1), pslist=False),       # started mid-capture
             _proc(29160, "svchost.exe", _t(0, 30, 1), pslist=False, ppid=1708),  # started mid-capture
             _proc(6664, "evil.exe", _t(0, 10), pslist=False)]                  # hidden before the capture
    by_rule = {}
    for x in rules.evaluate(procs, [], [], capture_start=_t(0, 28, 34), capture_end=_t(0, 31, 44)):
        by_rule.setdefault(x["rule"], []).append(x)
    assert {x["title"] for x in by_rule["started_during_capture"]} == {
        "Process started while memory was being captured: SoftLandingTas",
        "Process started while memory was being captured: svchost.exe"}
    assert all(x["tier"] == "P4" for x in by_rule["started_during_capture"])
    assert [x["title"] for x in by_rule["hidden_process"]] == ["Process hidden from the active process list: evil.exe"]
    assert by_rule["hidden_process"][0]["tier"] == "P1"
    # Without a capture window (older images) nothing is excused.
    assert len([x for x in rules.evaluate(procs, [], []) if x["rule"] == "hidden_process"]) == 3
    # A process created long after the capture finished is not smear either.
    late = [_proc(8888, "x.exe", _t(5, 0), pslist=False)]
    assert [x["rule"] for x in rules.evaluate(late, [], [], capture_start=_t(0, 28), capture_end=_t(0, 31))] == ["hidden_process"]


def test_injection_tiers_from_the_live_test():
    names = {18960: "MSPCManager.ex", 9364: "MSPCManagerCor", 34132: "powershell.exe", 14564: "SignalRgb.exe",
             25148: "msrdc.exe", 4244: "msedgewebview2", 5556: "notepad.exe", 7776: "MSPCManager.ex"}
    procs = [_proc(pid, n, _t(0, 1)) for pid, n in names.items()]
    inj = (_regions(18960, "MSPCManager.ex", 903) + _regions(9364, "MSPCManagerCor", 520)
           + _regions(34132, "powershell.exe", 3) + _regions(14564, "SignalRgb.exe", 4) + _regions(25148, "msrdc.exe", 1)
           + _regions(4244, "msedgewebview2", 12) + _regions(5556, "notepad.exe", 2, mz=True)
           + _regions(7776, "MSPCManager.ex", 600, mz=True))
    tier = {x["details"]["pid"]: (x["tier"], x["rule"]) for x in rules.evaluate(procs, [], inj)}
    assert tier[18960] == ("P3", "injected_code_jit") and tier[9364] == ("P3", "injected_code_jit"), "runtime pattern"
    assert tier[4244] == ("P3", "injected_code_jit"), "truncated msedgewebview2.exe still matches"
    assert tier[34132] == ("P3", "injected_code_dotnet")
    assert tier[14564] == ("P2", "injected_code") and tier[25148] == ("P2", "injected_code"), "a few regions stay P2"
    assert tier[5556] == ("P1", "injected_pe") and tier[7776] == ("P1", "injected_pe"), "an MZ header is P1 regardless"


def test_truncated_names():
    assert rules._is("msedgewebview2", rules.JIT_HOSTS) and rules._is("steamwebhelpe", rules.JIT_HOSTS) is False
    assert rules._is("steamwebhelper", rules.JIT_HOSTS) and not rules._is("chrome", rules.JIT_HOSTS)


def test_process_view_separates_smear_from_hiding(app_client, case, inbox):
    from tests.conftest import put
    from elucetic.db import session_scope
    from elucetic.forensics.models import Finding, MemProcess

    put(inbox, f"smear-{case['id']}.raw", b"x" * 4096)
    ev = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": f"smear-{case['id']}.raw", "label": "smear", "kind": "file"}).json()["id"]
    with session_scope() as s:
        for pid, name in ((30252, "SoftLandingTas"), (6664, "evil.exe")):
            s.add(MemProcess(case_id=case["id"], evidence_id=ev, pid=pid, ppid=1860, name=name,
                             create_time=_t(0, 29), in_pslist=False, in_psscan=True))
        s.add(Finding(case_id=case["id"], evidence_id=ev, source="memory", rule="started_during_capture", tier="P4",
                      score=20, severity="low", title="Process started while memory was being captured: SoftLandingTas",
                      pid=30252, details={"pid": 30252}))
        s.add(Finding(case_id=case["id"], evidence_id=ev, source="memory", rule="hidden_process", tier="P1",
                      score=95, severity="high", title="Process hidden from the active process list: evil.exe",
                      pid=6664, details={"pid": 6664}))
        from elucetic.forensics.models import TimelineEvent
        for pid, name in ((30252, "SoftLandingTas"), (6664, "evil.exe")):
            s.add(TimelineEvent(case_id=case["id"], evidence_id=ev, ts=_t(0, 29), source="memory:processes",
                                kind="process_start", summary=f"{name} started (PID {pid})",
                                details={"pid": pid, "hidden": True}))
    procs = {p["pid"]: p for p in app_client.get(f"/api/cases/{case['id']}/processes", params={"evidence_id": ev}).json()}
    tl = {e["details"]["pid"]: e["details"] for e in app_client.get(
        f"/api/cases/{case['id']}/timeline", params={"evidence_id": ev, "kind": "process_start"}).json()["events"]}
    assert tl[30252]["hidden"] is False and tl[30252]["during_capture"] is True
    assert tl[6664]["hidden"] is True and "during_capture" not in tl[6664]
    assert procs[30252]["hidden"] is False and procs[30252]["during_capture"] is True and procs[30252]["flag"] == "P4"
    assert procs[6664]["hidden"] is True and procs[6664]["during_capture"] is False and procs[6664]["flag"] == "P1"
