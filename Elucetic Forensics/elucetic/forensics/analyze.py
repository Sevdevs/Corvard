"""Memory analysis job: Volatility 3 → processes, connections, injected code
→ findings and timeline, with every tool output fingerprinted and sealed."""

from __future__ import annotations

import datetime as dt

from sqlalchemy import delete

from .. import audit, integrity, jobs
from ..config import get_settings
from ..db import session_scope
from ..evidence import stored_path
from ..models import EvidenceItem
from . import reviews, rules
from . import volatility as vol
from .models import Finding, MemConnection, MemInjection, MemProcess, TimelineEvent

OPTIONAL = {"psscan", "pstree", "cmdline", "netscan", "malfind"}
_INFO_KEEP = ("NtMajorVersion", "NtMinorVersion", "NtBuildLab", "NtProductType", "MachineType",
              "KeNumberProcessors", "SystemTime", "Is64Bit", "NtSystemRoot", "Major/Minor", "Kernel Base",
              "PE MajorOperatingSystemVersion", "PE MinorOperatingSystemVersion")


def _proc_from(row: dict) -> dict:
    return {
        "pid": vol.to_int(vol.pick(row, "PID")),
        "ppid": vol.to_int(vol.pick(row, "PPID")),
        "name": vol.to_str(vol.pick(row, "ImageFileName", "Name", default="")),
        "offset": vol.to_hex(vol.pick(row, "Offset(V)", "Offset(P)", "Offset")),
        "create_time": vol.to_dt(vol.pick(row, "CreateTime")),
        "exit_time": vol.to_dt(vol.pick(row, "ExitTime")),
        "threads": vol.to_int(vol.pick(row, "Threads")),
        "handles": vol.to_int(vol.pick(row, "Handles")),
        "session": vol.to_int(vol.pick(row, "SessionId")),
        "wow64": bool(vol.pick(row, "Wow64", default=False)),
        "path": "", "cmdline": "", "in_pslist": False, "in_psscan": False,
    }


def _key(p: dict) -> tuple:
    return (p["pid"], p["create_time"].isoformat() if p["create_time"] else "", (p["name"] or "").lower())


def merge_processes(pslist: list, psscan: list, pstree: list, cmdline: list,
                    dropped: list | None = None) -> list[dict]:
    """Combine the active list (pslist) with the raw memory scan (psscan).
    A scan-only hit that cannot be a real process (garbage from freed pool
    memory) is left out and appended to `dropped`; it would otherwise show up
    as a false "hidden process"."""
    from .rules import _plausible

    procs: dict[tuple, dict] = {}
    for row in pslist:
        p = _proc_from(row)
        if p["pid"] is None:
            continue
        p["in_pslist"] = True
        procs[_key(p)] = p
    for row in psscan:
        p = _proc_from(row)
        if p["pid"] is None:
            continue
        existing = procs.get(_key(p))
        if existing:
            existing["in_psscan"] = True
        elif not _plausible(p):
            if dropped is not None:
                dropped.append(p)
        else:
            p["in_psscan"] = True
            procs[_key(p)] = p
    by_pid_ct = {(p["pid"], p["create_time"].isoformat() if p["create_time"] else ""): p for p in procs.values()}
    for row in pstree:
        pid = vol.to_int(vol.pick(row, "PID"))
        ct = vol.to_dt(vol.pick(row, "CreateTime"))
        p = by_pid_ct.get((pid, ct.isoformat() if ct else ""))
        if p:
            p["path"] = p["path"] or vol.to_str(vol.pick(row, "Path", default=""))
            p["cmdline"] = p["cmdline"] or vol.to_str(vol.pick(row, "Cmd", default=""))
    args = {}
    for row in cmdline:
        pid = vol.to_int(vol.pick(row, "PID"))
        a = vol.to_str(vol.pick(row, "Args", default=""))
        if pid is not None and a and not a.startswith("Required memory"):
            args[pid] = a
    for p in procs.values():
        if not p["cmdline"] and p["in_pslist"] and p["pid"] in args:
            p["cmdline"] = args[p["pid"]]
        if not p["path"] and p["cmdline"]:
            first = p["cmdline"].strip()
            first = first[1:first.find('"', 1)] if first.startswith('"') else first.split(" ")[0]
            if "\\" in first:
                p["path"] = first
    return sorted(procs.values(), key=lambda p: (p["pid"], p["create_time"] is not None, p["create_time"].isoformat() if p["create_time"] else ""))


def parse_connections(rows: list) -> list[dict]:
    out = []
    for r in rows:
        out.append({
            "pid": vol.to_int(vol.pick(r, "PID")), "owner": vol.to_str(vol.pick(r, "Owner", default="")),
            "proto": vol.to_str(vol.pick(r, "Proto", default="")),
            "local_addr": vol.to_str(vol.pick(r, "LocalAddr", default="")), "local_port": vol.to_int(vol.pick(r, "LocalPort")),
            "foreign_addr": vol.to_str(vol.pick(r, "ForeignAddr", default="")), "foreign_port": vol.to_int(vol.pick(r, "ForeignPort")),
            "state": vol.to_str(vol.pick(r, "State", default="")), "created": vol.to_dt(vol.pick(r, "Created")),
        })
    return out


def parse_injections(rows: list) -> list[dict]:
    out = []
    for r in rows:
        pid = vol.to_int(vol.pick(r, "PID"))
        if pid is None:
            continue
        hexdump = vol.to_str(vol.pick(r, "Hexdump", default=""))
        notes = vol.to_str(vol.pick(r, "Notes", default=""))
        out.append({
            "pid": pid, "process": vol.to_str(vol.pick(r, "Process", default="")),
            "start": vol.to_hex(vol.pick(r, "Start VPN")), "end": vol.to_hex(vol.pick(r, "End VPN")),
            "protection": vol.to_str(vol.pick(r, "Protection", default="")), "tag": vol.to_str(vol.pick(r, "Tag", default="")),
            "notes": notes[:200],
            "has_mz": "mz header" in notes.lower() or hexdump.replace(" ", "").lower().startswith("4d5a"),
            "hexdump": hexdump[:4000], "disasm": vol.to_str(vol.pick(r, "Disasm", default=""))[:4000],
        })
    return out


def parse_info(rows: list) -> dict:
    vals = {vol.to_str(r.get("Variable")): r.get("Value") for r in rows if r.get("Variable")}
    return {k: vol.to_str(vals[k]) for k in _INFO_KEEP if k in vals}


def build_timeline(processes, connections, findings, info) -> list[dict]:
    names = {p["pid"]: p["name"] for p in processes if p["in_pslist"]}
    during = {f["details"].get("pid") for f in findings if f["rule"] == "started_during_capture"}
    ev = []
    for p in processes:
        hidden = p["in_psscan"] and not p["in_pslist"] and not p["exit_time"] and p["pid"] not in during
        parent = names.get(p["ppid"])
        if p["create_time"]:
            ev.append({"ts": p["create_time"], "source": "memory:processes", "kind": "process_start",
                       "summary": f"{p['name']} started (PID {p['pid']})" + (f", parent {parent} (PID {p['ppid']})" if parent else ""),
                       "details": {"pid": p["pid"], "ppid": p["ppid"], "path": p["path"], "cmdline": p["cmdline"],
                                   "hidden": hidden}})
        if p["exit_time"]:
            ev.append({"ts": p["exit_time"], "source": "memory:processes", "kind": "process_exit",
                       "summary": f"{p['name']} exited (PID {p['pid']})", "details": {"pid": p["pid"]}})
    for c in connections:
        if c["created"]:
            ev.append({"ts": c["created"], "source": "memory:netscan", "kind": "network",
                       "summary": f"{c['owner'] or 'unknown'} (PID {c['pid']}) {c['proto']} "
                                  f"{c['local_addr']}:{c['local_port']} → {c['foreign_addr']}:{c['foreign_port']} {c['state']}".strip(),
                       "details": {"pid": c["pid"]}})
    starts = {p["pid"]: p["create_time"] for p in processes if p["create_time"]}
    for f in findings:
        ts = starts.get(f.get("pid"))
        if ts:
            ev.append({"ts": ts, "source": "elucetic:findings", "kind": "finding",
                       "summary": f"{f['tier']}: {f['title']}", "details": {"pid": f.get("pid"), "rule": f["rule"]}})
    captured = vol.to_dt(info.get("SystemTime"))
    if captured:
        ev.append({"ts": captured, "source": "memory:info", "kind": "acquisition",
                   "summary": "Memory captured (system clock at acquisition)", "details": {}})
    ev.sort(key=lambda e: e["ts"])
    return ev


def run_memory_analysis(job_id: str, evidence_id: str) -> dict:
    settings = get_settings()
    jobs.start(job_id, "starting Volatility 3")
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, image, label = item.case_id, stored_path(item), item.label
        acquired_at = item.acquired_at
    out_dir = settings.runs_dir / job_id
    results, artifacts, warnings, used, version = {}, [], [], {}, ""
    try:
        for i, (key, names) in enumerate(vol.PLUGINS):
            jobs.progress(job_id, 5 + int(80 * i / len(vol.PLUGINS)), f"Volatility: {names[0]}")
            try:
                rows, plugin, ver = vol.run_plugin(image, names, out_dir / f"{key}.json")
            except vol.VolError as exc:
                if key not in OPTIONAL:
                    raise
                warnings.append(f"{names[0]}: {exc}")
                results[key] = []
                continue
            version = version or ver
            results[key], used[key] = rows, plugin
            artifacts.append((out_dir / f"{key}.json", f"volatility3 {ver} {plugin}".strip()))

        jobs.progress(job_id, 88, "correlating results")
        dropped: list = []
        processes = merge_processes(results["pslist"], results.get("psscan", []), results.get("pstree", []),
                                    results.get("cmdline", []), dropped)
        if dropped:
            warnings.append(f"psscan: {len(dropped)} implausible scan hit(s) ignored (invalid PID or unreadable name); "
                            "the raw output is kept in psscan.json")
        connections = parse_connections(results.get("netscan", []))
        injections = parse_injections(results.get("malfind", []))
        info = parse_info(results["info"])
        start = vol.to_dt(info.get("SystemTime"))
        end = acquired_at.replace(tzinfo=dt.timezone.utc) if acquired_at and acquired_at.tzinfo is None else acquired_at
        if start and end and end < start:
            end = None  # an acquisition time before the image's own clock is not a usable bound
        findings = rules.evaluate(processes, connections, injections, capture_start=start, capture_end=end)
        timeline = build_timeline(processes, connections, findings, info)

        with session_scope() as s:
            earlier = reviews.remember(s, evidence_id)
            for model in (MemProcess, MemConnection, MemInjection, TimelineEvent, Finding):
                s.execute(delete(model).where(model.evidence_id == evidence_id))
            base = {"case_id": case_id, "evidence_id": evidence_id}
            s.add_all(MemProcess(**base, **p) for p in processes)
            s.add_all(MemConnection(**base, **c) for c in connections)
            s.add_all(MemInjection(**base, **j) for j in injections)
            s.add_all(Finding(**base, source="memory", **f) for f in findings)
            s.add_all(TimelineEvent(**base, **e) for e in timeline)
            kept = reviews.restore(s, evidence_id, earlier)
            item = s.get(EvidenceItem, evidence_id)
            item.meta = {**(item.meta or {}), "memory": {
                "os": info, "volatility": version, "plugins": used, "warnings": warnings,
                "processes": len(processes), "connections": len(connections), "injections": len(injections),
                "findings": len(findings), "analysed_by_job": job_id}}
            tiers = {t: sum(1 for f in findings if f["tier"] == t) for t in ("P1", "P2", "P3", "P4")}
            audit.record(s, "memory analysed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=f"{label}: Volatility {version or '?'}; {len(processes)} processes, "
                                 f"{len(connections)} connections, {len(injections)} injected regions; findings "
                                 + ", ".join(f"{k}:{v}" for k, v in tiers.items())
                                 + (f"; {len(warnings)} plugin warning(s)" if warnings else "")
                                 + reviews.note(kept, earlier))
        integrity.record_artifacts(job_id, evidence_id, case_id, artifacts)
        integrity.seal_pending()
        jobs.finish(job_id, f"{len(findings)} finding(s)")
        return {"findings": len(findings), "processes": len(processes), "warnings": warnings}
    except Exception as exc:  # noqa: BLE001
        msg = str(exc) if isinstance(exc, vol.VolError) else f"{type(exc).__name__}: {exc}"
        with session_scope() as s:
            audit.record(s, "memory analysis failed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=msg)
        integrity.seal_pending()
        jobs.fail(job_id, msg)
        return {"error": msg}
