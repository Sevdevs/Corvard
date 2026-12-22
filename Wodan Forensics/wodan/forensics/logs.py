"""Event-log analysis: Hayabusa over .evtx evidence (a file or a zip of them)."""

from __future__ import annotations

import shutil
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath

from sqlalchemy import delete

from .. import audit, integrity, jobs
from ..config import get_settings
from ..db import session_scope
from ..evidence import stored_path
from ..models import EvidenceItem
from . import hayabusa, reviews
from .models import Finding, LogDetection, TimelineEvent


class LogsError(RuntimeError):
    pass


def unpack_evtx(archive: Path, dest: Path) -> list[str]:
    """Extract only .evtx members, flattened to unique safe names.
    Never trusts member paths, never follows links, and stops at a size cap."""
    cap = get_settings().logs_max_extract_bytes
    dest.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    total = 0
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile:
        raise LogsError("the zip file is damaged or not a zip") from None
    with zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".evtx"):
                continue
            total += info.file_size
            if total > cap:
                raise LogsError(f"the zip holds more than {cap // 1024**3} GB of event logs; split it")
            base = PurePosixPath(info.filename.replace("\\", "/")).name or "log.evtx"
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in base)
            name, n = safe, 1
            while name in names:
                n += 1
                name = f"{Path(safe).stem}_{n}.evtx"
            with zf.open(info) as src, (dest / name).open("wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            names.append(name)
    if not names:
        raise LogsError("the zip contains no .evtx files")
    return names


def scan_logs(target: Path, directory: bool, out_dir: Path) -> dict:
    """Run Hayabusa and turn its output into rows, findings and timeline events.
    Shared by event-log evidence and by event logs found inside disk images."""
    settings = get_settings()
    ver = hayabusa.version()
    result = out_dir / "hayabusa.jsonl"
    hayabusa.run(target, result, directory=directory)
    detections = hayabusa.parse(result)
    cap = settings.logs_info_cap
    alerts = [d for d in detections if d["level"] != "informational"]
    info = [d for d in detections if d["level"] == "informational"]
    warnings = []
    if len(info) > cap:
        warnings.append(f"{len(info) - cap} informational matches beyond the first {cap} are kept only in "
                        "hayabusa.jsonl, not in the timeline")
        info = info[:cap]
    kept = alerts + info
    return {"version": ver, "output": result, "detections": detections, "kept": kept,
            "findings": hayabusa.findings(alerts), "events": hayabusa.timeline(kept),
            "levels": Counter(d["level"] for d in detections), "stamps": [d["ts"] for d in detections if d["ts"]],
            "warnings": warnings}


def logs_meta(scan: dict, files: int, job_id: str) -> dict:
    stamps = scan["stamps"]
    return {"hayabusa": scan["version"], "rules": hayabusa.rules_version(), "files": files,
            "detections": len(scan["detections"]), "levels": {lv: scan["levels"].get(lv, 0) for lv in hayabusa.LEVEL_ORDER},
            "computers": sorted({d["computer"] for d in scan["detections"] if d["computer"]})[:50],
            "first_event": min(stamps).isoformat() if stamps else None,
            "last_event": max(stamps).isoformat() if stamps else None,
            "findings": len(scan["findings"]), "warnings": scan["warnings"], "analysed_by_job": job_id}


def run_logs_analysis(job_id: str, evidence_id: str) -> dict:
    settings = get_settings()
    jobs.start(job_id, "preparing event logs")
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, source, label = item.case_id, stored_path(item), item.label
    out_dir = settings.runs_dir / job_id
    work = out_dir / "input"
    try:
        suffix = source.suffix.lower()
        if suffix == ".evtx":
            target, directory, files = source, False, [source.name]
        elif suffix == ".zip":
            jobs.progress(job_id, 10, "unpacking event logs")
            files = unpack_evtx(source, work)
            target, directory = work, True
        else:
            raise LogsError("event-log evidence must be an .evtx file or a .zip of .evtx files")

        jobs.progress(job_id, 25, f"Hayabusa: scanning {len(files)} log file(s)")
        scan = scan_logs(target, directory, out_dir)
        ver, result, detections, kept, found, events = (
            scan["version"], scan["output"], scan["detections"], scan["kept"], scan["findings"], scan["events"])

        with session_scope() as s:
            earlier = reviews.remember(s, evidence_id)
            for model in (LogDetection, TimelineEvent, Finding):
                s.execute(delete(model).where(model.evidence_id == evidence_id))
            base = {"case_id": case_id, "evidence_id": evidence_id}
            s.add_all(LogDetection(**base, **d) for d in kept)
            s.add_all(Finding(**base, source="logs", **f) for f in found)
            s.add_all(TimelineEvent(**base, **e) for e in events)
            kept = reviews.restore(s, evidence_id, earlier)
            item = s.get(EvidenceItem, evidence_id)
            item.meta = {**(item.meta or {}), "logs": logs_meta(scan, len(files), job_id)}
            tiers = Counter(f["tier"] for f in found)
            audit.record(s, "event logs analysed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=f"{label}: Hayabusa {ver or '?'}"
                                 + (f" (rules {hayabusa.rules_version()})" if hayabusa.rules_version() else "")
                                 + f"; {len(files)} log file(s), {len(detections)} rule matches; findings "
                                 + ", ".join(f"{t}:{tiers.get(t, 0)}" for t in ("P1", "P2", "P3", "P4"))
                                 + reviews.note(kept, earlier))
        integrity.record_artifacts(job_id, evidence_id, case_id, [(result, f"hayabusa {ver}".strip())])
        integrity.seal_pending()
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)  # unpacked copies; the sealed original stays in the store
        jobs.finish(job_id, f"{len(found)} finding(s) from {len(detections)} rule matches")
        return {"findings": len(found), "detections": len(detections)}
    except Exception as exc:  # noqa: BLE001
        msg = str(exc) if isinstance(exc, (LogsError, hayabusa.HayabusaError)) else f"{type(exc).__name__}: {exc}"
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
        with session_scope() as s:
            audit.record(s, "event log analysis failed", case_id=case_id, entity="evidence",
                         entity_id=evidence_id, details=msg)
        integrity.seal_pending()
        jobs.fail(job_id, msg)
        return {"error": msg}
