"""Disk images (E01, raw/dd, VMDK, VHD/VHDX) and triage collections (zip of a
KAPE, Velociraptor or Elucetic Collect folder): Windows artefacts through
Dissect, plus Hayabusa over the event logs found inside."""

from __future__ import annotations

import shutil
from collections import Counter

from sqlalchemy import delete

from .. import audit, integrity, jobs, keys
from ..config import get_settings
from ..db import session_scope
from ..evidence import stored_path
from ..models import EvidenceItem
from . import artefacts, dissect, hayabusa, reviews
from .logs import logs_meta, scan_logs
from .models import Finding, LogDetection, SystemArtefact, TimelineEvent

SYSTEM_FIELDS = ("hostname", "domain", "os_family", "os_version", "architecture", "ips", "timezone", "install_date",
                 "last_activity", "language")


def _no_windows(info: dict) -> str:
    vols = info.get("volumes") or []
    fss = sorted({str(v.get("fs")) for v in vols if v.get("fs")})
    msg = "Dissect found no Windows installation in this evidence"
    if not vols:
        return msg + ": it contains no readable volumes. Check that it is a disk image or triage collection."
    msg += f" (it saw {len(vols)} volume(s){', filesystems: ' + ', '.join(fss) if fss else ', none readable'})."
    if not fss:
        msg += (" The image may be encrypted (for example with BitLocker: image the disk after unlocking it), "
                "damaged, or not a disk image at all.")
    return msg


def _data_drive(info: dict, locked: list[dict]) -> bool:
    """A readable drive with no operating system on it, such as a second disk."""
    return (not locked and info.get("os_family") in (None, "", "default")
            and any(v.get("fs") for v in info.get("volumes") or []))


DATA_DRIVE_NOTE = ("This drive holds no Windows installation, so it has no event logs, registry or program history to "
                   "analyse, as with a second drive used only to store files. Nothing found here does not mean nothing is on it; open the "
                   "image in a file browser such as Autopsy or FTK Imager to look at the files themselves.")


def _gb(n) -> str:
    return f"{(n or 0) / 1e9:.1f} GB"


def _locked_message(locked: list[dict], info: dict, key: dict | None) -> str:
    sizes = {v.get("name"): v.get("size") for v in info.get("volumes") or []}
    vols = ", ".join(f"{v['volume']} ({_gb(sizes.get(v['volume']))})" for v in locked)
    managers = sorted({v["manager"] for v in locked})
    what = "BitLocker" if managers == ["bitlocker"] else " / ".join(managers)
    if key:
        return (f"This disk is encrypted with {what} and the {key['label'].lower()} on file (fingerprint "
                f"{key['fingerprint']}) did not unlock it: {vols}. Check the key (each disk has its own), "
                "replace it on the evidence card and analyse again.")
    return (f"This disk is encrypted with {what}, so its contents can't be read: {vols}. Add the BitLocker "
            "recovery key (48 digits, from the owner's Microsoft account, Active Directory or Intune, or a printout) "
            "on the evidence card, then analyse again.")


def _save_encryption(evidence_id: str, locked: list[dict], key: dict | None) -> dict:
    """Record what is encrypted on the evidence card, so the examiner can add a key."""
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        old = (item.meta or {}).get("encryption") or {}
        enc = {"locked": locked, "key": key, "was_locked": bool(old.get("was_locked") or locked)}
        if enc["was_locked"] or locked:
            item.meta = {**(item.meta or {}), "encryption": enc}
        return enc


def run_target_analysis(job_id: str, evidence_id: str) -> dict:
    settings = get_settings()
    jobs.start(job_id, "opening evidence with Dissect")
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, target, label, kind = item.case_id, stored_path(item), item.label, item.kind
    out_dir = settings.runs_dir / job_id
    logs_dir = out_dir / "evtx"
    raw = []  # (path, tool) of every tool output, fingerprinted at the end
    keychain, key = keys.keychain(evidence_id), keys.info(evidence_id)
    try:
        ver = dissect.version()
        info = dissect.info(target, keychain)
        locked = info.pop("_locked", [])
        enc = _save_encryption(evidence_id, locked, key)
        data_drive = _data_drive(info, locked)
        if info.get("os_family") != "windows" and not data_drive:
            raise dissect.DissectError(_locked_message(locked, info, key) if locked else _no_windows(info))
        system = {k: info.get(k) for k in SYSTEM_FIELDS}

        rows, warnings, counts = [], [], {}
        if locked:
            warnings.append(_locked_message(locked, info, key))
        if data_drive:
            system["os_version"] = "no Windows installation"
            warnings.append(DATA_DRIVE_NOTE)
        n = len(artefacts.PLUGINS)
        for i, (function, category) in enumerate(artefacts.PLUGINS):
            jobs.progress(job_id, 5 + int(60 * i / n), f"Dissect: {function}")
            out_file = out_dir / f"{function}.jsonl"
            try:
                records = dissect.query(target, function, out_file, keychain)
            except dissect.DissectError as exc:
                # One source Dissect can't read doesn't stop the others.
                detail = str(exc).split(": ", 1)[1] if str(exc).startswith(function + ": ") else str(exc)
                warnings.append(f"{function} could not be read, so it is missing from the results "
                                f"(the other sources were read). Dissect said: {detail}")
                continue
            raw.append((out_file, f"dissect.target {ver} {function}".strip()))
            got = artefacts.normalise(function, category, records)
            if len(got) > artefacts.ROW_CAP:
                warnings.append(f"{function}: {len(got) - artefacts.ROW_CAP} rows beyond the first "
                                f"{artefacts.ROW_CAP} are kept only in {function}.jsonl")
                got = got[:artefacts.ROW_CAP]
            counts[function] = len(got)
            rows.extend(got)

        jobs.progress(job_id, 68, "copying event logs out of the evidence")
        evtx = dissect.copy_event_logs(target, logs_dir, keychain)
        scan = None
        if evtx:
            jobs.progress(job_id, 72, f"Hayabusa: scanning {len(evtx)} event log(s)")
            try:
                scan = scan_logs(logs_dir, True, out_dir)
                raw.append((scan["output"], f"hayabusa {scan['version']}".strip()))
            except hayabusa.HayabusaError as exc:
                warnings.append(f"event logs: {exc}")

        jobs.progress(job_id, 90, "ranking findings")
        found = artefacts.evaluate(rows)
        events = artefacts.timeline(rows)

        with session_scope() as s:
            earlier = reviews.remember(s, evidence_id)
            for model in (SystemArtefact, LogDetection, TimelineEvent, Finding):
                s.execute(delete(model).where(model.evidence_id == evidence_id))
            base = {"case_id": case_id, "evidence_id": evidence_id}
            s.add_all(SystemArtefact(**base, **r) for r in rows)
            s.add_all(Finding(**base, source="disk", **f) for f in found)
            s.add_all(TimelineEvent(**base, **e) for e in events)
            if scan:
                s.add_all(LogDetection(**base, **d) for d in scan["kept"])
                s.add_all(Finding(**base, source="logs", **f) for f in scan["findings"])
                s.add_all(TimelineEvent(**base, **e) for e in scan["events"])
            kept = reviews.restore(s, evidence_id, earlier)
            item = s.get(EvidenceItem, evidence_id)
            meta = {**(item.meta or {}), "system": {
                **system, "dissect": ver, "evidence_type": kind, "artefacts": counts,
                "data_drive": data_drive, "disks": info.get("disks"), "volumes": info.get("volumes"), "warnings": warnings,
                "findings": len(found), "event_logs": len(evtx), "analysed_by_job": job_id}}
            if enc.get("was_locked"):
                meta["encryption"] = enc
            if scan:
                meta["logs"] = logs_meta(scan, len(evtx), job_id)
            else:
                meta.pop("logs", None)
            item.meta = meta
            all_findings = found + (scan["findings"] if scan else [])
            tiers = Counter(f["tier"] for f in all_findings)
            audit.record(s, "disk analysed" if kind == "disk" else "triage collection analysed", case_id=case_id,
                         entity="evidence", entity_id=evidence_id,
                         details=f"{label}: Dissect {ver or '?'}; {system.get('hostname') or ('data drive' if data_drive else 'unknown host')}, "
                                 f"{system.get('os_version') or 'Windows'}; {len(rows)} artefacts from "
                                 f"{len(counts)} sources, {len(evtx)} event log(s); findings "
                                 + ", ".join(f"{t}:{tiers.get(t, 0)}" for t in ("P1", "P2", "P3", "P4"))
                                 + (f"; {len(warnings)} warning(s)" if warnings else "")
                                 + reviews.note(kept, earlier))
        integrity.record_artifacts(job_id, evidence_id, case_id, raw)
        integrity.seal_pending()
        shutil.rmtree(logs_dir, ignore_errors=True)  # copies; the sealed original stays in the store
        done = f"{len(all_findings)} finding(s) from {len(rows)} artefacts"
        jobs.finish(job_id, f"no Windows on this drive; {done}" if data_drive else done)
        return {"findings": len(all_findings), "artefacts": len(rows), "warnings": warnings}
    except Exception as exc:  # noqa: BLE001
        msg = str(exc) if isinstance(exc, (dissect.DissectError, hayabusa.HayabusaError)) else f"{type(exc).__name__}: {exc}"
        shutil.rmtree(logs_dir, ignore_errors=True)
        with session_scope() as s:
            audit.record(s, "disk analysis failed" if kind == "disk" else "triage analysis failed", case_id=case_id,
                         entity="evidence", entity_id=evidence_id, details=msg)
        integrity.seal_pending()
        jobs.fail(job_id, msg)
        return {"error": msg}
