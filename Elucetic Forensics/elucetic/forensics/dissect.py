"""Dissect (Fox-IT): opens disk images and triage collections and extracts
Windows artefacts. Elucetic runs Dissect's own command-line tools as separate
programs (`target-info`, `target-query`, `target-fs`) and reads their JSON.

Verified against dissect.target 3.25: `target-query -j` writes one
"recorddescriptor" line per record type, then one JSON object per record
("_type": "record") carrying "_recorddescriptor": [type, hash]."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from ..config import get_settings

# Metadata Dissect adds to every record; not evidence content.
_META = {"_source", "_classification", "_generated", "_version", "_type", "_recorddescriptor", "hostname", "domain"}


class DissectError(RuntimeError):
    pass


def _tool(tool: str, keychain: Path | None) -> list[str]:
    """The tool with its global options; a key file is passed as -K so the key
    never appears on a command line."""
    return [tool, "-K", str(keychain)] if keychain else [tool]


# Dissect logs this when it finds an encrypted volume it cannot open.
_LOCKED = re.compile(r"Failed to open an encrypted volume <Volume name='([^']*)'[^>]*> with volume manager (\w+): ([^\x1b\n]*)")


def locked_volumes(stderr: str) -> list[dict]:
    """Encrypted volumes Dissect could not unlock, from its log output."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", stderr or "")
    out, seen = [], set()
    for name, manager, reason in _LOCKED.findall(text):
        if name not in seen:
            seen.add(name)
            reason = re.sub(r"\s*\[dissect\.[\w.]+\]\s*$", "", reason.strip())
            out.append({"volume": name, "manager": manager, "reason": reason[:300]})
    return out


def _run(args: list[str], timeout: int, keychain: Path | None = None) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace")
    except FileNotFoundError:
        raise DissectError(f"Dissect is not installed (looked for '{args[0]}')") from None
    except subprocess.TimeoutExpired:
        raise DissectError(f"{Path(args[0]).name} did not finish within {timeout} seconds") from None
    if keychain:
        # Tool output is kept in jobs, warnings and reports: never let a key through.
        for secret in _secrets(keychain):
            proc.stdout = (proc.stdout or "").replace(secret, "[key]")
            proc.stderr = (proc.stderr or "").replace(secret, "[key]")
    return proc


def _secrets(keychain: Path) -> list[str]:
    import csv

    try:
        values = [row[3] for row in csv.reader(keychain.read_text(encoding="utf-8").splitlines()) if len(row) == 4 and row[3]]
        return sorted({v for value in values for v in (value, value.replace("-", "")) if v}, key=len, reverse=True)
    except OSError:
        return []


def _last_line(proc: subprocess.CompletedProcess) -> str:
    lines = [ln.strip() for ln in ((proc.stderr or "") + "\n" + (proc.stdout or "")).splitlines() if ln.strip()]
    text = lines[-1] if lines else f"exited with code {proc.returncode}"
    return re.sub(r"\x1b\[[0-9;]*m", "", text)[:400]


def version() -> str:
    s = get_settings()
    proc = _run([s.dissect_query, "--version"], 60)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", (proc.stdout or "") + (proc.stderr or ""))
    return m.group(1) if m else ""


def info(target: Path, keychain: Path | None = None) -> dict:
    """System summary: hostname, domain, OS, IPs, time zone, disks and volumes.
    "_locked" lists encrypted volumes that could not be unlocked."""
    s = get_settings()
    # Not -q: Dissect reports volumes it could not unlock only in its log.
    proc = _run([*_tool(s.dissect_info, keychain), "-J", str(target)], s.dissect_timeout_seconds, keychain)
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                break
            data["_locked"] = locked_volumes(proc.stderr)
            return data
    raise DissectError(f"Dissect could not open this evidence: {_last_line(proc)}")


def query(target: Path, function: str, raw_out: Path | None = None, keychain: Path | None = None) -> list[dict]:
    """Run one Dissect function. Returns records without Dissect's metadata;
    each carries "_rtype", the record type (e.g. windows/registry/run)."""
    s = get_settings()
    proc = _run([*_tool(s.dissect_query, keychain), "-q", "-j", "--no-cache", "-f", function, str(target)],
                s.dissect_timeout_seconds, keychain)
    if raw_out is not None:
        raw_out.parent.mkdir(parents=True, exist_ok=True)
        raw_out.write_text(proc.stdout or "", encoding="utf-8")
    if proc.returncode != 0:
        raise DissectError(f"{function}: {_last_line(proc)}")
    out = []
    for line in (proc.stdout or "").splitlines():
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("_type") != "record":
            continue
        rtype = (rec.get("_recorddescriptor") or [""])[0]
        clean = {k: v for k, v in rec.items() if k not in _META}
        clean["_rtype"] = rtype
        out.append(clean)
    return out


def copy_event_logs(target: Path, dest: Path, keychain: Path | None = None) -> list[Path]:
    """Copy C:\\Windows\\System32\\winevt\\Logs out of the target for Hayabusa.
    Returns the .evtx files copied; none if the folder isn't there."""
    s = get_settings()
    dest.mkdir(parents=True, exist_ok=True)
    proc = _run([*_tool(s.dissect_fs, keychain), "-q", str(target), "cp", "sysvol/windows/system32/winevt/logs", "-o", str(dest)],
                s.dissect_timeout_seconds, keychain)
    if proc.returncode != 0 and "doesn't exist" not in (proc.stdout + proc.stderr):
        raise DissectError(f"copying event logs: {_last_line(proc)}")
    return sorted(p for p in dest.rglob("*") if p.is_file() and p.suffix.lower() == ".evtx")
