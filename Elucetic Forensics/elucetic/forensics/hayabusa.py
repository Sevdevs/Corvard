"""Hayabusa: Windows event-log threat hunting with Sigma and Hayabusa rules.

Elucetic runs `hayabusa dfir-timeline` (Hayabusa 4.4+) as a separate program,
reads its JSONL output, and turns it into detections, ranked findings and
timeline events. Output fields as Hayabusa writes them with the `verbose`
profile: Timestamp, RuleTitle, Level, Computer, Channel, EventID, MitreTactics,
MitreTags, OtherTags, RecordID, Details, ExtraFieldInfo, RuleFile, RuleID,
EvtxFile. Empty MITRE fields are left out of the record."""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from ..config import get_settings

# Hayabusa abbreviates levels unless told not to; accept both spellings.
LEVELS = {
    "crit": "critical", "critical": "critical",
    "high": "high",
    "med": "medium", "medium": "medium",
    "low": "low",
    "info": "informational", "informational": "informational",
}
LEVEL_ORDER = ["critical", "high", "medium", "low", "informational"]
# How a rule level becomes an Elucetic priority. Informational matches are kept
# as timeline context, not findings.
TIER = {"critical": ("P1", 96), "high": ("P2", 82), "medium": ("P3", 60), "low": ("P4", 35)}
_BANNER = re.compile(r"Hayabusa v(\S+)")
# Hayabusa shortens ATT&CK tactic names even with abbreviations off.
TACTICS = {
    "Recon": "Reconnaissance", "ResDev": "Resource Development", "InitAccess": "Initial Access",
    "Exec": "Execution", "Persis": "Persistence", "PrivEsc": "Privilege Escalation",
    "Evas": "Defense Evasion", "Stealth": "Stealth", "DefImpair": "Defense Impairment",
    "CredAccess": "Credential Access", "Disc": "Discovery", "LatMov": "Lateral Movement",
    "Collect": "Collection", "C2": "Command and Control", "Exfil": "Exfiltration", "Impact": "Impact",
}


class HayabusaError(RuntimeError):
    pass


def version() -> str:
    s = get_settings()
    try:
        out = subprocess.run([s.hayabusa_path, "help"], capture_output=True, text=True, timeout=60, errors="replace")
    except FileNotFoundError:
        raise HayabusaError(f"Hayabusa is not installed (looked for '{s.hayabusa_path}')") from None
    m = _BANNER.search((out.stdout or "") + (out.stderr or ""))
    return m.group(1) if m else ""


def rules_version() -> str:
    """The rules commit baked into the image (written at build time), if known."""
    p = get_settings().hayabusa_rules_dir / ".elucetic-rules-version"
    try:
        return p.read_text().strip()
    except OSError:
        return ""


def run(target: Path, out_path: Path, *, directory: bool) -> None:
    """Scan one .evtx file or a directory of them; JSONL goes to out_path."""
    s = get_settings()
    rules = s.hayabusa_rules_dir
    if not (rules / "config").is_dir():
        raise HayabusaError(f"Hayabusa rules are missing from {rules}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [s.hayabusa_path, "dfir-timeline", "-d" if directory else "-f", str(target),
           "-r", str(rules), "-c", str(rules / "config"),
           "-w",          # no wizard: every rule, no questions
           "-q", "-K", "-N", "-Q",  # no banner, colour, summary or error logs
           "-O",          # ISO-8601 UTC timestamps
           "-b",          # full names: levels, channels and field names unabbreviated
           "-C",          # overwrite the output file
           "-t", "jsonl", "-p", "verbose", "-o", str(out_path)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=s.hayabusa_timeout_seconds,
                              errors="replace", cwd=str(out_path.parent))
    except FileNotFoundError:
        raise HayabusaError(f"Hayabusa is not installed (looked for '{s.hayabusa_path}')") from None
    except subprocess.TimeoutExpired:
        raise HayabusaError(f"Hayabusa did not finish within {s.hayabusa_timeout_seconds} seconds") from None
    if proc.returncode != 0:
        lines = [ln for ln in ((proc.stderr or "") + "\n" + (proc.stdout or "")).splitlines() if ln.strip()]
        raise HayabusaError((lines[-1] if lines else f"Hayabusa exited with code {proc.returncode}")[:500])
    if not out_path.exists():
        out_path.write_text("")  # no detections at all: Hayabusa may write nothing


def _ts(v) -> dt.datetime | None:
    if not v:
        return None
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _list(v) -> list:
    if v in (None, "", "-"):
        return []
    if isinstance(v, list):
        return [str(x) for x in v if str(x).strip()]
    return [x.strip() for x in str(v).split("¦") if x.strip()]


def parse(path: Path) -> list[dict]:
    """Read Hayabusa JSONL into normalised detection dicts."""
    out = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            level = LEVELS.get(str(d.get("Level", "")).lower())
            if not level:
                continue
            details = d.get("Details")
            if not isinstance(details, dict):
                details = {"Details": details} if details not in (None, "", "-") else {}
            out.append({
                "ts": _ts(d.get("Timestamp")),
                "level": level,
                "rule_title": str(d.get("RuleTitle", ""))[:300],
                "rule_id": str(d.get("RuleID", ""))[:80],
                "rule_file": str(d.get("RuleFile", ""))[:300],
                "computer": str(d.get("Computer", ""))[:255],
                "channel": str(d.get("Channel", ""))[:120],
                "event_id": _int(d.get("EventID")),
                "record_id": _int(d.get("RecordID")),
                "mitre_tactics": [TACTICS.get(t, t) for t in _list(d.get("MitreTactics"))],
                "mitre_tags": _list(d.get("MitreTags")),
                "details": details,
                "evtx_file": Path(str(d.get("EvtxFile", ""))).name[:500],
            })
    return out


def _describe(d: dict) -> str:
    """A short human summary of a detection's key fields."""
    det = d["details"]
    keys = ("CommandLine", "Cmdline", "Image", "Proc", "TargetImage", "TgtProc", "TargetFilename", "Path", "ServiceName",
            "Svc", "TaskName", "Threat", "TargetUserName", "User", "IpAddress", "SrcIP")
    parts = [f"{k}: {det[k]}" for k in keys if det.get(k) not in (None, "", "-", "n/a")][:3]
    return "; ".join(str(p) for p in parts)[:300]


def findings(detections: list[dict]) -> list[dict]:
    """One finding per rule per computer, ranked by the worst level seen."""
    groups: dict[tuple, list] = defaultdict(list)
    for d in detections:
        if d["level"] in TIER:
            groups[(d["rule_id"] or d["rule_title"], d["computer"])].append(d)
    out = []
    for (_, computer), rows in groups.items():
        rows.sort(key=lambda r: (r["ts"] is None, r["ts"] or dt.datetime.min.replace(tzinfo=dt.timezone.utc)))
        worst = min((r["level"] for r in rows), key=LEVEL_ORDER.index)
        tier, score = TIER[worst]
        first, last = rows[0], rows[-1]
        tactics = sorted({t for r in rows for t in r["mitre_tactics"]})
        tags = sorted({t for r in rows for t in r["mitre_tags"]})
        n = len(rows)
        reasons = [f"Hayabusa rule '{first['rule_title']}' ({worst}) matched {n} event{'s' if n != 1 else ''} on {computer or 'an unnamed computer'}"]
        if tactics or tags:
            reasons.append("MITRE ATT&CK: " + ", ".join(tactics + tags))
        if first["ts"]:
            reasons.append(f"First seen {first['ts']:%Y-%m-%d %H:%M:%S} UTC" + (f", last seen {last['ts']:%Y-%m-%d %H:%M:%S} UTC" if n > 1 and last["ts"] else ""))
        example = _describe(first)
        if example:
            reasons.append(example)
        out.append({
            "rule": ("hayabusa:" + (first["rule_file"] or first["rule_id"]))[:80],
            "title": f"{first['rule_title']}" + (f" ({computer})" if computer else ""),
            "severity": worst, "tier": tier, "score": min(99, score + min(3, n - 1)),
            "description": f"{first['channel']} event {first['event_id'] or ''}".strip() + " matched a Sigma/Hayabusa detection rule.",
            "reasons": reasons, "pid": None,
            "details": {
                "computer": computer, "channel": first["channel"], "event_id": first["event_id"],
                "matches": n, "first_seen": first["ts"].isoformat() if first["ts"] else None,
                "last_seen": last["ts"].isoformat() if last["ts"] else None,
                "rule_file": first["rule_file"], "rule_id": first["rule_id"],
                "mitre_tactics": tactics, "mitre_tags": tags,
                "examples": [r["details"] for r in rows[:3]],
                "record_ids": [r["record_id"] for r in rows[:20] if r["record_id"] is not None],
                "log_files": sorted({r["evtx_file"] for r in rows if r["evtx_file"]})[:10],
            },
        })
    out.sort(key=lambda f: (["P1", "P2", "P3", "P4"].index(f["tier"]), -f["score"], f["title"]))
    return out


def timeline(detections: list[dict]) -> list[dict]:
    ev = []
    for d in detections:
        if not d["ts"]:
            continue
        alert = d["level"] != "informational"
        ex = _describe(d)
        ev.append({"ts": d["ts"], "source": "logs:hayabusa", "kind": "log_alert" if alert else "log_event",
                   "summary": (f"[{d['level']}] " if alert else "") + f"{d['rule_title']} on {d['computer'] or '?'}"
                              + (f" ({ex})" if ex else ""),
                   "details": {"level": d["level"], "computer": d["computer"], "channel": d["channel"],
                               "event_id": d["event_id"], "record_id": d["record_id"], "rule_id": d["rule_id"]}})
    for e in ev:
        e["summary"] = e["summary"][:500]
    return ev
