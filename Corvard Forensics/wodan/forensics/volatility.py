"""Run Volatility 3 plugins and turn their JSON output into plain rows.

Volatility's JSON renderer prints a list of row objects; tree plugins nest
children under ``__children``. Datetimes arrive as ISO strings and absent
values as null. The banner goes to stderr in JSON mode, so stdout is clean.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from pathlib import Path

from ..config import get_settings

# (key, candidate plugin names newest first). Names moved between releases;
# the first that the installed Volatility knows is used.
PLUGINS: list[tuple[str, list[str]]] = [
    ("info", ["windows.info"]),
    ("pslist", ["windows.pslist"]),
    ("psscan", ["windows.psscan"]),
    ("pstree", ["windows.pstree"]),
    ("cmdline", ["windows.cmdline"]),
    ("netscan", ["windows.netscan"]),
    ("malfind", ["windows.malware.malfind", "windows.malfind"]),
]

_UNKNOWN_PLUGIN = re.compile(r"invalid choice|unable to find plugin|not a valid plugin|no plugin", re.I)
_BANNER = re.compile(r"Volatility 3 Framework (\S+)")


class VolError(RuntimeError):
    pass


def _friendly(stderr: str, stdout: str = "") -> str:
    # Volatility explains unmet requirements on stdout and prints only a short
    # line on stderr, so read both.
    text = ((stderr or "") + "\n" + (stdout or "")).strip()
    m = re.search(r"invalid choice (\S+)", text)
    if m:
        return f"this Volatility 3 build has no plugin named {m.group(1)}"
    if re.search(r"translation layer|kernel|Unsatisfied requirement|symbol", text, re.I):
        return ("Volatility could not identify a Windows kernel in this image. Check it is a raw memory "
                "image of a Windows system (.raw, .mem, .vmem, .dmp), and that the analysis container can "
                "reach the internet the first time a new Windows build is analysed, to fetch its symbols.")
    lines = [ln for ln in text.splitlines() if ln.strip() and not _BANNER.search(ln)]
    return (lines[-1] if lines else "Volatility exited without output")[:500]


def _parse(stdout: str) -> list:
    s = stdout.strip()
    if not s:
        return []
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        i = s.find("[")
        if i < 0:
            raise VolError("Volatility did not return JSON") from None
        data = json.loads(s[i:])
    return data if isinstance(data, list) else [data]


def flatten(rows: list) -> list[dict]:
    out: list[dict] = []

    def walk(nodes, depth):
        for n in nodes or []:
            if not isinstance(n, dict):
                continue
            row = {k: v for k, v in n.items() if k != "__children"}
            row["__depth"] = depth
            out.append(row)
            walk(n.get("__children"), depth + 1)

    walk(rows, 0)
    return out


def run_plugin(image: Path, names: list[str], out_path: Path) -> tuple[list[dict], str, str]:
    """Run the first plugin name Volatility recognises. Returns (flat rows,
    plugin used, volatility version). Raw JSON is saved to out_path."""
    s = get_settings()
    last_err = ""
    for name in names:
        cmd = [s.vol_path, "-q", "-r", "json", "--cache-path", str(s.vol_cache_dir), "-f", str(image)]
        if s.vol_offline:
            cmd.append("--offline")
        cmd.append(name)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=s.plugin_timeout_seconds,
                                  errors="replace")
        except FileNotFoundError:
            raise VolError(f"Volatility 3 is not installed (looked for '{s.vol_path}')") from None
        except subprocess.TimeoutExpired:
            raise VolError(f"{name} did not finish within {s.plugin_timeout_seconds} seconds") from None
        version = (_BANNER.search(proc.stderr or "") or [None, ""])[1]
        if proc.returncode != 0 or not proc.stdout.strip():
            if _UNKNOWN_PLUGIN.search(proc.stderr or "") and name != names[-1]:
                last_err = proc.stderr
                continue
            raise VolError(_friendly(proc.stderr or last_err, proc.stdout))
        rows = _parse(proc.stdout)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(proc.stdout, encoding="utf-8")
        return flatten(rows), name, version
    raise VolError(_friendly(last_err))


# ---- value helpers --------------------------------------------------------

def to_dt(v) -> dt.datetime | None:
    if v in (None, "", "N/A", "-"):
        return None
    if isinstance(v, dt.datetime):
        ts = v
    else:
        try:
            ts = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        except ValueError:
            return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    # Volatility renders a zero FILETIME as 1601-01-01: treat as absent.
    return None if ts.year < 1980 else ts


def to_int(v) -> int | None:
    if v in (None, "", "N/A", "-"):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return int(str(v), 0)
        except ValueError:
            return None


def to_hex(v) -> str:
    """Memory addresses as lowercase hex strings. Kernel addresses exceed a
    signed 64-bit integer, so they are never stored as numbers."""
    n = to_int(v)
    return hex(n) if n is not None and n >= 0 else ""


def to_str(v) -> str:
    return "" if v in (None, "N/A") else str(v)


def pick(row: dict, *keys, default=None):
    for k in keys:
        if k in row and row[k] not in (None, "N/A"):
            return row[k]
    return default
