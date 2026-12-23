"""Decryption keys for encrypted evidence (BitLocker).

A key the examiner enters is kept in one file per evidence item under
data/keys, readable only by Elucetic, in the keychain format Dissect reads
(`target-query -K`). The key never goes into the database, the reports or the
custody log: those record only that a key was added, its type and a short
fingerprint, so a reviewer can tell which key was used without seeing it."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import re
from pathlib import Path

from .config import get_settings

KINDS = {"recovery_key": "BitLocker recovery key", "passphrase": "BitLocker password"}


class KeyProblem(ValueError):
    pass


def normalise_recovery_key(value: str) -> str:
    """A BitLocker recovery key is 48 digits in 8 groups of 6. Each group is a
    multiple of 11 below 720,896 (it encodes 16 bits times 11), which catches
    almost every typo before the key is tried."""
    digits = re.sub(r"[\s-]", "", value or "")
    if not re.fullmatch(r"\d{48}", digits):
        raise KeyProblem("A BitLocker recovery key is 48 digits, written as 8 groups of 6 (123456-123456-...).")
    groups = [digits[i:i + 6] for i in range(0, 48, 6)]
    bad = [n + 1 for n, g in enumerate(groups) if int(g) % 11 or int(g) >= 720896]
    if bad:
        raise KeyProblem(f"Group {', '.join(map(str, bad))} of the recovery key is not valid: check for a mistyped digit.")
    return "-".join(groups)


def _path(evidence_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", evidence_id or ""):
        raise KeyProblem("invalid evidence id")
    return get_settings().keys_dir / f"{evidence_id}.csv"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def save(evidence_id: str, kind: str, value: str) -> str:
    """Store a key; returns its fingerprint."""
    if kind not in KINDS:
        raise KeyProblem("key type must be a recovery key or a password")
    if kind == "recovery_key":
        value = normalise_recovery_key(value)
    elif not value or len(value) > 256 or any(c in value for c in "\r\n\0"):
        raise KeyProblem("enter the BitLocker password (up to 256 characters, one line)")
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow(["bitlocker", kind, "", value])
    path = _path(evidence_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(buf.getvalue())
    os.replace(tmp, path)
    return fingerprint(value)


def keychain(evidence_id: str) -> Path | None:
    """The keychain file to give Dissect, if a key is on file."""
    try:
        p = _path(evidence_id)
    except KeyProblem:
        return None
    return p if p.is_file() else None


def info(evidence_id: str) -> dict | None:
    """Type and fingerprint of the key on file (never the key)."""
    p = keychain(evidence_id)
    if p is None:
        return None
    try:
        row = next(csv.reader(p.read_text(encoding="utf-8").splitlines()))
        return {"kind": row[1], "label": KINDS.get(row[1], row[1]), "fingerprint": fingerprint(row[3])}
    except (OSError, StopIteration, IndexError):
        return None


def remove(evidence_id: str) -> bool:
    p = keychain(evidence_id)
    if p is None:
        return False
    p.unlink()
    return True
