"""Tamper-evident evidence: a keyed hash chain over the audit log, and
SHA-256 fingerprints of every artifact a scan or exploit run produces.

How it holds together
---------------------
* Every audit event is *sealed*: it gets a link in ``audit_seals`` whose hash
  is HMAC-SHA256(key, seq, previous hash, the event's contents). Changing,
  deleting or re-ordering a sealed event breaks the chain at that point.
* The key lives outside the database (``data_dir/evidence.key`` or
  ``CORVARD_EVIDENCE_KEY``). Someone with only database access can edit rows but
  cannot recompute valid hashes, so the edit shows.
* When a scan or exploit run finishes, each file it produced is hashed into
  ``evidence_files`` and the manifest digest is written to the audit log,
  which is then sealed. Editing a file is caught by its hash; editing the
  hash rows to match is caught by the sealed manifest digest.
* Reports print the chain head (seq + hash). Someone holding *both* the key
  and the database could rewrite history from scratch, but the head printed
  in every report issued before that would no longer match: those are the
  external anchors.

Sealing runs in its own short transaction, under a lock, in id order. Events
committed late (an earlier id that commits after a later one was sealed) are
simply sealed on the next pass: chain order is seal order (``seq``), not id.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from pathlib import Path

from sqlalchemy import func, select, text

from . import audit
from .config import get_settings
from .db import session_scope
from .models import AuditEvent, AuditSeal, EvidenceFile, utcnow

GENESIS = "0" * 64
_LOCK = threading.Lock()
_PG_LOCK_ID = 0x57_0D_A4_11  # pg_advisory_xact_lock key for the sealer
# ZAP's per-run home is the tool's own config and session store (hundreds of
# files), not evidence of what it found; its report lives next to it.
_EXCLUDED_DIRS = frozenset({"zaphome"})
MAX_EVIDENCE_FILES = 5000


# ---- key ------------------------------------------------------------------

_key_cache: dict[tuple, bytes] = {}


def _key() -> bytes:
    s = get_settings()
    if s.evidence_key:
        return s.evidence_key.encode()
    cache_key = (str(s.data_dir),)
    if cache_key in _key_cache:
        return _key_cache[cache_key]
    path = s.data_dir / "evidence.key"
    if not path.exists():
        # Write to a private temp file, then hard-link it into place: link
        # fails if another process got there first, so two processes starting
        # at once can never end up with different keys.
        tmp = path.with_name(f".evidence.key.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    key = path.read_text(encoding="utf-8").strip()
    if len(key) < 32:
        raise RuntimeError(f"{path} is empty or truncated; restore it from backup")
    _key_cache[cache_key] = key.encode()
    return _key_cache[cache_key]


def key_fingerprint() -> str:
    """Short, non-secret identifier of the key in use (printed in reports)."""
    # The label is as it was in the first version: it only makes the short id
    # printed in reports, and reports already issued must keep matching.
    return hashlib.sha256(b"wodan-evidence-key|" + _key()).hexdigest()[:16]


# ---- the chain ------------------------------------------------------------

def _utc_iso(ts: dt.datetime | None) -> str:
    if ts is None:
        return ""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    return ts.astimezone(dt.timezone.utc).isoformat(timespec="microseconds")


def _link_hash(key: bytes, seq: int, prev: str, ev: AuditEvent) -> str:
    payload = [seq, prev, ev.id, _utc_iso(ev.at), ev.action or "", ev.decision or "",
               ev.entity or "", ev.entity_id or "", ev.target or "", ev.details or ""]
    msg = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def seal_pending(batch: int = 2000) -> int:
    """Append every unsealed audit event to the chain. Safe to call from any
    process at any time; returns how many events were sealed."""
    key = _key()
    total = 0
    while True:
        with _LOCK, session_scope() as s:
            if s.bind.dialect.name == "postgresql":
                s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _PG_LOCK_ID})
            head = s.scalars(select(AuditSeal).order_by(AuditSeal.seq.desc()).limit(1)).first()
            seq, prev = (head.seq, head.hash) if head else (0, GENESIS)
            pending = s.scalars(
                select(AuditEvent)
                .outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
                .where(AuditSeal.audit_id.is_(None))
                .order_by(AuditEvent.id)
                .limit(batch)
            ).all()
            now = utcnow()
            for ev in pending:
                seq += 1
                h = _link_hash(key, seq, prev, ev)
                s.add(AuditSeal(seq=seq, audit_id=ev.id, prev_hash=prev, hash=h, sealed_at=now))
                prev = h
            total += len(pending)
        if len(pending) < batch:
            return total


def head() -> dict | None:
    with session_scope() as s:
        h = s.scalars(select(AuditSeal).order_by(AuditSeal.seq.desc()).limit(1)).first()
        return {"seq": h.seq, "hash": h.hash, "sealed_at": _utc_iso(h.sealed_at)} if h else None


def verify_chain(page: int = 5000) -> dict:
    """Re-derive every link. Reports each event that was altered or removed,
    any gap or broken link in the chain, and how many events await sealing."""
    key = _key()
    problems: list[dict] = []
    count, expected_seq, expected_prev, last = 0, 1, GENESIS, None
    with session_scope() as s:
        after = 0
        while True:
            rows = s.execute(
                select(AuditSeal, AuditEvent)
                .outerjoin(AuditEvent, AuditEvent.id == AuditSeal.audit_id)
                .where(AuditSeal.seq > after)
                .order_by(AuditSeal.seq)
                .limit(page)
            ).all()
            if not rows:
                break
            for seal, ev in rows:
                count += 1
                if seal.seq != expected_seq:
                    problems.append({"seq": seal.seq, "kind": "gap",
                                     "detail": f"chain entries {expected_seq}–{seal.seq - 1} are missing"})
                elif seal.prev_hash != expected_prev:
                    problems.append({"seq": seal.seq, "kind": "broken_link",
                                     "detail": "does not follow from the previous entry"})
                if ev is None:
                    problems.append({"seq": seal.seq, "audit_id": seal.audit_id, "kind": "deleted",
                                     "detail": f"audit event #{seal.audit_id} has been deleted"})
                elif not hmac.compare_digest(_link_hash(key, seal.seq, seal.prev_hash, ev), seal.hash):
                    problems.append({"seq": seal.seq, "audit_id": ev.id, "kind": "altered",
                                     "detail": f"audit event #{ev.id} ({ev.action}) was changed after sealing"})
                expected_seq, expected_prev, last = seal.seq + 1, seal.hash, seal
                after = seal.seq
        pending = s.scalar(
            select(func.count()).select_from(AuditEvent)
            .outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
            .where(AuditSeal.audit_id.is_(None))
        ) or 0
    # Every link failing at once is the signature of a different key (another
    # data volume, a restored database without its evidence.key), not of
    # every record having been edited. Say so, so it isn't misread.
    altered = sum(1 for p in problems if p["kind"] == "altered")
    key_mismatch = count > 1 and altered == count
    return {
        "ok": not problems,
        "entries": count,
        "pending": pending,
        "head": {"seq": last.seq, "hash": last.hash} if last else None,
        "problem_count": len(problems),
        "key_mismatch_suspected": key_mismatch,
        "hint": ("Every entry fails to verify. That almost always means this Corvard is using a different "
                 "evidence key than the one that sealed the chain (a different data volume, or a lost "
                 "data/evidence.key), rather than that every record was edited. Restore the original key "
                 "and verify again.") if key_mismatch else "",
        "problems": problems[:50],
        "key_fingerprint": key_fingerprint(),
        "checked_at": utcnow().isoformat(),
    }


def verify_anchor(seq: int, hash_: str) -> dict:
    """Is a chain head printed in an earlier report still part of the chain?
    A mismatch means history up to that point was rewritten."""
    hash_ = (hash_ or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hash_):
        return {"found": False, "match": False, "detail": "an anchor hash is 64 hexadecimal characters"}
    with session_scope() as s:
        seal = s.get(AuditSeal, seq)
        if seal is None:
            return {"found": False, "match": False,
                    "detail": f"entry {seq} no longer exists: the chain was truncated or reset"}
        match = hmac.compare_digest(seal.hash, hash_)
        return {"found": True, "match": match,
                "detail": "matches the chain" if match else
                f"entry {seq} now has a different hash: history up to it was rewritten"}


# ---- evidence files -------------------------------------------------------

def _hash_file(path: Path) -> tuple[str, int]:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _evidence_root(scan_id: str | None, exploit_run_id: str | None) -> tuple[Path, str, str]:
    runs = get_settings().runs_dir
    if scan_id:
        return runs / scan_id, "scan", scan_id
    return runs / "exploit" / exploit_run_id, "exploit", exploit_run_id


def _collect(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
        for name in sorted(filenames):
            out.append(Path(dirpath) / name)
    return out


def manifest_digest(rows) -> str:
    lines = sorted(f"{r['path']}\t{r['sha256']}\t{r['bytes']}\n" for r in rows)
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _manifest_line(n: int, total: int, digest: str) -> str:
    return f"{n} file(s), {total} bytes; manifest sha256 {digest}"


def record_evidence(*, scan_id: str | None = None, exploit_run_id: str | None = None) -> dict:
    """Hash the artifacts of a finished scan or exploit run and bind the
    manifest into the audit log. Idempotent: a second call reports the
    existing manifest instead of recording a new one."""
    if bool(scan_id) == bool(exploit_run_id):
        raise ValueError("pass exactly one of scan_id / exploit_run_id")
    root, entity, entity_id = _evidence_root(scan_id, exploit_run_id)
    runs = get_settings().runs_dir
    with session_scope() as s:
        col = EvidenceFile.scan_id if scan_id else EvidenceFile.exploit_run_id
        existing = s.scalars(select(EvidenceFile).where(col == entity_id)).all()
        if existing:
            rows = [{"path": r.path, "sha256": r.sha256, "bytes": r.bytes} for r in existing]
            return {"recorded": False, "files": len(rows), "manifest_sha256": manifest_digest(rows)}
        rows = []
        for p in _collect(root)[:MAX_EVIDENCE_FILES]:
            try:
                sha, size = _hash_file(p)
            except OSError:
                continue
            rel = p.relative_to(runs).as_posix()
            rows.append({"path": rel, "sha256": sha, "bytes": size})
            s.add(EvidenceFile(scan_id=scan_id, exploit_run_id=exploit_run_id, path=rel[:1000],
                               sha256=sha, bytes=size))
        digest = manifest_digest(rows)
        audit.record(s, "evidence recorded", decision="sealed", entity=entity, entity_id=entity_id,
                     details=_manifest_line(len(rows), sum(r["bytes"] for r in rows), digest))
    return {"recorded": True, "files": len(rows), "manifest_sha256": digest}


def verify_evidence(*, scan_id: str | None = None, exploit_run_id: str | None = None) -> dict:
    """Re-hash every recorded artifact and check the records against the
    sealed manifest digest in the audit log."""
    if bool(scan_id) == bool(exploit_run_id):
        raise ValueError("pass exactly one of scan_id / exploit_run_id")
    root, entity, entity_id = _evidence_root(scan_id, exploit_run_id)
    runs = get_settings().runs_dir
    problems, warnings = [], []
    with session_scope() as s:
        col = EvidenceFile.scan_id if scan_id else EvidenceFile.exploit_run_id
        recs = s.scalars(select(EvidenceFile).where(col == entity_id).order_by(EvidenceFile.path)).all()
        rows = [{"path": r.path, "sha256": r.sha256, "bytes": r.bytes} for r in recs]
        event = s.scalars(
            select(AuditEvent).where(AuditEvent.action == "evidence recorded", AuditEvent.entity == entity,
                                     AuditEvent.entity_id == entity_id).order_by(AuditEvent.id)
        ).first()
        sealed = bool(event) and s.scalar(select(AuditSeal.seq).where(AuditSeal.audit_id == event.id)) is not None
        event_details = event.details if event else ""
    if event is None:
        return {"recorded": False, "ok": None, "files": 0, "problems": [], "warnings": [],
                "detail": "no evidence has been recorded for this run"}
    digest = manifest_digest(rows)
    if _manifest_line(len(rows), sum(r["bytes"] for r in rows), digest) != event_details:
        problems.append({"kind": "records_altered",
                         "detail": "the stored file hashes no longer match the manifest sealed in the audit log"})
    for r in rows:
        p = runs / r["path"]
        if not p.is_file():
            problems.append({"kind": "missing", "path": r["path"], "detail": "file is gone"})
            continue
        try:
            sha, size = _hash_file(p)
        except OSError as exc:
            problems.append({"kind": "unreadable", "path": r["path"], "detail": str(exc)})
            continue
        if sha != r["sha256"] or size != r["bytes"]:
            problems.append({"kind": "modified", "path": r["path"], "detail": "contents changed since recording"})
    recorded = {r["path"] for r in rows}
    for p in _collect(root):
        rel = p.relative_to(runs).as_posix()
        if rel not in recorded:
            warnings.append({"kind": "unrecorded", "path": rel, "detail": "file added after evidence was recorded"})
    return {
        "recorded": True, "ok": not problems, "sealed": sealed,
        "files": len(rows), "bytes": sum(r["bytes"] for r in rows), "manifest_sha256": digest,
        "problems": problems[:100], "warnings": warnings[:100],
    }
