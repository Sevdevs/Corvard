"""Chain of custody: a keyed hash chain over the audit log, plus SHA-256
fingerprints of every artifact an analysis produces.

* Every audit event is sealed: its link hash is HMAC-SHA256(key, seq, previous
  hash, the event's contents). Changing, deleting or re-ordering a sealed event
  breaks the chain at that point.
* The key lives outside the database (data_dir/evidence.key or
  CORVARD_EVIDENCE_KEY), so database access alone can't forge valid links.
* Reports print the chain head (seq + hash). An anchor printed in an earlier
  report that no longer matches proves history was rewritten after it.

Ported from Corvard 2.12, where it was proven under concurrent sealing.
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
from .models import Artifact, AuditEvent, AuditSeal, utcnow

GENESIS = "0" * 64
_LOCK = threading.Lock()
_PG_LOCK_ID = 0x57_0D_A4_12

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
        # Private temp file hard-linked into place: two processes starting at
        # once can never end up with different keys.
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
    # The label is as it was in the first version: it only makes the short id
    # printed in reports, and reports already issued must keep matching.
    return hashlib.sha256(b"wodan-evidence-key|" + _key()).hexdigest()[:16]


def _utc_iso(ts: dt.datetime | None) -> str:
    if ts is None:
        return ""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    return ts.astimezone(dt.timezone.utc).isoformat(timespec="microseconds")


def _link_hash(key: bytes, seq: int, prev: str, ev: AuditEvent) -> str:
    payload = [seq, prev, ev.id, _utc_iso(ev.at), ev.case_id, ev.actor or "", ev.action or "",
               ev.entity or "", ev.entity_id or "", ev.details or ""]
    msg = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def seal_pending(batch: int = 2000) -> int:
    key = _key()
    total = 0
    while True:
        with _LOCK, session_scope() as s:
            if s.bind.dialect.name == "postgresql":
                s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _PG_LOCK_ID})
            head_row = s.scalars(select(AuditSeal).order_by(AuditSeal.seq.desc()).limit(1)).first()
            seq, prev = (head_row.seq, head_row.hash) if head_row else (0, GENESIS)
            pending = s.scalars(
                select(AuditEvent).outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
                .where(AuditSeal.audit_id.is_(None)).order_by(AuditEvent.id).limit(batch)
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
    key = _key()
    problems: list[dict] = []
    count, expected_seq, expected_prev, last = 0, 1, GENESIS, None
    with session_scope() as s:
        after = 0
        while True:
            rows = s.execute(
                select(AuditSeal, AuditEvent).outerjoin(AuditEvent, AuditEvent.id == AuditSeal.audit_id)
                .where(AuditSeal.seq > after).order_by(AuditSeal.seq).limit(page)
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
                                     "detail": f"custody record #{seal.audit_id} has been deleted"})
                elif not hmac.compare_digest(_link_hash(key, seal.seq, seal.prev_hash, ev), seal.hash):
                    problems.append({"seq": seal.seq, "audit_id": ev.id, "kind": "altered",
                                     "detail": f"custody record #{ev.id} ({ev.action}) was changed after sealing"})
                expected_seq, expected_prev, last = seal.seq + 1, seal.hash, seal
                after = seal.seq
        pending = s.scalar(
            select(func.count()).select_from(AuditEvent).outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
            .where(AuditSeal.audit_id.is_(None))
        ) or 0
    altered = sum(1 for p in problems if p["kind"] == "altered")
    key_mismatch = count > 1 and altered == count
    return {
        "ok": not problems, "entries": count, "pending": pending,
        "head": {"seq": last.seq, "hash": last.hash} if last else None,
        "problem_count": len(problems), "key_mismatch_suspected": key_mismatch,
        "hint": ("Every record fails to verify. That almost always means this Corvard is using a different "
                 "evidence key than the one that sealed the chain, not that every record was edited. "
                 "Restore the original data/evidence.key and verify again.") if key_mismatch else "",
        "problems": problems[:50], "key_fingerprint": key_fingerprint(), "checked_at": utcnow().isoformat(),
    }


def verify_anchor(seq: int, hash_: str) -> dict:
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


# ---- analysis artifacts ---------------------------------------------------

def hash_file(path: Path) -> tuple[str, int]:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def manifest_digest(rows) -> str:
    lines = sorted(f"{r['path']}\t{r['sha256']}\t{r['bytes']}\n" for r in rows)
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _manifest_line(n: int, total: int, digest: str) -> str:
    return f"{n} artifact(s), {total} bytes; manifest sha256 {digest}"


def record_artifacts(job_id: str, evidence_id: str, case_id: int, files: list[tuple[Path, str]]) -> dict:
    """Fingerprint a job's output files and bind the manifest into the custody
    chain. ``files`` is a list of (path, tool description)."""
    runs = get_settings().runs_dir
    rows = []
    with session_scope() as s:
        for path, tool in files:
            sha, size = hash_file(path)
            rel = path.relative_to(runs).as_posix()
            rows.append({"path": rel, "sha256": sha, "bytes": size})
            s.add(Artifact(job_id=job_id, evidence_id=evidence_id, path=rel[:1000], sha256=sha,
                           bytes=size, tool=tool[:200]))
        digest = manifest_digest(rows)
        audit.record(s, "analysis artifacts recorded", case_id=case_id, entity="job", entity_id=job_id,
                     details=_manifest_line(len(rows), sum(r["bytes"] for r in rows), digest))
    return {"files": len(rows), "manifest_sha256": digest}


def verify_artifacts(job_id: str) -> dict:
    runs = get_settings().runs_dir
    problems = []
    with session_scope() as s:
        recs = s.scalars(select(Artifact).where(Artifact.job_id == job_id).order_by(Artifact.path)).all()
        rows = [{"path": r.path, "sha256": r.sha256, "bytes": r.bytes} for r in recs]
        event = s.scalars(select(AuditEvent).where(AuditEvent.action == "analysis artifacts recorded",
                                                   AuditEvent.entity_id == job_id).order_by(AuditEvent.id)).first()
        details = event.details if event else ""
    if event is None:
        return {"recorded": False, "ok": None, "files": 0, "problems": []}
    digest = manifest_digest(rows)
    if _manifest_line(len(rows), sum(r["bytes"] for r in rows), digest) != details:
        problems.append({"kind": "records_altered", "detail": "artifact hashes no longer match the sealed manifest"})
    for r in rows:
        p = runs / r["path"]
        if not p.is_file():
            problems.append({"kind": "missing", "path": r["path"], "detail": "file is gone"})
            continue
        sha, size = hash_file(p)
        if sha != r["sha256"] or size != r["bytes"]:
            problems.append({"kind": "modified", "path": r["path"], "detail": "contents changed since recording"})
    return {"recorded": True, "ok": not problems, "files": len(rows), "manifest_sha256": digest,
            "problems": problems[:100]}
