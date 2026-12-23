"""Evidence intake and verification.

Originals stay where the investigator put them (the inbox, or the external
evidence folder; both mounted read-only). Intake streams the original once,
computing SHA-256 and MD5 of exactly the bytes read while writing a working
copy, then re-hashes the copy to prove it is identical. Analysis only ever
touches the verified, read-only working copy.

Evidence too large to copy (anything in the external folder, or larger than the
free space in the evidence store) is verified and analysed in place: hashed
once, sealed, and read from the read-only original. Every step is written to
the custody log and sealed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path

from . import audit, integrity, jobs
from .config import get_settings
from .db import session_scope
from .models import Case, EvidenceItem, utcnow

CHUNK = 4 << 20
_PROGRESS_EVERY = 256 << 20


class EvidenceError(ValueError):
    pass


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


EXTERNAL = "@external/"   # inbox paths in the external evidence folder
IN_PLACE = "@in-place/"   # stored_path of evidence analysed where it is


def _external_root() -> Path | None:
    s = get_settings()
    ext = s.external_dir
    try:
        if ext.is_dir() and ext.resolve() != s.inbox_dir.resolve():
            return ext
    except OSError:
        pass
    return None


def inbox_file(rel: str, must_exist: bool = True) -> Path:
    """Resolve a path the user picked from the inbox or the external evidence
    folder, refusing anything that escapes it (traversal, absolute paths,
    symlinks)."""
    rel = (rel or "").replace("\\", "/").lstrip("/")
    if rel.startswith(EXTERNAL):
        ext = _external_root()
        if ext is None:
            raise EvidenceError("the external evidence folder is not connected")
        root, rel = ext.resolve(), rel[len(EXTERNAL):]
    else:
        root = get_settings().inbox_dir.resolve()
    if not rel or any(part in ("", "..") for part in rel.split("/")):
        raise EvidenceError("choose a file from the evidence inbox")
    candidate = root / rel
    if not must_exist:
        return candidate
    if candidate.is_symlink():
        raise EvidenceError("links are not accepted as evidence; copy the file itself into the inbox")
    resolved = candidate.resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise EvidenceError("that file is not in the evidence inbox")
    return resolved


def _collection_record(folder: Path, cache: dict) -> dict | None:
    """collection.json written by Elucetic Collect beside its outputs, if any."""
    if folder not in cache:
        rec = None
        p = folder / "collection.json"
        try:
            if p.is_file() and not p.is_symlink() and p.stat().st_size < 50 * 1024 * 1024:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("outputs"), list):
                    rec = data
        except (OSError, ValueError):
            rec = None
        cache[folder] = rec
    return cache[folder]


def collection_hint(path: Path, cache: dict) -> dict | None:
    """What Elucetic Collect recorded about this file: pre-fills the evidence form."""
    rec = _collection_record(path.parent, cache)
    if not rec:
        return None
    out = next((o for o in rec["outputs"] if isinstance(o, dict) and o.get("file") == path.name), None)
    if not out:
        return None
    host = rec.get("host") if isinstance(rec.get("host"), dict) else {}
    sha = str(out.get("sha256") or "").lower()
    return {"tool": f"{rec.get('tool') or 'Elucetic Collect'} {rec.get('version') or ''}".strip(),
            "method": str(out.get("method") or ""), "kind": out.get("kind") if out.get("kind") in ("memory", "triage", "disk") else None,
            "examiner": str(rec.get("examiner") or ""), "case_reference": str(rec.get("case_reference") or ""),
            "hostname": str(host.get("hostname") or ""), "os": str(host.get("os") or ""),
            "acquired_at": out.get("finished_utc"), "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else "",
            "md5": str(out.get("md5") or "")}


_OUTPUT_KINDS = ("memory", "triage", "disk")


def _utc(v) -> str:
    return v if isinstance(v, str) and len(v) <= 40 else ""


def list_collections(limit: int = 500) -> list[dict]:
    """Collection folders written by Elucetic Collect (a collection.json beside
    its outputs) in the evidence inbox and the external evidence folder."""
    out, cache = [], {}
    roots = [("", get_settings().inbox_dir)]
    if (ext := _external_root()) is not None:
        roots.append((EXTERNAL, ext))
    for prefix, root in roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            if "collection.json" not in filenames:
                continue
            folder = Path(dirpath)
            rec = _collection_record(folder, cache)
            if not rec:
                continue
            rel = folder.relative_to(root).as_posix()
            base = prefix + ("" if rel == "." else rel + "/")
            host = rec.get("host") if isinstance(rec.get("host"), dict) else {}
            outputs = []
            for o in rec["outputs"]:
                if not isinstance(o, dict) or o.get("kind") not in _OUTPUT_KINDS:
                    continue
                name = str(o.get("file") or "")
                if not name or "/" in name or "\\" in name or name.startswith("."):
                    continue
                p = folder / name
                present = p.is_file() and not p.is_symlink()
                size = p.stat().st_size if present else 0
                sha = str(o.get("sha256") or "").lower()
                outputs.append({"file": name, "kind": o["kind"], "path": base + name, "present": present, "size": size,
                                "size_human": _fmt_bytes(size), "recorded_size": o.get("size"),
                                "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else "",
                                "method": str(o.get("method") or ""), "finished_utc": _utc(o.get("finished_utc"))})
            out.append({"folder": (prefix + rel) if rel != "." else (prefix.rstrip("/") or "."), "external": bool(prefix),
                        "hostname": str(host.get("hostname") or ""), "os": str(host.get("os") or ""),
                        "domain": str(host.get("domain") or ""),
                        "examiner": str(rec.get("examiner") or ""), "case_reference": str(rec.get("case_reference") or ""),
                        "notes": str(rec.get("notes") or ""),
                        "tool": f"{rec.get('tool') or 'Elucetic Collect'} {rec.get('version') or ''}".strip(),
                        "started_utc": _utc(rec.get("started_utc")), "finished_utc": _utc(rec.get("finished_utc")),
                        "complete": bool(_utc(rec.get("finished_utc"))),
                        "warnings": [str(w) for w in (rec.get("warnings") or [])][:50] if isinstance(rec.get("warnings"), list) else [],
                        "outputs": outputs})
            if len(out) >= limit:
                return out
    return out


_STORE_BASELINE: list[int] = []  # bytes in the store when the host's free space was measured


def _store_used(since: float = 0) -> int:
    """Bytes in the evidence store, or only what was written since a moment."""
    total = 0
    for dirpath, _dirs, files in os.walk(get_settings().evidence_dir):
        for f in files:
            try:
                st = os.stat(os.path.join(dirpath, f))
                total += st.st_size if st.st_mtime >= since else 0
            except OSError:
                pass
    return total


def store_free() -> int:
    """Bytes the evidence store can take while keeping its reserve free. With
    Docker Desktop the volume reports the virtual disk's maximum size, so the
    host drive's real free space (measured at start, less what has been stored
    since) is used when it is smaller."""
    s = get_settings()
    try:
        free = shutil.disk_usage(s.evidence_dir).free
    except OSError:
        return 0
    if s.host_free_bytes > 0 and s.host_free_at > 0:
        free = min(free, s.host_free_bytes - _store_used(since=s.host_free_at))
    elif s.host_free_bytes > 0:
        if not _STORE_BASELINE:
            _STORE_BASELINE.append(_store_used())
        free = min(free, s.host_free_bytes - max(0, _store_used() - _STORE_BASELINE[0]))
    return max(0, free - s.store_reserve_bytes)


def list_inbox(limit: int = 2000) -> list[dict]:
    out, cache = [], {}
    roots = [("", get_settings().inbox_dir)]
    if (ext := _external_root()) is not None:
        roots.append((EXTERNAL, ext))
    for prefix, root in roots:
        if root.is_dir():
            _walk(root, prefix, out, cache, limit)
    return out


def _walk(root: Path, prefix: str, out: list, cache: dict, limit: int) -> None:
    free = store_free()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in sorted(filenames):
            if name.startswith("."):
                continue
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            out.append({"path": prefix + p.relative_to(root).as_posix(), "name": name, "size": st.st_size,
                        "size_human": _fmt_bytes(st.st_size), "modified": st.st_mtime,
                        "collection": collection_hint(p, cache), "external": bool(prefix),
                        "in_place": bool(prefix) or st.st_size > free})
            if len(out) >= limit:
                return


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:120] or "evidence"


def _hash_and_copy(job_id: str, src: Path, dest: Path, total: int) -> tuple[str, str, int]:
    sha, md5, done, next_mark = hashlib.sha256(), hashlib.md5(), 0, _PROGRESS_EVERY
    tmp = dest.with_name(dest.name + ".part")
    with open(src, "rb") as fin, open(tmp, "wb") as fout:
        for chunk in iter(lambda: fin.read(CHUNK), b""):
            sha.update(chunk)
            md5.update(chunk)
            fout.write(chunk)
            done += len(chunk)
            if done >= next_mark:
                jobs.progress(job_id, 5 + int(60 * done / max(total, 1)), f"hashing and copying ({_fmt_bytes(done)})")
                next_mark += _PROGRESS_EVERY
                if done < total and store_free() <= 0:  # another copy may be using the space too
                    raise EvidenceError("the evidence store is running out of space, so the copy was stopped. Free up "
                                        "space on the drive holding Docker's data, or add this evidence with "
                                        "'analyse in place'")
        fout.flush()
        os.fsync(fout.fileno())
    _unchanged(src, done)
    os.replace(tmp, dest)
    return sha.hexdigest(), md5.hexdigest(), done


def _unchanged(src: Path, read: int) -> None:
    """A file still being written (a capture that is running, a copy in
    progress) would be sealed half-finished."""
    now = src.stat().st_size
    if now != read:
        raise EvidenceError(f"{src.name} changed while it was being read ({_fmt_bytes(read)} read, now {_fmt_bytes(now)}). "
                            "Wait until it is completely written, then try again")


def _discard(evidence_id: str, case_number: str) -> None:
    """Remove the unfinished working copy of evidence whose intake failed."""
    folder = get_settings().evidence_dir / _safe_name(case_number)
    for p in folder.glob(f"{evidence_id[:12]}_*") if folder.is_dir() else ():
        try:
            p.unlink()
        except OSError:
            pass


def clean_leftovers() -> None:
    """When the worker starts, nothing is running: unfinished copies left by a
    crash or power cut only take up space."""
    from sqlalchemy import select

    with session_scope() as s:
        failed = s.execute(select(EvidenceItem.id, Case.number).join(Case, Case.id == EvidenceItem.case_id)
                           .where(EvidenceItem.status == "failed", EvidenceItem.stored_path == "")).all()
    for evidence_id, number in failed:
        _discard(evidence_id, number)
    for folder in ("input", "evtx"):  # event logs unpacked for an analysis that was cut off
        for p in get_settings().runs_dir.glob(f"*/{folder}"):
            shutil.rmtree(p, ignore_errors=True)


def _hash_only(job_id: str, path: Path, total: int) -> str:
    sha, done, next_mark = hashlib.sha256(), 0, _PROGRESS_EVERY
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            sha.update(chunk)
            done += len(chunk)
            if done >= next_mark:
                jobs.progress(job_id, 65 + int(30 * done / max(total, 1)), f"verifying working copy ({_fmt_bytes(done)})")
                next_mark += _PROGRESS_EVERY
    return sha.hexdigest()


_EWF_FIRST = re.compile(r"^(?P<stem>.+)\.(?P<kind>e|ex|l|lx)01$", re.I)


def ewf_segments(first: Path) -> list[Path]:
    """The other segments of a split E01/Ex01 image (.E02, .E03 ... .E99, .EAA ...),
    which must sit beside the first one for the image to open. Empty for anything else."""
    m = _EWF_FIRST.match(first.name)
    if not m:
        return []
    stem, kind = m.group("stem"), m.group("kind")
    pat = re.compile(rf"^{re.escape(stem)}\.{re.escape(kind)}(\d\d|[A-Za-z]{{2}})$", re.I)

    def order(p: Path):
        suffix = pat.match(p.name).group(1)
        return (0, int(suffix)) if suffix.isdigit() else (1, suffix.upper())

    sibs = [p for p in first.parent.iterdir() if p.is_file() and not p.is_symlink() and p != first and pat.match(p.name)
            and pat.match(p.name).group(1) != "01"]
    return sorted(sibs, key=order)


def run_intake(job_id: str, evidence_id: str) -> dict:
    settings = get_settings()
    jobs.start(job_id, "opening original")
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case = s.get(Case, item.case_id)
        case_id, case_number = case.id, case.number
        rel, original_name, expected = item.inbox_path, item.original_name, (item.meta or {}).get("expected_sha256", "")
        asked_in_place = bool((item.meta or {}).get("in_place"))
    try:
        src = inbox_file(rel)
        total = src.stat().st_size
        segs = ewf_segments(src)
        whole = total + sum(p.stat().st_size for p in segs)
        reason = ("it is in the external evidence folder" if rel.startswith(EXTERNAL)
                  else f"it is larger ({_fmt_bytes(whole)}) than the free space in the evidence store" if whole > store_free()
                  else "the examiner chose to analyse it in place" if asked_in_place else "")
        if reason:
            return _intake_in_place(job_id, evidence_id, case_id, rel, src, segs, original_name, expected, reason)
        dest_dir = settings.evidence_dir / _safe_name(case_number)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{evidence_id[:12]}_{_safe_name(original_name)}"
        jobs.progress(job_id, 5, "hashing and copying")
        sha256, md5, size = _hash_and_copy(job_id, src, dest, total)

        with session_scope() as s:
            audit.record(s, "evidence received", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=f"{original_name}: {size} bytes; sha256 {sha256}; md5 {md5}; from inbox/{rel}")
            if expected:
                ok = expected.lower() == sha256
                audit.record(s, "acquisition hash " + ("matched" if ok else "MISMATCH"), case_id=case_id,
                             entity="evidence", entity_id=evidence_id,
                             details=f"acquisition record sha256 {expected.lower()}; computed {sha256}")

        jobs.progress(job_id, 65, "verifying working copy")
        copy_sha = _hash_only(job_id, dest, size)
        if copy_sha != sha256:
            dest.unlink(missing_ok=True)
            raise EvidenceError(f"working copy does not match the original (copy sha256 {copy_sha})")
        os.chmod(dest, 0o444)

        # Split E01 images: bring every segment along, each hashed and verified.
        segments = []
        sibs = ewf_segments(src)
        for n, seg in enumerate(sibs, start=1):
            jobs.progress(job_id, 70 + int(25 * n / len(sibs)), f"segment {n} of {len(sibs)}: {seg.name}")
            seg_dest = dest_dir / f"{evidence_id[:12]}_{_safe_name(seg.name)}"
            seg_sha, seg_md5, seg_size = _hash_and_copy(job_id, seg, seg_dest, seg.stat().st_size)
            if _hash_only(job_id, seg_dest, seg_size) != seg_sha:
                raise EvidenceError(f"working copy of segment {seg.name} does not match the original")
            os.chmod(seg_dest, 0o444)
            segments.append({"name": seg.name, "size": seg_size, "sha256": seg_sha, "md5": seg_md5,
                             "stored": seg_dest.relative_to(settings.evidence_dir).as_posix()})
        if segments:
            with session_scope() as s:
                audit.record(s, "evidence segments received", case_id=case_id, entity="evidence", entity_id=evidence_id,
                             details=f"{len(segments)} further segment(s) of {original_name}, each copied and verified: "
                                     + "; ".join(f"{g['name']} {g['size']} bytes sha256 {g['sha256']}" for g in segments))

        with session_scope() as s:
            item = s.get(EvidenceItem, evidence_id)
            item.stored_path = dest.relative_to(settings.evidence_dir).as_posix()
            item.sha256, item.md5, item.size = sha256, md5, size + sum(g["size"] for g in segments)
            if segments:
                item.meta = {**(item.meta or {}), "segments": segments, "first_segment_size": size}
            item.status, item.last_verified_at, item.last_verify_ok = "ready", utcnow(), True
            if expected:
                item.meta = {**(item.meta or {}), "acquisition_hash_match": expected.lower() == sha256}
            audit.record(s, "working copy verified", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=f"copy sha256 {copy_sha} matches original; stored read-only")
        integrity.seal_pending()
        jobs.finish(job_id, "evidence verified and sealed")
        return {"sha256": sha256, "md5": md5, "size": size}
    except Exception as exc:  # noqa: BLE001  — record any failure on the item and job
        msg = str(exc) if isinstance(exc, (EvidenceError, OSError)) else f"{type(exc).__name__}: {exc}"
        with session_scope() as s:
            item = s.get(EvidenceItem, evidence_id)
            item.status, item.error = "failed", msg[:4000]
            audit.record(s, "evidence intake failed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=msg)
        _discard(evidence_id, case_number)
        integrity.seal_pending()
        jobs.fail(job_id, msg)
        return {"error": msg}


def _intake_in_place(job_id, evidence_id, case_id, rel, src, segs, original_name, expected, reason) -> dict:
    """Verify the read-only original where it is: hash it once, record and seal."""
    jobs.progress(job_id, 5, "hashing in place")
    sha256, md5, size = _hash(job_id, src, 5, 85 if segs else 95)
    with session_scope() as s:
        audit.record(s, "evidence received", case_id=case_id, entity="evidence", entity_id=evidence_id,
                     details=f"{original_name}: {size} bytes; sha256 {sha256}; md5 {md5}; from {_where(rel)}")
        if expected:
            ok = expected.lower() == sha256
            audit.record(s, "acquisition hash " + ("matched" if ok else "MISMATCH"), case_id=case_id,
                         entity="evidence", entity_id=evidence_id,
                         details=f"acquisition record sha256 {expected.lower()}; computed {sha256}")
    segments = []
    for n, seg in enumerate(segs, start=1):
        jobs.progress(job_id, 85 + int(10 * n / len(segs)), f"segment {n} of {len(segs)}: {seg.name}")
        seg_sha, seg_md5, seg_size = _hash(job_id, seg, 85, 85)
        seg_rel = rel.rsplit("/", 1)[0] + "/" + seg.name if "/" in rel else seg.name
        segments.append({"name": seg.name, "size": seg_size, "sha256": seg_sha, "md5": seg_md5,
                         "stored": IN_PLACE + seg_rel})
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        item.stored_path = IN_PLACE + rel
        item.sha256, item.md5, item.size = sha256, md5, size + sum(g["size"] for g in segments)
        meta = {**(item.meta or {}), "in_place": True, "in_place_reason": reason}
        if segments:
            meta.update(segments=segments, first_segment_size=size)
        if expected:
            meta["acquisition_hash_match"] = expected.lower() == sha256
        item.meta = meta
        item.status, item.last_verified_at, item.last_verify_ok = "ready", utcnow(), True
        audit.record(s, "evidence verified in place", case_id=case_id, entity="evidence", entity_id=evidence_id,
                     details=f"not copied because {reason}; the read-only original at {_where(rel)} is analysed "
                             f"directly and re-verified against sha256 {sha256}"
                             + (f"; {len(segments)} further segment(s) hashed: "
                                + "; ".join(f"{g['name']} sha256 {g['sha256']}" for g in segments) if segments else ""))
    integrity.seal_pending()
    jobs.finish(job_id, "evidence verified in place and sealed")
    return {"sha256": sha256, "md5": md5, "size": size, "in_place": True}


def _where(rel: str) -> str:
    return ("external evidence folder/" + rel[len(EXTERNAL):]) if rel.startswith(EXTERNAL) else f"inbox/{rel}"


def _hash(job_id: str, path: Path, start: int, end: int) -> tuple[str, str, int]:
    sha, md5, done, next_mark = hashlib.sha256(), hashlib.md5(), 0, _PROGRESS_EVERY
    total = max(path.stat().st_size, 1)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            sha.update(chunk)
            md5.update(chunk)
            done += len(chunk)
            if done >= next_mark:
                jobs.progress(job_id, start + int((end - start) * done / total), f"hashing in place ({_fmt_bytes(done)})")
                next_mark += _PROGRESS_EVERY
    _unchanged(path, done)
    return sha.hexdigest(), md5.hexdigest(), done


def stored_path(item: EvidenceItem) -> Path:
    return _resolve_stored(item.stored_path)


def _resolve_stored(ref: str) -> Path:
    if ref.startswith(IN_PLACE):
        return inbox_file(ref[len(IN_PLACE):], must_exist=False)
    return get_settings().evidence_dir / ref


def reachable(item: EvidenceItem) -> str:
    """"" if the evidence can be opened now, else what to do about it."""
    try:
        if stored_path(item).is_file():
            return ""
    except (EvidenceError, OSError):
        pass
    if (item.stored_path or "").startswith(IN_PLACE):
        return ("the original is not reachable: connect the drive holding it, start Forensics again from "
                "Elucetic Home, then try again")
    return "the working copy is missing from the evidence store"


def _stored_ref(evidence_id: str) -> str:
    with session_scope() as s:
        return s.get(EvidenceItem, evidence_id).stored_path or ""


def _sha256(path: Path, job_id: str | None, label: str) -> str:
    if not job_id:
        return integrity.hash_file(path)[0]
    sha, done, next_mark, total = hashlib.sha256(), 0, _PROGRESS_EVERY, max(path.stat().st_size, 1)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            sha.update(chunk)
            done += len(chunk)
            if done >= next_mark:
                jobs.progress(job_id, min(99, int(100 * done / total)), f"{label} ({_fmt_bytes(done)})")
                next_mark += _PROGRESS_EVERY
    return sha.hexdigest()


def reverify(evidence_id: str, actor: str = "", job_id: str | None = None) -> dict:
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        if item is None or item.status != "ready":
            raise EvidenceError("only verified evidence can be re-checked")
        recorded, case_id = item.sha256, item.case_id
        segments = (item.meta or {}).get("segments", [])
        try:
            path = stored_path(item)
        except EvidenceError:
            path = None  # the external evidence folder is not connected
    in_place = _stored_ref(evidence_id).startswith(IN_PLACE)
    if in_place and (path is None or not path.is_file()):
        # Not tampering: the drive with the original is simply not attached.
        detail = "the original is not reachable: connect the drive holding it, then re-verify"
        with session_scope() as s:
            audit.record(s, "evidence not reachable", case_id=case_id, actor=actor, entity="evidence",
                         entity_id=evidence_id, details=detail)
        integrity.seal_pending()
        return {"ok": None, "detail": detail, "sha256": None}
    if path is None or not path.is_file():
        ok, now_sha = False, ""
        detail = "working copy is missing"
    else:
        now_sha = _sha256(path, job_id, "re-hashing")
        ok = now_sha == recorded
        detail = "sha256 matches the value recorded at intake" if ok else f"sha256 is now {now_sha}"
    bad = []
    for g in segments:
        try:
            p = _resolve_stored(g["stored"])
        except EvidenceError:
            p = None
        if p is None or not p.is_file():
            bad.append(f"{g['name']} is missing")
        elif _sha256(p, job_id, f"re-hashing {g['name']}") != g["sha256"]:
            bad.append(f"{g['name']} has changed")
    if segments:
        if bad:
            ok, detail = False, (detail + "; " if not ok else "") + "segment problems: " + ", ".join(bad)
        elif ok:
            detail = f"sha256 of all {len(segments) + 1} segments match the values recorded at intake"
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        item.last_verified_at, item.last_verify_ok = utcnow(), ok
        audit.record(s, "evidence re-verified" if ok else "evidence verification FAILED", case_id=case_id,
                     actor=actor, entity="evidence", entity_id=evidence_id, details=detail)
    integrity.seal_pending()
    return {"ok": ok, "detail": detail, "sha256": now_sha or None}
