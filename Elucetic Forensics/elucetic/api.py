"""HTTP API for the platform core and the forensics module."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.metadata
import re

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import case as sql_case
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import __build__, __version__, audit, evidence, integrity, keys
from .api_support import ANALYSERS, analysable, next_case_number, queue_analysis, queue_intake, queue_reverify
from .config import get_settings
from .db import get_session, session_scope
from .forensics.hayabusa import LEVEL_ORDER
from .forensics.models import (Finding, LogDetection, MemConnection, MemInjection, MemProcess, SystemArtefact,
                               TimelineEvent, Transaction)
from .forensics.rules import TIER_LABEL
from .models import AUTHORITY_BASES, EVIDENCE_KINDS, Artifact, AuditEvent, AuditSeal, Case, EvidenceItem, Job, utcnow

router = APIRouter(prefix="/api")
TIER_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def _iso(v):
    # Everything is stored in UTC. SQLite hands datetimes back without their
    # zone, so label them explicitly; otherwise a browser reads them as local.
    if isinstance(v, dt.datetime):
        return (v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc).isoformat()
    return v.isoformat() if isinstance(v, dt.date) else v


def case_out(c: Case, counts: dict | None = None) -> dict:
    return {"id": c.id, "number": c.number, "title": c.title, "client": c.client, "investigator": c.investigator,
            "authorised_by": c.authorised_by, "authority_basis": c.authority_basis, "authority_ref": c.authority_ref,
            "scope": c.scope, "status": c.status, "notes": c.notes, "created_at": _iso(c.created_at),
            "closed_at": _iso(c.closed_at), **(counts or {})}


def evidence_out(e: EvidenceItem) -> dict:
    return {"id": e.id, "case_id": e.case_id, "label": e.label, "kind": e.kind, "source_device": e.source_device,
            "original_name": e.original_name, "inbox_path": e.inbox_path, "size": e.size, "sha256": e.sha256,
            "md5": e.md5, "acquired_by": e.acquired_by, "acquired_at": _iso(e.acquired_at),
            "acquisition_tool": e.acquisition_tool, "received_at": _iso(e.received_at), "status": e.status,
            "error": e.error, "notes": e.notes, "meta": e.meta or {}, "key": keys.info(e.id),
            "last_verified_at": _iso(e.last_verified_at), "last_verify_ok": e.last_verify_ok}


def job_out(j: Job) -> dict:
    return {"id": j.id, "case_id": j.case_id, "evidence_id": j.evidence_id, "kind": j.kind, "status": j.status,
            "progress": j.progress, "step": j.step, "error": j.error, "created_at": _iso(j.created_at),
            "started_at": _iso(j.started_at), "finished_at": _iso(j.finished_at)}


def finding_out(f: Finding) -> dict:
    return {"id": f.id, "case_id": f.case_id, "evidence_id": f.evidence_id, "source": f.source, "rule": f.rule,
            "title": f.title, "severity": f.severity, "tier": f.tier, "tier_label": TIER_LABEL.get(f.tier, ""),
            "score": f.score, "description": f.description, "reasons": f.reasons or [], "details": f.details or {},
            "pid": f.pid, "review_status": f.review_status, "review_notes": f.review_notes,
            "created_at": _iso(f.created_at)}


def _get_case(s: Session, case_id: int) -> Case:
    c = s.get(Case, case_id)
    if c is None:
        raise HTTPException(404, "case not found")
    return c


def _get_evidence(s: Session, evidence_id: str) -> EvidenceItem:
    e = s.get(EvidenceItem, evidence_id)
    if e is None:
        raise HTTPException(404, "evidence not found")
    return e


# ---- system ---------------------------------------------------------------

def _tool_versions() -> dict:
    out = {}
    try:
        out["volatility3"] = importlib.metadata.version("volatility3")
    except importlib.metadata.PackageNotFoundError:
        out["volatility3"] = None
    return out


@router.get("/system/health")
def health(s: Session = Depends(get_session)):
    db_ok = True
    running = 0
    try:
        running = s.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running")))) or 0
    except Exception:  # noqa: BLE001
        db_ok = False
        s.rollback()
    queue_ok = None
    if not get_settings().task_always_eager:
        try:
            import redis

            redis.Redis.from_url(get_settings().redis_url, socket_connect_timeout=2, socket_timeout=2).ping()
            queue_ok = True
        except Exception:  # noqa: BLE001
            queue_ok = False
    worker_ok = None
    if queue_ok:
        try:
            from .worker import celery_app

            worker_ok = bool(celery_app.control.ping(timeout=1.0))
        except Exception:  # noqa: BLE001
            worker_ok = False
    return {"version": __version__, "build": __build__, "database": db_ok, "queue": queue_ok, "worker": worker_ok,
            "jobs_active": running, "tools": _tool_versions(), "modules": {"forensics": True, "offense": False}}


@router.get("/dashboard")
def dashboard(s: Session = Depends(get_session)):
    open_cases = s.scalar(select(func.count()).select_from(Case).where(Case.status == "open")) or 0
    items = s.scalar(select(func.count()).select_from(EvidenceItem)) or 0
    tiers = dict(s.execute(select(Finding.tier, func.count()).join(Case, Case.id == Finding.case_id)
                           .where(Case.status == "open", Finding.review_status.in_(("open", "confirmed")))
                           .group_by(Finding.tier)).all())
    recent = s.scalars(select(Case).order_by(Case.created_at.desc()).limit(6)).all()
    active_jobs = s.scalars(select(Job).where(Job.status.in_(("queued", "running"))).order_by(Job.created_at)).all()
    return {"open_cases": open_cases, "evidence_items": items,
            "findings": {t: tiers.get(t, 0) for t in ("P1", "P2", "P3", "P4")},
            "recent_cases": [case_out(c) for c in recent], "active_jobs": [job_out(j) for j in active_jobs]}


# ---- cases ----------------------------------------------------------------

class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    client: str = Field(default="", max_length=200)
    investigator: str = Field(min_length=2, max_length=200)
    authorised_by: str = Field(min_length=2, max_length=200)
    authority_basis: str
    authority_ref: str = Field(default="", max_length=200)
    scope: str = Field(min_length=3, max_length=4000)
    notes: str = Field(default="", max_length=4000)

    @field_validator("authority_basis")
    @classmethod
    def _basis(cls, v):
        if v not in AUTHORITY_BASES:
            raise ValueError(f"authority basis must be one of {', '.join(AUTHORITY_BASES)}")
        return v


class CasePatch(BaseModel):
    status: str | None = None
    notes: str | None = Field(default=None, max_length=4000)


@router.get("/cases")
def list_cases(s: Session = Depends(get_session)):
    cases = s.scalars(select(Case).order_by(Case.created_at.desc())).all()
    ev = dict(s.execute(select(EvidenceItem.case_id, func.count()).group_by(EvidenceItem.case_id)).all())
    top = {}
    for cid, tier, n in s.execute(select(Finding.case_id, Finding.tier, func.count())
                                  .where(Finding.review_status.in_(("open", "confirmed")))
                                  .group_by(Finding.case_id, Finding.tier)).all():
        top.setdefault(cid, {})[tier] = n
    return [case_out(c, {"evidence_count": ev.get(c.id, 0), "findings": top.get(c.id, {})}) for c in cases]


@router.post("/cases", status_code=201)
def create_case(body: CaseIn, s: Session = Depends(get_session)):
    c = Case(number=next_case_number(s), **body.model_dump())
    s.add(c)
    s.flush()
    audit.record(s, "case opened", case_id=c.id, actor=c.investigator, entity="case", entity_id=str(c.id),
                 details=f"{c.number} '{c.title}'; authorised by {c.authorised_by} ({c.authority_basis}"
                         + (f", ref {c.authority_ref}" if c.authority_ref else "") + f"); scope: {c.scope}")
    s.commit()
    integrity.seal_pending()
    return case_out(c)


@router.get("/cases/{case_id}")
def get_case(case_id: int, s: Session = Depends(get_session)):
    c = _get_case(s, case_id)
    ev = s.scalars(select(EvidenceItem).where(EvidenceItem.case_id == case_id).order_by(EvidenceItem.received_at)).all()
    tiers = dict(s.execute(select(Finding.tier, func.count()).where(Finding.case_id == case_id,
                           Finding.review_status.in_(("open", "confirmed"))).group_by(Finding.tier)).all())
    return {**case_out(c), "evidence": [evidence_out(e) for e in ev],
            "findings": {t: tiers.get(t, 0) for t in ("P1", "P2", "P3", "P4")}}


@router.patch("/cases/{case_id}")
def patch_case(case_id: int, body: CasePatch, s: Session = Depends(get_session)):
    c = _get_case(s, case_id)
    if body.status is not None:
        if body.status not in ("open", "closed"):
            raise HTTPException(422, "status must be open or closed")
        if body.status != c.status:
            c.status = body.status
            c.closed_at = utcnow() if body.status == "closed" else None
            audit.record(s, f"case {'closed' if body.status == 'closed' else 'reopened'}", case_id=c.id,
                         entity="case", entity_id=str(c.id), details=c.number)
    if body.notes is not None:
        c.notes = body.notes
    s.commit()
    integrity.seal_pending()
    return case_out(c)


# ---- evidence -------------------------------------------------------------

class EvidenceIn(BaseModel):
    inbox_path: str = Field(min_length=1, max_length=1000)
    label: str = Field(min_length=2, max_length=200)
    kind: str
    source_device: str = Field(default="", max_length=200)
    acquired_by: str = Field(default="", max_length=200)
    acquired_at: dt.datetime | None = None
    acquisition_tool: str = Field(default="", max_length=200)
    expected_sha256: str = Field(default="", max_length=64)
    notes: str = Field(default="", max_length=4000)
    analyse: bool = True
    in_place: bool = False  # analyse the read-only original instead of copying it

    @field_validator("kind")
    @classmethod
    def _kind(cls, v):
        if v not in EVIDENCE_KINDS:
            raise ValueError(f"kind must be one of {', '.join(EVIDENCE_KINDS)}")
        return v

    @field_validator("expected_sha256")
    @classmethod
    def _sha(cls, v):
        v = v.strip().lower()
        if v and not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("expected SHA-256 must be 64 hexadecimal characters")
        return v


@router.get("/inbox")
def inbox():
    s = get_settings()
    ext = evidence._external_root()
    return {"path": str(s.inbox_dir), "external": str(ext) if ext else None,
            "store_free": evidence.store_free(), "files": evidence.list_inbox()}


@router.get("/cases/{case_id}/evidence")
def list_evidence(case_id: int, s: Session = Depends(get_session)):
    _get_case(s, case_id)
    rows = s.scalars(select(EvidenceItem).where(EvidenceItem.case_id == case_id).order_by(EvidenceItem.received_at)).all()
    return [evidence_out(e) for e in rows]


@router.post("/cases/{case_id}/evidence", status_code=201)
def add_evidence(case_id: int, body: EvidenceIn, s: Session = Depends(get_session)):
    c = _get_case(s, case_id)
    if c.status != "open":
        raise HTTPException(409, "this case is closed; reopen it to add evidence")
    item, job_id = _register_evidence(s, case_id, body)
    return {**evidence_out(item), "job_id": job_id}


def _register_evidence(s: Session, case_id: int, body: EvidenceIn) -> tuple[EvidenceItem, str]:
    """Record a new evidence item and queue its intake (hash, copy or verify
    in place, then analyse)."""
    try:
        src = evidence.inbox_file(body.inbox_path)
    except evidence.EvidenceError as exc:
        raise HTTPException(422, str(exc)) from None
    item = EvidenceItem(case_id=case_id, label=body.label, kind=body.kind, source_device=body.source_device,
                        original_name=src.name, inbox_path=body.inbox_path.replace("\\", "/").lstrip("/"),
                        acquired_by=body.acquired_by, acquired_at=body.acquired_at,
                        acquisition_tool=body.acquisition_tool, notes=body.notes,
                        meta={**({"expected_sha256": body.expected_sha256} if body.expected_sha256 else {}),
                              **({"in_place": True} if body.in_place else {})})
    s.add(item)
    s.flush()
    audit.record(s, "evidence registered", case_id=case_id, actor=body.acquired_by, entity="evidence",
                 entity_id=item.id, details=f"{body.label} ({body.kind}) from {body.source_device or 'unspecified device'}; "
                 f"acquired by {body.acquired_by or 'unspecified'}"
                 + (f" with {body.acquisition_tool}" if body.acquisition_tool else "")
                 + (f" at {body.acquired_at.isoformat()}" if body.acquired_at else ""))
    s.commit()
    job_id = queue_intake(case_id, item.id, analyse_after=body.analyse and analysable(body.kind))
    return item, job_id


# ---- collections from Elucetic Collect ----------------------------------------

_KIND_LABEL = {"memory": "memory", "triage": "triage artefacts", "disk": "disk image"}


def _collections_with_status(s: Session) -> list[dict]:
    cols = evidence.list_collections()
    paths = [o["path"] for c in cols for o in c["outputs"]]
    known = {}
    if paths:
        for e, number in s.execute(select(EvidenceItem, Case.number).join(Case, Case.id == EvidenceItem.case_id)
                                   .where(EvidenceItem.inbox_path.in_(paths))).all():
            known[e.inbox_path] = {"evidence_id": e.id, "case_id": e.case_id, "case_number": number, "status": e.status}
    for c in cols:
        for o in c["outputs"]:
            o["evidence"] = known.get(o["path"])
        c["new"] = sum(1 for o in c["outputs"] if o["present"] and not o["evidence"])
    return cols


@router.get("/collections")
def list_collections(s: Session = Depends(get_session)):
    """Collections from Elucetic Collect found in the evidence folders, with which
    of their files are already evidence in a case."""
    return _collections_with_status(s)


class CollectionIn(BaseModel):
    folder: str = Field(min_length=1, max_length=1000)
    analyse: bool = True


@router.post("/cases/{case_id}/collections", status_code=201)
def import_collection(case_id: int, body: CollectionIn, s: Session = Depends(get_session)):
    """Add every new file of an Elucetic Collect collection to the case at once,
    with the details and hashes Elucetic Collect recorded."""
    c = _get_case(s, case_id)
    if c.status != "open":
        raise HTTPException(409, "this case is closed; reopen it to add evidence")
    col = next((x for x in _collections_with_status(s) if x["folder"] == body.folder), None)
    if col is None:
        raise HTTPException(404, "that collection is no longer in the evidence folders")
    if not col["complete"]:
        raise HTTPException(409, "Elucetic Collect hasn't finished this collection yet (or stopped before the end); "
                                 "wait for it to finish, or add its files one by one")
    host = col["hostname"] or "unknown computer"
    added, skipped = [], []
    for o in col["outputs"]:
        if o["evidence"]:
            skipped.append({"file": o["file"], "why": f"already evidence in {o['evidence']['case_number']}"})
            continue
        if not o["present"]:
            skipped.append({"file": o["file"], "why": "the file is missing from the folder"})
            continue
        label = f"{host} {_KIND_LABEL[o['kind']]}"
        if o["kind"] == "disk":
            m = re.fullmatch(r"disk(\d+)\.\w+", o["file"])
            label = f"{host} disk {m.group(1)}" if m else f"{host} {o['file']}"
        acquired = None
        if o["finished_utc"]:
            try:
                acquired = dt.datetime.fromisoformat(o["finished_utc"].replace("Z", "+00:00"))
            except ValueError:
                acquired = None
        body_ev = EvidenceIn(
            inbox_path=o["path"], label=label[:200], kind=o["kind"],
            source_device=(host + (f" ({col['os']})" if col["os"] else ""))[:200],
            acquired_by=col["examiner"][:200], acquired_at=acquired, acquisition_tool=col["tool"][:200],
            expected_sha256=o["sha256"], analyse=body.analyse,
            notes=f"Added from the Elucetic Collect collection {col['folder']}"
                  + (f" ({o['method']})" if o["method"] else "") + ".")
        item, job_id = _register_evidence(s, case_id, body_ev)
        added.append({**evidence_out(item), "job_id": job_id})
    if added:
        audit.record(s, "collection added", case_id=case_id, actor=col["examiner"], entity="case",
                     entity_id=str(case_id), details=f"{len(added)} file(s) from {col['folder']} ({host}), "
                     f"collected by {col['examiner'] or 'unspecified'} with {col['tool']}")
        s.commit()
        integrity.seal_pending()
    return {"added": added, "skipped": skipped}


REVERIFY_IN_BACKGROUND = 2 * 1024**3


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str, s: Session = Depends(get_session)):
    """Re-hash the evidence. Large items (disk images, big memory images) are
    re-hashed as a background job, since that takes minutes to hours."""
    item = s.get(EvidenceItem, evidence_id)
    if item is None:
        raise HTTPException(404, "No such evidence")
    if item.status == "ready" and (item.size or 0) > REVERIFY_IN_BACKGROUND:
        busy = s.scalar(select(Job.id).where(Job.evidence_id == item.id, Job.kind == "reverify",
                                             Job.status.in_(("queued", "running"))))
        if busy:
            raise HTTPException(409, "this evidence is already being re-verified")
        job_id = queue_reverify(item.case_id, item.id)
        return {"ok": None, "queued": True, "job_id": job_id,
                "detail": "Re-verifying in the background; the result appears in the custody log and on the evidence card."}
    try:
        return evidence.reverify(evidence_id)
    except evidence.EvidenceError as exc:
        raise HTTPException(409, str(exc)) from None
    except OSError as exc:
        raise HTTPException(409, f"the evidence could not be read: {exc}") from None


@router.post("/evidence/{evidence_id}/retry", status_code=202)
def retry_intake(evidence_id: str, s: Session = Depends(get_session)):
    """Try an intake again that failed or was interrupted. The failed attempt
    stays in the custody log."""
    e = _get_evidence(s, evidence_id)
    if _get_case(s, e.case_id).status != "open":
        raise HTTPException(409, "this case is closed; reopen it to add evidence")
    if e.status != "failed":
        raise HTTPException(409, "only evidence that could not be received can be tried again")
    try:
        evidence.inbox_file(e.inbox_path)
    except evidence.EvidenceError as exc:
        raise HTTPException(409, f"{exc} ({e.inbox_path})") from None
    e.status, e.error = "intake", ""
    audit.record(s, "evidence intake retried", case_id=e.case_id, entity="evidence", entity_id=e.id, details=e.label)
    s.commit()
    return {"job_id": queue_intake(e.case_id, e.id, (e.meta or {}).get("analyse_after", analysable(e.kind)))}


class KeyIn(BaseModel):
    kind: str = Field(pattern="^(recovery_key|passphrase)$")
    value: str = Field(min_length=1, max_length=300)


@router.put("/evidence/{evidence_id}/key")
def set_key(evidence_id: str, body: KeyIn, s: Session = Depends(get_session)):
    """Store a BitLocker key for this evidence. Only its type and fingerprint
    are recorded; the key stays in Elucetic's key store."""
    item = s.get(EvidenceItem, evidence_id)
    if item is None:
        raise HTTPException(404, "No such evidence")
    try:
        fp = keys.save(item.id, body.kind, body.value)
    except keys.KeyProblem as exc:
        raise HTTPException(422, str(exc)) from None
    audit.record(s, "decryption key added", case_id=item.case_id, entity="evidence", entity_id=item.id,
                 details=f"{keys.KINDS[body.kind]} supplied for {item.label}; fingerprint {fp} (the key itself is not recorded)")
    s.commit()
    integrity.seal_pending()
    return {"ok": True, "key": keys.info(item.id)}


@router.delete("/evidence/{evidence_id}/key")
def remove_key(evidence_id: str, s: Session = Depends(get_session)):
    item = s.get(EvidenceItem, evidence_id)
    if item is None:
        raise HTTPException(404, "No such evidence")
    old = keys.info(item.id)
    if keys.remove(item.id):
        audit.record(s, "decryption key removed", case_id=item.case_id, entity="evidence", entity_id=item.id,
                     details=f"{old['label'] if old else 'key'} removed; fingerprint {old['fingerprint'] if old else '?'}")
        s.commit()
        integrity.seal_pending()
    return {"ok": True}


@router.post("/evidence/{evidence_id}/analyse", status_code=202)
def analyse_evidence(evidence_id: str, s: Session = Depends(get_session)):
    e = _get_evidence(s, evidence_id)
    if e.status != "ready":
        raise HTTPException(409, "evidence must be verified before it can be analysed")
    if not analysable(e.kind):
        raise HTTPException(409, f"analysis for {e.kind} evidence arrives in a later phase")
    busy = s.scalar(select(Job.id).where(Job.evidence_id == evidence_id,
                                         Job.kind.in_([k for k, _ in ANALYSERS.values()]),
                                         Job.status.in_(("queued", "running"))))
    if busy:
        raise HTTPException(409, "an analysis of this evidence is already running")
    if problem := evidence.reachable(e):
        raise HTTPException(409, problem)
    return {"job_id": queue_analysis(evidence_id)}


def _custody_rows(s: Session, where) -> list[dict]:
    rows = s.execute(select(AuditEvent, AuditSeal.seq).outerjoin(AuditSeal, AuditSeal.audit_id == AuditEvent.id)
                     .where(where).order_by(AuditEvent.id)).all()
    return [{"id": e.id, "at": _iso(e.at), "action": e.action, "actor": e.actor, "entity": e.entity,
             "entity_id": e.entity_id, "details": e.details, "sealed_seq": seq} for e, seq in rows]


@router.get("/evidence/{evidence_id}/custody")
def evidence_custody(evidence_id: str, s: Session = Depends(get_session)):
    _get_evidence(s, evidence_id)
    job_ids = list(s.scalars(select(Job.id).where(Job.evidence_id == evidence_id)).all())
    cond = or_(AuditEvent.entity_id == evidence_id, AuditEvent.entity_id.in_(job_ids)) if job_ids \
        else AuditEvent.entity_id == evidence_id
    return _custody_rows(s, cond)


@router.get("/cases/{case_id}/custody")
def case_custody(case_id: int, s: Session = Depends(get_session)):
    _get_case(s, case_id)
    return _custody_rows(s, AuditEvent.case_id == case_id)


@router.get("/cases/{case_id}/jobs")
def case_jobs(case_id: int, s: Session = Depends(get_session)):
    return [job_out(j) for j in s.scalars(select(Job).where(Job.case_id == case_id).order_by(Job.created_at.desc()))]


@router.get("/jobs/{job_id}")
def get_job(job_id: str, s: Session = Depends(get_session)):
    j = s.get(Job, job_id)
    if j is None:
        raise HTTPException(404, "job not found")
    out = job_out(j)
    if j.kind != "intake":
        out["artifacts"] = [{"path": a.path, "sha256": a.sha256, "bytes": a.bytes, "tool": a.tool}
                            for a in s.scalars(select(Artifact).where(Artifact.job_id == job_id))]
    return out


@router.get("/jobs/{job_id}/verify")
def verify_job_artifacts(job_id: str):
    return integrity.verify_artifacts(job_id)


# ---- forensics: findings, processes, network, timeline ---------------------

class FindingReview(BaseModel):
    review_status: str
    review_notes: str = Field(default="", max_length=4000)


@router.get("/cases/{case_id}/findings")
def case_findings(case_id: int, evidence_id: str | None = None, include_dismissed: bool = False,
                  s: Session = Depends(get_session)):
    q = select(Finding).where(Finding.case_id == case_id)
    if evidence_id:
        q = q.where(Finding.evidence_id == evidence_id)
    if not include_dismissed:
        q = q.where(Finding.review_status.in_(("open", "confirmed")))
    order = sql_case(*[(Finding.tier == t, i) for t, i in TIER_ORDER.items()], else_=9)
    return [finding_out(f) for f in s.scalars(q.order_by(order, Finding.score.desc(), Finding.id))]


@router.patch("/findings/{finding_id}")
def review_finding(finding_id: int, body: FindingReview, s: Session = Depends(get_session)):
    f = s.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    if body.review_status not in ("open", "confirmed", "benign", "false_positive"):
        raise HTTPException(422, "review status must be open, confirmed, benign or false_positive")
    f.review_status, f.review_notes = body.review_status, body.review_notes
    audit.record(s, "finding reviewed", case_id=f.case_id, entity="finding", entity_id=str(f.id),
                 details=f"{f.title} → {body.review_status}" + (f": {body.review_notes}" if body.review_notes else ""))
    s.commit()
    integrity.seal_pending()
    return finding_out(f)


@router.get("/cases/{case_id}/processes")
def case_processes(case_id: int, evidence_id: str | None = None, s: Session = Depends(get_session)):
    q = select(MemProcess).where(MemProcess.case_id == case_id)
    if evidence_id:
        q = q.where(MemProcess.evidence_id == evidence_id)
    flagged = {}
    for pid, ev, tier in s.execute(select(Finding.pid, Finding.evidence_id, Finding.tier)
                                   .where(Finding.case_id == case_id, Finding.pid.is_not(None),
                                          Finding.review_status.in_(("open", "confirmed")))).all():
        k = (ev, pid)
        if k not in flagged or TIER_ORDER[tier] < TIER_ORDER[flagged[k]]:
            flagged[k] = tier
    # Processes that only look hidden because they started during a live capture.
    during = _started_during_capture(s, case_id)
    out = []
    for p in s.scalars(q.order_by(MemProcess.evidence_id, MemProcess.create_time, MemProcess.pid)):
        unlinked = p.in_psscan and not p.in_pslist and p.exit_time is None
        smear = unlinked and (p.evidence_id, p.pid) in during
        out.append({"id": p.id, "evidence_id": p.evidence_id, "pid": p.pid, "ppid": p.ppid, "name": p.name,
                    "create_time": _iso(p.create_time), "exit_time": _iso(p.exit_time), "threads": p.threads,
                    "handles": p.handles, "session": p.session, "wow64": p.wow64, "path": p.path, "cmdline": p.cmdline,
                    "in_pslist": p.in_pslist, "in_psscan": p.in_psscan,
                    "hidden": unlinked and not smear, "during_capture": smear,
                    "flag": flagged.get((p.evidence_id, p.pid))})
    return out


@router.get("/cases/{case_id}/connections")
def case_connections(case_id: int, evidence_id: str | None = None, s: Session = Depends(get_session)):
    q = select(MemConnection).where(MemConnection.case_id == case_id)
    if evidence_id:
        q = q.where(MemConnection.evidence_id == evidence_id)
    from .forensics.rules import _is_global

    return [{"id": c.id, "evidence_id": c.evidence_id, "pid": c.pid, "owner": c.owner, "proto": c.proto,
             "local_addr": c.local_addr, "local_port": c.local_port, "foreign_addr": c.foreign_addr,
             "foreign_port": c.foreign_port, "state": c.state, "created": _iso(c.created),
             "external": _is_global(c.foreign_addr)} for c in s.scalars(q.order_by(MemConnection.id))]


@router.get("/cases/{case_id}/injections")
def case_injections(case_id: int, pid: int | None = None, s: Session = Depends(get_session)):
    q = select(MemInjection).where(MemInjection.case_id == case_id)
    if pid is not None:
        q = q.where(MemInjection.pid == pid)
    return [{"id": j.id, "evidence_id": j.evidence_id, "pid": j.pid, "process": j.process,
             "start": j.start, "end": j.end, "protection": j.protection, "tag": j.tag, "notes": j.notes,
             "has_mz": j.has_mz, "hexdump": j.hexdump, "disasm": j.disasm} for j in s.scalars(q.order_by(MemInjection.id))]


@router.get("/cases/{case_id}/timeline")
def case_timeline(case_id: int, evidence_id: str | None = None, kind: str | None = None, q: str | None = None,
                  start: dt.datetime | None = None, end: dt.datetime | None = None,
                  limit: int = Query(1000, le=20000), s: Session = Depends(get_session)):
    stmt = select(TimelineEvent).where(TimelineEvent.case_id == case_id)
    if evidence_id:
        stmt = stmt.where(TimelineEvent.evidence_id == evidence_id)
    if kind:
        stmt = stmt.where(TimelineEvent.kind.in_(kind.split(",")))
    if q:
        stmt = stmt.where(func.lower(TimelineEvent.summary).like(f"%{q.lower()}%"))
    if start:
        stmt = stmt.where(TimelineEvent.ts >= start)
    if end:
        stmt = stmt.where(TimelineEvent.ts <= end)
    total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = s.scalars(stmt.order_by(TimelineEvent.ts, TimelineEvent.id).limit(limit)).all()
    during = _started_during_capture(s, case_id)

    def details(e):
        d = dict(e.details or {})
        if d.get("hidden") and (e.evidence_id, d.get("pid")) in during:
            d["hidden"], d["during_capture"] = False, True
        return d

    return {"total": total, "events": [{"id": e.id, "evidence_id": e.evidence_id, "ts": _iso(e.ts), "source": e.source,
                                        "kind": e.kind, "summary": e.summary, "details": details(e)} for e in rows]}


def _started_during_capture(s: Session, case_id: int) -> set[tuple[str, int]]:
    """(evidence, PID) of processes that only look hidden because they started
    while memory was being captured; their findings say so."""
    return {(ev, pid) for pid, ev in s.execute(select(Finding.pid, Finding.evidence_id).where(
        Finding.case_id == case_id, Finding.rule == "started_during_capture", Finding.pid.is_not(None))).all()}


@router.get("/cases/{case_id}/detections")
def case_detections(case_id: int, evidence_id: str | None = None, level: str | None = None, q: str | None = None,
                    computer: str | None = None, limit: int = Query(2000, le=20000), s: Session = Depends(get_session)):
    """Event-log rule matches (Hayabusa), worst first, then by time."""
    _get_case(s, case_id)
    stmt = select(LogDetection).where(LogDetection.case_id == case_id)
    if evidence_id:
        stmt = stmt.where(LogDetection.evidence_id == evidence_id)
    if level:
        stmt = stmt.where(LogDetection.level.in_(level.split(",")))
    if computer:
        stmt = stmt.where(LogDetection.computer == computer)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(LogDetection.rule_title).like(like), func.lower(LogDetection.computer).like(like)))
    total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = sql_case(*[(LogDetection.level == lv, i) for i, lv in enumerate(LEVEL_ORDER)], else_=9)
    rows = s.scalars(stmt.order_by(order, LogDetection.ts, LogDetection.id).limit(limit)).all()
    counts = dict(s.execute(select(LogDetection.level, func.count()).where(LogDetection.case_id == case_id)
                            .group_by(LogDetection.level)).all())
    return {"total": total, "levels": {lv: counts.get(lv, 0) for lv in LEVEL_ORDER},
            "detections": [{"id": d.id, "evidence_id": d.evidence_id, "ts": _iso(d.ts), "level": d.level,
                            "rule_title": d.rule_title, "rule_id": d.rule_id, "rule_file": d.rule_file,
                            "computer": d.computer, "channel": d.channel, "event_id": d.event_id,
                            "record_id": d.record_id, "mitre_tactics": d.mitre_tactics or [],
                            "mitre_tags": d.mitre_tags or [], "details": d.details or {},
                            "evtx_file": d.evtx_file} for d in rows]}


@router.get("/cases/{case_id}/artefacts")
def case_artefacts(case_id: int, evidence_id: str | None = None, category: str | None = None, kind: str | None = None,
                   q: str | None = None, limit: int = Query(2000, le=20000), s: Session = Depends(get_session)):
    """Windows artefacts from disk images and triage collections."""
    _get_case(s, case_id)
    stmt = select(SystemArtefact).where(SystemArtefact.case_id == case_id)
    if evidence_id:
        stmt = stmt.where(SystemArtefact.evidence_id == evidence_id)
    if category:
        stmt = stmt.where(SystemArtefact.category.in_(category.split(",")))
    if kind:
        stmt = stmt.where(SystemArtefact.kind.in_(kind.split(",")))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(SystemArtefact.summary).like(like), func.lower(SystemArtefact.path).like(like),
                              func.lower(SystemArtefact.user).like(like)))
    total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = s.scalars(stmt.order_by(SystemArtefact.ts.desc().nulls_last(), SystemArtefact.id).limit(limit)).all()
    counts = dict(s.execute(select(SystemArtefact.category, func.count()).where(SystemArtefact.case_id == case_id)
                            .group_by(SystemArtefact.category)).all())
    return {"total": total, "categories": counts,
            "artefacts": [{"id": a.id, "evidence_id": a.evidence_id, "category": a.category, "kind": a.kind,
                           "ts": _iso(a.ts), "summary": a.summary, "path": a.path, "user": a.user,
                           "details": a.details or {}} for a in rows]}


@router.get("/cases/{case_id}/transactions")
def case_transactions(case_id: int, evidence_id: str | None = None, flagged: bool = False, q: str | None = None,
                      limit: int = Query(2000, le=50000), s: Session = Depends(get_session)):
    """Transactions from fraud evidence; flagged ones carry the findings they belong to."""
    _get_case(s, case_id)
    stmt = select(Transaction).where(Transaction.case_id == case_id)
    if evidence_id:
        stmt = stmt.where(Transaction.evidence_id == evidence_id)
    rows = s.scalars(stmt.order_by(Transaction.date.nulls_last(), Transaction.row)).all()
    if flagged:
        rows = [t for t in rows if t.flags]
    if q:
        ql = q.lower()
        rows = [t for t in rows if ql in f"{t.payee} {t.reference} {t.description} {t.account} {t.user}".lower()]
    return {"total": len(rows),
            "transactions": [{"id": t.id, "evidence_id": t.evidence_id, "row": t.row, "date": _iso(t.date),
                              "amount": t.amount, "payee": t.payee, "account": t.account, "reference": t.reference,
                              "description": t.description, "user": t.user, "flags": t.flags or []}
                             for t in rows[:limit]]}


# ---- integrity ------------------------------------------------------------

class AnchorIn(BaseModel):
    seq: int
    hash: str


@router.get("/integrity")
def integrity_status():
    return integrity.verify_chain()


@router.post("/integrity/seal")
def integrity_seal():
    return {"sealed": integrity.seal_pending(), "head": integrity.head()}


@router.post("/integrity/anchor")
def integrity_anchor(body: AnchorIn):
    return integrity.verify_anchor(body.seq, body.hash)


# ---- report ---------------------------------------------------------------

@router.get("/cases/{case_id}/report", response_class=HTMLResponse)
def case_report(case_id: int):
    from .reporting import build_case_report

    with session_scope() as s:
        c = _get_case(s, case_id)
        audit.record(s, "report generated", case_id=case_id, entity="case", entity_id=str(case_id), details=c.number)
    integrity.seal_pending()
    return HTMLResponse(build_case_report(case_id, toolbar=True), headers={"Cache-Control": "no-store"})


REPORT_FILES = {
    "pdf": ("PDF", "application/pdf"),
    "docx": ("Word", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
}


@router.get("/cases/{case_id}/report.{fmt}")
def case_report_file(case_id: int, fmt: str):
    """The report as a file to keep or send. Its SHA-256 is sealed into the
    chain of custody, so any copy can later be matched to what was issued."""
    from . import reporting

    if fmt not in REPORT_FILES:
        raise HTTPException(404, "Report formats: pdf, docx")
    name, mime = REPORT_FILES[fmt]
    with session_scope() as s:
        number = _get_case(s, case_id).number
        audit.record(s, "report generated", case_id=case_id, entity="case", entity_id=str(case_id),
                     details=f"{number} · {name}")
    integrity.seal_pending()
    try:
        data = reporting.build_case_pdf(case_id) if fmt == "pdf" else reporting.build_case_docx(case_id)
    except Exception as exc:
        with session_scope() as s:
            audit.record(s, "report failed", case_id=case_id, entity="case", entity_id=str(case_id),
                         details=f"{name}: {type(exc).__name__}: {exc}"[:500])
        integrity.seal_pending()
        raise HTTPException(500, f"The {name} report could not be built: {exc}") from exc
    digest = hashlib.sha256(data).hexdigest()
    with session_scope() as s:
        audit.record(s, "report issued", case_id=case_id, entity="case", entity_id=str(case_id),
                     details=f"{number} · {name} · {len(data)} bytes · SHA-256 {digest}")
    integrity.seal_pending()
    filename = re.sub(r"[^A-Za-z0-9 ._-]", "", f"{number} examination report.{fmt}")
    return Response(data, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store", "X-Report-SHA256": digest})
