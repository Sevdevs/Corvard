"""Fraud analysis jobs: transaction exports, and employee lists that refine them."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import delete, select

from .. import audit, integrity, jobs
from ..config import get_settings
from ..db import session_scope
from ..evidence import EvidenceError, stored_path
from ..models import EvidenceItem
from . import fraud, reviews
from .models import Finding, TimelineEvent, Transaction


def _employees_for(case_id: int) -> tuple[list[dict], list[str]]:
    with session_scope() as s:
        items = s.scalars(select(EvidenceItem).where(EvidenceItem.case_id == case_id, EvidenceItem.kind == "employees",
                                                     EvidenceItem.status == "ready")).all()
        paths, out, warnings = [], [], []
        for i in items:
            try:
                paths.append((i.label, stored_path(i)))
            except EvidenceError as exc:
                warnings.append(f"employee list {i.label} was not used: {exc}")
    for label, p in paths:
        try:
            out += fraud.load_employees(p)
        except (fraud.FraudError, OSError) as exc:
            warnings.append(f"employee list {label}: {exc}")
    return out, warnings


def run_fraud_analysis(job_id: str, evidence_id: str) -> dict:
    settings = get_settings()
    jobs.start(job_id, "reading transactions")
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        case_id, path, label, kind = item.case_id, stored_path(item), item.label, item.kind
    try:
        if kind == "employees":
            return _employee_list(job_id, evidence_id, case_id, path, label)
        txns, mapping, warnings = fraud.load_transactions(path)
        employees, ewarn = _employees_for(case_id)
        warnings += ewarn
        jobs.progress(job_id, 50, f"testing {len(txns)} transactions")
        found, summary = fraud.evaluate(txns, employees)
        flags: dict[int, list[str]] = {}
        for f in found:
            for r in f["details"]["rows"]:
                flags.setdefault(r, []).append(f["tier"] + " " + f["title"])
        events = [{"ts": t.date, "source": "fraud:transactions", "kind": "transaction",
                   "summary": f"Payment {fraud._money(t.amount)} to {t.payee}"
                              + (f" ({t.reference})" if t.reference else "") + f" — {flags[t.row][0]}"[:500],
                   "details": {"row": t.row, "flags": flags[t.row]}}
                  for t in txns if t.row in flags and t.date]
        report = settings.runs_dir / job_id / "fraud-tests.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        import json

        report.write_text(json.dumps({"mapping": mapping, "summary": summary, "findings": found}, default=str, indent=1),
                          encoding="utf-8")
        with session_scope() as s:
            earlier = reviews.remember(s, evidence_id)
            for model in (Transaction, TimelineEvent, Finding):
                s.execute(delete(model).where(model.evidence_id == evidence_id))
            base = {"case_id": case_id, "evidence_id": evidence_id}
            s.add_all(Transaction(**base, row=t.row, date=t.date, amount=t.amount, payee=t.payee, account=t.account,
                                  reference=t.reference, description=t.description, user=t.user, flags=flags.get(t.row, []))
                      for t in txns)
            s.add_all(Finding(**base, source="fraud", **f) for f in found)
            s.add_all(TimelineEvent(**base, **e) for e in events)
            kept = reviews.restore(s, evidence_id, earlier)
            item = s.get(EvidenceItem, evidence_id)
            item.meta = {**(item.meta or {}), "fraud": {
                **{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in summary.items()},
                "columns": mapping, "employees": len(employees), "warnings": warnings,
                "flagged": len(flags), "findings": len(found), "analysed_by_job": job_id}}
            tiers = Counter(f["tier"] for f in found)
            audit.record(s, "transactions analysed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=f"{label}: {len(txns)} transactions, {summary['payees']} payees, total paid "
                                 f"{fraud._money(summary['total_paid'])}; {len(flags)} flagged; findings "
                                 + ", ".join(f"{t}:{tiers.get(t, 0)}" for t in ("P1", "P2", "P3", "P4"))
                                 + (f"; checked against {len(employees)} employee account(s)" if employees else "")
                                 + reviews.note(kept, earlier))
        integrity.record_artifacts(job_id, evidence_id, case_id, [(report, "elucetic fraud tests")])
        integrity.seal_pending()
        jobs.finish(job_id, f"{len(found)} finding(s); {len(flags)} of {len(txns)} transactions flagged")
        return {"findings": len(found)}
    except Exception as exc:  # noqa: BLE001
        msg = str(exc) if isinstance(exc, fraud.FraudError) else f"{type(exc).__name__}: {exc}"
        with session_scope() as s:
            audit.record(s, "transaction analysis failed", case_id=case_id, entity="evidence", entity_id=evidence_id,
                         details=msg)
        integrity.seal_pending()
        jobs.fail(job_id, msg)
        return {"error": msg}


def _employee_list(job_id, evidence_id, case_id, path, label) -> dict:
    people = fraud.load_employees(path)
    with session_scope() as s:
        item = s.get(EvidenceItem, evidence_id)
        item.meta = {**(item.meta or {}), "employees": {"count": len(people), "analysed_by_job": job_id}}
        audit.record(s, "employee list read", case_id=case_id, entity="evidence", entity_id=evidence_id,
                     details=f"{label}: {len(people)} employee bank account(s)")
        txn_items = s.scalars(select(EvidenceItem.id).where(EvidenceItem.case_id == case_id,
                                                            EvidenceItem.kind == "transactions",
                                                            EvidenceItem.status == "ready")).all()
    integrity.seal_pending()
    jobs.finish(job_id, f"{len(people)} employee account(s); re-testing {len(txn_items)} transaction file(s)")
    from ..api_support import queue_analysis

    for tid in txn_items:
        queue_analysis(tid)
    return {"employees": len(people)}
