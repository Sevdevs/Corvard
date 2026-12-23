"""An examiner's decisions about findings outlive a new analysis.

Analysing evidence again replaces its findings. Whatever was already reviewed
(confirmed, benign, false positive, and the notes) is carried over to the same
finding in the new results, so work is never lost by pressing Re-analyse, by
adding a BitLocker key, or by adding an employee list."""

from __future__ import annotations

from sqlalchemy import select

from .models import Finding


def _key(source, rule, title, pid) -> tuple:
    return (source, rule or "", title or "", pid)


def remember(s, evidence_id: str) -> dict:
    """Read the reviews before the old findings are deleted."""
    rows = s.execute(select(Finding.source, Finding.rule, Finding.title, Finding.pid, Finding.review_status,
                            Finding.review_notes).where(Finding.evidence_id == evidence_id)).all()
    return {_key(source, rule, title, pid): {"review_status": status, "review_notes": notes or ""}
            for source, rule, title, pid, status, notes in rows if status != "open" or notes}


def restore(s, evidence_id: str, reviews: dict) -> int:
    """Put them back on the new findings. Returns how many were carried over."""
    if not reviews:
        return 0
    s.flush()  # titles as stored, so they compare equal
    n = 0
    for f in s.scalars(select(Finding).where(Finding.evidence_id == evidence_id)):
        kept = reviews.get(_key(f.source, f.rule, f.title, f.pid))
        if kept:
            f.review_status, f.review_notes = kept["review_status"], kept["review_notes"]
            n += 1
    return n


def note(kept: int, reviews: dict) -> str:
    """For the custody log: what happened to earlier decisions."""
    if not reviews:
        return ""
    gone = len(reviews) - kept
    return (f"; {kept} earlier review decision(s) carried over"
            + (f", {gone} no longer apply (those findings did not come back)" if gone > 0 else ""))
