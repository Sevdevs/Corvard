"""Append-only audit trail for scope decisions and scan lifecycle events."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditEvent


def record(
    session: Session,
    action: str,
    *,
    decision: str = "",
    entity: str = "",
    entity_id: str = "",
    target: str = "",
    details: str = "",
) -> None:
    session.add(
        AuditEvent(
            action=action[:80],
            decision=decision[:20],
            entity=entity[:40],
            entity_id=str(entity_id)[:64],
            target=target[:300],
            details=details[:4000],
        )
    )
