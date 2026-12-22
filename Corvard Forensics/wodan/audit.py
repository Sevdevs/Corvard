"""Append-only audit trail. Every event is later sealed into the custody chain
(see integrity.py), so this log is the chain of custody."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditEvent


def record(session: Session, action: str, *, case_id: int | None = None, actor: str = "",
           entity: str = "", entity_id: str = "", details: str = "") -> None:
    session.add(AuditEvent(
        action=action[:80], case_id=case_id, actor=actor[:200],
        entity=entity[:40], entity_id=str(entity_id)[:64], details=details[:4000],
    ))
