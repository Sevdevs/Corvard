"""Tables for what the forensics module extracts from evidence."""

from __future__ import annotations

import datetime as dt

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, Numeric, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class MemProcess(Base):
    __tablename__ = "mem_processes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    pid: Mapped[int] = mapped_column(Integer)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str] = mapped_column(String(260), default="")
    offset: Mapped[str] = mapped_column(String(20), default="")  # hex, e.g. 0xffffe00012345080
    create_time: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    exit_time: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    threads: Mapped[int | None] = mapped_column(Integer, nullable=True)
    handles: Mapped[int | None] = mapped_column(Integer, nullable=True)
    session: Mapped[int | None] = mapped_column(Integer, nullable=True)
    wow64: Mapped[bool] = mapped_column(Boolean, default=False)
    path: Mapped[str] = mapped_column(Text, default="")
    cmdline: Mapped[str] = mapped_column(Text, default="")
    in_pslist: Mapped[bool] = mapped_column(Boolean, default=False)
    in_psscan: Mapped[bool] = mapped_column(Boolean, default=False)


class MemConnection(Base):
    __tablename__ = "mem_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    owner: Mapped[str] = mapped_column(String(260), default="")
    proto: Mapped[str] = mapped_column(String(20), default="")
    local_addr: Mapped[str] = mapped_column(String(64), default="")
    local_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    foreign_addr: Mapped[str] = mapped_column(String(64), default="")
    foreign_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    state: Mapped[str] = mapped_column(String(40), default="")
    created: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MemInjection(Base):
    __tablename__ = "mem_injections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    pid: Mapped[int] = mapped_column(Integer)
    process: Mapped[str] = mapped_column(String(260), default="")
    start: Mapped[str] = mapped_column(String(20), default="")
    end: Mapped[str] = mapped_column(String(20), default="")
    protection: Mapped[str] = mapped_column(String(80), default="")
    tag: Mapped[str] = mapped_column(String(20), default="")
    notes: Mapped[str] = mapped_column(String(200), default="")
    has_mz: Mapped[bool] = mapped_column(Boolean, default=False)
    hexdump: Mapped[str] = mapped_column(Text, default="")
    disasm: Mapped[str] = mapped_column(Text, default="")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    source: Mapped[str] = mapped_column(String(40), default="memory")
    rule: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20))
    tier: Mapped[str] = mapped_column(String(4), index=True)
    score: Mapped[int] = mapped_column(Integer, default=0)
    description: Mapped[str] = mapped_column(Text, default="")
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    review_status: Mapped[str] = mapped_column(String(20), default="open")
    review_notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class TimelineEvent(Base):
    __tablename__ = "timeline_events"
    __table_args__ = (Index("ix_timeline_case_ts", "case_id", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    source: Mapped[str] = mapped_column(String(60))
    kind: Mapped[str] = mapped_column(String(40))
    summary: Mapped[str] = mapped_column(String(500))
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class LogDetection(Base):
    """One Hayabusa detection: a Sigma/Hayabusa rule that matched an event."""

    __tablename__ = "log_detections"
    __table_args__ = (Index("ix_logdet_case_ts", "case_id", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    level: Mapped[str] = mapped_column(String(16), index=True)   # critical/high/medium/low/informational
    rule_title: Mapped[str] = mapped_column(String(300))
    rule_id: Mapped[str] = mapped_column(String(80), default="")
    rule_file: Mapped[str] = mapped_column(String(300), default="")
    computer: Mapped[str] = mapped_column(String(255), default="")
    channel: Mapped[str] = mapped_column(String(120), default="")
    event_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    record_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mitre_tactics: Mapped[list] = mapped_column(JSON, default=list)
    mitre_tags: Mapped[list] = mapped_column(JSON, default=list)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    evtx_file: Mapped[str] = mapped_column(String(500), default="")


class SystemArtefact(Base):
    """One Windows artefact from a disk image or triage collection (via Dissect)."""

    __tablename__ = "system_artefacts"
    __table_args__ = (Index("ix_artefact_case_kind", "case_id", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    category: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(40))
    ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    summary: Mapped[str] = mapped_column(String(500))
    path: Mapped[str] = mapped_column(String(1000), default="")
    user: Mapped[str] = mapped_column(String(120), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class Transaction(Base):
    """One row of a transaction or payment export, for fraud analysis."""

    __tablename__ = "transactions"
    __table_args__ = (Index("ix_txn_case_date", "case_id", "date"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id"), index=True)
    row: Mapped[int] = mapped_column(Integer)
    date: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    amount: Mapped[float] = mapped_column(Numeric(18, 2, asdecimal=False))  # exact in PostgreSQL
    payee: Mapped[str] = mapped_column(String(200))
    account: Mapped[str] = mapped_column(String(64), default="")
    reference: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(String(300), default="")
    user: Mapped[str] = mapped_column(String(120), default="")
    flags: Mapped[list] = mapped_column(JSON, default=list)
