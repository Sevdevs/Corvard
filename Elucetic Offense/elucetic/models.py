"""ORM models."""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


SCAN_ACTIVE = ("queued", "running")
SCAN_TERMINAL = ("completed", "partial", "failed", "stopped", "interrupted")
REVIEW_STATUSES = (
    "open",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "resolved",
)
SEVERITIES = ("critical", "high", "medium", "low", "info")


class Engagement(Base):
    """An authorisation to test. Every scan must match an active engagement."""

    __tablename__ = "engagements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_name: Mapped[str] = mapped_column(String(200))
    authorized_by: Mapped[str] = mapped_column(String(200))
    scope: Mapped[list] = mapped_column(JSON, default=list)
    start_date: Mapped[dt.date | None] = mapped_column(nullable=True)
    end_date: Mapped[dt.date | None] = mapped_column(nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    target: Mapped[str] = mapped_column(String(300))
    engines: Mapped[list] = mapped_column(JSON, default=list)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"), nullable=True)
    task_id: Mapped[str] = mapped_column(String(64), default="")
    # Which worker is executing this scan, and when it last reported progress.
    # Used to reap scans whose worker died without clobbering scans that are
    # live on other workers — the basis of safe horizontal scaling.
    worker_id: Mapped[str] = mapped_column(String(120), default="")
    heartbeat_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    runs: Mapped[list["EngineRun"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="EngineRun.id"
    )


class EngineRun(Base):
    """One tool's execution within a scan."""

    __tablename__ = "engine_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(40))
    stage: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    progress_label: Mapped[str] = mapped_column(String(200), default="")
    command: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool_version: Mapped[str] = mapped_column(String(60), default="")
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="runs")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("scan_id", "fingerprint", name="uq_finding_scan_fp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(40), index=True)
    target: Mapped[str] = mapped_column(String(300))
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    severity_source: Mapped[str] = mapped_column(String(200), default="")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    cve: Mapped[str] = mapped_column(String(200), default="")
    category: Mapped[str] = mapped_column(String(60), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    matched_at: Mapped[str] = mapped_column(String(1000), default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    # Stable identity across scans (host + engine + check + location), used to
    # carry a triage decision forward when the same issue is seen again.
    finding_key: Mapped[str] = mapped_column(String(64), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    review_status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    review_notes: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    value: Mapped[str] = mapped_column(String(500), unique=True)
    kind: Mapped[str] = mapped_column(String(20))
    sources: Mapped[list] = mapped_column(JSON, default=list)
    services: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    action: Mapped[str] = mapped_column(String(80))
    decision: Mapped[str] = mapped_column(String(20), default="")
    entity: Mapped[str] = mapped_column(String(40), default="")
    entity_id: Mapped[str] = mapped_column(String(64), default="")
    target: Mapped[str] = mapped_column(String(300), default="")
    details: Mapped[str] = mapped_column(Text, default="")


class Schedule(Base):
    """A recurring scan. The scheduler re-checks scope and authorisation at the
    moment each run fires, so an expired engagement stops future scans."""

    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    engagement_id: Mapped[int | None] = mapped_column(
        ForeignKey("engagements.id", ondelete="SET NULL"), nullable=True)
    target: Mapped[str] = mapped_column(String(300))
    engines: Mapped[list] = mapped_column(JSON, default=list)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    interval_hours: Mapped[int] = mapped_column(Integer, default=168)  # weekly
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


EXPLOIT_ACTIVE = ("queued", "running")
EXPLOIT_TERMINAL = ("completed", "failed", "stopped", "interrupted")


class ExploitRun(Base):
    """One operator-launched exploit/verification action against a single
    finding. Elucetic never creates these on its own — a human picks one of the
    suggestions Elucetic offered for an in-scope finding, and the launch is
    re-gated against the engagement scope at the moment it fires. The target
    is taken from the finding, never from operator input, so an action can
    never be pointed outside what the finding already covers."""

    __tablename__ = "exploit_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    scan_id: Mapped[str | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"), nullable=True)
    tool: Mapped[str] = mapped_column(String(40))          # metasploit | zap
    action: Mapped[str] = mapped_column(String(300))       # module / scan type
    target: Mapped[str] = mapped_column(String(1000))      # host or URL, from the finding
    risk: Mapped[str] = mapped_column(String(20), default="caution")
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    verdict: Mapped[str] = mapped_column(String(20), default="")  # confirmed|not_confirmed|inconclusive
    command: Mapped[str] = mapped_column(Text, default="")
    output: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    task_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ---- exploitability intelligence (2.12) -----------------------------------

class ThreatIntel(Base):
    """Outside evidence about a CVE: is it in CISA's Known Exploited
    Vulnerabilities catalog, and how likely is exploitation (FIRST EPSS)?
    Cached locally so prioritisation still works offline."""

    __tablename__ = "threat_intel"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_name: Mapped[str] = mapped_column(String(300), default="")
    kev_date_added: Mapped[dt.date | None] = mapped_column(nullable=True)
    kev_due_date: Mapped[dt.date | None] = mapped_column(nullable=True)
    kev_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[dt.date | None] = mapped_column(nullable=True)
    epss_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntelSource(Base):
    """Bookkeeping for each feed: when it was last fetched and whether that worked."""

    __tablename__ = "intel_sources"

    name: Mapped[str] = mapped_column(String(20), primary_key=True)  # kev | epss
    last_attempt_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    entries: Mapped[int] = mapped_column(Integer, default=0)
    version: Mapped[str] = mapped_column(String(60), default="")


# ---- tamper-evident evidence (2.12) ---------------------------------------

class AuditSeal(Base):
    """One link of the keyed hash chain over the audit log. Kept in its own
    table so the audit table itself is unchanged; ``seq`` is the position in
    the chain and ``hash`` is HMAC-SHA256(key, seq, prev_hash, audit row)."""

    __tablename__ = "audit_seals"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    audit_id: Mapped[int] = mapped_column(ForeignKey("audit_events.id"), unique=True, index=True)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    sealed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EvidenceFile(Base):
    """SHA-256 of one artifact a scan or exploit run produced. The manifest
    digest of a run's files is also written to the (sealed) audit log, so
    editing these rows to match a changed file is itself detectable."""

    __tablename__ = "evidence_files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    exploit_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    path: Mapped[str] = mapped_column(String(1000))   # relative to the runs directory
    sha256: Mapped[str] = mapped_column(String(64))
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    recorded_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
