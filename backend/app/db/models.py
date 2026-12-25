from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=_uuid)
    owner_session_hash = Column(String(64), nullable=True, index=True)
    mode = Column(String(16), nullable=False)  # zip | github | live
    target_label = Column(String(512), nullable=False)
    status = Column(String(20), nullable=False, default="queued")  # queued | running | completed | failed
    files_scanned = Column(Integer, nullable=True)
    score = Column(Integer, nullable=True)
    score_breakdown = Column(JSON, nullable=True)
    checks_ran = Column(JSON, nullable=True)
    checks_skipped = Column(JSON, nullable=True)
    summary_counts = Column(JSON, nullable=True)
    database_engine = Column(String(32), nullable=True)
    error_message = Column(Text, nullable=True)
    # Persistent progress (survives restarts & shared across API/worker containers)
    progress_stage = Column(String(255), nullable=True)
    progress_completed = Column(Integer, nullable=False, default=0)
    progress_total = Column(Integer, nullable=False, default=1)
    progress_percent = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")


class ScanJob(Base):
    """Persistent job queue row processed by the separate worker container."""
    __tablename__ = "scan_jobs"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    owner_session_hash = Column(String(64), nullable=True, index=True)
    mode = Column(String(16), nullable=False)  # zip | github | live
    target_url = Column(String(1024), nullable=True)
    payload_path = Column(String(1024), nullable=True)  # deleted immediately after worker completes
    status = Column(String(20), nullable=False, default="queued", index=True)  # queued | running | completed | failed
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=1)
    worker_id = Column(String(128), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)


class RateLimitHit(Base):
    """Persistent sliding-window rate-limit event (per IP and per session)."""
    __tablename__ = "rate_limit_hits"

    id = Column(Integer, primary_key=True, autoincrement=True)
    bucket_key = Column(String(160), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    check_id = Column(String(64), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(16), nullable=False, index=True)  # critical | high | medium | low | info
    confidence = Column(String(16), nullable=False)             # high | medium | low
    tool_used = Column(String(64), nullable=False)
    location = Column(String(512), nullable=False)
    code_snippet = Column(Text, nullable=True)
    explanation = Column(Text, nullable=False)
    suggested_fix = Column(Text, nullable=False)
    ai_prompt = Column(Text, nullable=False)
    fingerprint = Column(String(128), nullable=False, index=True)
    metadata_json = Column("metadata", JSON, nullable=True)
    dismissed = Column(Boolean, nullable=False, default=False)
    dismissal_reason = Column(Text, nullable=True)
    dismissed_at = Column(DateTime(timezone=True), nullable=True)

    scan = relationship("Scan", back_populates="findings")


class DomainVerification(Base):
    __tablename__ = "domain_verifications"

    id = Column(String(36), primary_key=True, default=_uuid)
    owner_session_hash = Column(String(64), nullable=True, index=True)
    domain = Column(String(255), nullable=False, index=True)
    method = Column(String(24), nullable=False)  # dns_txt | well_known
    token = Column(String(128), nullable=False)
    verified = Column(Boolean, nullable=False, default=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    event_type = Column(String(64), nullable=False, index=True)
    scan_id = Column(String(36), nullable=True, index=True)
    target = Column(String(512), nullable=True)
    client_ip = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
