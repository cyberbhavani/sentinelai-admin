"""
Phase 2 (port scanner) database models — additive to app/models.py, not a
replacement for it. Sharing the same `Base` means these tables are picked
up by the existing Base.metadata.create_all() in main.py and by Alembic
autogenerate without any change to app/models.py itself.
"""
import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Enum, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from .database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class TargetPatternType(str, enum.Enum):
    IP = "ip"
    CIDR = "cidr"
    HOSTNAME = "hostname"
    WILDCARD_DOMAIN = "wildcard_domain"  # "*.lab.example"


class AuthorizedTarget(Base):
    """
    An explicitly admin-authorized scan destination. Nothing can be scanned
    unless it matches an entry here — see app/phase2/target_validation.py
    for how matching works (including why this also closes the SSRF/DNS-
    rebinding gap: see that module's docstring).
    """
    __tablename__ = "authorized_targets"

    id = Column(String, primary_key=True, default=_uuid)
    pattern = Column(String(255), nullable=False, index=True)
    pattern_type = Column(Enum(TargetPatternType), nullable=False)
    note = Column(String(255), nullable=True)
    added_by = Column(String, ForeignKey("admin_users.id"), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ScanProfile(str, enum.Enum):
    QUICK = "quick"
    STANDARD = "standard"
    EXTENDED = "extended"
    FULL = "full"
    CUSTOM = "custom"


class ScanJob(Base):
    """
    One port-scan run. `results`/`summary`/`errors` are populated
    incrementally as the scan progresses (see app/phase2/scan_service.py),
    so polling GET /api/v2/phase2/scans/{id} mid-scan reflects real,
    partial progress — never fabricated/estimated progress.
    """
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True, default=_uuid)  # == "scan_id" in API responses
    requested_by = Column(String, ForeignKey("admin_users.id"), nullable=False, index=True)

    target_input = Column(String(255), nullable=False)
    resolved_addresses = Column(JSON, nullable=False, default=list)

    profile = Column(Enum(ScanProfile), nullable=False)
    ports_requested = Column(JSON, nullable=False)  # list[int] — the actual resolved port list
    timeout_seconds = Column(Float, nullable=False)
    concurrency = Column(Integer, nullable=False)
    banner = Column(Boolean, default=False, nullable=False)
    version_detect = Column(Boolean, default=False, nullable=False)
    vuln_scan = Column(Boolean, default=False, nullable=False)

    status = Column(Enum(ScanStatus), default=ScanStatus.QUEUED, nullable=False, index=True)
    cancel_requested = Column(Boolean, default=False, nullable=False)

    ports_tested = Column(Integer, default=0, nullable=False)
    open_count = Column(Integer, default=0, nullable=False)
    closed_count = Column(Integer, default=0, nullable=False)
    filtered_or_unknown_count = Column(Integer, default=0, nullable=False)
    error_count = Column(Integer, default=0, nullable=False)

    results = Column(JSON, nullable=False, default=list)  # list of per-port result dicts
    errors = Column(JSON, nullable=False, default=list)

    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)

    scanner_version = Column(String(32), nullable=False, default="1.0.0-webpwn-phase2")
