import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Enum, Float, ForeignKey, Integer, String, Text, JSON, UniqueConstraint
)
from sqlalchemy.orm import relationship

from .database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class AdminRole(str, enum.Enum):
    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    AUDITOR = "auditor"  # read-only


class KeyStatus(str, enum.Enum):
    ACTIVE = "active"
    DISABLED = "disabled"
    REVOKED = "revoked"
    EXPIRED = "expired"
    QUOTA_EXHAUSTED = "quota_exhausted"
    STANDBY = "standby"  # configured as a rotation replacement, not yet in use


class QuotaPeriod(str, enum.Enum):
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    TOTAL = "total"


class SeverityLevel(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(String, primary_key=True, default=_uuid)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(Enum(AdminRole), nullable=False, default=AdminRole.ADMIN)
    is_active = Column(Boolean, default=True, nullable=False)

    mfa_enabled = Column(Boolean, default=False, nullable=False)
    mfa_secret_encrypted = Column(String(255), nullable=True)

    failed_login_count = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    last_login_ip = Column(String(64), nullable=True)

    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc, nullable=False)


class Session(Base):
    """Server-side session store so sessions can be revoked immediately (logout-everywhere, etc)."""
    __tablename__ = "admin_sessions"

    id = Column(String, primary_key=True, default=_uuid)  # the session token value
    admin_id = Column(String, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False, index=True)
    csrf_token = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)


class ApiKeyRecord(Base):
    """
    A managed credential for an upstream provider (Shodan, VirusTotal, OpenAI,
    xAI/Grok, NVD, or a custom provider). The real secret is stored ENCRYPTED
    (Fernet/AES) at rest, never hashed — the backend must be able to recover
    it to actually call the provider on the app's behalf. It is never
    returned to any client after creation; only a masked preview is shown.
    """
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True, default=_uuid)
    name = Column(String(128), nullable=False)
    provider = Column(String(64), nullable=False, index=True)  # shodan|virustotal|openai|grok|nvd|custom:<x>
    secret_encrypted = Column(Text, nullable=False)
    masked_preview = Column(String(32), nullable=False)  # e.g. "sk-p...V9PQA" for display only

    status = Column(Enum(KeyStatus), default=KeyStatus.ACTIVE, nullable=False, index=True)

    quota_period = Column(Enum(QuotaPeriod), default=QuotaPeriod.DAILY, nullable=False)
    quota_limit = Column(Integer, nullable=True)  # null = unlimited (tracked only)
    usage_count = Column(Integer, default=0, nullable=False)
    usage_period_started_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)

    rotation_threshold_percent = Column(Integer, default=90, nullable=False)
    is_rotation_replacement_for = Column(String, ForeignKey("api_keys.id"), nullable=True)

    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String, ForeignKey("admin_users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc, nullable=False)


class RotationPolicy(Base):
    """Per-provider rotation configuration."""
    __tablename__ = "rotation_policies"

    id = Column(String, primary_key=True, default=_uuid)
    provider = Column(String(64), unique=True, nullable=False, index=True)
    auto_rotate = Column(Boolean, default=False, nullable=False)
    rotation_threshold_percent = Column(Integer, default=90, nullable=False)
    max_active_keys = Column(Integer, default=1, nullable=False)
    notify_on_exhaustion = Column(Boolean, default=True, nullable=False)
    notify_on_rotation_failure = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc, nullable=False)


class RotationHistory(Base):
    __tablename__ = "rotation_history"

    id = Column(String, primary_key=True, default=_uuid)
    provider = Column(String(64), nullable=False, index=True)
    old_key_id = Column(String, ForeignKey("api_keys.id"), nullable=True)
    new_key_id = Column(String, ForeignKey("api_keys.id"), nullable=True)
    reason = Column(String(255), nullable=False)
    triggered_by = Column(String(64), nullable=False)  # "auto" or admin username
    success = Column(Boolean, nullable=False)
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)


class NetworkLog(Base):
    """
    Network/request log. Never contains passwords, tokens, secret keys, or
    Authorization headers — those are redacted before a row is ever written
    (see app.security.redact_for_log).
    """
    __tablename__ = "network_logs"

    id = Column(String, primary_key=True, default=_uuid)
    timestamp = Column(DateTime(timezone=True), default=now_utc, nullable=False, index=True)
    ip_address = Column(String(64), nullable=True)  # may be truncated/hashed per privacy config
    method = Column(String(10), nullable=False)
    endpoint = Column(String(255), nullable=False, index=True)
    status_code = Column(Integer, nullable=False, index=True)
    response_time_ms = Column(Float, nullable=False)
    api_key_id = Column(String, ForeignKey("api_keys.id"), nullable=True)
    error_message = Column(Text, nullable=True)  # redacted, generic message only


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(String, primary_key=True, default=_uuid)
    timestamp = Column(DateTime(timezone=True), default=now_utc, nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)  # auth_failure|rate_limit|key_exhausted|...
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.INFO, nullable=False, index=True)
    description = Column(Text, nullable=False)
    source_ip = Column(String(64), nullable=True)
    related_key_id = Column(String, ForeignKey("api_keys.id"), nullable=True)


class AuditLog(Base):
    """Immutable record of every administrator action. Write-only from the API's perspective."""
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=_uuid)
    timestamp = Column(DateTime(timezone=True), default=now_utc, nullable=False, index=True)
    admin_id = Column(String, ForeignKey("admin_users.id"), nullable=True)
    admin_username = Column(String(64), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(64), nullable=True)
    target_id = Column(String, nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(64), nullable=True)
