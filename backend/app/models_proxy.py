"""
Custom network proxy configuration — a Phase 1 feature (not part of the
Phase 2 scanner), additive to app/models.py like models_phase2.py is.
Lets an admin configure an HTTP/HTTPS/SOCKS5 proxy that supported features
(currently: the Phase 2 scanner, optionally) can route through.
"""
import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Enum, ForeignKey, Integer, String, Text

from .database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class ProxyProtocol(str, enum.Enum):
    HTTP = "http"
    HTTPS = "https"
    SOCKS5 = "socks5"


class NetworkProxyConfig(Base):
    """
    A configured outbound proxy. The password (if any) is encrypted at rest
    with the same Fernet mechanism used for provider API key secrets
    (see app/security.py) and is NEVER included in any API response after
    creation — only a masked preview, same pattern as ApiKeyRecord.
    """
    __tablename__ = "network_proxy_configs"

    id = Column(String, primary_key=True, default=_uuid)
    name = Column(String(128), nullable=False)
    protocol = Column(Enum(ProxyProtocol), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)

    username = Column(String(255), nullable=True)
    password_encrypted = Column(Text, nullable=True)
    password_masked_preview = Column(String(32), nullable=True)

    enabled = Column(Boolean, default=True, nullable=False)
    connection_timeout_seconds = Column(Integer, default=10, nullable=False)

    created_by = Column(String, ForeignKey("admin_users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc, nullable=False)

    # Real connection-test results, from the last time "Test Connection" was actually run —
    # never a simulated/assumed status. None until a test has actually been run.
    last_test_at = Column(DateTime(timezone=True), nullable=True)
    last_test_success = Column(Boolean, nullable=True)
    last_test_detail = Column(String(255), nullable=True)
