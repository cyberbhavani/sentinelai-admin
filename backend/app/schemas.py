from datetime import datetime
from typing import Optional, Any

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator

from .models import AdminRole, KeyStatus, QuotaPeriod, SeverityLevel


# ── Auth ──
class LoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: Optional[str] = None


class AdminCreateRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: AdminRole = AdminRole.ADMIN

    @field_validator("password")
    @classmethod
    def check_policy(cls, v: str) -> str:
        from .security import password_meets_policy
        if not password_meets_policy(v):
            raise ValueError(
                "Password must be at least 12 characters and include upper, lower, digit, and symbol."
            )
        return v


class AdminOut(BaseModel):
    id: str
    username: str
    email: str
    role: AdminRole
    is_active: bool
    mfa_enabled: bool
    last_login_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


# ── API Keys ──
class ApiKeyCreateRequest(BaseModel):
    name: str
    provider: str
    secret: str
    quota_period: QuotaPeriod = QuotaPeriod.DAILY
    quota_limit: Optional[int] = None
    rotation_threshold_percent: int = 90
    expires_at: Optional[datetime] = None
    is_rotation_replacement_for: Optional[str] = None


class ApiKeyUpdateRequest(BaseModel):
    name: Optional[str] = None
    quota_period: Optional[QuotaPeriod] = None
    quota_limit: Optional[int] = None
    rotation_threshold_percent: Optional[int] = None
    expires_at: Optional[datetime] = None
    status: Optional[KeyStatus] = None


class ApiKeyOut(BaseModel):
    id: str
    name: str
    provider: str
    masked_preview: str
    status: KeyStatus
    quota_period: QuotaPeriod
    quota_limit: Optional[int]
    usage_count: int
    usage_period_started_at: datetime
    rotation_threshold_percent: int
    expires_at: Optional[datetime]
    created_at: datetime
    usage_percent: Optional[float] = None

    model_config = ConfigDict(from_attributes=True)


# ── Rotation ──
class RotationPolicyUpdate(BaseModel):
    auto_rotate: Optional[bool] = None
    rotation_threshold_percent: Optional[int] = None
    max_active_keys: Optional[int] = None
    notify_on_exhaustion: Optional[bool] = None
    notify_on_rotation_failure: Optional[bool] = None


class RotationPolicyOut(BaseModel):
    provider: str
    auto_rotate: bool
    rotation_threshold_percent: int
    max_active_keys: int
    notify_on_exhaustion: bool
    notify_on_rotation_failure: bool

    model_config = ConfigDict(from_attributes=True)


class RotationHistoryOut(BaseModel):
    id: str
    provider: str
    old_key_id: Optional[str]
    new_key_id: Optional[str]
    reason: str
    triggered_by: str
    success: bool
    detail: Optional[str]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ── Logs ──
class NetworkLogOut(BaseModel):
    id: str
    timestamp: datetime
    ip_address: Optional[str]
    method: str
    endpoint: str
    status_code: int
    response_time_ms: float
    api_key_id: Optional[str]
    error_message: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class SecurityEventOut(BaseModel):
    id: str
    timestamp: datetime
    event_type: str
    severity: SeverityLevel
    description: str
    source_ip: Optional[str]
    related_key_id: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class AuditLogOut(BaseModel):
    id: str
    timestamp: datetime
    admin_username: str
    action: str
    target_type: Optional[str]
    target_id: Optional[str]
    details: Optional[Any]
    ip_address: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class PaginatedResponse(BaseModel):
    items: list
    total: int
    page: int
    page_size: int


class DashboardSummary(BaseModel):
    total_requests_all_time: int
    requests_today: int
    requests_per_day: list[dict]
    active_keys: int
    expired_keys: int
    disabled_keys: int
    rate_limited_keys: int
    quota_exhausted_keys: int
    error_rate_percent: float
    status_code_breakdown: dict
    recent_security_events: list[SecurityEventOut]
