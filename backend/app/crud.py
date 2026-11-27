from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import update
from sqlalchemy.orm import Session as DBSession

from .models import ApiKeyRecord, AuditLog, KeyStatus, NetworkLog, QuotaPeriod, SecurityEvent, SeverityLevel
from .security import redact_dict, truncate_ip


def write_audit_log(
    db: DBSession,
    *,
    admin_id: Optional[str],
    admin_username: str,
    action: str,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    details: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    entry = AuditLog(
        admin_id=admin_id,
        admin_username=admin_username,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=redact_dict(details or {}),
        ip_address=truncate_ip(ip_address) if ip_address else None,
    )
    db.add(entry)
    db.commit()
    return entry


def write_security_event(
    db: DBSession,
    *,
    event_type: str,
    severity: SeverityLevel,
    description: str,
    source_ip: Optional[str] = None,
    related_key_id: Optional[str] = None,
) -> SecurityEvent:
    evt = SecurityEvent(
        event_type=event_type,
        severity=severity,
        description=redact_dict({"d": description})["d"],
        source_ip=truncate_ip(source_ip) if source_ip else None,
        related_key_id=related_key_id,
    )
    db.add(evt)
    db.commit()
    return evt


def write_network_log(
    db: DBSession,
    *,
    ip_address: Optional[str],
    method: str,
    endpoint: str,
    status_code: int,
    response_time_ms: float,
    api_key_id: Optional[str] = None,
    error_message: Optional[str] = None,
) -> NetworkLog:
    entry = NetworkLog(
        ip_address=truncate_ip(ip_address) if ip_address else None,
        method=method,
        endpoint=endpoint,
        status_code=status_code,
        response_time_ms=response_time_ms,
        api_key_id=api_key_id,
        error_message=redact_dict({"m": error_message})["m"] if error_message else None,
    )
    db.add(entry)
    db.commit()
    return entry


def _period_start(period: QuotaPeriod, now: datetime) -> datetime:
    if period == QuotaPeriod.DAILY:
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == QuotaPeriod.WEEKLY:
        start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return start_of_day - timedelta(days=start_of_day.weekday())
    if period == QuotaPeriod.MONTHLY:
        return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return datetime.min.replace(tzinfo=timezone.utc)  # TOTAL: never resets


def maybe_reset_usage_window(db: DBSession, key: ApiKeyRecord) -> ApiKeyRecord:
    """Roll the usage counter over if the current quota period has elapsed."""
    now = datetime.now(timezone.utc)
    period_started = key.usage_period_started_at
    if period_started.tzinfo is None:
        period_started = period_started.replace(tzinfo=timezone.utc)
    boundary = _period_start(key.quota_period, now)
    if key.quota_period != QuotaPeriod.TOTAL and period_started < boundary:
        key.usage_count = 0
        key.usage_period_started_at = now
        if key.status == KeyStatus.QUOTA_EXHAUSTED:
            key.status = KeyStatus.ACTIVE
        db.add(key)
        db.commit()
        db.refresh(key)
    return key


class QuotaExceeded(Exception):
    pass


def atomic_consume_quota(db: DBSession, key_id: str) -> ApiKeyRecord:
    """
    Concurrency-safe usage increment.

    Uses a single conditional UPDATE (increment only if still under the
    limit) so concurrent requests can never push usage_count past
    quota_limit, regardless of how many requests race for the same key —
    the database's write serialization is the only thing relied on, not
    application-level locking.
    """
    key = db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).with_for_update(read=False).first() \
        if db.bind.dialect.name != "sqlite" else db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    if not key:
        raise LookupError("API key not found.")

    key = maybe_reset_usage_window(db, key)

    if key.status not in (KeyStatus.ACTIVE,):
        raise QuotaExceeded(f"Key is not active (status={key.status.value}).")
    if key.expires_at:
        expires_at = key.expires_at if key.expires_at.tzinfo else key.expires_at.replace(tzinfo=timezone.utc)
        if expires_at < datetime.now(timezone.utc):
            key.status = KeyStatus.EXPIRED
            db.add(key)
            db.commit()
            raise QuotaExceeded("Key has expired.")

    if key.quota_limit is None:
        stmt = (
            update(ApiKeyRecord)
            .where(ApiKeyRecord.id == key_id)
            .values(usage_count=ApiKeyRecord.usage_count + 1)
        )
        db.execute(stmt)
        db.commit()
        db.refresh(key)
        return key

    # Conditional atomic increment: only succeeds if usage_count is still below the limit.
    stmt = (
        update(ApiKeyRecord)
        .where(ApiKeyRecord.id == key_id, ApiKeyRecord.usage_count < ApiKeyRecord.quota_limit)
        .values(usage_count=ApiKeyRecord.usage_count + 1)
    )
    result = db.execute(stmt)
    db.commit()

    if result.rowcount == 0:
        # Either already at/over quota — mark exhausted for visibility.
        db.refresh(key)
        if key.status == KeyStatus.ACTIVE:
            key.status = KeyStatus.QUOTA_EXHAUSTED
            db.add(key)
            db.commit()
        raise QuotaExceeded("Quota exhausted for this key.")

    db.refresh(key)

    # Threshold crossing: still active, but flag it for rotation logic upstream.
    if key.quota_limit and (key.usage_count / key.quota_limit) * 100 >= key.rotation_threshold_percent:
        key._threshold_crossed = True  # transient attribute, not persisted
    return key


def usage_percent(key: ApiKeyRecord) -> Optional[float]:
    if not key.quota_limit:
        return None
    return round((key.usage_count / key.quota_limit) * 100, 1)
