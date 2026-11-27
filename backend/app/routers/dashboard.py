from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session as DBSession

from ..database import get_db
from ..deps import require_any_admin
from ..models import ApiKeyRecord, KeyStatus, NetworkLog, SecurityEvent
from ..schemas import DashboardSummary, SecurityEventOut

router = APIRouter(prefix="/api/admin/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def summary(db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    total_requests = db.query(func.count(NetworkLog.id)).scalar() or 0
    requests_today = db.query(func.count(NetworkLog.id)).filter(NetworkLog.timestamp >= today_start).scalar() or 0

    per_day = []
    for i in range(6, -1, -1):
        day_start = today_start - timedelta(days=i)
        day_end = day_start + timedelta(days=1)
        count = db.query(func.count(NetworkLog.id)).filter(
            NetworkLog.timestamp >= day_start, NetworkLog.timestamp < day_end
        ).scalar() or 0
        per_day.append({"date": day_start.date().isoformat(), "count": count})

    def _count(status_val):
        return db.query(func.count(ApiKeyRecord.id)).filter(ApiKeyRecord.status == status_val).scalar() or 0

    active_keys = _count(KeyStatus.ACTIVE)
    expired_keys = _count(KeyStatus.EXPIRED)
    disabled_keys = _count(KeyStatus.DISABLED)
    quota_exhausted_keys = _count(KeyStatus.QUOTA_EXHAUSTED)

    error_count = db.query(func.count(NetworkLog.id)).filter(NetworkLog.status_code >= 400).scalar() or 0
    error_rate = round((error_count / total_requests) * 100, 2) if total_requests else 0.0

    status_rows = db.query(NetworkLog.status_code, func.count(NetworkLog.id)).group_by(NetworkLog.status_code).all()
    status_breakdown = {str(code): cnt for code, cnt in status_rows}

    rate_limited_keys = db.query(func.count(func.distinct(SecurityEvent.related_key_id))).filter(
        SecurityEvent.event_type == "rate_limit", SecurityEvent.timestamp >= today_start
    ).scalar() or 0

    recent_events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(10).all()

    return DashboardSummary(
        total_requests_all_time=total_requests,
        requests_today=requests_today,
        requests_per_day=per_day,
        active_keys=active_keys,
        expired_keys=expired_keys,
        disabled_keys=disabled_keys,
        rate_limited_keys=rate_limited_keys,
        quota_exhausted_keys=quota_exhausted_keys,
        error_rate_percent=error_rate,
        status_code_breakdown=status_breakdown,
        recent_security_events=[SecurityEventOut.model_validate(e) for e in recent_events],
    )
