from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session as DBSession

from ..database import get_db
from ..deps import require_any_admin
from ..models import AuditLog, NetworkLog, SecurityEvent
from ..schemas import AuditLogOut, NetworkLogOut, PaginatedResponse, SecurityEventOut

router = APIRouter(prefix="/api/admin/logs", tags=["logs"])


@router.get("/network", response_model=PaginatedResponse)
def network_logs(
    db: DBSession = Depends(get_db),
    current=Depends(require_any_admin),  # read-only access — Auditor role included
    endpoint: str | None = None,
    status_code: int | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    page: int = 1,
    page_size: int = 50,
):
    q = db.query(NetworkLog)
    if endpoint:
        q = q.filter(NetworkLog.endpoint.ilike(f"%{endpoint}%"))
    if status_code:
        q = q.filter(NetworkLog.status_code == status_code)
    if date_from:
        q = q.filter(NetworkLog.timestamp >= date_from)
    if date_to:
        q = q.filter(NetworkLog.timestamp <= date_to)
    total = q.count()
    rows = q.order_by(NetworkLog.timestamp.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=[NetworkLogOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/security-events", response_model=PaginatedResponse)
def security_events(
    db: DBSession = Depends(get_db),
    current=Depends(require_any_admin),
    severity: str | None = None,
    event_type: str | None = None,
    page: int = 1,
    page_size: int = 50,
):
    q = db.query(SecurityEvent)
    if severity:
        q = q.filter(SecurityEvent.severity == severity)
    if event_type:
        q = q.filter(SecurityEvent.event_type == event_type)
    total = q.count()
    rows = q.order_by(SecurityEvent.timestamp.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=[SecurityEventOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/audit", response_model=PaginatedResponse)
def audit_logs(
    db: DBSession = Depends(get_db),
    current=Depends(require_any_admin),
    action: str | None = None,
    admin_username: str | None = None,
    page: int = 1,
    page_size: int = 50,
):
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action == action)
    if admin_username:
        q = q.filter(AuditLog.admin_username == admin_username)
    total = q.count()
    rows = q.order_by(AuditLog.timestamp.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=[AuditLogOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size)
