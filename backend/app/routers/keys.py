from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session as DBSession

from ..crud import maybe_reset_usage_window, usage_percent, write_audit_log
from ..database import get_db
from ..deps import require_any_admin, require_csrf, require_role
from ..models import AdminRole, ApiKeyRecord, KeyStatus
from ..schemas import ApiKeyCreateRequest, ApiKeyOut, ApiKeyUpdateRequest, PaginatedResponse
from ..security import encrypt_secret, mask_secret

router = APIRouter(prefix="/api/admin/keys", tags=["keys"])


def _to_out(key: ApiKeyRecord) -> ApiKeyOut:
    out = ApiKeyOut.model_validate(key)
    out.usage_percent = usage_percent(key)
    return out


@router.get("", response_model=PaginatedResponse)
def list_keys(
    db: DBSession = Depends(get_db),
    current=Depends(require_any_admin),
    provider: str | None = None,
    status_filter: KeyStatus | None = Query(default=None, alias="status"),
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
):
    q = db.query(ApiKeyRecord)
    if provider:
        q = q.filter(ApiKeyRecord.provider == provider)
    if status_filter:
        q = q.filter(ApiKeyRecord.status == status_filter)
    if search:
        q = q.filter(ApiKeyRecord.name.ilike(f"%{search}%"))
    total = q.count()
    rows = q.order_by(ApiKeyRecord.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    for r in rows:
        maybe_reset_usage_window(db, r)
    return PaginatedResponse(items=[_to_out(r) for r in rows], total=total, page=page, page_size=page_size)


@router.post("", response_model=ApiKeyOut)
def create_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    key = ApiKeyRecord(
        name=payload.name,
        provider=payload.provider,
        secret_encrypted=encrypt_secret(payload.secret),
        masked_preview=mask_secret(payload.secret),
        quota_period=payload.quota_period,
        quota_limit=payload.quota_limit,
        rotation_threshold_percent=payload.rotation_threshold_percent,
        expires_at=payload.expires_at,
        is_rotation_replacement_for=payload.is_rotation_replacement_for,
        status=KeyStatus.STANDBY if payload.is_rotation_replacement_for else KeyStatus.ACTIVE,
        created_by=actor.id,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="create_api_key",
        target_type="api_key", target_id=key.id,
        details={"name": key.name, "provider": key.provider, "masked_preview": key.masked_preview},
        ip_address=request.client.host if request.client else None,
    )
    return _to_out(key)


@router.patch("/{key_id}", response_model=ApiKeyOut)
def update_key(
    key_id: str,
    payload: ApiKeyUpdateRequest,
    request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    key = db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")

    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(key, field, value)
    db.add(key)
    db.commit()
    db.refresh(key)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="update_api_key",
        target_type="api_key", target_id=key.id, details=changes,
        ip_address=request.client.host if request.client else None,
    )
    return _to_out(key)


@router.post("/{key_id}/revoke", response_model=ApiKeyOut)
def revoke_key(
    key_id: str, request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    key = db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")
    key.status = KeyStatus.REVOKED
    db.add(key)
    db.commit()
    db.refresh(key)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="revoke_api_key",
        target_type="api_key", target_id=key.id, ip_address=request.client.host if request.client else None,
    )
    return _to_out(key)


@router.delete("/{key_id}")
def delete_key(
    key_id: str, request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN)),
):
    """Hard delete is restricted to Super Admin; prefer revoke for the normal lifecycle."""
    actor, _ = current
    key = db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")
    db.delete(key)
    db.commit()
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="delete_api_key",
        target_type="api_key", target_id=key_id, ip_address=request.client.host if request.client else None,
    )
    return {"ok": True}
