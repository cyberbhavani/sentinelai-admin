from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session as DBSession

from ..crud import write_audit_log
from ..database import get_db
from ..deps import require_any_admin, require_role
from ..models import AdminRole, ApiKeyRecord, KeyStatus, RotationHistory, RotationPolicy
from ..rotation_service import get_or_create_policy, rotate_exhausted_key
from ..schemas import PaginatedResponse, RotationHistoryOut, RotationPolicyOut, RotationPolicyUpdate

router = APIRouter(prefix="/api/admin/rotation", tags=["rotation"])


@router.get("/policies", response_model=list[RotationPolicyOut])
def list_policies(db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    return db.query(RotationPolicy).all()


@router.put("/policies/{provider}", response_model=RotationPolicyOut)
def update_policy(
    provider: str,
    payload: RotationPolicyUpdate,
    request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    policy = get_or_create_policy(db, provider)
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(policy, field, value)
    db.add(policy)
    db.commit()
    db.refresh(policy)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="update_rotation_policy",
        target_type="rotation_policy", target_id=provider, details=changes,
        ip_address=request.client.host if request.client else None,
    )
    return policy


@router.post("/keys/{key_id}/rotate")
def manual_rotate(
    key_id: str, request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    """
    Manually trigger rotation for a key regardless of its current usage —
    e.g. an admin suspects the credential is compromised. Still only ever
    promotes an existing, administrator-provisioned STANDBY key; it never
    fabricates a new provider credential.
    """
    actor, _ = current
    key = db.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")

    policy = get_or_create_policy(db, key.provider)
    was_auto = policy.auto_rotate
    policy.auto_rotate = True  # force-allow this one manual action regardless of policy
    db.add(policy)
    db.commit()

    key.status = KeyStatus.QUOTA_EXHAUSTED
    db.add(key)
    db.commit()
    db.refresh(key)

    result = rotate_exhausted_key(db, key, triggered_by=f"manual:{actor.username}")

    policy.auto_rotate = was_auto
    db.add(policy)
    db.commit()

    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="manual_rotate_key",
        target_type="api_key", target_id=key.id, details=result,
        ip_address=request.client.host if request.client else None,
    )
    return result


@router.get("/history", response_model=PaginatedResponse)
def rotation_history(
    db: DBSession = Depends(get_db),
    current=Depends(require_any_admin),
    provider: str | None = None,
    page: int = 1,
    page_size: int = 25,
):
    q = db.query(RotationHistory)
    if provider:
        q = q.filter(RotationHistory.provider == provider)
    total = q.count()
    rows = q.order_by(RotationHistory.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(
        items=[RotationHistoryOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size
    )
