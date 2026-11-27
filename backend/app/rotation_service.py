from sqlalchemy.orm import Session as DBSession

from .crud import write_security_event
from .models import ApiKeyRecord, KeyStatus, RotationHistory, RotationPolicy, SeverityLevel


def get_or_create_policy(db: DBSession, provider: str) -> RotationPolicy:
    policy = db.query(RotationPolicy).filter(RotationPolicy.provider == provider).first()
    if not policy:
        policy = RotationPolicy(provider=provider)
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


def rotate_exhausted_key(db: DBSession, key: ApiKeyRecord, *, triggered_by: str = "auto") -> dict:
    """
    Implements the exhaustion → rotation flow:
      1. key is already marked quota_exhausted by the caller (atomic_consume_quota)
      2. check policy for this provider
      3. if auto_rotate is on, find a STANDBY replacement key for the same provider
      4. activate it; the application should now use the new active key
      5. record history + notify (security event) either way
    Does NOT create new keys and does NOT contact the provider — it only
    promotes an administrator-provisioned standby key. This never bypasses
    provider quotas or issues unauthorized credentials.
    """
    policy = get_or_create_policy(db, key.provider)

    if not policy.auto_rotate:
        write_security_event(
            db, event_type="key_exhausted", severity=SeverityLevel.HIGH,
            description=f"Key '{key.name}' ({key.provider}) exhausted its quota. "
                        f"Auto-rotation is disabled — manual intervention required.",
            related_key_id=key.id,
        )
        hist = RotationHistory(
            provider=key.provider, old_key_id=key.id, new_key_id=None,
            reason="quota_exhausted", triggered_by=triggered_by, success=False,
            detail="Auto-rotation disabled for this provider.",
        )
        db.add(hist)
        db.commit()
        return {"rotated": False, "reason": "auto_rotate_disabled"}

    replacement = (
        db.query(ApiKeyRecord)
        .filter(
            ApiKeyRecord.provider == key.provider,
            ApiKeyRecord.status == KeyStatus.STANDBY,
            ApiKeyRecord.id != key.id,
        )
        .order_by(ApiKeyRecord.created_at.asc())
        .first()
    )

    if not replacement:
        write_security_event(
            db, event_type="rotation_failed", severity=SeverityLevel.CRITICAL,
            description=f"Key '{key.name}' ({key.provider}) exhausted and auto-rotation is enabled, "
                        f"but no standby replacement key is configured. Requests using this provider "
                        f"will fail until an administrator intervenes.",
            related_key_id=key.id,
        )
        hist = RotationHistory(
            provider=key.provider, old_key_id=key.id, new_key_id=None,
            reason="quota_exhausted", triggered_by=triggered_by, success=False,
            detail="No standby replacement key available.",
        )
        db.add(hist)
        db.commit()
        return {"rotated": False, "reason": "no_replacement_available"}

    replacement.status = KeyStatus.ACTIVE
    db.add(replacement)
    db.commit()
    db.refresh(replacement)

    hist = RotationHistory(
        provider=key.provider, old_key_id=key.id, new_key_id=replacement.id,
        reason="quota_exhausted", triggered_by=triggered_by, success=True,
        detail=f"Promoted standby key '{replacement.name}' to active.",
    )
    db.add(hist)
    db.commit()

    write_security_event(
        db, event_type="key_rotated", severity=SeverityLevel.MEDIUM,
        description=f"Key '{key.name}' ({key.provider}) exhausted; automatically rotated to "
                    f"standby key '{replacement.name}'.",
        related_key_id=replacement.id,
    )
    return {"rotated": True, "new_key_id": replacement.id}
