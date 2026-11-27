from app.crud import QuotaExceeded, atomic_consume_quota
from app.models import ApiKeyRecord, KeyStatus, RotationPolicy
from app.rotation_service import rotate_exhausted_key
from app.security import encrypt_secret, mask_secret
from .conftest import login


def _seed_keys(db_session, provider="shodan", quota_limit=2, with_standby=True, auto_rotate=True):
    primary = ApiKeyRecord(
        name="Primary", provider=provider, secret_encrypted=encrypt_secret("p1"),
        masked_preview=mask_secret("p1"), quota_limit=quota_limit,
    )
    db_session.add(primary)
    standby = None
    if with_standby:
        standby = ApiKeyRecord(
            name="Standby", provider=provider, secret_encrypted=encrypt_secret("s1"),
            masked_preview=mask_secret("s1"), status=KeyStatus.STANDBY,
        )
        db_session.add(standby)
    policy = RotationPolicy(provider=provider, auto_rotate=auto_rotate)
    db_session.add(policy)
    db_session.commit()
    db_session.refresh(primary)
    if standby:
        db_session.refresh(standby)
    return primary, standby


def test_auto_rotation_promotes_standby_on_exhaustion(db_session):
    primary, standby = _seed_keys(db_session, quota_limit=1)
    atomic_consume_quota(db_session, primary.id)
    try:
        atomic_consume_quota(db_session, primary.id)
    except QuotaExceeded:
        db_session.refresh(primary)
        result = rotate_exhausted_key(db_session, primary, triggered_by="auto")
        assert result["rotated"] is True
        db_session.refresh(standby)
        assert standby.status == KeyStatus.ACTIVE


def test_rotation_fails_gracefully_with_no_standby(db_session):
    primary, _ = _seed_keys(db_session, quota_limit=1, with_standby=False)
    atomic_consume_quota(db_session, primary.id)
    try:
        atomic_consume_quota(db_session, primary.id)
    except QuotaExceeded:
        db_session.refresh(primary)
        result = rotate_exhausted_key(db_session, primary, triggered_by="auto")
        assert result["rotated"] is False
        assert result["reason"] == "no_replacement_available"


def test_rotation_skipped_when_auto_rotate_disabled(db_session):
    primary, standby = _seed_keys(db_session, quota_limit=1, auto_rotate=False)
    atomic_consume_quota(db_session, primary.id)
    try:
        atomic_consume_quota(db_session, primary.id)
    except QuotaExceeded:
        db_session.refresh(primary)
        result = rotate_exhausted_key(db_session, primary, triggered_by="auto")
        assert result["rotated"] is False
        assert result["reason"] == "auto_rotate_disabled"
        db_session.refresh(standby)
        assert standby.status == KeyStatus.STANDBY  # untouched


def test_manual_rotation_endpoint(client, super_admin, db_session):
    login(client, "root", "SuperSecret!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}

    primary, standby = _seed_keys(db_session, provider="nvd", quota_limit=5, auto_rotate=False)

    resp = client.post(f"/api/admin/rotation/keys/{primary.id}/rotate", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["rotated"] is True

    hist = client.get("/api/admin/rotation/history", headers=headers)
    assert hist.status_code == 200
    assert hist.json()["total"] >= 1
