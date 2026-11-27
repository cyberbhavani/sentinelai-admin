import threading

from app.crud import QuotaExceeded, atomic_consume_quota
from app.models import ApiKeyRecord, KeyStatus
from app.security import encrypt_secret, mask_secret
from app.database import SessionLocal


def _make_key(db_session, quota_limit=5, provider="shodan"):
    key = ApiKeyRecord(
        name="Test Key", provider=provider,
        secret_encrypted=encrypt_secret("secretvalue"), masked_preview=mask_secret("secretvalue"),
        quota_limit=quota_limit,
    )
    db_session.add(key)
    db_session.commit()
    db_session.refresh(key)
    return key


def test_quota_enforced_at_exact_limit(db_session):
    key = _make_key(db_session, quota_limit=3)
    for _ in range(3):
        atomic_consume_quota(db_session, key.id)
    try:
        atomic_consume_quota(db_session, key.id)
        assert False, "expected QuotaExceeded"
    except QuotaExceeded:
        pass
    db_session.refresh(key)
    assert key.status == KeyStatus.QUOTA_EXHAUSTED
    assert key.usage_count == 3


def test_revoked_key_cannot_consume_quota(db_session):
    key = _make_key(db_session, quota_limit=10)
    key.status = KeyStatus.REVOKED
    db_session.add(key)
    db_session.commit()
    try:
        atomic_consume_quota(db_session, key.id)
        assert False, "expected QuotaExceeded"
    except QuotaExceeded:
        pass


def test_unlimited_key_never_exhausts(db_session):
    key = ApiKeyRecord(
        name="Unlimited", provider="crtsh",
        secret_encrypted=encrypt_secret("x"), masked_preview=mask_secret("x"), quota_limit=None,
    )
    db_session.add(key)
    db_session.commit()
    db_session.refresh(key)
    for _ in range(50):
        atomic_consume_quota(db_session, key.id)
    db_session.refresh(key)
    assert key.usage_count == 50
    assert key.status == KeyStatus.ACTIVE


def test_concurrent_requests_cannot_exceed_quota(db_session):
    """
    Fire more concurrent consumers than the quota allows and assert the
    final usage_count never exceeds quota_limit — the atomic conditional
    UPDATE must serialize correctly even under contention.
    """
    key = _make_key(db_session, quota_limit=10)
    key_id = key.id

    successes = []
    failures = []
    lock = threading.Lock()

    def worker():
        session = SessionLocal()
        try:
            atomic_consume_quota(session, key_id)
            with lock:
                successes.append(1)
        except QuotaExceeded:
            with lock:
                failures.append(1)
        finally:
            session.close()

    threads = [threading.Thread(target=worker) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    session = SessionLocal()
    final = session.query(ApiKeyRecord).filter(ApiKeyRecord.id == key_id).first()
    session.close()

    assert final.usage_count == 10, f"usage_count should be exactly 10, got {final.usage_count}"
    assert len(successes) == 10
    assert len(failures) == 30
