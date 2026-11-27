from app.models import ApiKeyRecord, KeyStatus
from app.security import encrypt_secret, mask_secret
from .conftest import login


def test_admin_endpoints_require_auth_everywhere(client):
    """Server-side authorization must be enforced regardless of what a frontend would show —
    hit every mutating/read admin endpoint with no session and expect 401/403, never 200."""
    endpoints = [
        ("GET", "/api/admin/keys"),
        ("POST", "/api/admin/keys"),
        ("GET", "/api/admin/dashboard/summary"),
        ("GET", "/api/admin/logs/network"),
        ("GET", "/api/admin/logs/audit"),
        ("GET", "/api/admin/rotation/policies"),
        ("GET", "/api/admin/auth/admins"),
    ]
    for method, path in endpoints:
        resp = client.request(method, path, json={} if method == "POST" else None)
        assert resp.status_code in (401, 403), f"{method} {path} returned {resp.status_code}, expected 401/403"


def test_proxy_without_session_rejected(client):
    resp = client.get("/api/v2/shodan/host/1.2.3.4")
    assert resp.status_code == 401


def test_proxy_with_no_active_key_returns_503(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    resp = client.get("/api/v2/nvd/cve", params={"keyword": "log4j"})
    assert resp.status_code == 503


def test_proxy_rejects_when_key_quota_exhausted(client, super_admin, db_session):
    login(client, "root", "SuperSecret!2345")
    key = ApiKeyRecord(
        name="Exhausted", provider="nvd", secret_encrypted=encrypt_secret("secret-nvd-key"),
        masked_preview=mask_secret("secret-nvd-key"), quota_limit=0,
    )
    db_session.add(key)
    db_session.commit()

    resp = client.get("/api/v2/nvd/cve", params={"keyword": "log4j"})
    assert resp.status_code == 429


def test_revoked_key_rejected_by_proxy(client, super_admin, db_session):
    login(client, "root", "SuperSecret!2345")
    key = ApiKeyRecord(
        name="Revoked", provider="nvd", secret_encrypted=encrypt_secret("secret-nvd-key-2"),
        masked_preview=mask_secret("secret-nvd-key-2"), status=KeyStatus.REVOKED,
    )
    db_session.add(key)
    db_session.commit()

    # No ACTIVE key exists for 'nvd' (only a revoked one), so the proxy must refuse.
    resp = client.get("/api/v2/nvd/cve", params={"keyword": "log4j"})
    assert resp.status_code == 503
