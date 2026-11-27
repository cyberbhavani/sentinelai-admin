from app.config import get_settings
from .conftest import login


def test_login_success(client, super_admin):
    resp, headers = login(client, "root", "SuperSecret!2345")
    assert resp.status_code == 200
    assert resp.json()["admin"]["username"] == "root"
    assert client.cookies.get(get_settings().SESSION_COOKIE_NAME)


def test_login_wrong_password(client, super_admin):
    resp, _ = login(client, "root", "wrong-password")
    assert resp.status_code == 401


def test_login_unknown_user_same_error_shape(client):
    resp = client.post("/api/admin/auth/login", json={"username": "ghost", "password": "whatever12345!"})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_account_locks_after_max_failed_attempts(client, super_admin):
    settings = get_settings()
    for _ in range(settings.MAX_FAILED_LOGINS):
        client.post("/api/admin/auth/login", json={"username": "root", "password": "wrong"})
    resp = client.post("/api/admin/auth/login", json={"username": "root", "password": "SuperSecret!2345"})
    assert resp.status_code == 423


def test_me_requires_session(client):
    resp = client.get("/api/admin/auth/me")
    assert resp.status_code == 401


def test_me_with_session(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    resp = client.get("/api/admin/auth/me")
    assert resp.status_code == 200
    assert resp.json()["username"] == "root"


def test_logout_revokes_session(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    csrf = client.cookies.get("sentinel_admin_csrf")
    resp = client.post("/api/admin/auth/logout", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200
    resp = client.get("/api/admin/auth/me")
    assert resp.status_code == 401


def test_mutating_request_without_csrf_header_rejected(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    resp = client.post("/api/admin/keys", json={"name": "x", "provider": "shodan", "secret": "abc"})
    assert resp.status_code == 403


def test_auditor_cannot_create_keys(client, auditor):
    resp, headers = login(client, "audit_only", "AuditorPass!2345")
    assert resp.status_code == 200
    r = client.post(
        "/api/admin/keys",
        json={"name": "x", "provider": "shodan", "secret": "abc12345"},
        headers=headers,
    )
    assert r.status_code == 403


def test_auditor_can_read_dashboard(client, auditor):
    login(client, "audit_only", "AuditorPass!2345")
    resp = client.get("/api/admin/dashboard/summary")
    assert resp.status_code == 200


def test_only_super_admin_can_create_admins(client, super_admin, auditor):
    login(client, "audit_only", "AuditorPass!2345")
    csrf = client.cookies.get("sentinel_admin_csrf")
    resp = client.post(
        "/api/admin/auth/admins",
        json={"username": "newguy", "email": "n@example.com", "password": "StrongPass!2345", "role": "admin"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 403
