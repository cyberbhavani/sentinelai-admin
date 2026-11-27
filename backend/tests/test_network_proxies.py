import socket
import threading
import time

import pytest

from app.models_phase2 import AuthorizedTarget, TargetPatternType
from .conftest import login


def _auth_headers(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    return {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}


def _authorize(db_session, pattern, pattern_type="ip"):
    db_session.add(AuthorizedTarget(pattern=pattern, pattern_type=TargetPatternType(pattern_type)))
    db_session.commit()


@pytest.fixture()
def socks5_listener():
    """A real socket that speaks just enough SOCKS5 to answer the greeting handshake."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(10)
    srv.settimeout(0.5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            try:
                data = conn.recv(16)
                if data[:1] == b"\x05":
                    conn.sendall(b"\x05\x00")
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    time.sleep(0.05)
    try:
        yield "127.0.0.1", port
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


@pytest.fixture()
def plain_tcp_listener():
    """A real socket that accepts connections but speaks no proxy protocol at all —
    for testing the 'connected but doesn't look like X' path, honestly."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(10)
    srv.settimeout(0.5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    time.sleep(0.05)
    try:
        yield "127.0.0.1", port
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


# ───────────────────────── SSRF guard ─────────────────────────

def test_restricted_host_rejected_without_authorization(client, super_admin):
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "127.0.0.1", "port": 8080,
    })
    assert resp.status_code == 400
    assert "restricted" in resp.json()["detail"].lower()


def test_restricted_host_allowed_once_authorized(client, super_admin, db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "127.0.0.1", "port": 8080,
    })
    assert resp.status_code == 200


def test_cloud_metadata_ip_always_restricted(client, super_admin):
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "169.254.169.254", "port": 80,
    })
    assert resp.status_code == 400


# ───────────────────────── CRUD + secret handling ─────────────────────────

def test_password_never_returned_in_any_response(client, super_admin, db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    headers = _auth_headers(client, super_admin)
    secret = "my-extremely-secret-proxy-password-12345"
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "127.0.0.1", "port": 8080, "password": secret,
    })
    assert secret not in resp.text
    assert resp.json()["has_password"] is True

    proxy_id = resp.json()["id"]
    listed = client.get("/api/v2/network-proxies", headers=headers)
    assert secret not in listed.text


def test_create_update_delete_proxy(client, super_admin, db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "Original Name", "protocol": "https", "host": "127.0.0.1", "port": 3128,
    })
    proxy_id = resp.json()["id"]

    upd = client.patch(f"/api/v2/network-proxies/{proxy_id}", headers=headers, json={"name": "Renamed", "enabled": False})
    assert upd.status_code == 200
    assert upd.json()["name"] == "Renamed"
    assert upd.json()["enabled"] is False

    deleted = client.delete(f"/api/v2/network-proxies/{proxy_id}", headers=headers)
    assert deleted.status_code == 200
    listed = client.get("/api/v2/network-proxies", headers=headers).json()
    assert all(p["id"] != proxy_id for p in listed)


def test_auditor_cannot_create_proxy(client, auditor, db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    login(client, "audit_only", "AuditorPass!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "127.0.0.1", "port": 8080,
    })
    assert resp.status_code == 403


def test_auditor_can_list_proxies(client, auditor, db_session, super_admin):
    _authorize(db_session, "127.0.0.1", "ip")
    headers = _auth_headers(client, super_admin)
    client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "x", "protocol": "http", "host": "127.0.0.1", "port": 8080,
    })
    client.post("/api/admin/auth/logout", headers=headers)

    login(client, "audit_only", "AuditorPass!2345")
    aud_headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.get("/api/v2/network-proxies", headers=aud_headers)
    assert resp.status_code == 200


def test_endpoints_require_auth(client):
    assert client.get("/api/v2/network-proxies").status_code == 401
    assert client.post("/api/v2/network-proxies", json={}).status_code == 401


# ───────────────────────── real connection tests ─────────────────────────

def test_real_socks5_handshake_succeeds(client, super_admin, db_session, socks5_listener):
    host, port = socks5_listener
    _authorize(db_session, host, "ip")
    headers = _auth_headers(client, super_admin)
    created = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "Real SOCKS5", "protocol": "socks5", "host": host, "port": port,
    }).json()

    resp = client.post(f"/api/v2/network-proxies/{created['id']}/test", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["success"] is True
    assert "SOCKS5" in data["detail"]

    # The real test result is persisted, not just returned once.
    listed = client.get("/api/v2/network-proxies", headers=headers).json()
    row = next(p for p in listed if p["id"] == created["id"])
    assert row["last_test_success"] is True


def test_real_test_against_non_proxy_reports_failure_honestly(client, super_admin, db_session, plain_tcp_listener):
    """Connects fine at the TCP level, but the server doesn't speak HTTP-proxy — the test
    must report that honestly, not claim success just because *a* connection was made."""
    host, port = plain_tcp_listener
    _authorize(db_session, host, "ip")
    headers = _auth_headers(client, super_admin)
    created = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "Not actually a proxy", "protocol": "http", "host": host, "port": port,
    }).json()

    resp = client.post(f"/api/v2/network-proxies/{created['id']}/test", headers=headers)
    data = resp.json()
    assert data["success"] is False
    assert "did not look like" in data["detail"]


def test_real_test_against_closed_port_reports_connection_failure(client, super_admin, db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    headers = _auth_headers(client, super_admin)
    # Grab a port and immediately close it so nothing is listening.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()

    created = client.post("/api/v2/network-proxies", headers=headers, json={
        "name": "Dead proxy", "protocol": "http", "host": "127.0.0.1", "port": closed_port,
        "connection_timeout_seconds": 2,
    }).json()

    resp = client.post(f"/api/v2/network-proxies/{created['id']}/test", headers=headers)
    data = resp.json()
    assert data["success"] is False
    assert "failed" in data["detail"].lower() or "refused" in data["detail"].lower()
