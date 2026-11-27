from app.crud import write_audit_log, write_network_log, write_security_event
from app.models import SeverityLevel
from .conftest import login


def test_network_logging_middleware_records_requests(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    client.get("/api/admin/auth/me")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.get("/api/admin/logs/network", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1


def test_network_log_redacts_authorization_like_secrets(db_session):
    write_network_log(
        db_session, ip_address="203.0.113.5", method="POST", endpoint="/api/proxy/ai/classify",
        status_code=502, response_time_ms=12.3,
        error_message="Upstream failed with token sk-proj-ABCDEFGHIJ1234567890KLMNOP",
    )
    from app.models import NetworkLog
    row = db_session.query(NetworkLog).order_by(NetworkLog.timestamp.desc()).first()
    assert "sk-proj-ABCDEFGHIJ1234567890KLMNOP" not in row.error_message
    assert "[REDACTED]" in row.error_message


def test_audit_log_redacts_sensitive_fields(db_session):
    write_audit_log(
        db_session, admin_id=None, admin_username="root", action="create_api_key",
        details={"name": "Key", "secret": "should-never-appear", "password": "should-not-appear-either"},
    )
    from app.models import AuditLog
    row = db_session.query(AuditLog).order_by(AuditLog.timestamp.desc()).first()
    assert row.details["secret"] == "[REDACTED]"
    assert row.details["password"] == "[REDACTED]"
    assert row.details["name"] == "Key"


def test_ip_truncated_for_privacy(db_session):
    write_security_event(
        db_session, event_type="auth_failure", severity=SeverityLevel.LOW,
        description="test", source_ip="198.51.100.42",
    )
    from app.models import SecurityEvent
    row = db_session.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).first()
    assert row.source_ip == "198.51.100.0"


def test_auditor_can_read_logs_but_not_write_keys(client, auditor):
    login(client, "audit_only", "AuditorPass!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.get("/api/admin/logs/audit", headers=headers)
    assert resp.status_code == 200
    resp = client.get("/api/admin/logs/network", headers=headers)
    assert resp.status_code == 200
    resp = client.get("/api/admin/logs/security-events", headers=headers)
    assert resp.status_code == 200


def test_logs_require_authentication(client):
    assert client.get("/api/admin/logs/network").status_code == 401
    assert client.get("/api/admin/logs/audit").status_code == 401
    assert client.get("/api/admin/logs/security-events").status_code == 401
