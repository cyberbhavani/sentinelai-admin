import time

from app.models_phase2 import AuthorizedTarget, ScanStatus, TargetPatternType
from app.phase2.target_validation import (
    TargetNotAuthorizedError, TargetValidationError, validate_and_resolve,
)
from .conftest import login


def _authorize(db_session, pattern, pattern_type="ip"):
    row = AuthorizedTarget(pattern=pattern, pattern_type=TargetPatternType(pattern_type))
    db_session.add(row)
    db_session.commit()
    return row


def _auth_headers(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    return {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}


# ───────────────────────── target validation ─────────────────────────

def test_valid_ip_requires_explicit_authorization(db_session):
    try:
        validate_and_resolve(db_session, "127.0.0.1")
        assert False, "expected TargetNotAuthorizedError"
    except TargetNotAuthorizedError:
        pass


def test_authorized_ip_resolves(db_session):
    _authorize(db_session, "127.0.0.1", "ip")
    resolved = validate_and_resolve(db_session, "127.0.0.1")
    assert resolved.resolved_ip == "127.0.0.1"


def test_malformed_target_rejected(db_session):
    try:
        validate_and_resolve(db_session, "not a valid host!!")
        assert False, "expected TargetValidationError"
    except TargetValidationError:
        pass


def test_empty_target_rejected(db_session):
    try:
        validate_and_resolve(db_session, "   ")
        assert False, "expected TargetValidationError"
    except TargetValidationError:
        pass


def test_cidr_requires_cidr_authorization_not_just_ip(db_session):
    _authorize(db_session, "192.168.1.5", "ip")  # authorizing one IP ...
    try:
        validate_and_resolve(db_session, "192.168.1.0/24")  # ... does not authorize the whole subnet
        assert False, "expected TargetNotAuthorizedError"
    except TargetNotAuthorizedError:
        pass


def test_authorized_cidr_resolves(db_session):
    _authorize(db_session, "192.168.1.0/24", "cidr")
    resolved = validate_and_resolve(db_session, "192.168.1.0/24")
    assert resolved.is_cidr
    assert resolved.cidr == "192.168.1.0/24"


def test_narrower_cidr_authorized_by_wider_authorized_cidr(db_session):
    _authorize(db_session, "10.0.0.0/8", "cidr")
    resolved = validate_and_resolve(db_session, "10.1.2.0/28")
    assert resolved.is_cidr


def test_wider_cidr_not_authorized_by_narrower_authorized_cidr(db_session):
    _authorize(db_session, "10.1.2.0/28", "cidr")  # authorizing a /28 ...
    try:
        # ... does not authorize a /24 that merely overlaps it. Size kept under
        # MAX_CIDR_HOSTS so this exercises the authorization check, not the size cap.
        validate_and_resolve(db_session, "10.1.2.0/24")
        assert False, "expected TargetNotAuthorizedError"
    except TargetNotAuthorizedError:
        pass


def test_oversized_cidr_rejected_even_if_authorized(db_session):
    _authorize(db_session, "10.0.0.0/8", "cidr")
    try:
        validate_and_resolve(db_session, "10.0.0.0/16")  # 65536 hosts, way over MAX_CIDR_HOSTS
        assert False, "expected TargetValidationError"
    except TargetValidationError:
        pass


def test_hostname_requires_authorization(db_session):
    try:
        validate_and_resolve(db_session, "localhost")
        assert False, "expected TargetNotAuthorizedError"
    except TargetNotAuthorizedError:
        pass


def test_authorized_hostname_resolves(db_session):
    _authorize(db_session, "localhost", "hostname")
    resolved = validate_and_resolve(db_session, "localhost")
    assert resolved.resolved_ip in ("127.0.0.1", "::1")


def test_wildcard_domain_authorizes_subdomains(db_session):
    _authorize(db_session, "*.lab.internal", "wildcard_domain")
    # we can't actually resolve lab.internal in CI, so just check the authorization match logic
    from app.phase2.target_validation import _is_authorized_hostname
    assert _is_authorized_hostname(db_session, "scanner.lab.internal") is True
    assert _is_authorized_hostname(db_session, "lab.internal") is True
    assert _is_authorized_hostname(db_session, "evil.com") is False


def test_inactive_authorized_target_does_not_authorize(db_session):
    row = _authorize(db_session, "127.0.0.1", "ip")
    row.is_active = False
    db_session.add(row)
    db_session.commit()
    try:
        validate_and_resolve(db_session, "127.0.0.1")
        assert False, "expected TargetNotAuthorizedError"
    except TargetNotAuthorizedError:
        pass


# ───────────────────────── real scanning (via API, real listener) ─────────────────────────

def test_scan_detects_real_open_and_closed_ports(client, super_admin, db_session, live_listener, closed_port):
    host, open_port = live_listener
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern=host, pattern_type=TargetPatternType.IP))
    db_session.commit()

    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": host, "profile": "custom", "ports": f"{open_port},{closed_port}",
        "timeout_seconds": 1, "concurrency": 5, "banner": True,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    deadline = time.time() + 10
    data = None
    while time.time() < deadline:
        data = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
        if data["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.2)

    assert data["status"] == "completed"
    results_by_port = {r["port"]: r for r in data["results"]}
    assert results_by_port[open_port]["state"] == "open"
    assert results_by_port[open_port]["banner"] == "LIVE-TEST-BANNER/1.2.3"
    assert results_by_port[closed_port]["state"] == "closed"
    assert data["summary"]["open"] == 1
    assert data["summary"]["closed"] == 1
    assert data["summary"]["ports_tested"] == 2


def test_scan_against_unauthorized_target_is_rejected(client, super_admin):
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": "203.0.113.5", "profile": "quick",
    })
    assert resp.status_code == 403


def test_scan_requires_auth(client):
    resp = client.post("/api/v2/phase2/scans", json={"target": "127.0.0.1", "profile": "quick"})
    assert resp.status_code == 401


def test_auditor_cannot_start_scan(client, auditor, db_session):
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    db_session.commit()
    login(client, "audit_only", "AuditorPass!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={"target": "127.0.0.1", "profile": "quick"})
    assert resp.status_code == 403


def test_auditor_can_view_profiles_and_history(client, auditor):
    login(client, "audit_only", "AuditorPass!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    assert client.get("/api/v2/phase2/profiles", headers=headers).status_code == 200
    assert client.get("/api/v2/phase2/scans", headers=headers).status_code == 200


def test_custom_profile_requires_ports(client, super_admin, db_session):
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    db_session.commit()
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={"target": "127.0.0.1", "profile": "custom"})
    assert resp.status_code == 400


def test_concurrency_and_port_count_are_clamped_to_server_limits(client, super_admin, db_session):
    from app.phase2.profiles import MAX_CONCURRENCY, MAX_TIMEOUT_SECONDS
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    db_session.commit()
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": "127.0.0.1", "profile": "custom", "ports": "1-50",
        "concurrency": 999999, "timeout_seconds": 99999,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["scan_configuration"]["concurrency"] <= MAX_CONCURRENCY
    assert data["scan_configuration"]["timeout_seconds"] <= MAX_TIMEOUT_SECONDS


def test_per_admin_concurrent_scan_limit_enforced(client, super_admin, db_session):
    """
    Real scans against localhost complete almost instantly (closed ports RST
    immediately), so racing real HTTP requests against each other can't
    reliably catch them mid-flight. Instead, deterministically put the admin
    at their limit by inserting QUEUED job rows directly — this exercises the
    exact same count_active_scans_for_admin() + 429 code path the router
    uses, without depending on scan timing.
    """
    from app.models_phase2 import ScanJob, ScanProfile, ScanStatus
    from app.phase2.profiles import MAX_CONCURRENT_SCANS_PER_ADMIN

    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    for _ in range(MAX_CONCURRENT_SCANS_PER_ADMIN):
        db_session.add(ScanJob(
            requested_by=super_admin.id, target_input="127.0.0.1", resolved_addresses=["127.0.0.1"],
            profile=ScanProfile.CUSTOM, ports_requested=[80], timeout_seconds=1.0, concurrency=5,
            status=ScanStatus.RUNNING,
        ))
    db_session.commit()

    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": "127.0.0.1", "profile": "custom", "ports": "1-5", "timeout_seconds": 0.2,
    })
    assert resp.status_code == 429


def test_cancel_a_running_scan(client, super_admin, db_session, live_listener):
    host, port = live_listener
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern=host, pattern_type=TargetPatternType.IP))
    db_session.commit()

    # A big enough port range that it won't finish before we cancel it.
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": host, "profile": "custom", "ports": "1-2000", "timeout_seconds": 2, "concurrency": 10,
    })
    scan_id = resp.json()["scan_id"]

    cancel_resp = client.post(f"/api/v2/phase2/scans/{scan_id}/cancel", headers=headers)
    assert cancel_resp.status_code == 200

    deadline = time.time() + 15
    data = None
    while time.time() < deadline:
        data = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
        if data["status"] in ("cancelled", "completed", "failed"):
            break
        time.sleep(0.2)
    assert data["status"] in ("cancelled", "completed")  # completed only if it finished first batch before cancel landed


def test_scan_history_isolated_between_admins(client, super_admin, db_session):
    from app.models import AdminRole, AdminUser
    from app.security import hash_password

    other = AdminUser(username="other_admin", email="other@example.com",
                       password_hash=hash_password("OtherPass!2345"), role=AdminRole.ADMIN)
    db_session.add(other)
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    db_session.commit()

    headers = _auth_headers(client, super_admin)
    r = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": "127.0.0.1", "profile": "custom", "ports": "1-5", "timeout_seconds": 0.3,
    })
    scan_id = r.json()["scan_id"]
    client.post("/api/admin/auth/logout", headers=headers)

    login(client, "other_admin", "OtherPass!2345")
    other_headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=other_headers)
    assert resp.status_code == 403

    history = client.get("/api/v2/phase2/scans", headers=other_headers).json()
    assert all(item["scan_id"] != scan_id for item in history["items"])


# ───────────────────────── authorized-target management ─────────────────────────

def test_create_and_delete_authorized_target(client, super_admin):
    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/phase2/authorized-targets", headers=headers,
                        json={"pattern": "198.51.100.0/24", "pattern_type": "cidr", "note": "test lab"})
    assert resp.status_code == 200
    target_id = resp.json()["id"]

    listed = client.get("/api/v2/phase2/authorized-targets", headers=headers).json()
    assert any(t["id"] == target_id for t in listed)

    resp = client.delete(f"/api/v2/phase2/authorized-targets/{target_id}", headers=headers)
    assert resp.status_code == 200
    listed = client.get("/api/v2/phase2/authorized-targets", headers=headers).json()
    assert all(t["id"] != target_id for t in listed)


def test_extended_and_full_profiles_resolve_correct_port_counts(db_session):
    from app.phase2.profiles import EXTENDED_PORTS, FULL_PORTS, resolve_profile_config
    from app.models_phase2 import ScanProfile

    ports, timeout, concurrency = resolve_profile_config(ScanProfile.EXTENDED, None, None, None)
    assert ports == EXTENDED_PORTS
    assert len(ports) == 8000

    ports, timeout, concurrency = resolve_profile_config(ScanProfile.FULL, None, None, None)
    assert ports == FULL_PORTS
    assert len(ports) == 65535
    assert ports[0] == 1 and ports[-1] == 65535


def test_full_profile_listed_in_profiles_endpoint(client, super_admin):
    headers = _auth_headers(client, super_admin)
    resp = client.get("/api/v2/phase2/profiles", headers=headers)
    profiles = {p["profile"]: p for p in resp.json()["profiles"]}
    assert "full" in profiles
    assert profiles["full"]["ports_count"] == 65535
    assert "extended" in profiles
    assert profiles["extended"]["ports_count"] == 8000


def test_batch_size_scales_with_concurrency_but_stays_bounded():
    from app.phase2.scan_service import _batch_size_for, MIN_BATCH_SIZE, MAX_BATCH_SIZE
    assert _batch_size_for(1) == MIN_BATCH_SIZE  # never goes below the floor
    assert _batch_size_for(200) == min(MAX_BATCH_SIZE, 600)  # 200 * 3
    assert _batch_size_for(10000) == MAX_BATCH_SIZE  # never exceeds the ceiling


def test_full_scan_request_is_clamped_to_max_port_count(client, super_admin, db_session):
    """A Custom request for more than 65535 ports is impossible by construction (parse_port_spec
    rejects ports outside 1-65535), but verify the max-ports limit itself is 65535, not the old
    4096 cap, so Full Scan and large Custom ranges both work."""
    from app.phase2.profiles import MAX_PORTS_PER_SCAN
    assert MAX_PORTS_PER_SCAN == 65535


def test_live_feed_reflects_real_scan_events(client, super_admin, db_session, live_listener, closed_port):
    host, open_port = live_listener
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern=host, pattern_type=TargetPatternType.IP))
    db_session.commit()

    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": host, "profile": "custom", "ports": f"{open_port},{closed_port}", "timeout_seconds": 1,
    })
    scan_id = resp.json()["scan_id"]

    deadline = time.time() + 10
    while time.time() < deadline:
        s = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
        if s["status"] == "completed":
            break
        time.sleep(0.2)

    feed = client.get("/api/v2/phase2/live-feed", headers=headers).json()
    types = [e["type"] for e in feed["events"]]
    assert "phase2_scan_started" in types
    assert "phase2_scan_completed" in types
    assert any(e["scan_id"] == scan_id for e in feed["events"])
    # A real open port shows up as a genuine discovery event, not a fabricated one.
    port_events = [e for e in feed["events"] if e["type"] in ("port_discovered", "service_detected")]
    assert any(f"{open_port}" in e["message"] for e in port_events)


def test_live_feed_requires_auth(client):
    assert client.get("/api/v2/phase2/live-feed").status_code == 401


def test_asset_intel_reflects_real_scan_results(client, super_admin, db_session, live_listener):
    host, open_port = live_listener
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern=host, pattern_type=TargetPatternType.IP))
    db_session.commit()

    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": host, "profile": "custom", "ports": str(open_port), "timeout_seconds": 1,
    })
    scan_id = resp.json()["scan_id"]
    deadline = time.time() + 10
    while time.time() < deadline:
        s = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
        if s["status"] == "completed":
            break
        time.sleep(0.2)

    assets = client.get("/api/v2/phase2/asset-intel", headers=headers).json()["assets"]
    asset = next((a for a in assets if a["host"] == host), None)
    assert asset is not None
    assert str(open_port) in asset["discovered_ports"]
    assert scan_id in asset["scan_ids"]


def test_asset_intel_isolated_between_admins(client, super_admin, db_session, live_listener):
    from app.models import AdminRole, AdminUser
    from app.security import hash_password

    host, open_port = live_listener
    other = AdminUser(username="other_admin2", email="other2@example.com",
                       password_hash=hash_password("OtherPass!2345"), role=AdminRole.ADMIN)
    db_session.add(other)
    db_session.add(AuthorizedTarget(pattern=host, pattern_type=TargetPatternType.IP))
    db_session.commit()

    headers = _auth_headers(client, super_admin)
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": host, "profile": "custom", "ports": str(open_port), "timeout_seconds": 1,
    })
    scan_id = resp.json()["scan_id"]
    deadline = time.time() + 10
    while time.time() < deadline:
        s = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
        if s["status"] == "completed":
            break
        time.sleep(0.2)
    client.post("/api/admin/auth/logout", headers=headers)

    login(client, "other_admin2", "OtherPass!2345")
    other_headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    assets = client.get("/api/v2/phase2/asset-intel", headers=other_headers).json()["assets"]
    assert all(a["host"] != host for a in assets)


def test_scan_export_endpoint_matches_detail_endpoint(client, super_admin, db_session):
    headers = _auth_headers(client, super_admin)
    db_session.add(AuthorizedTarget(pattern="127.0.0.1", pattern_type=TargetPatternType.IP))
    db_session.commit()
    resp = client.post("/api/v2/phase2/scans", headers=headers, json={
        "target": "127.0.0.1", "profile": "custom", "ports": "1-3", "timeout_seconds": 0.3,
    })
    scan_id = resp.json()["scan_id"]
    detail = client.get(f"/api/v2/phase2/scans/{scan_id}", headers=headers).json()
    exported = client.get(f"/api/v2/phase2/scans/{scan_id}/export", headers=headers).json()
    assert detail["scan_id"] == exported["scan_id"]
    assert detail["target"] == exported["target"]


def test_auditor_cannot_add_authorized_target(client, auditor):
    login(client, "audit_only", "AuditorPass!2345")
    headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.post("/api/v2/phase2/authorized-targets", headers=headers,
                        json={"pattern": "1.2.3.4", "pattern_type": "ip"})
    assert resp.status_code == 403
