from app.diagnostics import DiagnosticCode, classify_httpx_exception
from .conftest import login


def test_missing_key_error_names_the_provider_and_fix(client, super_admin):
    """The 503 for a missing key must say *which* provider and *what to do* —
    not just 'Backend proxy error: 503' with no actionable detail."""
    login(client, "root", "SuperSecret!2345")
    resp = client.get("/api/v2/nvd/cve", params={"keyword": "log4j"})
    assert resp.status_code == 503
    detail = resp.json()["detail"]
    assert isinstance(detail, str)  # contract preserved: still a plain string, not an object
    assert "nvd" in detail
    assert "Admin Panel" in detail


def test_detail_is_still_a_plain_string_not_an_object(client, super_admin):
    """Phase 1 contract check: error bodies must stay {"detail": "<string>"},
    never {"detail": {...}} — existing frontend code does `data.detail || fallback`
    and string concatenation, which breaks silently against an object."""
    login(client, "root", "SuperSecret!2345")
    resp = client.get("/api/v2/shodan/host/1.2.3.4")
    assert isinstance(resp.json()["detail"], str)


def test_classify_connect_error_as_network_or_dns():
    import httpx
    exc = httpx.ConnectError("Name or service not known")
    code, msg = classify_httpx_exception(exc, provider="Wayback Machine")
    assert code == DiagnosticCode.NETWORK_OR_DNS
    assert "Wayback Machine" in msg


def test_classify_timeout():
    import httpx
    exc = httpx.ReadTimeout("timed out")
    code, msg = classify_httpx_exception(exc, provider="VirusTotal")
    assert code == DiagnosticCode.TIMEOUT


def test_classify_429_as_rate_limited():
    import httpx
    request = httpx.Request("GET", "https://example.com")
    response = httpx.Response(429, request=request)
    exc = httpx.HTTPStatusError("rate limited", request=request, response=response)
    code, _ = classify_httpx_exception(exc, provider="Shodan")
    assert code == DiagnosticCode.RATE_LIMITED


def test_classify_401_as_missing_credentials():
    import httpx
    request = httpx.Request("GET", "https://example.com")
    response = httpx.Response(401, request=request)
    exc = httpx.HTTPStatusError("unauthorized", request=request, response=response)
    code, _ = classify_httpx_exception(exc, provider="OpenAI")
    assert code == DiagnosticCode.MISSING_CREDENTIALS


def test_wayback_endpoint_requires_auth(client):
    resp = client.get("/api/v2/osint/wayback-urls", params={"domain": "example.com"})
    assert resp.status_code == 401


def test_wayback_endpoint_reachable_when_authenticated(client, super_admin):
    """We don't assert success here (no real network egress to archive.org in CI),
    only that the route is registered, auth-gated correctly, and returns a
    classified error rather than an unhandled 500 if the upstream call fails."""
    login(client, "root", "SuperSecret!2345")
    resp = client.get("/api/v2/osint/wayback-urls", params={"domain": "example.com", "limit": 5})
    assert resp.status_code in (200, 429, 502, 504)
    if resp.status_code != 200:
        assert isinstance(resp.json()["detail"], str)
