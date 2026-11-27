from .conftest import login


def _auth(client, super_admin):
    login(client, "root", "SuperSecret!2345")
    return {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}


def test_create_key_masks_secret(client, super_admin):
    headers = _auth(client, super_admin)
    resp = client.post(
        "/api/admin/keys",
        json={"name": "VT Key", "provider": "virustotal", "secret": "supersecretvalue1234", "quota_limit": 100},
        headers=headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "supersecretvalue1234" not in str(body)
    assert body["masked_preview"].startswith("supe")
    assert body["status"] == "active"


def test_list_keys_never_exposes_secret(client, super_admin):
    headers = _auth(client, super_admin)
    client.post(
        "/api/admin/keys",
        json={"name": "Shodan Key", "provider": "shodan", "secret": "topsecretshodankeyvalue"},
        headers=headers,
    )
    resp = client.get("/api/admin/keys", headers=headers)
    assert resp.status_code == 200
    assert "topsecretshodankeyvalue" not in resp.text


def test_revoke_key(client, super_admin):
    headers = _auth(client, super_admin)
    created = client.post(
        "/api/admin/keys", json={"name": "K", "provider": "nvd", "secret": "abcdefghijk"}, headers=headers
    ).json()
    resp = client.post(f"/api/admin/keys/{created['id']}/revoke", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == "revoked"


def test_only_super_admin_can_hard_delete(client, super_admin, auditor):
    headers = _auth(client, super_admin)
    created = client.post(
        "/api/admin/keys", json={"name": "K2", "provider": "nvd", "secret": "abcdefghijk2"}, headers=headers
    ).json()

    client.post("/api/admin/auth/logout", headers=headers)
    login(client, "audit_only", "AuditorPass!2345")
    aud_headers = {"X-CSRF-Token": client.cookies.get("sentinel_admin_csrf")}
    resp = client.delete(f"/api/admin/keys/{created['id']}", headers=aud_headers)
    assert resp.status_code == 403


def test_search_and_filter_keys(client, super_admin):
    headers = _auth(client, super_admin)
    client.post("/api/admin/keys", json={"name": "Alpha Key", "provider": "shodan", "secret": "aaaaaaaaaaaa"}, headers=headers)
    client.post("/api/admin/keys", json={"name": "Beta Key", "provider": "nvd", "secret": "bbbbbbbbbbbb"}, headers=headers)

    resp = client.get("/api/admin/keys", params={"search": "Alpha"}, headers=headers)
    assert resp.json()["total"] == 1
    resp = client.get("/api/admin/keys", params={"provider": "nvd"}, headers=headers)
    assert resp.json()["total"] == 1
