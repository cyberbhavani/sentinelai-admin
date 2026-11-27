"""
Proxies the SentinelAI recon tool's provider calls through the backend so
that real provider secrets never reach the browser. The frontend (see
original-app/) calls these endpoints instead of VirusTotal/Shodan/NVD/
OpenAI/xAI directly.

This endpoint set only forwards read/lookup calls the frontend already
made client-side (passive recon lookups + AI classification) — it does not
add new offensive capability, it only removes the plaintext secrets from
the browser and adds quota + audit tracking around calls that were already
being made.
"""
import time

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session as DBSession

from ..crud import QuotaExceeded, atomic_consume_quota, write_network_log
from ..database import get_db
from ..deps import get_current_admin  # any authenticated caller of the *app* — see note below
from ..diagnostics import DiagnosticCode, classify_httpx_exception, raise_diag
from ..models import ApiKeyRecord, KeyStatus
from ..rotation_service import rotate_exhausted_key
from ..security import decrypt_secret
from ..rate_limit import enforce_proxy_rate_limit

#
# NOTE ON THE URL PREFIX: the original SentinelAI frontend already ships an
# "apiBase" config field and calls a backend at "<apiBase>/api/v2/..." for
# its Phase 2 integration (see original-app/sentinelai.html). We reuse that
# existing convention here instead of inventing a new one, so the frontend
# needs minimal changes to stop embedding secrets.
#
router = APIRouter(prefix="/api/v2", tags=["proxy"])

PROVIDER_BASE = {
    "virustotal": "https://www.virustotal.com/api/v3",
    "shodan": "https://api.shodan.io",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
}


def _get_active_key(db: DBSession, provider: str) -> ApiKeyRecord:
    key = (
        db.query(ApiKeyRecord)
        .filter(ApiKeyRecord.provider == provider, ApiKeyRecord.status == KeyStatus.ACTIVE)
        .order_by(ApiKeyRecord.created_at.asc())
        .first()
    )
    if not key:
        raise_diag(
            DiagnosticCode.MISSING_CREDENTIALS,
            f"No active API key configured for '{provider}'. An administrator needs to add one "
            f"in Admin Panel → API Keys before this provider can be used.",
        )
    return key


def _consume_and_maybe_rotate(db: DBSession, key: ApiKeyRecord):
    try:
        return atomic_consume_quota(db, key.id)
    except QuotaExceeded:
        db.refresh(key)
        if key.status == KeyStatus.QUOTA_EXHAUSTED:
            rotate_exhausted_key(db, key, triggered_by="auto")
        raise


@router.get("/virustotal/subdomains/{domain}")
def virustotal_subdomains(
    domain: str, request: Request, db: DBSession = Depends(get_db),
    current=Depends(get_current_admin), cursor: str | None = None, _rl=Depends(enforce_proxy_rate_limit),
):
    key = _get_active_key(db, "virustotal")
    start = time.monotonic()
    try:
        _consume_and_maybe_rotate(db, key)
    except QuotaExceeded as e:
        _log(db, request, "/api/v2/virustotal/subdomains", 429, start, key.id, str(e))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Provider quota exhausted; rotation attempted.")

    secret = decrypt_secret(key.secret_encrypted)
    url = f"{PROVIDER_BASE['virustotal']}/domains/{domain}/subdomains?limit=40"
    if cursor:
        url += f"&cursor={cursor}"
    try:
        resp = httpx.get(url, headers={"x-apikey": secret}, timeout=15)
        _log(db, request, "/api/v2/virustotal/subdomains", resp.status_code, start, key.id)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as e:
        _log(db, request, "/api/v2/virustotal/subdomains", 502, start, key.id, "Upstream error")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream provider error.") from e


@router.get("/shodan/host/{ip}")
def shodan_host(
    ip: str, request: Request, db: DBSession = Depends(get_db), current=Depends(get_current_admin),
    _rl=Depends(enforce_proxy_rate_limit),
):
    key = _get_active_key(db, "shodan")
    start = time.monotonic()
    try:
        _consume_and_maybe_rotate(db, key)
    except QuotaExceeded:
        _log(db, request, "/api/v2/shodan/host", 429, start, key.id, "Quota exhausted")
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Provider quota exhausted; rotation attempted.")

    secret = decrypt_secret(key.secret_encrypted)
    try:
        resp = httpx.get(f"{PROVIDER_BASE['shodan']}/shodan/host/{ip}", params={"key": secret}, timeout=15)
        _log(db, request, "/api/v2/shodan/host", resp.status_code, start, key.id)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as e:
        _log(db, request, "/api/v2/shodan/host", 502, start, key.id, "Upstream error")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream provider error.") from e


@router.get("/shodan/dns/{domain}")
def shodan_dns(
    domain: str, request: Request, db: DBSession = Depends(get_db), current=Depends(get_current_admin),
    _rl=Depends(enforce_proxy_rate_limit),
):
    """Mirrors SentinelAI's runShodan() passive-DNS lookup: GET /dns/domain/{domain}."""
    key = _get_active_key(db, "shodan")
    start = time.monotonic()
    try:
        _consume_and_maybe_rotate(db, key)
    except QuotaExceeded:
        _log(db, request, "/api/v2/shodan/dns", 429, start, key.id, "Quota exhausted")
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Provider quota exhausted; rotation attempted.")

    secret = decrypt_secret(key.secret_encrypted)
    try:
        resp = httpx.get(f"{PROVIDER_BASE['shodan']}/dns/domain/{domain}", params={"key": secret}, timeout=15)
        _log(db, request, "/api/v2/shodan/dns", resp.status_code, start, key.id)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as e:
        _log(db, request, "/api/v2/shodan/dns", 502, start, key.id, "Upstream error")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream provider error.") from e


@router.get("/shodan/host-search")
def shodan_host_search(
    query: str, request: Request, db: DBSession = Depends(get_db), current=Depends(get_current_admin),
    facets: str | None = None, _rl=Depends(enforce_proxy_rate_limit),
):
    """Mirrors SentinelAI's runShodan() host-search call: GET /shodan/host/search."""
    key = _get_active_key(db, "shodan")
    start = time.monotonic()
    try:
        _consume_and_maybe_rotate(db, key)
    except QuotaExceeded:
        _log(db, request, "/api/v2/shodan/host-search", 429, start, key.id, "Quota exhausted")
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Provider quota exhausted; rotation attempted.")

    secret = decrypt_secret(key.secret_encrypted)
    params = {"key": secret, "query": query}
    if facets:
        params["facets"] = facets
    try:
        resp = httpx.get(f"{PROVIDER_BASE['shodan']}/shodan/host/search", params=params, timeout=15)
        _log(db, request, "/api/v2/shodan/host-search", resp.status_code, start, key.id)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as e:
        _log(db, request, "/api/v2/shodan/host-search", 502, start, key.id, "Upstream error")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream provider error.") from e


@router.get("/nvd/cve")
def nvd_cve(
    keyword: str, request: Request, db: DBSession = Depends(get_db), current=Depends(get_current_admin),
    _rl=Depends(enforce_proxy_rate_limit),
):
    key = _get_active_key(db, "nvd")
    start = time.monotonic()
    try:
        _consume_and_maybe_rotate(db, key)
    except QuotaExceeded:
        _log(db, request, "/api/v2/nvd/cve", 429, start, key.id, "Quota exhausted")
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Provider quota exhausted; rotation attempted.")

    secret = decrypt_secret(key.secret_encrypted)
    try:
        resp = httpx.get(
            PROVIDER_BASE["nvd"], params={"keywordSearch": keyword, "resultsPerPage": 10},
            headers={"apiKey": secret}, timeout=15,
        )
        _log(db, request, "/api/v2/nvd/cve", resp.status_code, start, key.id)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as e:
        _log(db, request, "/api/v2/nvd/cve", 502, start, key.id, "Upstream error")
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream provider error.") from e


AI_PROVIDER_CONFIG = {
    "grok": {"url": "https://api.x.ai/v1/chat/completions", "model": "grok-beta"},
    "openai": {"url": "https://api.openai.com/v1/chat/completions", "model": "gpt-4o-mini"},
}


@router.post("/ai/classify")
def ai_classify(request: Request, payload: dict = Body(...), db: DBSession = Depends(get_db),
                 current=Depends(get_current_admin), _rl=Depends(enforce_proxy_rate_limit)):
    """
    Mirrors SentinelAI's callAI(): tries an engine chain (default grok, then
    openai) and returns the first successful completion text, so the
    frontend keeps its existing fallback behavior without ever holding a
    provider secret itself.

    Body: {"engine_chain": ["grok","openai"], "system_prompt": "...", "user_prompt": "..."}
    """
    chain = payload.get("engine_chain") or ["grok", "openai"]
    system_prompt = payload.get("system_prompt", "")
    user_prompt = payload.get("user_prompt", "")

    last_error = "All AI engines failed"
    for provider in chain:
        cfg = AI_PROVIDER_CONFIG.get(provider)
        if not cfg:
            continue
        try:
            key = _get_active_key(db, provider)
        except HTTPException:
            continue  # no key configured for this engine — try the next one in the chain

        start = time.monotonic()
        try:
            _consume_and_maybe_rotate(db, key)
        except QuotaExceeded:
            _log(db, request, "/api/v2/ai/classify", 429, start, key.id, "Quota exhausted")
            last_error = f"{provider} quota exhausted"
            continue

        secret = decrypt_secret(key.secret_encrypted)
        body = {
            "model": cfg["model"],
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
            "max_tokens": 1200, "temperature": 0.2,
        }
        try:
            resp = httpx.post(cfg["url"], headers={"Authorization": f"Bearer {secret}"}, json=body, timeout=30)
            _log(db, request, "/api/v2/ai/classify", resp.status_code, start, key.id)
            resp.raise_for_status()
            data = resp.json()
            text = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
            if text:
                return {"text": text, "engine_used": provider}
            last_error = f"{provider} returned an empty response"
        except httpx.HTTPError as e:
            _log(db, request, "/api/v2/ai/classify", 502, start, key.id, "Upstream error")
            last_error = f"{provider} upstream error"

    raise HTTPException(status.HTTP_502_BAD_GATEWAY, last_error)


@router.get("/osint/wayback-urls")
def wayback_urls(
    domain: str, request: Request, db: DBSession = Depends(get_db), current=Depends(get_current_admin),
    limit: int = 100, match_subdomains: bool = False, _rl=Depends(enforce_proxy_rate_limit),
):
    """
    Server-side proxy for the Wayback Machine CDX API, used by both
    runGAU() (match_subdomains=true, *.domain/*) and runWaybackUrls()
    (match_subdomains=false, domain/*) in the frontend.

    This exists because archive.org's CDX endpoint is called directly
    from the browser today and fails there with a generic "NetworkError"
    — inconsistent CORS support plus archive.org's own periodic
    instability, neither of which a browser can retry around or report a
    useful reason for. Proxying server-side removes the CORS dependency
    entirely and lets us classify *why* it failed instead of just
    surfacing "NetworkError".
    """
    url_pattern = f"*.{domain}/*" if match_subdomains else f"{domain}/*"
    start = time.monotonic()
    try:
        resp = httpx.get(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": url_pattern, "output": "json", "fl": "original", "collapse": "urlkey", "limit": limit},
            timeout=12,
        )
        _log(db, request, "/api/v2/osint/wayback-urls", resp.status_code, start, None)
        resp.raise_for_status()
        data = resp.json()
        urls = [row[0] for row in (data or [])[1:] if row and str(row[0]).startswith("http")]
        return {"urls": urls, "count": len(urls)}
    except httpx.HTTPError as e:
        code, msg = classify_httpx_exception(e, provider="Wayback Machine (archive.org)")
        _log(db, request, "/api/v2/osint/wayback-urls", 502, start, None, f"{code}: archive.org request failed")
        raise_diag(code, msg, log_detail=str(e))
    except (ValueError, KeyError, IndexError) as e:
        # archive.org returned something that wasn't the expected JSON array-of-rows shape
        _log(db, request, "/api/v2/osint/wayback-urls", 502, start, None, "invalid_response")
        raise_diag(DiagnosticCode.INVALID_RESPONSE, "Wayback Machine returned an unexpected response format.",
                    log_detail=str(e))


def _log(db, request: Request, endpoint: str, status_code: int, start: float, key_id: str, error: str | None = None):
    write_network_log(
        db,
        ip_address=request.client.host if request.client else None,
        method=request.method,
        endpoint=endpoint,
        status_code=status_code,
        response_time_ms=round((time.monotonic() - start) * 1000, 1),
        api_key_id=key_id,
        error_message=error,
    )
