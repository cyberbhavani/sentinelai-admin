"""
Centralized diagnostic error handling for Phase 2 and any provider
integration under /api/v2. Phase 1's existing response shapes
(ApiKeyOut, DashboardSummary, etc.) are untouched — this module only
standardizes the *shape of error responses* for new/compatible routes,
so every consumer can tell these failure modes apart instead of seeing an
undifferentiated 503.

Each error carries:
  - an HTTP status code appropriate to the failure
  - a short machine-readable `code` the frontend can branch on
  - a human message safe to show a user (never includes secrets)
  - an internal `log_detail` written server-side only, with a request_id
    to correlate the two without exposing internals to the client
"""
import logging
import uuid
from dataclasses import dataclass

from fastapi import HTTPException, status

logger = logging.getLogger("diagnostics")


@dataclass
class DiagError:
    code: str
    http_status: int
    message: str


class DiagnosticCode:
    BACKEND_UNAVAILABLE = "backend_unavailable"
    AUTH_REQUIRED = "auth_required"
    AUTHZ_DENIED = "authz_denied"
    MISSING_CREDENTIALS = "missing_credentials"
    RATE_LIMITED = "rate_limited_or_quota_exhausted"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    NETWORK_OR_DNS = "network_or_dns_failure"
    TIMEOUT = "timeout"
    INVALID_RESPONSE = "invalid_upstream_response"
    INTERNAL = "internal_error"


_STATUS_FOR_CODE = {
    DiagnosticCode.BACKEND_UNAVAILABLE: status.HTTP_503_SERVICE_UNAVAILABLE,
    DiagnosticCode.AUTH_REQUIRED: status.HTTP_401_UNAUTHORIZED,
    DiagnosticCode.AUTHZ_DENIED: status.HTTP_403_FORBIDDEN,
    DiagnosticCode.MISSING_CREDENTIALS: status.HTTP_503_SERVICE_UNAVAILABLE,
    DiagnosticCode.RATE_LIMITED: status.HTTP_429_TOO_MANY_REQUESTS,
    DiagnosticCode.UPSTREAM_UNAVAILABLE: status.HTTP_502_BAD_GATEWAY,
    DiagnosticCode.NETWORK_OR_DNS: status.HTTP_502_BAD_GATEWAY,
    DiagnosticCode.TIMEOUT: status.HTTP_504_GATEWAY_TIMEOUT,
    DiagnosticCode.INVALID_RESPONSE: status.HTTP_502_BAD_GATEWAY,
    DiagnosticCode.INTERNAL: status.HTTP_500_INTERNAL_SERVER_ERROR,
}


def raise_diag(code: str, message: str, *, log_detail: str | None = None) -> None:
    """
    Raise a classified HTTPException.

    `detail` stays a plain string — same shape every existing Phase 1
    consumer already expects from `{"detail": "..."}` error bodies — so
    nothing that reads `response.json().detail` as text breaks. The
    diagnostic `code` and a short `request_id` are appended inside that
    same string instead of widening the JSON shape, so a user/admin can
    still correlate a client-visible error with the fuller server-side
    log line without the response contract changing shape.

    `log_detail` (optional, more verbose, may include things unsafe for
    the client) is written server-side only, tagged with the same
    request_id.
    """
    request_id = uuid.uuid4().hex[:12]
    if log_detail:
        logger.warning("[%s] code=%s detail=%s", request_id, code, log_detail)
    else:
        logger.info("[%s] code=%s message=%s", request_id, code, message)
    raise HTTPException(
        status_code=_STATUS_FOR_CODE.get(code, status.HTTP_500_INTERNAL_SERVER_ERROR),
        detail=f"{message} [{code}, ref:{request_id}]",
    )


def classify_httpx_exception(exc: Exception, *, provider: str) -> tuple[str, str]:
    """Map a low-level httpx exception to (DiagnosticCode, safe-message)."""
    import httpx

    if isinstance(exc, httpx.ConnectTimeout) or isinstance(exc, httpx.ReadTimeout):
        return DiagnosticCode.TIMEOUT, f"Request to {provider} timed out."
    if isinstance(exc, httpx.ConnectError):
        return DiagnosticCode.NETWORK_OR_DNS, f"Could not reach {provider} (DNS/network failure)."
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code == 401 or code == 403:
            return DiagnosticCode.MISSING_CREDENTIALS, f"{provider} rejected the configured credentials."
        if code == 429:
            return DiagnosticCode.RATE_LIMITED, f"{provider} rate-limited this request."
        if code >= 500:
            return DiagnosticCode.UPSTREAM_UNAVAILABLE, f"{provider} is currently unavailable."
        return DiagnosticCode.INVALID_RESPONSE, f"{provider} returned an unexpected error."
    return DiagnosticCode.UPSTREAM_UNAVAILABLE, f"{provider} request failed."
