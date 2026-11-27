import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from .database import SessionLocal
from .crud import write_network_log


class NetworkLoggingMiddleware(BaseHTTPMiddleware):
    """
    Logs every request that reaches the API (method, endpoint, status,
    latency, client IP). Never logs request/response bodies, headers, or
    query strings, so secrets in transit are never captured here.
    """

    async def dispatch(self, request: Request, call_next):
        start = time.monotonic()
        try:
            response = await call_next(request)
        except Exception:
            self._log(request, 500, start)
            raise
        # Avoid double-logging proxy endpoints, which log themselves with the
        # associated api_key_id for richer per-key reporting.
        if not request.url.path.startswith("/api/v2"):
            self._log(request, response.status_code, start)
        return response

    def _log(self, request: Request, status_code: int, start: float):
        db = SessionLocal()
        try:
            write_network_log(
                db,
                ip_address=request.client.host if request.client else None,
                method=request.method,
                endpoint=request.url.path,
                status_code=status_code,
                response_time_ms=round((time.monotonic() - start) * 1000, 1),
            )
        finally:
            db.close()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response
