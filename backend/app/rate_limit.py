import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status


class SlidingWindowLimiter:
    """
    Minimal in-memory sliding-window rate limiter, keyed by client IP.
    Good enough for a single-process local/self-hosted deployment; swap for
    a Redis-backed limiter if you run multiple workers/instances.
    """

    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str):
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window_seconds:
            q.popleft()
        if len(q) >= self.max_requests:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests — slow down.")
        q.append(now)


login_limiter = SlidingWindowLimiter(max_requests=10, window_seconds=60)
proxy_limiter = SlidingWindowLimiter(max_requests=120, window_seconds=60)


def _client_key(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    return (fwd.split(",")[0].strip() if fwd else request.client.host) if request.client else "unknown"


def enforce_login_rate_limit(request: Request):
    login_limiter.check(_client_key(request))


def enforce_proxy_rate_limit(request: Request):
    proxy_limiter.check(_client_key(request))
