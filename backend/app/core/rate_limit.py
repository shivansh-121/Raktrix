"""Rate limiting and HTTP security header middleware."""

import time
from collections import defaultdict, deque
from threading import Lock
from typing import Any

from fastapi import HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.core.config import settings
from app.core.client_ip import resolve_client_ip
from app.core.logging import get_logger

logger = get_logger("security_middleware")


class RateLimiter:
    """Fixed/sliding-window rate limiter with optional Redis backend."""

    def __init__(self, redis_url: str = "") -> None:
        self._lock = Lock()
        self._memory_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis_client: Any = None
        self._redis_enabled = False

        if redis_url:
            try:
                import redis

                client = redis.Redis.from_url(
                    redis_url,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    decode_responses=True,
                )
                client.ping()
                self._redis_client = client
                self._redis_enabled = True
            except Exception as exc:  # pragma: no cover - depends on external Redis
                logger.warning(
                    "Redis unavailable; falling back to in-memory rate limiter",
                    extra={"extra_fields": {"reason": str(exc)}},
                )

    @property
    def redis_active(self) -> bool:
        """Report whether Redis-backed rate limiting is live."""
        return self._redis_enabled

    def check_health(self) -> str:
        """Return honest Redis connection status."""
        if not settings.REDIS_URL:
            return "not_configured"
        if self._redis_client is None:
            return "unavailable"
        try:
            self._redis_client.ping()
            return "connected"
        except Exception:
            return "unavailable"

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Check whether a key is within the configured request limit."""
        if self._redis_enabled and self._redis_client is not None:
            try:
                window_slot = int(time.time() // window_seconds)
                redis_key = f"raktrix:rl:{key}:{window_slot}"
                count = int(self._redis_client.incr(redis_key))
                if count == 1:
                    self._redis_client.expire(redis_key, window_seconds)
                remaining = max(0, limit - count)
                return count <= limit, remaining
            except Exception:
                pass

        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._memory_buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                return False, 0
            bucket.append(now)
            return True, max(0, limit - len(bucket))

    def reset(self) -> None:
        """Clear in-memory and Redis rate limit buckets (intended for tests)."""
        with self._lock:
            self._memory_buckets.clear()
        if self._redis_enabled and self._redis_client is not None:
            try:
                keys = list(self._redis_client.scan_iter(match="raktrix:rl:*"))
                if keys:
                    self._redis_client.delete(*keys)
            except Exception:
                pass


rate_limiter = RateLimiter(settings.REDIS_URL)


def _client_ip(request: Request) -> str:
    return resolve_client_ip(request)


def rate_limit_auth(request: Request) -> None:
    """FastAPI dependency enforcing stricter rate limits on authentication endpoints."""
    key = f"auth:{_client_ip(request)}:{request.url.path}"
    allowed, _remaining = rate_limiter.allow(
        key,
        limit=settings.AUTH_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please try again shortly.",
        )


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP headers and baseline API rate limiting."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        remaining = settings.RATE_LIMIT_PER_MINUTE
        if request.method != "OPTIONS":
            client_key = f"api:{_client_ip(request)}"
            allowed, remaining = rate_limiter.allow(
                client_key,
                limit=settings.RATE_LIMIT_PER_MINUTE,
                window_seconds=60,
            )
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded"},
                )

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        if settings.ENVIRONMENT == "production":
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains"
            )
        if request.url.path.startswith(settings.API_V1_PREFIX):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'"
            )
        return response
