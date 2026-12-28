"""Reusable FastAPI security telemetry and attack-indicator middleware."""

import asyncio
import re
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Callable
from urllib.parse import unquote_plus

import httpx
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

_PATH_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e%2f)", re.IGNORECASE)
_INJECTION_URI_RE = re.compile(
    r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|<script\b|;\s*(cat|ls|whoami|curl|wget)\b)",
    re.IGNORECASE,
)


def inspect_request_security(
    *,
    method: str,
    path: str,
    query: str,
    status_code: int,
    response_headers: dict[str, str],
) -> list[dict[str, Any]]:
    """Inspect a single HTTP exchange for deterministic API security indicators."""
    indicators: list[dict[str, Any]] = []
    raw_target = f"{path}?{query}" if query else path
    combined_target = unquote_plus(raw_target)

    if _PATH_TRAVERSAL_RE.search(combined_target):
        indicators.append(
            {
                "kind": "path_traversal_indicator",
                "severity": "high",
                "method": method,
                "path": path,
                "status_code": status_code,
            }
        )
    if _INJECTION_URI_RE.search(combined_target):
        indicators.append(
            {
                "kind": "injection_indicator",
                "severity": "critical",
                "method": method,
                "path": path,
                "status_code": status_code,
            }
        )

    lower_headers = {k.lower(): v for k, v in response_headers.items()}
    if (
        lower_headers.get("access-control-allow-origin") == "*"
        and lower_headers.get("access-control-allow-credentials", "").lower() == "true"
    ):
        indicators.append(
            {
                "kind": "insecure_cors_wildcard_credentials",
                "severity": "high",
                "method": method,
                "path": path,
                "status_code": status_code,
            }
        )

    return indicators


class RaktrixSecurityMiddleware(BaseHTTPMiddleware):
    """Lightweight ASGI middleware collecting sanitized API security telemetry.

    Never sends Authorization headers, cookies, credentials, or raw request bodies.
    """

    def __init__(
        self,
        app: Any,
        *,
        control_plane_url: str = "",
        ingest_key: str = "",
        on_telemetry: Callable[[dict[str, Any]], None] | None = None,
        burst_window_seconds: int = 60,
        auth_failure_threshold: int = 5,
        probing_404_threshold: int = 10,
        max_tracked_clients: int = 4096,
    ) -> None:
        super().__init__(app)
        self._control_plane_url = control_plane_url.rstrip("/")
        self._ingest_key = ingest_key
        self._on_telemetry = on_telemetry
        self._window = burst_window_seconds
        self._auth_threshold = auth_failure_threshold
        self._probe_threshold = probing_404_threshold
        self._max_tracked_clients = max(1, int(max_tracked_clients))
        self._lock = Lock()
        self._auth_failures: dict[str, deque[float]] = defaultdict(deque)
        self._not_found_hits: dict[str, deque[float]] = defaultdict(deque)
        self._background_tasks: set[asyncio.Task[Any]] = set()

    def _record_and_check_burst(
        self,
        buckets: dict[str, deque[float]],
        key: str,
        threshold: int,
    ) -> int:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if key not in buckets and len(buckets) >= self._max_tracked_clients:
                stale_keys = [k for k, dq in buckets.items() if not dq or dq[-1] <= cutoff]
                for stale_key in stale_keys:
                    buckets.pop(stale_key, None)
                if len(buckets) >= self._max_tracked_clients:
                    oldest_key = min(
                        buckets,
                        key=lambda existing: (
                            buckets[existing][-1] if buckets[existing] else 0.0
                        ),
                    )
                    buckets.pop(oldest_key, None)
            dq = buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq) if len(dq) >= threshold else 0

    def _emit_http(self, payload: dict[str, Any]) -> None:
        if not self._control_plane_url or not self._ingest_key:
            return
        try:
            httpx.post(
                f"{self._control_plane_url}/api-security/telemetry/ingest",
                headers={"X-Raktrix-Ingest-Key": self._ingest_key},
                json=payload,
                timeout=1.5,
            )
        except Exception:
            # Never break customer request handling if telemetry transport fails.
            pass

    def _emit(self, payload: dict[str, Any]) -> None:
        if self._on_telemetry is not None:
            self._on_telemetry(payload)
            return
        self._emit_http(payload)

    def _schedule_emit(self, payload: dict[str, Any]) -> None:
        if self._on_telemetry is not None:
            self._on_telemetry(payload)
            return
        if not self._control_plane_url or not self._ingest_key:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(asyncio.to_thread(self._emit_http, payload))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path
        query = request.url.query or ""

        events: list[dict[str, Any]] = inspect_request_security(
            method=request.method,
            path=path,
            query=query,
            status_code=response.status_code,
            response_headers=dict(response.headers),
        )

        if response.status_code == 401:
            burst = self._record_and_check_burst(
                self._auth_failures, client_ip, self._auth_threshold
            )
            if burst:
                events.append(
                    {
                        "kind": "auth_failure_burst",
                        "severity": "high",
                        "method": request.method,
                        "path": path,
                        "status_code": 401,
                        "count": burst,
                    }
                )
        elif response.status_code == 403:
            events.append(
                {
                    "kind": "authorization_denied",
                    "severity": "medium",
                    "method": request.method,
                    "path": path,
                    "status_code": 403,
                }
            )
        elif response.status_code == 404:
            probe_burst = self._record_and_check_burst(
                self._not_found_hits, client_ip, self._probe_threshold
            )
            if probe_burst:
                events.append(
                    {
                        "kind": "endpoint_probing",
                        "severity": "medium",
                        "method": request.method,
                        "path": path,
                        "status_code": 404,
                        "count": probe_burst,
                    }
                )

        if events:
            self._schedule_emit(
                {
                    "request_count": 1,
                    "auth_failures": 1 if response.status_code == 401 else 0,
                    "source_ip": client_ip,
                    "indicators": events,
                }
            )
        return response
