"""Backend & API security analysis, SSRF-safe header auditing, and telemetry ingestion."""

import ipaddress
import secrets
import ssl
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
import httpcore
from httpcore._backends.sync import SyncBackend

from app.core.logging import redact_sensitive_data
from app.core.security import hash_token
from app.models.backend_service import BackendService, BackendServiceStatus
from app.models.security_telemetry import (
    EventSeverity,
    SecurityEvent,
    SecurityEventDomain,
)

_RECOMMENDED_SECURITY_HEADERS = (
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "strict-transport-security",
)


def generate_service_ingest_key() -> tuple[str, str, str]:
    """Generate a scoped API telemetry key -> (raw_key, sha256_hash, prefix)."""
    raw = f"rk_api_{secrets.token_urlsafe(32)}"
    return raw, hash_token(raw), raw[:14]


def _resolve_public_service_url(raw_url: str) -> tuple[str, str, str]:
    """Validate a URL and resolve its hostname once to a public IP."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url must be a valid http:// or https:// URL")

    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "metadata.google.internal"):
        raise ValueError("Refusing loopback or metadata host to prevent SSRF")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Unable to resolve service hostname") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if not ip_obj.is_global:
            raise ValueError("Refusing non-public IP address (SSRF guard)")
        resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        raise ValueError("Unable to resolve service hostname")
    return raw_url.strip().rstrip("/"), host, resolved_ips[0]


def validate_public_service_url(raw_url: str) -> str:
    """Validate HTTP(S) URL and block SSRF attempts against non-public targets."""
    safe_url, _host, _resolved_ip = _resolve_public_service_url(raw_url)
    return safe_url


class _PinnedNetworkBackend(SyncBackend):
    """Connect an original hostname to one previously validated IP address."""

    def __init__(self, host_to_ip: dict[str, str]) -> None:
        super().__init__()
        self._host_to_ip = host_to_ip

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any | None = None,
    ) -> Any:
        pinned_ip = self._host_to_ip.get(host.lower())
        if pinned_ip is None:
            raise httpcore.ConnectError("Hostname is not pinned by the SSRF guard")
        return super().connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class _PinnedHTTPTransport(httpx.HTTPTransport):
    """HTTP transport that pins DNS resolution to a validated public IP."""

    def __init__(self, host: str, resolved_ip: str) -> None:
        super().__init__(verify=True, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=10,
            max_keepalive_connections=10,
            keepalive_expiry=5.0,
            network_backend=_PinnedNetworkBackend({host: resolved_ip}),
        )


def audit_backend_service_headers(service: BackendService) -> dict[str, Any]:
    """Run an SSRF-checked HTTP header and CORS posture audit against service.base_url."""
    try:
        safe_url, host, resolved_ip = _resolve_public_service_url(service.base_url)
    except ValueError as exc:
        posture = {"status": "blocked_by_ssrf_guard", "reason": str(exc)}
        service.security_posture_json = posture
        return posture

    try:
        transport = _PinnedHTTPTransport(host, resolved_ip)
        with httpx.Client(transport=transport, trust_env=False) as client:
            resp = client.get(
                safe_url,
                timeout=4.0,
                follow_redirects=False,
            )
        lower = {k.lower(): v for k, v in resp.headers.items()}
        missing = [h for h in _RECOMMENDED_SECURITY_HEADERS if h not in lower]
        insecure_cors = (
            lower.get("access-control-allow-origin") == "*"
            and lower.get("access-control-allow-credentials", "").lower() == "true"
        )
        posture = {
            "status": "audited",
            "http_status": resp.status_code,
            "missing_headers": missing,
            "insecure_cors_wildcard_credentials": insecure_cors,
            "audited_at": datetime.now(timezone.utc).isoformat(),
        }
        service.security_posture_json = posture
        return posture
    except Exception as exc:
        posture = {
            "status": "unreachable",
            "error": str(exc)[:180],
            "audited_at": datetime.now(timezone.utc).isoformat(),
        }
        service.security_posture_json = posture
        return posture


def process_api_telemetry_batch(
    service: BackendService,
    *,
    request_count: int,
    auth_failures: int,
    source_ip: str | None,
    actor: str | None,
    indicators: list[dict[str, Any]],
) -> list[SecurityEvent]:
    """Update service metrics and emit deterministic SecurityEvent detections."""
    now = datetime.now(timezone.utc)
    service.request_volume_total += max(0, request_count)
    service.auth_failures_total += max(0, auth_failures)
    service.last_telemetry_at = now
    service.status = BackendServiceStatus.ACTIVE

    emitted: list[SecurityEvent] = []
    for indicator in indicators:
        kind = str(indicator.get("kind") or "api_anomaly")
        path = str(indicator.get("path") or "/")
        method = str(indicator.get("method") or "GET")
        status_code = indicator.get("status_code")

        severity_map = {
            "injection_indicator": EventSeverity.CRITICAL,
            "path_traversal_indicator": EventSeverity.HIGH,
            "insecure_cors_wildcard_credentials": EventSeverity.HIGH,
            "auth_failure_burst": EventSeverity.HIGH,
            "authorization_denied": EventSeverity.MEDIUM,
            "endpoint_probing": EventSeverity.MEDIUM,
            "idor_risk": EventSeverity.HIGH,
        }
        sev = severity_map.get(kind, EventSeverity.MEDIUM)
        title_map = {
            "injection_indicator": f"API injection indicator on {method} {path}",
            "path_traversal_indicator": f"Path traversal attempt on {method} {path}",
            "insecure_cors_wildcard_credentials": f"Insecure CORS wildcard + credentials on {path}",
            "auth_failure_burst": f"Authentication failure burst on {service.name}",
            "authorization_denied": f"Repeated authorization failure on {method} {path}",
            "endpoint_probing": f"Endpoint enumeration (404 burst) on {service.name}",
            "idor_risk": f"Potential IDOR / broken object access on {method} {path}",
        }
        emitted.append(
            SecurityEvent(
                organization_id=service.organization_id,
                asset_id=service.asset_id,
                source_domain=SecurityEventDomain.API,
                event_type=f"api.{kind}",
                severity=sev,
                detection_source="fastapi_middleware",
                title=title_map.get(kind, f"API security signal ({kind}) on {service.name}")[:255],
                description=(
                    f"Middleware indicator '{kind}' observed for {method} {path} "
                    f"(HTTP {status_code or 'n/a'})."
                ),
                actor=actor,
                source_ip=source_ip,
                raw_summary_redacted=redact_sensitive_data(
                    {
                        "service": service.name,
                        "method": method,
                        "path": path,
                        "status_code": status_code,
                        "indicator": indicator,
                    }
                ),
                occurred_at=now,
            )
        )
    return emitted
