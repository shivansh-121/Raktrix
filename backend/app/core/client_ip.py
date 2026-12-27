"""Trusted-proxy-aware client IP resolution."""

from ipaddress import ip_address, ip_network

from fastapi import Request

from app.core.config import settings


def _is_trusted(peer: str) -> bool:
    try:
        address = ip_address(peer)
    except ValueError:
        return False
    return _in_trusted_cidr(address)


def _in_trusted_cidr(address: object) -> bool:
    for cidr in settings.TRUSTED_PROXY_CIDRS:
        try:
            if address in ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def resolve_client_ip(request: Request) -> str:
    """Return the direct peer IP, or the nearest untrusted forwarded IP."""
    peer = request.client.host if request.client else "unknown"
    if peer == "unknown" or not _is_trusted(peer):
        return peer

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer

    chain = [item.strip() for item in forwarded.split(",") if item.strip()]
    for candidate in reversed(chain):
        try:
            address = ip_address(candidate)
        except ValueError:
            continue
        if not _in_trusted_cidr(address):
            return str(address)
    return peer
