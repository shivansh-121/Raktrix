"""Ed25519 asymmetric config signing so customer agents reject unsigned configurations."""

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.core.config import settings


def _get_signing_private_key() -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"raktrix-agent-config:{settings.SECRET_KEY}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def get_config_public_key_b64() -> str:
    """Return the base64-encoded Ed25519 public key shared with enrolled agents."""
    pub_bytes = _get_signing_private_key().public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return base64.b64encode(pub_bytes).decode("ascii")


def canonicalize_config(config: dict[str, Any]) -> bytes:
    """Produce deterministic canonical JSON bytes for config signing and verification."""
    return json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_agent_config(config: dict[str, Any]) -> str:
    """Sign approved agent configuration with Ed25519 private key."""
    signature = _get_signing_private_key().sign(canonicalize_config(config))
    return base64.b64encode(signature).decode("ascii")
