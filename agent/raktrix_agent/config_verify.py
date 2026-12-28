"""Ed25519 signature verification rejecting unsigned or tampered configurations."""

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_signed_config(
    config: dict[str, Any],
    signature_b64: str | None,
    public_key_b64: str,
) -> bool:
    """Verify Ed25519 signature over canonical JSON configuration."""
    if not signature_b64 or not public_key_b64 or not isinstance(config, dict):
        return False
    if config.get("upload_source_code") is True or config.get("allow_remote_shell") is True:
        # Agent enforces local safety invariants regardless of payload flags.
        return False
    try:
        pub_bytes = base64.b64decode(public_key_b64)
        sig_bytes = base64.b64decode(signature_b64)
        canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False
