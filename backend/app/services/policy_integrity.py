"""HMAC integrity protection for tenant security policies."""

import hashlib
import hmac
import json
from typing import Any

from app.core.config import settings


def policy_integrity_hash(
    *,
    name: str,
    policy_type: str,
    enabled: bool,
    enforcement_mode: str,
    config_json: dict[str, Any],
) -> str:
    payload = json.dumps(
        {
            "name": name,
            "policy_type": policy_type,
            "enabled": enabled,
            "enforcement_mode": enforcement_mode,
            "config_json": config_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def policy_integrity_matches(policy: Any) -> bool:
    expected = policy_integrity_hash(
        name=policy.name,
        policy_type=policy.policy_type.value,
        enabled=policy.enabled,
        enforcement_mode=policy.enforcement_mode.value,
        config_json=policy.config_json,
    )
    stored = policy.integrity_hash
    return bool(stored) and hmac.compare_digest(stored, expected)
