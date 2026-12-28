"""Pluggable LLM provider abstraction supporting Cloud OpenAI-compatible APIs and local Ollama."""

import json
from typing import Any

import httpx

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("ai_provider")

_PROBE_TIMEOUT_SECONDS = 1.5


def _probe_openai_models(api_key: str) -> tuple[bool, list[str]]:
    try:
        res = httpx.get(
            f"{settings.OPENAI_BASE_URL.rstrip('/')}/models",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=_PROBE_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.warning(
            "OpenAI reachability probe failed",
            extra={"extra_fields": {"error": type(exc).__name__}},
        )
        return False, []

    if res.status_code != 200:
        logger.warning(
            "OpenAI reachability probe rejected",
            extra={"extra_fields": {"status_code": res.status_code}},
        )
        return False, []

    try:
        payload = res.json()
    except ValueError:
        return False, []

    raw_data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(raw_data, list):
        return True, []
    models = [
        str(item["id"])
        for item in raw_data
        if isinstance(item, dict) and item.get("id")
    ]
    return True, models


def get_ai_provider_status() -> dict[str, Any]:
    """Report honest configuration and reachability of configured LLM providers."""
    provider = settings.AI_PROVIDER.strip().lower()
    if provider == "ollama":
        reachable = False
        models: list[str] = []
        try:
            res = httpx.get(
                f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/tags",
                timeout=_PROBE_TIMEOUT_SECONDS,
            )
            if res.status_code == 200:
                reachable = True
                payload = res.json()
                raw_models = payload.get("models", []) if isinstance(payload, dict) else []
                models = [
                    str(item.get("name", ""))
                    for item in raw_models
                    if isinstance(item, dict) and item.get("name")
                ]
        except Exception as exc:
            logger.warning(
                "Ollama reachability probe failed",
                extra={"extra_fields": {"error": type(exc).__name__}},
            )
            reachable = False
        return {
            "provider": "ollama",
            "configured": True,
            "reachable": reachable,
            "model": settings.OLLAMA_MODEL,
            "available_models": models,
        }

    if provider == "openai":
        configured = bool(settings.OPENAI_API_KEY.strip())
        reachable = False
        models: list[str] = []
        if configured:
            reachable, models = _probe_openai_models(settings.OPENAI_API_KEY.strip())
        return {
            "provider": "openai",
            "configured": configured,
            "reachable": reachable,
            "model": settings.OPENAI_MODEL,
            "available_models": models,
        }

    return {
        "provider": "none",
        "configured": False,
        "reachable": False,
        "model": "deterministic_rule_engine",
    }


def invoke_structured_llm(system_prompt: str, user_prompt: str) -> tuple[dict[str, Any] | None, str]:
    """Invoke configured Cloud or local Ollama model for structured JSON advisory output.

    Returns (parsed_json_or_none, provider_label). Never throws on provider unavailability.
    """
    provider = settings.AI_PROVIDER.strip().lower()
    if provider == "ollama":
        try:
            resp = httpx.post(
                f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat",
                json={
                    "model": settings.OLLAMA_MODEL,
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                content = resp.json().get("message", {}).get("content", "")
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    return parsed, f"ollama:{settings.OLLAMA_MODEL}"
        except Exception as exc:
            logger.warning("Ollama inference fallback", extra={"extra_fields": {"error": str(exc)}})
        return None, "deterministic_fallback"

    if provider == "openai" and settings.OPENAI_API_KEY.strip():
        try:
            resp = httpx.post(
                f"{settings.OPENAI_BASE_URL.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY.strip()}"},
                json={
                    "model": settings.OPENAI_MODEL,
                    "response_format": {"type": "json_object"},
                    "temperature": 0.1,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    return parsed, f"openai:{settings.OPENAI_MODEL}"
        except Exception as exc:
            logger.warning("Cloud LLM inference fallback", extra={"extra_fields": {"error": str(exc)}})
        return None, "deterministic_fallback"

    return None, "deterministic_rule_engine"
