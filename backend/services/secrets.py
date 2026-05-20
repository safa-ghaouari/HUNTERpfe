"""Secret masking and sanitization helpers.

This module is deliberately dependency-free so it can be used by schemas,
routes, connector code, evidence builders, and tests without pulling in Vault
or database state. It never tries to detect every secret value by content; it
redacts secret-looking keys and common header/query-token patterns.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[redacted]"

_SENSITIVE_EXACT_KEYS = {
    "apikey",
    "api-key",
    "authkey",
    "key",
    "xapikey",
    "x-api-key",
}
_SAFE_METADATA_KEYS = {
    "credential_status",
}
_SENSITIVE_KEY_MARKERS = (
    "authorization",
    "bearer",
    "certificate",
    "clientsecret",
    "client_secret",
    "cookie",
    "credential",
    "jwt",
    "password",
    "privatekey",
    "private_key",
    "preshared",
    "secret",
    "setcookie",
    "token",
    "vaultpath",
    "vault_path",
)
_SAFE_SECRET_REFERENCES = ("secret:", "vault:")

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_BASIC_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9._~+/=-]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|auth[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|password|private[_-]?key|preshared[_-]?key|token|secret"
    r")=([^&\s]+)"
)


def _normalized_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).strip().lower())


def is_sensitive_key(key: Any) -> bool:
    """Return True when a dict key/header name should not expose its value."""
    key_text = str(key).strip().lower()
    if key_text in _SAFE_METADATA_KEYS:
        return False
    normalized = _normalized_key(key_text)
    return (
        key_text in _SENSITIVE_EXACT_KEYS
        or normalized in _SENSITIVE_EXACT_KEYS
        or any(marker in key_text or marker in normalized for marker in _SENSITIVE_KEY_MARKERS)
    )


def is_safe_secret_reference(value: Any) -> bool:
    return isinstance(value, str) and value.lower().startswith(_SAFE_SECRET_REFERENCES)


def mask_secret(value: str | None) -> str | None:
    """Mask a single secret while preserving enough shape for operators."""
    if value is None or value == "":
        return value
    if len(value) <= 8:
        return "********"
    return f"{value[:4]}********{value[-4:]}"


def sanitize_error_message(message: Any) -> str:
    """Redact common secret patterns from exception/error text."""
    text = str(message)
    text = _BEARER_RE.sub("Bearer [redacted]", text)
    text = _BASIC_RE.sub("Basic [redacted]", text)
    text = _KV_SECRET_RE.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    return text


def sanitize_secret_data(value: Any, *, max_list_items: int = 50) -> Any:
    """Recursively redact secret-like keys in dict/list payloads."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            key_lower = key_text.strip().lower()
            if key_lower == "credential_status":
                sanitized[key_text] = sanitize_secret_data(item, max_list_items=max_list_items)
                continue
            if key_lower == "credentials" and isinstance(item, (dict, list)):
                sanitized[key_text] = sanitize_secret_data(item, max_list_items=max_list_items)
                continue
            if is_sensitive_key(key_text):
                sanitized[key_text] = item if is_safe_secret_reference(item) else REDACTED
            else:
                sanitized[key_text] = sanitize_secret_data(item, max_list_items=max_list_items)
        return sanitized
    if isinstance(value, list):
        return [sanitize_secret_data(item, max_list_items=max_list_items) for item in value[:max_list_items]]
    if isinstance(value, str):
        return sanitize_error_message(value)
    return value


def sanitize_headers_config(headers_config: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return header config with raw secret-looking values masked.

    `secret:<vault-key>` and `vault:<path-key>` references are operational
    metadata, not raw values, so they are preserved.
    """
    if headers_config is None:
        return None
    sanitized: dict[str, Any] = {}
    for key, value in headers_config.items():
        if is_sensitive_key(key):
            if is_safe_secret_reference(value):
                sanitized[str(key)] = value
            else:
                sanitized[str(key)] = mask_secret(str(value)) if value is not None else None
        else:
            sanitized[str(key)] = sanitize_secret_data(value)
    return sanitized


def mask_mapping(data: dict[str, Any]) -> dict[str, Any]:
    return sanitize_headers_config(data) or {}
