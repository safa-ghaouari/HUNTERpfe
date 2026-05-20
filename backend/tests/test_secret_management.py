from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from backend.schemas.connectors import ConnectorAuthProfileRead
from backend.schemas.enrichment import EnrichmentResultRead
from backend.services.secrets import (
    is_sensitive_key,
    sanitize_error_message,
    sanitize_headers_config,
    sanitize_secret_data,
)


def test_sensitive_key_detection_catches_common_secret_headers():
    assert is_sensitive_key("Authorization")
    assert is_sensitive_key("x-api-key")
    assert is_sensitive_key("client_secret")
    assert is_sensitive_key("private_key")
    assert not is_sensitive_key("public_key")


def test_sanitize_secret_data_redacts_nested_secret_like_keys():
    payload = {
        "headers": {
            "Authorization": "Bearer raw-token",
            "x-api-key": "abc123",
            "User-Agent": "hunter",
        },
        "credentials": {
            "private_key": "private",
            "preshared_key": "psk",
            "public_key": "public",
        },
        "credential_status": "configured",
        "vault_path": "secret/hunter/client-1/api",
    }

    sanitized = sanitize_secret_data(payload)

    assert sanitized["headers"]["Authorization"] == "[redacted]"
    assert sanitized["headers"]["x-api-key"] == "[redacted]"
    assert sanitized["headers"]["User-Agent"] == "hunter"
    assert sanitized["credentials"]["private_key"] == "[redacted]"
    assert sanitized["credentials"]["preshared_key"] == "[redacted]"
    assert sanitized["credentials"]["public_key"] == "public"
    assert sanitized["credential_status"] == "configured"
    assert sanitized["vault_path"] == "[redacted]"


def test_sanitize_error_message_redacts_bearer_and_query_tokens():
    message = "failed GET https://api.example.test?q=1&api_key=raw-token Authorization=Bearer abc.def"

    sanitized = sanitize_error_message(message)

    assert "raw-token" not in sanitized
    assert "abc.def" not in sanitized
    assert "api_key=[redacted]" in sanitized
    assert "Bearer [redacted]" in sanitized


def test_sanitize_headers_config_preserves_vault_references_and_masks_raw_values():
    headers = {
        "Authorization": "secret:bearer_token",
        "X-API-Key": "abcdef1234567890",
        "Accept": "application/json",
    }

    sanitized = sanitize_headers_config(headers)

    assert sanitized["Authorization"] == "secret:bearer_token"
    assert sanitized["X-API-Key"] == "abcd********7890"
    assert sanitized["Accept"] == "application/json"


def test_connector_auth_profile_read_sanitizes_header_config_without_secret_values():
    read = ConnectorAuthProfileRead(
        id=uuid4(),
        connector_id=uuid4(),
        auth_type="CUSTOM_HEADERS",
        vault_path="secret/hunter/client-1/custom",
        token_url=None,
        oauth_grant_type=None,
        headers_config={"Authorization": "Bearer raw-token", "X-Trace": "ok"},
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    assert "secret_values" not in ConnectorAuthProfileRead.model_fields
    assert read.headers_config["Authorization"] == "Bear********oken"
    assert read.headers_config["X-Trace"] == "ok"


def test_enrichment_result_read_sanitizes_result_and_raw_response_directly():
    read = EnrichmentResultRead(
        id=uuid4(),
        client_id=None,
        alert_id=None,
        correlation_finding_id=None,
        provider_id=None,
        observable_type="ip",
        observable_value="185.220.101.10",
        provider="Provider",
        status="success",
        score=None,
        malicious=None,
        confidence=None,
        summary=None,
        result={"headers": {"Authorization": "Bearer raw-token"}},
        raw_response={"api_key": "raw-secret", "safe": "ok"},
        error_message=None,
        created_at=datetime.now(timezone.utc),
    )

    assert read.result["headers"]["Authorization"] == "[redacted]"
    assert read.raw_response["api_key"] == "[redacted]"
    assert read.raw_response["safe"] == "ok"
