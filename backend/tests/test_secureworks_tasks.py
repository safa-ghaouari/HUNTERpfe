"""Tests for Secureworks task fixes:

1. Missing per-client config → immediate SecureworksAuthError (no global fallback)
2. Sanitized error messages (no credentials leaked in logs/DB)
3. tenant_id propagated to SecureworksClient and passed as rn in alerts query
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4


# ---------------------------------------------------------------------------
# Priority 1: no global fallback — SecureworksAuthError on missing config
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_missing_config_raises_auth_error_immediately():
    """When a client has no SecureworksConfig, the task must raise immediately.

    Previously the code fell back to global settings credentials, which would
    use *another* client's credentials — a hard MSSP tenant isolation violation.
    """
    from backend.services.secureworks.client import SecureworksAuthError

    fake_client_id = str(uuid4())

    # Session returns None for both SecureworksConfig and Client lookups
    mock_session = AsyncMock()
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = None
    mock_session.execute.return_value = mock_result
    mock_session.get.return_value = None
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=False)

    with patch("backend.tasks.secureworks_tasks.AsyncSessionLocal", return_value=mock_session):
        from backend.tasks.secureworks_tasks import _get_sw_client_and_config

        with pytest.raises(SecureworksAuthError) as exc_info:
            await _get_sw_client_and_config(fake_client_id)

    assert fake_client_id in str(exc_info.value)
    assert "no active Secureworks configuration" in str(exc_info.value)


@pytest.mark.asyncio
async def test_valid_config_returns_client_and_config():
    """When a valid SecureworksConfig exists, a client is built from it."""
    from backend.models.secureworks import SecureworksConfig

    fake_client_id = str(uuid4())
    config = SecureworksConfig(
        client_id=fake_client_id,
        enabled=True,
        region="US1",
        secureworks_client_id="test-id",
        secureworks_client_secret="test-secret",
        tenant_id=None,
    )

    mock_session = AsyncMock()
    integration_result = MagicMock()
    integration_result.scalar_one_or_none.return_value = None
    legacy_result = MagicMock()
    legacy_result.scalar_one_or_none.return_value = config
    mock_session.execute.side_effect = [integration_result, legacy_result]
    mock_session.get.return_value = None
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=False)

    with (
        patch("backend.tasks.secureworks_tasks.AsyncSessionLocal", return_value=mock_session),
        patch("backend.tasks.secureworks_tasks.read_secret", return_value={}),
    ):
        from backend.tasks.secureworks_tasks import _get_sw_client_and_config
        sw_client, returned_config = await _get_sw_client_and_config(fake_client_id)

    assert returned_config is config
    assert sw_client is not None
    assert sw_client.client_id == "test-id"


# ---------------------------------------------------------------------------
# Priority 2: tenant scoping — tenant_id → rn variable in alerts query
# ---------------------------------------------------------------------------


def test_secureworks_client_stores_tenant_id():
    """SecureworksClient must expose tenant_id as an attribute."""
    from backend.services.secureworks.client import SecureworksClient

    client = SecureworksClient(
        client_id="cid",
        client_secret="csec",
        tenant_id="tenant:abc123",
        allow_demo=True,
        mode="demo",
    )
    assert client.tenant_id == "tenant:abc123"


def test_tenant_id_none_by_default():
    """tenant_id defaults to None when not provided."""
    from backend.services.secureworks.client import SecureworksClient

    client = SecureworksClient(
        client_id="cid",
        client_secret="csec",
        allow_demo=True,
        mode="demo",
    )
    assert client.tenant_id is None


def test_build_client_from_config_passes_tenant_id():
    """build_client_from_config propagates config.tenant_id to the client."""
    from backend.models.secureworks import SecureworksConfig
    from backend.services.secureworks.client import build_client_from_config

    config = SecureworksConfig(
        client_id=uuid4(),
        enabled=True,
        region="EU1",
        secureworks_client_id="cid",
        secureworks_client_secret="csec",
        tenant_id="tenant:eu-client-99",
    )

    sw_client = build_client_from_config(config, allow_demo=True)
    assert sw_client.tenant_id == "tenant:eu-client-99"
    assert sw_client.region == "EU1"


def test_graphql_query_includes_tenant_context_header_when_set(monkeypatch):
    """graphql_query must send X-Tenant-Context header when tenant_id is set."""
    from unittest.mock import MagicMock, patch
    from backend.services.secureworks.client import SecureworksClient

    client = SecureworksClient(
        client_id="cid",
        client_secret="csec",
        tenant_id="tenant-abc-123",
        mode="live",
    )
    # Inject a fake token so authenticate() is not called
    client._access_token = "fake-token"
    client._token_expires_at = float("inf")

    captured_headers: dict = {}
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"data": {"result": True}}

    def fake_post(url, *, json=None, headers=None, timeout=None):
        captured_headers.update(headers or {})
        return mock_response

    monkeypatch.setattr(client._session, "post", fake_post)

    client.graphql_query("query { dummy }")
    assert captured_headers.get("X-Tenant-Context") == "tenant-abc-123"


def test_graphql_query_omits_tenant_context_header_when_not_set(monkeypatch):
    """graphql_query must NOT include X-Tenant-Context when tenant_id is None."""
    from unittest.mock import MagicMock
    from backend.services.secureworks.client import SecureworksClient

    client = SecureworksClient(
        client_id="cid",
        client_secret="csec",
        mode="live",
    )
    client._access_token = "fake-token"
    client._token_expires_at = float("inf")

    captured_headers: dict = {}
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"data": {}}

    def fake_post(url, *, json=None, headers=None, timeout=None):
        captured_headers.update(headers or {})
        return mock_response

    monkeypatch.setattr(client._session, "post", fake_post)

    client.graphql_query("query { dummy }")
    assert "X-Tenant-Context" not in captured_headers


def test_search_detections_submits_native_cql_query(monkeypatch):
    from backend.services.secureworks.client import SecureworksClient

    client = SecureworksClient(
        client_id="cid",
        client_secret="csec",
        mode="live",
    )
    captured: dict = {}

    def fake_graphql_query(query, variables=None):
        captured["variables"] = variables
        return {
            "alertsServiceSearch": {
                "alerts": {
                    "list": [{
                        "id": "alert-native-1",
                        "status": "OPEN",
                        "metadata": {
                            "title": "PowerShell Encoded Command",
                            "description": "Encoded command detected",
                            "severity": 0.9,
                            "confidence": 0.8,
                        },
                    }]
                }
            }
        }

    monkeypatch.setattr(client, "graphql_query", fake_graphql_query)

    rows = client.search_detections(
        "FROM detection WHERE title CONTAINS 'powershell' earliest=-1d",
        limit=10,
    )

    assert captured["variables"]["in"]["cql_query"].startswith("FROM detection")
    assert captured["variables"]["in"]["limit"] == 10
    assert rows[0]["id"] == "alert-native-1"
    assert rows[0]["headline"] == "PowerShell Encoded Command"
    assert rows[0]["severity"]["value"] == "critical"


# ---------------------------------------------------------------------------
# Priority 4: sanitized error messages
# ---------------------------------------------------------------------------


def test_sanitize_error_message_strips_bearer_tokens():
    """sanitize_error_message must redact Bearer tokens from exception strings."""
    from backend.services.secrets import sanitize_error_message

    raw = "Auth failed: Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig — 401"
    sanitized = sanitize_error_message(raw)
    assert "eyJhbGciOiJSUzI1NiJ9" not in sanitized
    assert "[redacted]" in sanitized


def test_sanitize_error_message_strips_client_secret():
    """sanitize_error_message must redact client_secret= query params."""
    from backend.services.secrets import sanitize_error_message

    raw = "Request failed: client_secret=super-secret-value&grant_type=client_credentials"
    sanitized = sanitize_error_message(raw)
    assert "super-secret-value" not in sanitized
    assert "[redacted]" in sanitized


def test_sanitize_error_message_leaves_safe_text_intact():
    """sanitize_error_message must not redact benign error text."""
    from backend.services.secrets import sanitize_error_message

    raw = "Connection timeout after 30s — host api.ctpx.secureworks.com unreachable"
    assert sanitize_error_message(raw) == raw


# ---------------------------------------------------------------------------
# Priority 5: legacy module emits DeprecationWarning
# ---------------------------------------------------------------------------


def test_legacy_client_import_warns():
    """Importing the legacy secureworks_client module must emit DeprecationWarning."""
    import importlib
    import sys

    # Remove cached module to force re-import
    sys.modules.pop("backend.services.secureworks._legacy_client", None)

    with pytest.warns(DeprecationWarning, match="deprecated"):
        importlib.import_module("backend.services.secureworks._legacy_client")

    # Restore so other tests aren't affected
    sys.modules.pop("backend.services.secureworks._legacy_client", None)
