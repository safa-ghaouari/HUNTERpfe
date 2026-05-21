from __future__ import annotations

import pytest

from backend.services.health import (
    STATUS_DEGRADED,
    STATUS_MISCONFIGURED,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    _http_component,
    aggregate_status,
    components_to_legacy_services,
    health_component,
)


def test_health_component_sanitizes_secret_details():
    component = health_component(
        name="Vault",
        status=STATUS_UNAVAILABLE,
        message="Authorization=Bearer raw-token",
        details={
            "vault_path": "secret/hunter/provider",
            "headers": {"Authorization": "Bearer raw-token", "X-Trace": "ok"},
            "url": "https://example.test/api?api_key=raw-key",
        },
    )

    assert component["message"] == "Authorization=Bearer [redacted]"
    assert component["details"]["vault_path"] == "[redacted]"
    assert component["details"]["headers"]["Authorization"] == "[redacted]"
    assert component["details"]["headers"]["X-Trace"] == "ok"
    assert "raw-key" not in component["details"]["url"]


def test_aggregate_status_unavailable_for_required_failure():
    components = {
        "backend": health_component(name="Backend", status=STATUS_OK, message="ok", required=True),
        "database": health_component(
            name="Database",
            status=STATUS_UNAVAILABLE,
            message="down",
            required=True,
        ),
    }

    assert aggregate_status(components) == STATUS_UNAVAILABLE


def test_aggregate_status_degraded_for_optional_failure():
    components = {
        "backend": health_component(name="Backend", status=STATUS_OK, message="ok", required=True),
        "elasticsearch": health_component(
            name="Elasticsearch",
            status=STATUS_UNAVAILABLE,
            message="down",
            required=False,
        ),
    }

    assert aggregate_status(components) == STATUS_DEGRADED


def test_legacy_services_map_structured_statuses():
    components = {
        "backend": health_component(name="Backend", status=STATUS_OK, message="ok", required=True),
        "vault": health_component(name="Vault", status=STATUS_MISCONFIGURED, message="missing", required=False),
    }

    services = components_to_legacy_services(components)

    assert services[0]["status"] == "ok"
    assert services[1]["status"] == "warn"


@pytest.mark.asyncio
async def test_http_component_uses_configured_tls_verification(monkeypatch):
    captured: dict = {}

    class Response:
        status_code = 200

    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("backend.services.health.requests.get", fake_get)

    key, component = await _http_component(
        key="elasticsearch",
        name="Elasticsearch",
        url="https://elasticsearch:9200/_cluster/health",
        category="search",
        verify="/app/certs/ca/ca.crt",
    )

    assert key == "elasticsearch"
    assert component["status"] == STATUS_OK
    assert captured["verify"] == "/app/certs/ca/ca.crt"
