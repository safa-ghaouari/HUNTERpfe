"""Pure backend unit tests for Phase 23 testing hardening.

These tests are intentionally safe to run with:

    pytest --noconftest backend/tests/test_phase23_backend_unit.py

They avoid the project-wide database fixtures, Docker services, Redis, Vault,
and real external providers.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from backend.connectors.auth import ConnectorAuthHandler
from backend.connectors.builtin.openvas import OpenVASConnector
from backend.connectors.builtin.secureworks import SecureworksConnector
from backend.connectors.errors import ConnectorAuthError, ConnectorMappingError, ConnectorSecretError
from backend.connectors.generic import rest_api as rest_api_module
from backend.connectors.generic.rest_api import GenericRestConnector
from backend.connectors.mapping import apply_field_mappings, extract_value
from backend.models.enums import AlertStatus, ReportStatus, ReportType, Severity
from backend.schemas.alert_triage import AlertClientRead
from backend.schemas.auth import TokenResponse
from backend.schemas.connectors import (
    ConnectorAuthProfileRead,
    ConnectorEndpointRead,
    ConnectorRunRead,
    ConnectorRunResponse,
)
from backend.schemas.enrichment import EnrichmentResultRead
from backend.schemas.report import ReportClientRead
from backend.schemas.vpn import VPNConnectionRead
from backend.services.retention import RetentionError, validate_retention_confirmation


def _now() -> datetime:
    return datetime(2026, 5, 8, 12, 0, tzinfo=timezone.utc)


def _connector(base_url: str | None = "https://api.example.test") -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        environment_id=uuid4(),
        environment=SimpleNamespace(
            client_id=uuid4(),
            client=SimpleNamespace(api_key_vault_path=None),
        ),
        base_url=base_url,
        vault_path=None,
    )


def _auth_profile(auth_type: str, headers_config: dict | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        auth_type=auth_type,
        vault_path=None,
        token_url=None,
        oauth_grant_type=None,
        headers_config=headers_config,
    )


def test_token_response_schema_does_not_include_password_fields() -> None:
    response = TokenResponse.model_validate(
        {
            "access_token": "access-token-value",
            "token_type": "bearer",
            "role": "admin",
            "user": {
                "id": uuid4(),
                "email": "soc@example.test",
                "role": "admin",
                "client_id": None,
                "is_active": True,
                "password": "should-be-ignored",
                "hashed_password": "should-be-ignored",
            },
        }
    )

    dumped = response.model_dump()
    assert "password" not in dumped["user"]
    assert "hashed_password" not in dumped["user"]


def test_connector_auth_profile_read_sanitizes_headers_and_omits_secret_values() -> None:
    profile = ConnectorAuthProfileRead.model_validate(
        {
            "id": uuid4(),
            "connector_id": uuid4(),
            "auth_type": "CUSTOM_HEADERS",
            "vault_path": "secret/data/hunter/connectors/acme",
            "token_url": None,
            "oauth_grant_type": None,
            "headers_config": {
                "Authorization": "Bearer raw-token-value",
                "X-API-Key": "raw-api-key-value",
                "X-Secret-Ref": "secret:api_key",
                "X-Tenant": "acme",
            },
            "secret_values": {"api_key": "raw-api-key-value"},
            "created_at": _now(),
            "updated_at": _now(),
        }
    )

    dumped = profile.model_dump()
    assert "secret_values" not in dumped
    assert dumped["headers_config"]["Authorization"] != "Bearer raw-token-value"
    assert dumped["headers_config"]["X-API-Key"] != "raw-api-key-value"
    assert dumped["headers_config"]["X-Secret-Ref"] == "secret:api_key"
    assert dumped["headers_config"]["X-Tenant"] == "acme"


def test_connector_endpoint_read_redacts_secret_like_config_values() -> None:
    endpoint = ConnectorEndpointRead.model_validate(
        {
            "id": uuid4(),
            "connector_id": uuid4(),
            "data_type": "alerts",
            "method": "GET",
            "path": "/alerts",
            "query_params": {"api_key": "raw-key", "page": 1},
            "body_template": {"nested": {"Authorization": "Bearer raw-token"}},
            "response_data_path": "$.items",
            "pagination_type": "page_limit",
            "pagination_config": {"token": "raw-cursor-token", "limit": 100},
            "schedule_interval": None,
            "enabled": True,
            "created_at": _now(),
            "updated_at": _now(),
        }
    )

    dumped = endpoint.model_dump()
    assert dumped["query_params"]["api_key"] == "[redacted]"
    assert dumped["query_params"]["page"] == 1
    assert dumped["body_template"]["nested"]["Authorization"] == "[redacted]"
    assert dumped["pagination_config"]["token"] == "[redacted]"


def test_connector_run_responses_sanitize_error_messages() -> None:
    message = "request failed Authorization: Bearer abc123 password=supersecret"
    response = ConnectorRunResponse(
        status="error",
        connector_id=str(uuid4()),
        connector_run_id=str(uuid4()),
        records_collected=0,
        records_normalized=0,
        records_failed=1,
        error_message=message,
    )
    run = ConnectorRunRead.model_validate(
        {
            "id": uuid4(),
            "connector_id": uuid4(),
            "started_at": _now(),
            "finished_at": None,
            "status": "failed",
            "records_collected": 0,
            "records_normalized": 0,
            "records_failed": 1,
            "error_message": message,
            "created_by": None,
        }
    )

    assert "abc123" not in response.error_message
    assert "supersecret" not in response.error_message
    assert "abc123" not in run.error_message
    assert "supersecret" not in run.error_message


def test_connector_auth_handler_missing_credentials_raises_clean_error() -> None:
    handler = ConnectorAuthHandler(auth_type="BEARER_TOKEN")

    with pytest.raises(ConnectorSecretError, match="Connector credentials are missing or invalid"):
        handler.build()


def test_connector_auth_handler_custom_headers_uses_secret_references() -> None:
    handler = ConnectorAuthHandler(
        auth_type="CUSTOM_HEADERS",
        headers_config={"X-API-Key": "secret:api_key", "X-Tenant": "acme"},
        fallback_secret={"api_key": "raw-key-value"},
    )

    auth = handler.build()

    assert auth.headers["X-API-Key"] == "raw-key-value"
    assert auth.headers["X-Tenant"] == "acme"


def test_field_mapping_extracts_nested_values_and_transform_rules() -> None:
    raw = {"events": [{"severity": "4", "host": {"name": "PC-01"}}]}
    mapped = apply_field_mappings(
        raw,
        [
            {"source_field": "$.events[0].host.name", "target_field": "hostname", "required": True},
            {
                "source_field": "$.events[0].severity",
                "target_field": "severity",
                "transform_rule": {"4": "critical"},
                "required": True,
            },
        ],
    )

    assert extract_value(raw, "$.events[0].host.name") == "PC-01"
    assert mapped["hostname"] == "PC-01"
    assert mapped["severity"] == "critical"
    assert mapped["raw_event"] == raw


def test_field_mapping_required_missing_field_raises_clean_error() -> None:
    with pytest.raises(ConnectorMappingError, match="Required field is missing"):
        apply_field_mappings(
            {"event": {"id": "1"}},
            [{"source_field": "$.event.hostname", "target_field": "hostname", "required": True}],
        )


def test_generic_rest_missing_base_url_returns_clean_error() -> None:
    connector = GenericRestConnector(connector=_connector(base_url=None), template=None)

    result = connector.test_connection()

    assert result == {"status": "error", "message": "Connector base_url is required"}


def test_generic_rest_unauthorized_response_does_not_echo_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        status_code = 401

    monkeypatch.setattr(rest_api_module.requests, "get", lambda *args, **kwargs: Response())
    connector = GenericRestConnector(
        connector=_connector(),
        template=None,
        auth_profile=_auth_profile("BEARER_TOKEN"),
        fallback_secret={"token": "raw-token-value"},
    )

    result = connector.test_connection()

    assert result["status"] == "error"
    assert result["message"] == "Connector credentials are missing or invalid"
    assert "raw-token-value" not in result["message"]


def test_secureworks_missing_credentials_raises_clean_connector_error() -> None:
    connector = SecureworksConnector(connector=_connector(), template=None, legacy_config=None)

    with pytest.raises(ConnectorAuthError, match="Connector credentials are missing or invalid"):
        connector._client()


def test_openvas_unavailable_when_python_gvm_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    import backend.connectors.builtin.openvas as openvas_module

    monkeypatch.setattr(openvas_module, "_gmp_available", lambda: False)
    connector = OpenVASConnector(connector=_connector(base_url="https://openvas.example.test:9390"), template=None)

    result = connector.test_connection()

    assert result["status"] == "error"
    assert "python-gvm is not installed" in result["message"]


def test_openvas_finding_parser_extracts_cve_cvss_host_port_and_service() -> None:
    connector = OpenVASConnector(connector=_connector(base_url="https://openvas.example.test:9390"), template=None)

    records = connector._finding_to_records(
        {
            "host": "10.0.0.5",
            "cves": ["cve-2024-12345"],
            "cvss_score": 8.8,
            "severity": "high",
            "service": "https",
            "port": "443/tcp",
            "description": "Example finding",
            "solution": "Patch",
        }
    )

    assert records[0]["cve_id"] == "CVE-2024-12345"
    assert records[0]["cvss_score"] == 8.8
    assert records[0]["host"] == "10.0.0.5"
    assert records[0]["port"] == 443
    assert records[0]["protocol"] == "tcp"
    assert records[0]["service"] == "https"


def test_vpn_connection_read_excludes_private_key_material() -> None:
    vpn = VPNConnectionRead.model_validate(
        {
            "id": uuid4(),
            "client_id": uuid4(),
            "environment_id": uuid4(),
            "connector_id": None,
            "vpn_type": "WireGuard",
            "status": "pending",
            "name": "ACME WG",
            "server_public_ip": "203.0.113.10",
            "server_port": 51820,
            "internal_network_range": "10.10.0.0/24",
            "allowed_ips": "10.10.0.0/24",
            "endpoint_host": "wg.example.test",
            "vault_path": "secret/data/hunter/vpn/acme",
            "private_key": "should-be-ignored",
            "preshared_key": "should-be-ignored",
            "created_at": _now(),
            "updated_at": _now(),
            "revoked_at": None,
        }
    )

    dumped = vpn.model_dump()
    assert "private_key" not in dumped
    assert "preshared_key" not in dumped


def test_alert_client_schema_excludes_soc_internal_fields_and_sanitizes_evidence() -> None:
    alert = AlertClientRead.model_validate(
        {
            "id": uuid4(),
            "client_id": uuid4(),
            "asset_id": None,
            "severity": Severity.HIGH,
            "status": AlertStatus.INVESTIGATING,
            "title": "Suspicious beacon",
            "description": "Client-safe summary",
            "mitre_technique_id": "T1071.001",
            "verdict": None,
            "recommended_action": "Investigate endpoint.",
            "triage_started_at": None,
            "triage_closed_at": None,
            "evidence_summary": {"Authorization": "Bearer raw-token", "event_count": 3},
            "analyst_note": "internal note",
            "false_positive_reason": "internal reason",
            "created_at": _now(),
            "updated_at": _now(),
        }
    )

    dumped = alert.model_dump()
    assert "analyst_note" not in dumped
    assert "false_positive_reason" not in dumped
    assert dumped["evidence_summary"]["Authorization"] == "[redacted]"
    assert dumped["evidence_summary"]["event_count"] == 3


def test_report_client_schema_excludes_internal_review_and_storage_fields() -> None:
    report = ReportClientRead.model_validate(
        {
            "id": uuid4(),
            "client_id": uuid4(),
            "hunting_job_id": None,
            "generated_by": uuid4(),
            "report_type": ReportType.THREAT_HUNT,
            "title": "Threat Hunt Report",
            "period_start": date(2026, 5, 1),
            "period_end": date(2026, 5, 8),
            "status": ReportStatus.READY,
            "minio_object_key": "private/report.pdf",
            "file_size_bytes": 1234,
            "review_status": "published_to_client",
            "review_notes": "internal review",
            "published_at": _now(),
            "report_version": 1,
            "executive_summary": "Client-safe summary",
            "technical_summary": None,
            "recommendations": [{"api_key": "raw-key", "action": "Patch"}],
            "risk_summary": None,
            "report_sections": None,
            "created_at": _now(),
        }
    )

    dumped = report.model_dump()
    assert "review_notes" not in dumped
    assert "minio_object_key" not in dumped
    assert "generated_by" not in dumped
    assert dumped["recommendations"][0]["api_key"] == "[redacted]"


def test_enrichment_result_read_sanitizes_provider_payloads() -> None:
    result = EnrichmentResultRead.model_validate(
        {
            "id": uuid4(),
            "client_id": uuid4(),
            "alert_id": None,
            "correlation_finding_id": None,
            "provider_id": uuid4(),
            "observable_type": "ip",
            "observable_value": "185.220.101.10",
            "provider": "VirusTotal",
            "status": "success",
            "score": 80,
            "malicious": True,
            "confidence": 80,
            "summary": "Provider summary",
            "result": {"token": "raw-token", "found": True},
            "raw_response": {"headers": {"Authorization": "Bearer raw-token"}},
            "error_message": None,
            "fingerprint": "abc",
            "created_at": _now(),
        }
    )

    dumped = result.model_dump()
    assert dumped["result"]["token"] == "[redacted]"
    assert dumped["raw_response"]["headers"]["Authorization"] == "[redacted]"


def test_retention_actual_run_requires_explicit_confirmation() -> None:
    with pytest.raises(RetentionError, match="APPLY_RETENTION"):
        validate_retention_confirmation(dry_run=False, confirm=None)

    validate_retention_confirmation(dry_run=False, confirm="APPLY_RETENTION")
