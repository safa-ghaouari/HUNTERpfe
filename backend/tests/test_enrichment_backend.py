from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

import requests
import pytest

from backend.api.routes.enrichment import _result_to_read, router as enrichment_router
from backend.models.client import Client
from backend.models.correlation import CorrelationFinding
from backend.models.enrichment import EnrichmentProvider, EnrichmentResult
from backend.schemas.enrichment import EnrichmentProviderCreate, EnrichmentProviderRead, EnrichmentResultRead
from backend.services.enrichment_service import (
    _provider_key,
    _run_provider,
    enrichment_results_to_risk_context,
    ensure_identity_correlation_enrichment,
    validate_observable,
)
from backend.services.risk_scoring import calculate_risk_score


def test_observable_validation_normalizes_hash_alias():
    assert validate_observable("sha256", "ABCD") == ("hash", "abcd")


def test_provider_read_schema_does_not_expose_api_key():
    assert "api_key" in EnrichmentProviderCreate.model_fields
    assert "api_key" not in EnrichmentProviderRead.model_fields


def test_provider_key_normalizes_otx_alias():
    assert _provider_key("AlienVault OTX") == "otx"


def test_enrichment_result_schema_has_link_fields():
    assert "alert_id" in EnrichmentResultRead.model_fields
    assert "correlation_finding_id" in EnrichmentResultRead.model_fields


def test_missing_provider_key_returns_not_configured():
    provider = EnrichmentProvider(
        id=uuid4(),
        name="AbuseIPDB",
        provider_type="abuseipdb",
        enabled=True,
        requires_api_key=True,
    )

    async def _run():
        with patch("backend.services.enrichment_service.settings") as mock_settings:
            mock_settings.abuseipdb_api_key = None
            result = await _run_provider(provider, "ip", "185.220.101.10")
        assert result["status"] == "not_configured"
        assert result["summary"] == "Provider API key is not configured."

    asyncio.run(_run())


def test_unavailable_provider_does_not_crash():
    provider = EnrichmentProvider(
        id=uuid4(),
        name="URLhaus",
        provider_type="urlhaus",
        enabled=True,
        requires_api_key=False,
        base_url="https://urlhaus.invalid/v1",
    )

    async def _run():
        with patch("backend.services.enrichment_service.requests.post", side_effect=requests.ConnectTimeout):
            result = await _run_provider(provider, "url", "https://example.test/a")
        assert result["status"] == "unavailable"

    asyncio.run(_run())


def test_route_result_read_sanitizes_secret_like_keys():
    result = EnrichmentResult(
        id=uuid4(),
        observable_type="ip",
        observable_value="185.220.101.10",
        provider="TestProvider",
        status="success",
        result={"headers": {"Authorization": "Bearer secret"}},
        raw_response={"api_key": "secret-value", "safe": "ok"},
        created_at=datetime.now(timezone.utc),
    )

    read = _result_to_read(result)

    assert read.result["headers"]["Authorization"] == "[redacted]"
    assert read.raw_response["api_key"] == "[redacted]"
    assert read.raw_response["safe"] == "ok"


def test_enrichment_result_can_link_alert_and_correlation():
    alert_id = uuid4()
    correlation_id = uuid4()
    result = EnrichmentResult(
        id=uuid4(),
        client_id=uuid4(),
        alert_id=alert_id,
        correlation_finding_id=correlation_id,
        observable_type="domain",
        observable_value="example.test",
        provider="VirusTotal",
        status="not_configured",
        created_at=datetime.now(timezone.utc),
    )

    read = EnrichmentResultRead.model_validate(result)

    assert read.alert_id == alert_id
    assert read.correlation_finding_id == correlation_id


def test_risk_scoring_can_consume_enrichment_results():
    result = EnrichmentResult(
        id=uuid4(),
        observable_type="ip",
        observable_value="185.220.101.10",
        provider="AbuseIPDB",
        status="success",
        score=100,
        malicious=True,
        created_at=datetime.now(timezone.utc),
    )

    enrichment = enrichment_results_to_risk_context([result])
    _, breakdown, _ = calculate_risk_score(enrichment=enrichment)

    assert breakdown["enrichment"] == 20


@pytest.mark.asyncio
async def test_identity_correlation_enrichment_summarizes_local_evidence(db_session):
    client = Client(name="Identity Enrichment Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()
    finding = CorrelationFinding(
        client_id=client.id,
        match_type="identity_compromise",
        matched_value="alice",
        source_internal="identity:alice",
        confidence=87,
        risk_score=98,
        severity="critical",
        recommendation="Reset the account and revoke active sessions.",
        evidence={
            "account": "alice",
            "alert_count": 3,
            "signal_types": ["stolen_credential", "impossible_travel", "unseen_ip"],
            "mitre_technique": "T1078",
            "alerts": [
                {"title": "Unseen IP Address 197.231.9.41 From User Login (alice)"},
                {"title": "Detected suspected stolen user credential for user alice"},
            ],
        },
    )
    db_session.add(finding)
    await db_session.flush()

    results = await ensure_identity_correlation_enrichment(db_session, finding)
    repeated = await ensure_identity_correlation_enrichment(db_session, finding)

    assert results[0].id == repeated[0].id
    assert results[0].provider == "HUNTER Identity Analytics"
    assert results[0].observable_type == "user"
    assert results[0].observable_value == "alice"
    assert results[0].score == 98
    assert results[0].result["assessment"] == "likely_compromised_account"
    assert results[0].result["observed_ips"] == ["197.231.9.41"]


def test_enrichment_routes_import_expected_paths():
    paths = {route.path for route in enrichment_router.routes}

    assert "/admin/enrichment/providers" in paths
    assert "/admin/enrichment/run" in paths
    assert "/admin/enrichment/results" in paths
    assert "/admin/alerts/{alert_id}/enrichment/run" in paths
    assert "/admin/correlations/{correlation_id}/enrichment/run" in paths
