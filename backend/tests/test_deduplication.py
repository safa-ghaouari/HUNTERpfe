from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from backend.services.deduplication import (
    alert_fingerprint,
    asset_fingerprint,
    correlation_fingerprint,
    enrichment_fingerprint,
    ioc_fingerprint,
    normalize_observable_value,
    normalized_event_fingerprint,
    sigma_match_fingerprint,
    vulnerability_fingerprint,
)


def test_observable_normalization_refangs_and_cases_values():
    assert normalize_observable_value("domain", " Evil[.]Example.COM ") == "evil.example.com"
    assert normalize_observable_value("hash", "ABCDEF") == "abcdef"
    assert normalize_observable_value("cve", "cve-2026-12345") == "CVE-2026-12345"
    assert normalize_observable_value("url", " hxxps://example.com/a ") == "https://example.com/a"


def test_ioc_fingerprint_is_stable_after_normalization():
    fp1 = ioc_fingerprint("domain", "Bad[.]Example.COM", "Abuse.ch")
    fp2 = ioc_fingerprint("domain", "bad.example.com", "abuse.ch")

    assert fp1 == fp2
    assert len(fp1) == 64


def test_normalized_event_external_id_fingerprint_ignores_source_type():
    client_id = uuid4()
    connector_id = uuid4()

    fp1 = normalized_event_fingerprint(client_id=client_id, connector_id=connector_id, external_event_id="evt-1")
    fp2 = normalized_event_fingerprint(client_id=client_id, connector_id=connector_id, external_event_id="evt-1")

    assert fp1 == fp2


def test_asset_and_vulnerability_fingerprints_are_stable():
    client_id = uuid4()
    asset_id = uuid4()
    connector_id = uuid4()

    assert asset_fingerprint(client_id=client_id, hostname="WEB-01", asset_type="server") == asset_fingerprint(
        client_id=client_id,
        hostname="web-01",
        asset_type="SERVER",
    )
    assert vulnerability_fingerprint(
        client_id=client_id,
        asset_id=asset_id,
        cve_id="cve-2026-1111",
        port=443,
        service="Nginx",
        connector_id=connector_id,
    ) == vulnerability_fingerprint(
        client_id=client_id,
        asset_id=asset_id,
        cve_id="CVE-2026-1111",
        port=443,
        service="nginx",
        connector_id=connector_id,
    )


def test_correlation_alert_enrichment_and_sigma_fingerprints_are_deterministic():
    client_id = uuid4()
    finding_id = uuid4()
    asset_id = uuid4()
    rule_id = uuid4()
    matched_at = datetime(2026, 5, 8, 12, 30, tzinfo=timezone.utc)

    assert correlation_fingerprint(
        client_id=client_id,
        matched_value="Bad[.]Example.COM",
        asset_id=asset_id,
        match_type="domain",
        bucket="2026-05-08",
    ) == correlation_fingerprint(
        client_id=client_id,
        matched_value="bad.example.com",
        asset_id=asset_id,
        match_type="domain",
        bucket="2026-05-08",
    )
    assert alert_fingerprint(
        client_id=client_id,
        correlation_finding_id=finding_id,
        severity="HIGH",
        bucket="2026-05-08",
    ) == alert_fingerprint(
        client_id=client_id,
        correlation_finding_id=finding_id,
        severity="high",
        bucket="2026-05-08",
    )
    assert enrichment_fingerprint(
        provider="VirusTotal",
        observable_type="domain",
        observable_value="Bad[.]Example.COM",
        bucket="2026-05-08",
    ) == enrichment_fingerprint(
        provider="virustotal",
        observable_type="domain",
        observable_value="bad.example.com",
        bucket="2026-05-08",
    )
    assert sigma_match_fingerprint(
        client_id=client_id,
        rule_id=rule_id,
        event_id="es-doc-1",
        asset_id=asset_id,
        matched_at=matched_at,
    ) == sigma_match_fingerprint(
        client_id=client_id,
        rule_id=rule_id,
        event_id="es-doc-1",
        asset_id=asset_id,
        matched_at=datetime(2026, 5, 8, 23, 59, tzinfo=timezone.utc),
    )
