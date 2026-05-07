from __future__ import annotations

from uuid import uuid4

from backend.api.routes.mitre import router as mitre_router
from backend.models.alert import Alert
from backend.models.correlation import CorrelationFinding
from backend.models.enums import AlertStatus, Severity
from backend.schemas.mitre import MitreMappingClientRead
from backend.services.mitre_mapping import (
    DEFAULT_TECHNIQUE_BY_ID,
    sanitize_evidence,
    suggest_mitre_for_alert,
    suggest_mitre_for_correlation,
)


def _suggestion_ids(suggestions) -> set[str]:
    return {suggestion.technique_id for suggestion in suggestions}


def test_default_mitre_technique_catalog_contains_required_rules():
    assert {
        "T1059.001",
        "T1053.005",
        "T1071.001",
        "T1190",
        "T1566.002",
        "T1204.002",
        "T1003.001",
    } <= set(DEFAULT_TECHNIQUE_BY_ID)


def test_phishing_url_maps_to_spearphishing_link():
    finding = CorrelationFinding(
        client_id=uuid4(),
        match_type="url",
        matched_value="https://evil.example/login",
        source_internal="normalized:url:test",
        evidence={"context": {"category": "phishing", "source_type": "proxy"}},
    )

    assert "T1566.002" in _suggestion_ids(suggest_mitre_for_correlation(finding))


def test_domain_or_url_activity_maps_to_web_protocols():
    finding = CorrelationFinding(
        client_id=uuid4(),
        match_type="domain",
        matched_value="c2.example",
        source_internal="normalized:domain:test",
        evidence={"match": {"source_internal": "dns_log"}},
    )

    assert "T1071.001" in _suggestion_ids(suggest_mitre_for_correlation(finding))


def test_cve_vulnerability_finding_maps_to_public_facing_exploit():
    finding = CorrelationFinding(
        client_id=uuid4(),
        match_type="cve",
        matched_value="CVE-2026-12345",
        source_internal="vulnerability:test",
        evidence={"context": {"service": "nginx", "port": 443, "scanner": "OpenVAS"}},
    )

    assert "T1190" in _suggestion_ids(suggest_mitre_for_correlation(finding))


def test_powershell_command_maps_to_powershell_execution():
    alert = Alert(
        client_id=uuid4(),
        severity=Severity.HIGH,
        status=AlertStatus.OPEN,
        title="Suspicious PowerShell command",
        evidence_summary={"command_line": "powershell.exe -EncodedCommand SQBFAFgA"},
    )

    assert "T1059.001" in _suggestion_ids(suggest_mitre_for_alert(alert))


def test_client_safe_mitre_schema_does_not_expose_raw_evidence():
    assert "evidence" not in MitreMappingClientRead.model_fields
    assert "source_internal" not in MitreMappingClientRead.model_fields


def test_sanitize_evidence_redacts_secret_like_keys():
    evidence = {
        "reason": "analyst mapping",
        "headers": {"Authorization": "Bearer raw-token", "User-Agent": "hunter"},
        "vault_path": "secret/hunter/client-1/vpn",
        "nested": [{"private_key": "abc"}],
    }

    sanitized = sanitize_evidence(evidence)
    assert sanitized["headers"]["Authorization"] == "[redacted]"
    assert sanitized["vault_path"] == "[redacted]"
    assert sanitized["nested"][0]["private_key"] == "[redacted]"


def test_mitre_route_imports_include_expected_admin_paths():
    paths = {route.path for route in mitre_router.routes}
    assert "/admin/mitre/techniques" in paths
    assert "/admin/alerts/{alert_id}/mitre" in paths
    assert "/admin/correlations/{correlation_id}/mitre" in paths
