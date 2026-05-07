"""Evidence builder for correlation findings.

Produces a structured JSONB evidence dict stored in CorrelationFinding.evidence.
The evidence block is human-readable by SOC analysts and machine-readable by
the report generator. It never contains credentials or Vault paths.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from backend.models.ioc import IoC

from .matchers import MatchResult


def build_evidence(
    *,
    ioc: IoC,
    match_result: MatchResult,
    risk_score: int,
    severity: str,
    breakdown: dict[str, int],
    reasons: list[str],
) -> dict[str, Any]:
    """Return a structured evidence dict for storage in CorrelationFinding.evidence."""
    return {
        "ioc": {
            "id": str(ioc.id),
            "type": ioc.type.value,
            "value": ioc.value_normalized,
            "source": ioc.source_type,
            "confidence": ioc.confidence,
            "is_active": ioc.is_active,
        },
        "match": {
            "type": match_result.match_type,
            "value": match_result.matched_value,
            "source_internal": match_result.source_internal,
            "frequency": match_result.frequency,
            "first_seen": (
                match_result.first_seen.isoformat() if match_result.first_seen else None
            ),
            "last_seen": (
                match_result.last_seen.isoformat() if match_result.last_seen else None
            ),
            "is_recent": match_result.is_recent,
            "event_ids": match_result.event_ids[:20],  # cap to avoid huge JSONB rows
            "vulnerability_ids": match_result.vulnerability_ids[:10],
        },
        "asset": {
            "id": str(match_result.asset_id) if match_result.asset_id else None,
            "criticality": match_result.asset_criticality,
        },
        "context": {
            "is_cisa_kev": match_result.is_cisa_kev,
            "investigation_linked": match_result.investigation_linked,
            **match_result.extra,
        },
        "scoring": {
            "risk_score": risk_score,
            "severity": severity,
            "breakdown": breakdown,
            "reasons": reasons,
        },
    }


def extract_reasons(breakdown: dict[str, int]) -> list[str]:
    """Convert a score breakdown dict into human-readable reason strings."""
    labels = {
        "ioc_confidence": "IoC confidence",
        "source_reliability": "Source reliability",
        "enrichment": "Enrichment maliciousness",
        "secureworks_severity": "Secureworks alert severity",
        "openvas_cve": "OpenVAS CVE match",
        "cisa_kev_bonus": "CISA Known Exploited Vulnerability",
        "asset_criticality": "Asset criticality",
        "multi_source_bonus": "Multiple CTI sources",
        "recent_activity_bonus": "Recent activity (within 24 h)",
        "repeated_matches_bonus": "Repeated matches on same asset",
        "investigation_bonus": "Linked to active investigation",
        "sigma_detection_bonus": "Sigma rule detection",
    }
    return [
        f"{labels.get(k, k.replace('_', ' ').title())}: +{v}"
        for k, v in sorted(breakdown.items(), key=lambda x: -x[1])
        if v > 0
    ]
