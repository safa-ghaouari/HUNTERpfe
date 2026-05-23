"""Risk scoring engine for HUNTER correlation findings.

Produces an explainable integer score (0–100) per correlation finding
with a breakdown of contributing factors.
"""

from __future__ import annotations

from typing import Any


# Source reliability weights
SOURCE_RELIABILITY: dict[str, int] = {
    "cisa_kev": 95,
    "nvd": 85,
    "abuse_ch": 85,
    "urlhaus": 85,
    "malwarebazaar": 85,
    "feodotracker": 85,
    "secureworks": 90,
    "otx": 75,
    "rss": 50,
    "manual": 60,
    "newspaper": 50,
    "circl": 85,
    "default": 50,
}

_SEVERITY_TO_SCORE = {
    "low": 5,
    "medium": 10,
    "high": 20,
    "critical": 30,
}

_ASSET_CRITICALITY_SCORE = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 5,
}

_SCORE_TO_SEVERITY = [
    (81, "critical"),
    (61, "high"),
    (31, "medium"),
    (0, "low"),
]


# ---------------------------------------------------------------------------
# Unified correlation scoring (behavioral / MITRE / pattern findings)
# ---------------------------------------------------------------------------
# A single additive model so every non-IoC correlation finding is scored on the
# same evidence basis. Each kind of evidence a finding carries adds its weight;
# `volume` adds a small count-based bonus. Banding: 80+ critical, 60-79 high,
# 40-59 medium, else low. IoC findings keep the richer calculate_risk_score()
# (IoC confidence + enrichment + KEV + asset criticality).
CORRELATION_EVIDENCE_WEIGHTS: dict[str, int] = {
    "exact_ioc": 40,
    "same_mitre": 25,
    "native_secureworks": 25,
    "pattern_match": 20,
    "same_asset": 15,
    "same_user": 15,
    "recent_activity": 10,
    "critical_hypothesis": 10,
}


def score_correlation_evidence(
    evidence: "set[str] | list[str] | tuple[str, ...]",
    *,
    volume: int = 0,
) -> tuple[int, dict[str, int], str]:
    """Return (score 0-100, breakdown, severity) from a set of evidence flags.

    ``evidence`` is the set of CORRELATION_EVIDENCE_WEIGHTS keys the finding has;
    ``volume`` is an optional count-based bonus (capped at 20). Pure / no I/O.
    """
    flags = set(evidence)
    breakdown = {key: weight for key, weight in CORRELATION_EVIDENCE_WEIGHTS.items() if key in flags}
    if volume > 0:
        breakdown["evidence_volume"] = min(20, int(volume))
    score = min(100, sum(breakdown.values()))
    if score >= 80:
        severity = "critical"
    elif score >= 60:
        severity = "high"
    elif score >= 40:
        severity = "medium"
    else:
        severity = "low"
    return score, breakdown, severity


def calculate_risk_score(
    *,
    ioc_confidence: int = 50,
    source_name: str = "default",
    enrichment: dict[str, Any] | None = None,
    secureworks_severity: str | None = None,
    openvas_cve: str | None = None,
    openvas_severity: str | None = None,
    is_cisa_kev: bool = False,
    asset_criticality: str | None = None,
    source_count: int = 1,
    event_recent: bool = False,
    repeated_matches: int = 0,
    investigation_linked: bool = False,
    sigma_matched: bool = False,
) -> tuple[int, dict[str, int], str]:
    """Return (score, breakdown, severity_label)."""
    breakdown: dict[str, int] = {}

    # IoC confidence → 0-30
    conf_score = min(30, int(ioc_confidence * 0.30))
    breakdown["ioc_confidence"] = conf_score

    # Source reliability → 0-20
    reliability = SOURCE_RELIABILITY.get(source_name.lower(), SOURCE_RELIABILITY["default"])
    reliability_score = min(20, int(reliability * 0.20))
    breakdown["source_reliability"] = reliability_score

    # Enrichment → 0-25
    enrich_score = 0
    if enrichment:
        vt = enrichment.get("virustotal") or {}
        if isinstance(vt, dict) and vt.get("found") and vt.get("malicious", 0) > 0:
            enrich_score = min(25, int(vt.get("malicious", 0) / vt.get("total", 1) * 25))
        abuseipdb = enrichment.get("abuseipdb") or {}
        if isinstance(abuseipdb, dict) and abuseipdb.get("found"):
            abuse_score = int(abuseipdb.get("abuse_confidence_score", 0) * 0.20)
            enrich_score = max(enrich_score, min(20, abuse_score))
    breakdown["enrichment"] = enrich_score

    # Secureworks severity → 0-30
    sw_score = _SEVERITY_TO_SCORE.get(str(secureworks_severity or "").lower(), 0)
    breakdown["secureworks_severity"] = sw_score

    # OpenVAS CVE → 0-25
    ov_score = 0
    if openvas_cve:
        ov_sev = str(openvas_severity or "").lower()
        ov_score = 25 if ov_sev == "critical" else 15 if ov_sev == "high" else 5
    breakdown["openvas_cve"] = ov_score

    # CISA KEV → 0-30
    kev_bonus = 30 if is_cisa_kev else 0
    breakdown["cisa_kev_bonus"] = kev_bonus

    # Asset criticality → 0-30
    asset_score = _ASSET_CRITICALITY_SCORE.get(str(asset_criticality or "").lower(), 10)
    breakdown["asset_criticality"] = asset_score

    # Multiple CTI sources → 0-15
    multi_bonus = 15 if source_count >= 3 else 10 if source_count == 2 else 0
    breakdown["multi_source_bonus"] = multi_bonus

    # Recent activity (within 24h) → 0-10
    recent_bonus = 10 if event_recent else 0
    breakdown["recent_activity_bonus"] = recent_bonus

    # Repeated matches on same asset → 0-15
    repeated_bonus = min(15, repeated_matches * 5)
    breakdown["repeated_matches_bonus"] = repeated_bonus

    # Secureworks investigation linked → 0-15
    inv_bonus = 15 if investigation_linked else 0
    breakdown["investigation_bonus"] = inv_bonus

    # Sigma rule matched → 0-15
    sigma_bonus = 15 if sigma_matched else 0
    breakdown["sigma_detection_bonus"] = sigma_bonus

    raw_score = sum(breakdown.values())
    score = min(100, raw_score)

    severity = "low"
    for threshold, label in _SCORE_TO_SEVERITY:
        if score >= threshold:
            severity = label
            break

    return score, breakdown, severity


def build_explanation(breakdown: dict[str, int], score: int, severity: str) -> str:
    lines = [f"Risk score: {score}/100 — Severity: {severity.upper()}"]
    for key, value in sorted(breakdown.items(), key=lambda x: -x[1]):
        if value > 0:
            label = key.replace("_", " ").title()
            lines.append(f"  + {label}: +{value}")
    return "\n".join(lines)


def build_recommendation(severity: str, match_type: str, matched_value: str) -> str:
    base = {
        "critical": "IMMEDIATE ACTION REQUIRED. Isolate affected systems and escalate to incident response.",
        "high": "Investigate immediately. Block indicator at perimeter and monitor lateral movement.",
        "medium": "Review and investigate. Consider blocking indicator pending analyst confirmation.",
        "low": "Monitor for additional context. Low priority — review during normal triage.",
    }.get(severity, "Review indicator and assess risk.")

    specifics = {
        "ip": f"Block IP {matched_value} at firewall and review all connections.",
        "domain": f"Block domain {matched_value} at DNS/proxy and hunt for beaconing.",
        "url": f"Block URL {matched_value} and scan systems that accessed it.",
        "hash": f"Quarantine files matching hash {matched_value} across all endpoints.",
        "cve": f"Patch vulnerability {matched_value} immediately on all affected systems.",
        "mitre": f"Review MITRE ATT&CK technique {matched_value} and apply relevant mitigations.",
    }.get(match_type, "")

    return f"{base} {specifics}".strip()
