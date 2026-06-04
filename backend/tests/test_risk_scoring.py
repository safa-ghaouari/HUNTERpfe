"""Unit tests for the risk scoring engine.

Tests cover:
  - calculate_risk_score(): all scoring factors, capping at 100, severity mapping
  - build_explanation(): output format and sorted ordering
  - build_recommendation(): correct text for every severity and match type
  - SOURCE_RELIABILITY: known-source weights
  - Edge cases: zero inputs, maximum inputs, unknown sources
"""

from __future__ import annotations

import pytest

from backend.services.risk_scoring import (
    SOURCE_RELIABILITY,
    build_alert_recommendation,
    build_explanation,
    build_recommendation,
    calculate_risk_score,
)


# ---------------------------------------------------------------------------
# calculate_risk_score — baseline and score anatomy
# ---------------------------------------------------------------------------

class TestCalculateRiskScoreBaseline:
    def test_returns_tuple_of_score_breakdown_severity(self):
        score, breakdown, severity = calculate_risk_score()
        assert isinstance(score, int)
        assert isinstance(breakdown, dict)
        assert isinstance(severity, str)

    def test_breakdown_contains_all_expected_keys(self):
        _, breakdown, _ = calculate_risk_score()
        expected_keys = {
            "ioc_confidence",
            "source_reliability",
            "enrichment",
            "secureworks_severity",
            "openvas_cve",
            "cisa_kev_bonus",
            "asset_criticality",
            "multi_source_bonus",
            "recent_activity_bonus",
            "repeated_matches_bonus",
            "investigation_bonus",
            "sigma_detection_bonus",
        }
        assert set(breakdown.keys()) == expected_keys

    def test_score_equals_sum_of_breakdown_values(self):
        score, breakdown, _ = calculate_risk_score(ioc_confidence=70, source_name="rss")
        assert score == min(100, sum(breakdown.values()))

    def test_score_never_exceeds_100(self):
        score, _, _ = calculate_risk_score(
            ioc_confidence=100,
            source_name="cisa_kev",
            secureworks_severity="critical",
            openvas_cve="CVE-2021-44228",
            openvas_severity="critical",
            is_cisa_kev=True,
            asset_criticality="critical",
            source_count=5,
            event_recent=True,
            repeated_matches=20,
            investigation_linked=True,
            sigma_matched=True,
        )
        assert score == 100

    def test_score_is_non_negative(self):
        score, _, _ = calculate_risk_score(
            ioc_confidence=0,
            source_name="unknown_source",
            asset_criticality="low",
        )
        assert score >= 0

    def test_all_breakdown_values_are_non_negative(self):
        _, breakdown, _ = calculate_risk_score(
            ioc_confidence=0,
            asset_criticality="low",
        )
        for key, value in breakdown.items():
            assert value >= 0, f"Breakdown component '{key}' is negative: {value}"


# ---------------------------------------------------------------------------
# ioc_confidence factor
# ---------------------------------------------------------------------------

class TestIocConfidenceFactor:
    def test_zero_confidence_gives_zero_component(self):
        _, breakdown, _ = calculate_risk_score(ioc_confidence=0, asset_criticality="low")
        assert breakdown["ioc_confidence"] == 0

    def test_full_confidence_capped_at_30(self):
        _, breakdown, _ = calculate_risk_score(ioc_confidence=100)
        assert breakdown["ioc_confidence"] == 30

    def test_mid_confidence(self):
        _, breakdown, _ = calculate_risk_score(ioc_confidence=50)
        assert breakdown["ioc_confidence"] == 15  # min(30, int(50 * 0.30))

    def test_higher_confidence_gives_higher_component(self):
        _, b_low, _ = calculate_risk_score(ioc_confidence=20)
        _, b_high, _ = calculate_risk_score(ioc_confidence=80)
        assert b_high["ioc_confidence"] > b_low["ioc_confidence"]


# ---------------------------------------------------------------------------
# source_reliability factor
# ---------------------------------------------------------------------------

class TestSourceReliabilityFactor:
    def test_high_reliability_source_outscores_low(self):
        _, b_high, _ = calculate_risk_score(source_name="abuse_ch")
        _, b_rss, _  = calculate_risk_score(source_name="rss")
        assert b_high["source_reliability"] > b_rss["source_reliability"]

    def test_unknown_source_uses_default_reliability(self):
        _, b_unknown, _ = calculate_risk_score(source_name="totally_unknown")
        _, b_default, _ = calculate_risk_score(source_name="default")
        assert b_unknown["source_reliability"] == b_default["source_reliability"]

    def test_reliability_score_capped_at_20(self):
        # Even highest source (cisa_kev = 95) must stay ≤ 20
        _, breakdown, _ = calculate_risk_score(source_name="cisa_kev")
        assert breakdown["source_reliability"] <= 20

    def test_known_sources_have_registered_weights(self):
        for source in ("cisa_kev", "abuse_ch", "secureworks", "otx", "rss", "manual", "circl"):
            assert source in SOURCE_RELIABILITY


# ---------------------------------------------------------------------------
# CISA KEV bonus
# ---------------------------------------------------------------------------

class TestCisaKevBonus:
    def test_kev_bonus_is_30(self):
        _, breakdown, _ = calculate_risk_score(is_cisa_kev=True)
        assert breakdown["cisa_kev_bonus"] == 30

    def test_no_kev_bonus_when_false(self):
        _, breakdown, _ = calculate_risk_score(is_cisa_kev=False)
        assert breakdown["cisa_kev_bonus"] == 0

    def test_kev_raises_score_by_exactly_30(self):
        score_base, _, _ = calculate_risk_score(
            ioc_confidence=50, source_name="rss", asset_criticality="medium", is_cisa_kev=False
        )
        score_kev, _, _ = calculate_risk_score(
            ioc_confidence=50, source_name="rss", asset_criticality="medium", is_cisa_kev=True
        )
        # Both scores may be capped; difference can be less than 30 near the ceiling.
        assert score_kev >= score_base
        assert score_kev - score_base == min(30, 100 - score_base)


# ---------------------------------------------------------------------------
# Asset criticality factor
# ---------------------------------------------------------------------------

class TestAssetCriticalityFactor:
    def test_critical_asset_scores_30(self):
        _, breakdown, _ = calculate_risk_score(asset_criticality="critical")
        assert breakdown["asset_criticality"] == 30

    def test_high_asset_scores_20(self):
        _, breakdown, _ = calculate_risk_score(asset_criticality="high")
        assert breakdown["asset_criticality"] == 20

    def test_medium_asset_scores_10(self):
        _, breakdown, _ = calculate_risk_score(asset_criticality="medium")
        assert breakdown["asset_criticality"] == 10

    def test_low_asset_scores_5(self):
        _, breakdown, _ = calculate_risk_score(asset_criticality="low")
        assert breakdown["asset_criticality"] == 5

    def test_none_asset_criticality_uses_default_of_10(self):
        _, breakdown, _ = calculate_risk_score(asset_criticality=None)
        assert breakdown["asset_criticality"] == 10

    def test_higher_criticality_raises_total_score(self):
        score_low, _, _ = calculate_risk_score(asset_criticality="low")
        score_crit, _, _ = calculate_risk_score(asset_criticality="critical")
        assert score_crit > score_low


# ---------------------------------------------------------------------------
# Secureworks severity factor
# ---------------------------------------------------------------------------

class TestSecureworksSeverityFactor:
    def test_critical_secureworks_severity_scores_30(self):
        _, breakdown, _ = calculate_risk_score(secureworks_severity="critical")
        assert breakdown["secureworks_severity"] == 30

    def test_high_secureworks_severity_scores_20(self):
        _, breakdown, _ = calculate_risk_score(secureworks_severity="high")
        assert breakdown["secureworks_severity"] == 20

    def test_none_secureworks_severity_scores_0(self):
        _, breakdown, _ = calculate_risk_score(secureworks_severity=None)
        assert breakdown["secureworks_severity"] == 0

    def test_unknown_secureworks_severity_scores_0(self):
        _, breakdown, _ = calculate_risk_score(secureworks_severity="unknown_level")
        assert breakdown["secureworks_severity"] == 0


# ---------------------------------------------------------------------------
# OpenVAS CVE factor
# ---------------------------------------------------------------------------

class TestOpenVasCveFactor:
    def test_critical_openvas_scores_25(self):
        _, breakdown, _ = calculate_risk_score(openvas_cve="CVE-2021-44228", openvas_severity="critical")
        assert breakdown["openvas_cve"] == 25

    def test_high_openvas_scores_15(self):
        _, breakdown, _ = calculate_risk_score(openvas_cve="CVE-2021-44228", openvas_severity="high")
        assert breakdown["openvas_cve"] == 15

    def test_other_openvas_severity_scores_5(self):
        _, breakdown, _ = calculate_risk_score(openvas_cve="CVE-2021-44228", openvas_severity="medium")
        assert breakdown["openvas_cve"] == 5

    def test_no_openvas_cve_scores_0(self):
        _, breakdown, _ = calculate_risk_score(openvas_cve=None)
        assert breakdown["openvas_cve"] == 0


# ---------------------------------------------------------------------------
# Enrichment factor
# ---------------------------------------------------------------------------

class TestEnrichmentFactor:
    def test_virustotal_malicious_hit_scores_up_to_25(self):
        enrich = {"virustotal": {"found": True, "malicious": 10, "total": 10}}
        _, breakdown, _ = calculate_risk_score(enrichment=enrich)
        assert breakdown["enrichment"] == 25

    def test_partial_virustotal_hit_scales_proportionally(self):
        enrich = {"virustotal": {"found": True, "malicious": 5, "total": 10}}
        _, breakdown, _ = calculate_risk_score(enrichment=enrich)
        # int(5/10 * 25) = 12
        assert breakdown["enrichment"] == 12

    def test_abuseipdb_full_confidence_scores_20(self):
        enrich = {"abuseipdb": {"found": True, "abuse_confidence_score": 100}}
        _, breakdown, _ = calculate_risk_score(enrichment=enrich)
        assert breakdown["enrichment"] == 20

    def test_no_enrichment_scores_0(self):
        _, breakdown, _ = calculate_risk_score(enrichment=None)
        assert breakdown["enrichment"] == 0

    def test_empty_enrichment_scores_0(self):
        _, breakdown, _ = calculate_risk_score(enrichment={})
        assert breakdown["enrichment"] == 0

    def test_virustotal_not_found_scores_0(self):
        enrich = {"virustotal": {"found": False, "malicious": 50, "total": 100}}
        _, breakdown, _ = calculate_risk_score(enrichment=enrich)
        assert breakdown["enrichment"] == 0


# ---------------------------------------------------------------------------
# Bonus factors
# ---------------------------------------------------------------------------

class TestBonusFactors:
    def test_multi_source_single_source_no_bonus(self):
        _, breakdown, _ = calculate_risk_score(source_count=1)
        assert breakdown["multi_source_bonus"] == 0

    def test_multi_source_two_sources_bonus_10(self):
        _, breakdown, _ = calculate_risk_score(source_count=2)
        assert breakdown["multi_source_bonus"] == 10

    def test_multi_source_three_or_more_sources_bonus_15(self):
        _, b3, _ = calculate_risk_score(source_count=3)
        _, b5, _ = calculate_risk_score(source_count=5)
        assert b3["multi_source_bonus"] == 15
        assert b5["multi_source_bonus"] == 15

    def test_recent_event_adds_10(self):
        _, b_old, _ = calculate_risk_score(event_recent=False)
        _, b_new, _ = calculate_risk_score(event_recent=True)
        assert b_new["recent_activity_bonus"] == 10
        assert b_old["recent_activity_bonus"] == 0

    def test_repeated_matches_scale_by_5_each(self):
        _, b1, _ = calculate_risk_score(repeated_matches=1)
        _, b2, _ = calculate_risk_score(repeated_matches=2)
        assert b2["repeated_matches_bonus"] == b1["repeated_matches_bonus"] + 5

    def test_repeated_matches_capped_at_15(self):
        _, b_many, _ = calculate_risk_score(repeated_matches=100)
        assert b_many["repeated_matches_bonus"] == 15

    def test_investigation_linked_adds_15(self):
        _, breakdown, _ = calculate_risk_score(investigation_linked=True)
        assert breakdown["investigation_bonus"] == 15

    def test_sigma_matched_adds_15(self):
        _, breakdown, _ = calculate_risk_score(sigma_matched=True)
        assert breakdown["sigma_detection_bonus"] == 15


# ---------------------------------------------------------------------------
# Severity thresholds
# ---------------------------------------------------------------------------

class TestSeverityThresholds:
    def test_low_severity_for_minimal_inputs(self):
        # ioc_confidence=0, source="low-quality", asset_criticality="low"
        # → 0 + ~10 + 5 = ~15 → "low"
        score, _, severity = calculate_risk_score(
            ioc_confidence=0,
            source_name="default",
            asset_criticality="low",
        )
        assert severity == "low"
        assert score < 31

    def test_medium_severity(self):
        # ioc_confidence=50, source="rss", asset_criticality=None (default 10)
        # → 15 + 10 + 10 = 35 → "medium"
        score, _, severity = calculate_risk_score(
            ioc_confidence=50,
            source_name="rss",
        )
        assert severity == "medium"
        assert 31 <= score <= 60

    def test_high_severity(self):
        # ioc_confidence=90 (27) + secureworks="secureworks" (18) + asset="critical" (30) = 75
        score, _, severity = calculate_risk_score(
            ioc_confidence=90,
            source_name="secureworks",
            asset_criticality="critical",
        )
        assert severity == "high"
        assert 61 <= score <= 80

    def test_critical_severity(self):
        # Same as high + CISA KEV (+30) → would be 105 but capped at 100
        score, _, severity = calculate_risk_score(
            ioc_confidence=90,
            source_name="secureworks",
            asset_criticality="critical",
            is_cisa_kev=True,
        )
        assert severity == "critical"
        assert score >= 81


# ---------------------------------------------------------------------------
# build_explanation
# ---------------------------------------------------------------------------

class TestBuildExplanation:
    def test_header_line_format(self):
        explanation = build_explanation({"ioc_confidence": 15}, 15, "low")
        assert "Risk score: 15/100" in explanation
        assert "LOW" in explanation

    def test_components_listed_in_descending_order(self):
        breakdown = {"ioc_confidence": 20, "source_reliability": 10, "cisa_kev_bonus": 30}
        lines = build_explanation(breakdown, 60, "high").splitlines()
        # First content line should be the highest component
        component_lines = [l for l in lines if l.strip().startswith("+")]
        scores = [int(l.split("+")[-1]) for l in component_lines]
        assert scores == sorted(scores, reverse=True)

    def test_zero_value_components_omitted(self):
        breakdown = {"ioc_confidence": 15, "cisa_kev_bonus": 0, "source_reliability": 10}
        explanation = build_explanation(breakdown, 25, "low")
        assert "Cisa Kev Bonus" not in explanation

    def test_all_positive_components_included(self):
        breakdown = {"ioc_confidence": 15, "source_reliability": 10}
        explanation = build_explanation(breakdown, 25, "low")
        assert "Ioc Confidence" in explanation
        assert "Source Reliability" in explanation


# ---------------------------------------------------------------------------
# build_recommendation
# ---------------------------------------------------------------------------

class TestBuildRecommendation:
    def test_critical_severity_contains_immediate_action(self):
        rec = build_recommendation("critical", "ip", "1.2.3.4")
        assert "IMMEDIATE ACTION" in rec

    def test_high_severity_contains_investigate_immediately(self):
        rec = build_recommendation("high", "domain", "evil.com")
        assert "Investigate immediately" in rec

    def test_medium_severity_contains_review(self):
        rec = build_recommendation("medium", "hash", "deadbeef")
        assert "Review" in rec

    def test_low_severity_contains_monitor(self):
        rec = build_recommendation("low", "cve", "CVE-2021-44228")
        assert "Monitor" in rec

    def test_ip_match_type_mentions_firewall(self):
        rec = build_recommendation("high", "ip", "10.0.0.1")
        assert "10.0.0.1" in rec
        assert "firewall" in rec.lower()

    def test_domain_match_type_mentions_dns(self):
        rec = build_recommendation("high", "domain", "malicious.example.com")
        assert "malicious.example.com" in rec
        assert "DNS" in rec or "dns" in rec.lower()

    def test_hash_match_type_mentions_quarantine(self):
        rec = build_recommendation("critical", "hash", "abc123")
        assert "abc123" in rec
        assert "uarantine" in rec  # "Quarantine" — case-insensitive

    def test_cve_match_type_mentions_patch(self):
        rec = build_recommendation("critical", "cve", "CVE-2021-44228")
        assert "CVE-2021-44228" in rec
        assert "atch" in rec  # "Patch" or "patch"

    def test_unknown_severity_falls_back_to_generic(self):
        rec = build_recommendation("undefined_level", "ip", "1.1.1.1")
        assert len(rec) > 0  # does not raise; returns something

    def test_unknown_match_type_does_not_raise(self):
        rec = build_recommendation("high", "unknown_type", "somevalue")
        assert "Investigate immediately" in rec  # base text still present

    @pytest.mark.parametrize("severity", ["low", "medium", "high", "critical"])
    def test_all_severities_produce_non_empty_recommendation(self, severity):
        rec = build_recommendation(severity, "ip", "1.2.3.4")
        assert len(rec) > 0

    @pytest.mark.parametrize("match_type", ["ip", "domain", "url", "hash", "cve", "mitre"])
    def test_all_match_types_produce_non_empty_recommendation(self, match_type):
        rec = build_recommendation("high", match_type, "test_value")
        assert len(rec) > 0


class TestBuildAlertRecommendation:
    def test_unseen_ip_login_recommends_account_response(self):
        rec = build_alert_recommendation(
            "info",
            "Unseen IP Address 41.188.84.98 From User Login (khattrat.rachid)",
        )
        assert "block the source IP" in rec
        assert "reset the user's credentials" in rec
        assert "revoke active sessions" in rec

    def test_mitre_alert_uses_technique_specific_action(self):
        rec = build_alert_recommendation("high", "Suspicious PowerShell callback", "T1059")
        assert "T1059" in rec
