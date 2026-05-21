"""Unit tests for the per-platform query translator (Gap 3)."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from backend.services.query_translator import (
    supported_platforms,
    translate,
)


@dataclass
class _FakeHypothesis:
    """Lightweight stand-in for the HuntHypothesis ORM model.

    The translator accesses attributes via getattr/dict, so this is enough
    to exercise every template without touching the database.
    """

    attack_name: str = "FTP Brute Force"
    mitre_technique_id: str = "T1110"
    mitre_tactic: str = "Credential Access"
    observable_type: str | None = "authentication_logs"
    attack_category: str = "brute_force"
    severity_hint: str = "high"
    search_keywords: list[str] = field(default_factory=lambda: ["ftp", "failed login", "21/tcp"])
    observable_types: list[str] = field(default_factory=lambda: ["authentication_logs"])


# ---------------------------------------------------------------------------
# Registry surface
# ---------------------------------------------------------------------------


class TestSupportedPlatforms:
    def test_includes_all_builtin_platforms(self):
        keys = set(supported_platforms())
        # Aliases may exist (e.g. fortigate->fortinet), but every primary
        # platform Hunter has a built-in connector for must be covered.
        for primary in ("wazuh", "fortinet", "secureworks", "openvas", "elastic"):
            assert primary in keys, f"missing template for '{primary}'"


# ---------------------------------------------------------------------------
# Per-platform templates
# ---------------------------------------------------------------------------


class TestWazuh:
    def test_keywords_form_an_or_block_and_mitre_clause_is_anded(self):
        q = translate(_FakeHypothesis(), "wazuh")
        assert 'rule.description~"ftp"' in q
        assert 'rule.description~"failed login"' in q
        assert " OR " in q
        assert 'rule.mitre.id~"T1110"' in q
        assert " AND " in q


class TestFortinet:
    def test_includes_keyword_filter_and_deny_action(self):
        q = translate(_FakeHypothesis(), "fortinet")
        assert 'msg=~"ftp"' in q
        assert "action==deny" in q

    def test_fortigate_alias_resolves_to_fortinet_template(self):
        q1 = translate(_FakeHypothesis(), "fortinet")
        q2 = translate(_FakeHypothesis(), "fortigate")
        assert q1 == q2


class TestSecureworks:
    def test_uses_native_detection_search_and_time_window(self):
        q = translate(_FakeHypothesis(), "secureworks")
        assert q.startswith("FROM detection WHERE ")
        assert "title CONTAINS 'ftp'" in q
        assert "title CONTAINS 'failed login'" in q
        assert "attack_technique_ids CONTAINS 'T1110'" in q
        assert "earliest=-7d" in q

    def test_t1190_secureworks_query_avoids_generic_keywords(self):
        q = translate(
            _FakeHypothesis(
                attack_name="Exploit Public-Facing Application (CVE)",
                mitre_technique_id="T1190",
                search_keywords=["exploit", "cve-", "rce", "vulnerable", "patch"],
            ),
            "secureworks",
        )

        assert "attack_technique_ids CONTAINS 'T1190'" in q
        assert "title CONTAINS 'exploit'" not in q
        assert "title CONTAINS 'vulnerable'" not in q
        assert "title CONTAINS 'patch'" not in q
        assert "title CONTAINS 'CVE-'" in q
        assert "title CONTAINS 'remote code execution'" in q


class TestElastic:
    def test_kql_keywords_or_and_mitre_technique_field(self):
        q = translate(_FakeHypothesis(), "elastic")
        assert 'message: "ftp"' in q
        assert " OR " in q
        assert 'threat.technique.id: "T1110"' in q


class TestOpenVAS:
    def test_severity_floor_plus_keyword_name_match(self):
        q = translate(_FakeHypothesis(), "openvas")
        assert q.startswith("severity>=7.0")
        assert 'name~"ftp"' in q

    def test_no_keywords_falls_back_to_severity_only(self):
        q = translate(_FakeHypothesis(search_keywords=[]), "openvas")
        assert q == "severity>=7.0"


# ---------------------------------------------------------------------------
# Generic fallback / robustness
# ---------------------------------------------------------------------------


class TestFallbackAndRobustness:
    def test_unknown_platform_returns_generic_string_with_annotation(self):
        q = translate(_FakeHypothesis(), "panw")  # not registered
        assert "ftp" in q
        assert "mitre=T1110" in q
        assert "attack=" in q

    def test_empty_platform_uses_generic(self):
        q = translate(_FakeHypothesis(), None)
        assert q  # non-empty
        q2 = translate(_FakeHypothesis(), "")
        assert q2

    def test_none_hypothesis_returns_empty(self):
        assert translate(None, "wazuh") == ""

    def test_accepts_dict_in_place_of_orm_model(self):
        as_dict = {
            "attack_name": "Credential Dumping",
            "mitre_technique_id": "T1003",
            "search_keywords": ["mimikatz", "lsass"],
        }
        q = translate(as_dict, "wazuh")
        assert 'rule.description~"mimikatz"' in q
        assert 'rule.mitre.id~"T1003"' in q

    def test_hypothesis_with_no_keywords_or_mitre_still_produces_query(self):
        hyp = _FakeHypothesis(search_keywords=[], mitre_technique_id="")
        for platform in ("wazuh", "fortinet", "secureworks", "elastic", "openvas"):
            q = translate(hyp, platform)
            assert isinstance(q, str) and q.strip()

    def test_template_exception_degrades_to_generic_with_marker(self, monkeypatch):
        from backend.services import query_translator as qt

        def _boom(_hyp):
            raise RuntimeError("boom")

        monkeypatch.setitem(qt._TRANSLATORS, "wazuh", _boom)
        q = translate(_FakeHypothesis(), "wazuh")
        assert "# translation failed" in q
        # Generic fallback content is still present
        assert "ftp" in q
