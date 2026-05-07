from __future__ import annotations

import asyncio
from unittest.mock import patch
from uuid import uuid4

import pytest

from backend.api.routes.sigma import router as sigma_router
from backend.correlation.matchers.sigma_vs_logs import match_sigma_vs_logs
from backend.models.sigma import SigmaRule
from backend.schemas.sigma import SigmaExecutionCreate, SigmaRuleImport, SigmaRuleRead
from backend.services.sigma_service import (
    SigmaServiceError,
    execute_sigma_rule,
    extract_mitre_techniques,
    normalize_sigma_rule,
)


VALID_SIGMA_YAML = """
title: Suspicious PowerShell Encoded Command
id: 11111111-1111-4111-8111-111111111111
status: test
description: Detects suspicious PowerShell encoded command usage
author: HUNTER
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: "-EncodedCommand"
  condition: selection
level: high
tags:
  - attack.t1059.001
"""


def test_import_valid_sigma_yaml_extracts_fields():
    import yaml

    raw = yaml.safe_load(VALID_SIGMA_YAML)
    normalized = normalize_sigma_rule(raw)

    assert normalized["rule_id"] == "11111111-1111-4111-8111-111111111111"
    assert normalized["title"] == "Suspicious PowerShell Encoded Command"
    assert normalized["level"] == "high"
    assert normalized["mitre_techniques"] == ["T1059.001"]


def test_reject_invalid_sigma_rule_missing_detection():
    with pytest.raises(SigmaServiceError):
        normalize_sigma_rule({"title": "No detection"})


def test_extract_mitre_tags_from_sigma_tags():
    assert extract_mitre_techniques(["attack.t1071.001", "attack.T1566.002", "foo"]) == [
        "T1071.001",
        "T1566.002",
    ]


def test_sigma_schemas_import_cleanly():
    assert "yaml_text" in SigmaRuleImport.model_fields
    assert "client_id" in SigmaExecutionCreate.model_fields
    assert "raw_rule" in SigmaRuleRead.model_fields


def test_sigma_execution_returns_unavailable_when_backend_disabled():
    class FakeSession:
        def add(self, _obj):
            return None

        async def flush(self):
            return None

    sigma_rule = SigmaRule(
        id=uuid4(),
        rule_id="11111111-1111-4111-8111-111111111111",
        title="Disabled backend rule",
        detection={"selection": {"EventID": 1}, "condition": "selection"},
        raw_rule={
            "title": "Disabled backend rule",
            "id": "11111111-1111-4111-8111-111111111111",
            "detection": {"selection": {"EventID": 1}, "condition": "selection"},
        },
        tags=[],
        mitre_techniques=[],
        enabled=True,
    )

    async def _run():
        with patch("backend.services.sigma_service.settings") as mock_settings:
            mock_settings.sigma_enabled = False
            mock_settings.elasticsearch_enabled = False
            execution, matches, message = await execute_sigma_rule(
                FakeSession(),
                sigma_rule=sigma_rule,
                client_id=uuid4(),
            )
        assert execution.status == "unavailable"
        assert matches == []
        assert message == "Sigma execution backend is not configured."

    asyncio.run(_run())


def test_sigma_matcher_returns_empty_when_disabled():
    class FakeSession:
        pass

    async def _run():
        with patch("backend.correlation.matchers.sigma_vs_logs.settings") as mock_settings:
            mock_settings.sigma_enabled = False
            results = await match_sigma_vs_logs(FakeSession(), client_id=uuid4())
        assert results == []

    asyncio.run(_run())


def test_sigma_routes_import_expected_paths():
    paths = {route.path for route in sigma_router.routes}
    assert "/admin/sigma/rules/import" in paths
    assert "/admin/sigma/rules/{rule_id}/run" in paths
    assert "/admin/sigma/executions" in paths
    assert "/admin/sigma/results" in paths
