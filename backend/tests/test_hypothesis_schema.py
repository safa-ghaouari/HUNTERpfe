from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.schemas.hypothesis import HypothesisCreate


def _valid_payload(**overrides):
    payload = {
        "attack_name": "MFA Interception",
        "description": "Detect suspicious MFA interception attempts.",
        "mitre_technique_id": "T1111",
        "mitre_tactic": "Credential Access",
        "attack_category": "credential_access",
        "observable_types": ["authentication_logs"],
        "search_keywords": ["mfa", "otp"],
        "severity_hint": "high",
    }
    payload.update(overrides)
    return payload


def test_hypothesis_create_requires_search_keywords():
    with pytest.raises(ValidationError):
        HypothesisCreate.model_validate(_valid_payload(search_keywords=[]))


def test_hypothesis_create_strips_blank_search_keywords():
    body = HypothesisCreate.model_validate(_valid_payload(search_keywords=[" mfa ", " ", "otp"]))

    assert body.search_keywords == ["mfa", "otp"]
