"""Tests for Phase 10 — Alert triage workflow.

Validates:
  - Status transition guard-rails (valid and invalid transitions)
  - Triage field application (verdict, confidence, note, assignment)
  - AlertFeedback creation and verdict mirroring
  - Verdict suggestion logic (KEV, risk score, criticality, frequency)
  - RBAC — client cannot see analyst_note or SOC-internal fields
  - Route imports load without errors
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_alert(
    *,
    status: str = "open",
    risk_score: int = 50,
    evidence_summary: dict | None = None,
) -> MagicMock:
    alert = MagicMock()
    alert.id = uuid.uuid4()
    alert.client_id = uuid.uuid4()
    alert.status = status
    alert.verdict = None
    alert.confidence_score = None
    alert.analyst_note = None
    alert.false_positive_reason = None
    alert.recommended_action = None
    alert.assigned_to = None
    alert.triage_started_at = None
    alert.triage_closed_at = None
    alert.escalated_to_case_id = None
    alert.evidence_summary = evidence_summary or {}
    alert.validated_by = None
    alert.validated_at = None
    return alert


# ---------------------------------------------------------------------------
# Status transition tests
# ---------------------------------------------------------------------------


class TestStatusTransitions:
    def _transitions(self):
        from backend.services.alert_triage import _TRANSITIONS
        return _TRANSITIONS

    def test_open_can_transition_to_investigating(self):
        from backend.models.enums import AlertStatus
        t = self._transitions()
        assert AlertStatus.INVESTIGATING in t[AlertStatus.OPEN]

    def test_open_can_transition_to_suspicious(self):
        from backend.models.enums import AlertStatus
        t = self._transitions()
        assert AlertStatus.SUSPICIOUS in t[AlertStatus.OPEN]

    def test_closed_has_no_transitions(self):
        from backend.models.enums import AlertStatus
        t = self._transitions()
        assert t[AlertStatus.CLOSED] == set()

    def test_false_positive_can_only_close(self):
        from backend.models.enums import AlertStatus
        t = self._transitions()
        assert t[AlertStatus.FALSE_POSITIVE] == {AlertStatus.CLOSED}

    def test_resolved_can_close(self):
        from backend.models.enums import AlertStatus
        t = self._transitions()
        assert AlertStatus.CLOSED in t[AlertStatus.RESOLVED]

    def test_all_statuses_have_transition_entry(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import _TRANSITIONS
        for s in AlertStatus:
            assert s in _TRANSITIONS, f"{s} missing from _TRANSITIONS"

    @pytest.mark.asyncio
    async def test_invalid_transition_raises_422(self):
        from fastapi import HTTPException
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import apply_triage

        alert = _make_alert(status="closed")
        alert.status = AlertStatus.CLOSED

        mock_session = AsyncMock()
        with pytest.raises(HTTPException) as exc:
            await apply_triage(
                mock_session,
                alert,
                new_status=AlertStatus.OPEN,
                analyst_id=uuid.uuid4(),
            )
        assert exc.value.status_code == 422

    @pytest.mark.asyncio
    async def test_valid_transition_sets_triage_started_at(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import apply_triage

        alert = _make_alert(status="open")
        alert.status = AlertStatus.OPEN

        mock_session = AsyncMock()
        await apply_triage(
            mock_session,
            alert,
            new_status=AlertStatus.INVESTIGATING,
            analyst_id=uuid.uuid4(),
        )
        assert alert.triage_started_at is not None
        assert alert.status == AlertStatus.INVESTIGATING

    @pytest.mark.asyncio
    async def test_resolving_sets_validated_by(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import apply_triage

        alert = _make_alert(status="investigating")
        alert.status = AlertStatus.INVESTIGATING
        analyst_id = uuid.uuid4()

        mock_session = AsyncMock()
        await apply_triage(
            mock_session,
            alert,
            new_status=AlertStatus.RESOLVED,
            analyst_id=analyst_id,
        )
        assert alert.validated_by == analyst_id
        assert alert.validated_at is not None


# ---------------------------------------------------------------------------
# Triage field tests
# ---------------------------------------------------------------------------


class TestTriageFields:
    @pytest.mark.asyncio
    async def test_verdict_is_set(self):
        from backend.models.enums import AlertStatus, AlertVerdict
        from backend.services.alert_triage import apply_triage

        alert = _make_alert()
        alert.status = AlertStatus.OPEN
        mock_session = AsyncMock()

        await apply_triage(
            mock_session,
            alert,
            verdict=AlertVerdict.TRUE_POSITIVE.value,
            analyst_id=uuid.uuid4(),
        )
        assert alert.verdict == "true_positive"

    @pytest.mark.asyncio
    async def test_invalid_confidence_raises_422(self):
        from fastapi import HTTPException
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import apply_triage

        alert = _make_alert()
        alert.status = AlertStatus.OPEN
        mock_session = AsyncMock()

        with pytest.raises(HTTPException) as exc:
            await apply_triage(
                mock_session,
                alert,
                confidence_score=150,
                analyst_id=uuid.uuid4(),
            )
        assert exc.value.status_code == 422

    @pytest.mark.asyncio
    async def test_confidence_within_range_accepted(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import apply_triage

        alert = _make_alert()
        alert.status = AlertStatus.OPEN
        mock_session = AsyncMock()

        await apply_triage(
            mock_session,
            alert,
            confidence_score=75,
            analyst_id=uuid.uuid4(),
        )
        assert alert.confidence_score == 75

    @pytest.mark.asyncio
    async def test_note_set_moves_open_to_investigating(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import add_note

        alert = _make_alert()
        alert.status = AlertStatus.OPEN
        mock_session = AsyncMock()

        await add_note(mock_session, alert, "Confirmed malicious traffic", uuid.uuid4())
        assert alert.analyst_note == "Confirmed malicious traffic"
        assert alert.status == AlertStatus.INVESTIGATING


# ---------------------------------------------------------------------------
# Escalation tests
# ---------------------------------------------------------------------------


class TestEscalation:
    @pytest.mark.asyncio
    async def test_escalate_sets_case_id_and_status(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import escalate_alert

        alert = _make_alert()
        alert.status = AlertStatus.INVESTIGATING
        mock_session = AsyncMock()

        await escalate_alert(mock_session, alert, "TH-2026-0042", uuid.uuid4())
        assert alert.status == AlertStatus.ESCALATED
        assert alert.escalated_to_case_id == "TH-2026-0042"

    @pytest.mark.asyncio
    async def test_cannot_escalate_closed_alert(self):
        from fastapi import HTTPException
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import escalate_alert

        alert = _make_alert()
        alert.status = AlertStatus.CLOSED
        mock_session = AsyncMock()

        with pytest.raises(HTTPException) as exc:
            await escalate_alert(mock_session, alert, "TH-2026-0043", uuid.uuid4())
        assert exc.value.status_code == 422

    @pytest.mark.asyncio
    async def test_close_sets_triage_closed_at(self):
        from backend.models.enums import AlertStatus
        from backend.services.alert_triage import close_alert

        alert = _make_alert()
        alert.status = AlertStatus.RESOLVED
        mock_session = AsyncMock()

        await close_alert(mock_session, alert, uuid.uuid4())
        assert alert.status == AlertStatus.CLOSED
        assert alert.triage_closed_at is not None


# ---------------------------------------------------------------------------
# Feedback tests
# ---------------------------------------------------------------------------


class TestAlertFeedback:
    @pytest.mark.asyncio
    async def test_feedback_mirrors_verdict_to_alert(self):
        from backend.models.enums import AlertStatus, AlertVerdict
        from backend.services.alert_triage import create_feedback

        alert = _make_alert()
        alert.status = AlertStatus.INVESTIGATING
        mock_session = AsyncMock()

        fb = MagicMock()
        mock_session.add = MagicMock()   # add() is sync in SQLAlchemy AsyncSession
        mock_session.flush = AsyncMock()

        with patch("backend.models.alert_feedback.AlertFeedback") as MockFB:
            MockFB.return_value = fb
            await create_feedback(
                mock_session,
                alert,
                verdict=AlertVerdict.TRUE_POSITIVE,
                reason="IoC confirmed in threat intel",
                confidence=90,
                notes=None,
                analyst_id=uuid.uuid4(),
            )

        assert alert.verdict == AlertVerdict.TRUE_POSITIVE
        assert alert.confidence_score == 90

    @pytest.mark.asyncio
    async def test_invalid_feedback_confidence_raises_422(self):
        from fastapi import HTTPException
        from backend.models.enums import AlertStatus, AlertVerdict
        from backend.services.alert_triage import create_feedback

        alert = _make_alert()
        alert.status = AlertStatus.INVESTIGATING
        mock_session = AsyncMock()

        with pytest.raises(HTTPException) as exc:
            await create_feedback(
                mock_session,
                alert,
                verdict=AlertVerdict.SUSPICIOUS,
                reason=None,
                confidence=200,
                notes=None,
                analyst_id=uuid.uuid4(),
            )
        assert exc.value.status_code == 422


# ---------------------------------------------------------------------------
# Verdict suggestion tests
# ---------------------------------------------------------------------------


class TestVerdictSuggestion:
    def test_kev_suggests_true_positive(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={"context": {"is_cisa_kev": True}})
        result = suggest_verdict(alert)
        assert result["suggested_verdict"] == "true_positive"
        assert result["confidence"] >= 90

    def test_critical_score_suggests_true_positive(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={"scoring": {"risk_score": 85}})
        result = suggest_verdict(alert)
        assert result["suggested_verdict"] == "true_positive"

    def test_medium_score_suggests_suspicious(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={"scoring": {"risk_score": 45}})
        result = suggest_verdict(alert)
        assert result["suggested_verdict"] == "suspicious"

    def test_low_score_is_undetermined(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={"scoring": {"risk_score": 10}})
        result = suggest_verdict(alert)
        assert result["suggested_verdict"] == "undetermined"

    def test_high_asset_criticality_increases_confidence(self):
        from backend.services.alert_triage import suggest_verdict

        alert_low = _make_alert(evidence_summary={"scoring": {"risk_score": 65}})
        alert_crit = _make_alert(evidence_summary={
            "scoring": {"risk_score": 65},
            "asset": {"criticality": "critical"},
        })
        r_low = suggest_verdict(alert_low)
        r_crit = suggest_verdict(alert_crit)
        assert r_crit["confidence"] >= r_low["confidence"]

    def test_frequent_hits_increases_confidence(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={
            "scoring": {"risk_score": 65},
            "match": {"frequency": 10},
        })
        result = suggest_verdict(alert)
        assert result["confidence"] > 75

    def test_reasons_list_is_non_empty(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert()
        result = suggest_verdict(alert)
        assert isinstance(result["reasons"], list)
        assert len(result["reasons"]) >= 1

    def test_override_risk_score_via_kwarg(self):
        from backend.services.alert_triage import suggest_verdict

        alert = _make_alert(evidence_summary={})
        result = suggest_verdict(alert, risk_score=90)
        assert result["suggested_verdict"] == "true_positive"


# ---------------------------------------------------------------------------
# RBAC schema isolation tests
# ---------------------------------------------------------------------------


class TestRBACSchemaIsolation:
    def test_client_read_excludes_analyst_note(self):
        from backend.schemas.alert_triage import AlertClientRead
        fields = AlertClientRead.model_fields
        assert "analyst_note" not in fields
        assert "raw_log_ref" not in fields
        assert "escalated_to_case_id" not in fields
        assert "false_positive_reason" not in fields

    def test_admin_read_includes_analyst_note(self):
        from backend.schemas.alert_triage import AlertAdminRead
        fields = AlertAdminRead.model_fields
        assert "analyst_note" in fields
        assert "escalated_to_case_id" in fields
        assert "false_positive_reason" in fields

    def test_client_read_includes_recommended_action(self):
        from backend.schemas.alert_triage import AlertClientRead
        fields = AlertClientRead.model_fields
        assert "recommended_action" in fields

    def test_client_read_includes_evidence_summary(self):
        from backend.schemas.alert_triage import AlertClientRead
        fields = AlertClientRead.model_fields
        assert "evidence_summary" in fields

    def test_client_read_fills_missing_recommended_action(self):
        from backend.schemas.alert_triage import AlertClientRead

        now = datetime.now(timezone.utc)
        alert = AlertClientRead.model_validate({
            "id": uuid.uuid4(),
            "client_id": uuid.uuid4(),
            "severity": "info",
            "status": "open",
            "title": "Unseen IP Address 41.188.84.98 From User Login (alice)",
            "created_at": now,
            "updated_at": now,
        })

        assert "block the source IP" in alert.recommended_action

    def test_client_read_preserves_explicit_recommended_action(self):
        from backend.schemas.alert_triage import AlertClientRead

        now = datetime.now(timezone.utc)
        alert = AlertClientRead.model_validate({
            "id": uuid.uuid4(),
            "client_id": uuid.uuid4(),
            "severity": "info",
            "status": "open",
            "title": "Unseen IP Address 41.188.84.98 From User Login (alice)",
            "recommended_action": "Use the SOC-approved playbook.",
            "created_at": now,
            "updated_at": now,
        })

        assert alert.recommended_action == "Use the SOC-approved playbook."


# ---------------------------------------------------------------------------
# Route / import smoke tests
# ---------------------------------------------------------------------------


class TestAlertTriageImports:
    def test_triage_router_imports(self):
        from backend.api.routes.alert_triage import router
        assert router is not None

    def test_alert_triage_service_imports(self):
        from backend.services.alert_triage import (
            apply_triage,
            add_note,
            escalate_alert,
            close_alert,
            create_feedback,
            list_feedback,
            suggest_verdict,
        )
        assert all(callable(f) for f in [
            apply_triage, add_note, escalate_alert,
            close_alert, create_feedback, list_feedback, suggest_verdict,
        ])

    def test_triage_schemas_import(self):
        from backend.schemas.alert_triage import (
            AlertAdminRead,
            AlertClientRead,
            AlertTriageUpdate,
            AlertNoteCreate,
            AlertEscalateRequest,
            AlertCloseRequest,
            AlertFeedbackCreate,
            AlertFeedbackRead,
            AlertVerdictSuggestion,
        )
        assert AlertAdminRead is not None
        assert AlertClientRead is not None

    def test_alert_feedback_model_imports(self):
        from backend.models.alert_feedback import AlertFeedback
        assert AlertFeedback is not None

    def test_alert_model_has_triage_fields(self):
        from backend.models.alert import Alert
        for col in [
            "verdict", "confidence_score", "false_positive_reason",
            "analyst_note", "recommended_action", "assigned_to",
            "triage_started_at", "triage_closed_at",
            "escalated_to_case_id", "evidence_summary",
        ]:
            assert hasattr(Alert, col), f"Alert missing field: {col}"

    def test_alert_verdict_enum_values(self):
        from backend.models.enums import AlertVerdict
        values = {v.value for v in AlertVerdict}
        assert "true_positive" in values
        assert "false_positive" in values
        assert "suspicious" in values
        assert "undetermined" in values

    def test_alert_status_enum_has_new_values(self):
        from backend.models.enums import AlertStatus
        values = {v.value for v in AlertStatus}
        assert "suspicious" in values
        assert "true_positive" in values
        assert "escalated" in values
        assert "closed" in values
