"""Pydantic schemas for alert triage workflow (Phase 10)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.models.enums import AlertStatus, AlertVerdict, Severity
from backend.services.risk_scoring import build_alert_recommendation, derive_alert_scoring
from backend.services.secrets import sanitize_secret_data


# ---------------------------------------------------------------------------
# Alert read schemas (split: admin vs client)
# ---------------------------------------------------------------------------


class IoCClientRead(BaseModel):
    """Minimal IOC view safe for client consumption."""

    id: UUID
    type: str
    value: str
    severity: Severity

    model_config = ConfigDict(from_attributes=True)


class AlertClientRead(BaseModel):
    """Alert view exposed to the authenticated client — no SOC-internal fields."""

    id: UUID
    client_id: UUID
    asset_id: UUID | None = None
    severity: Severity
    status: AlertStatus
    title: str
    description: str | None = None
    mitre_technique_id: str | None = None
    verdict: AlertVerdict | None = None
    recommended_action: str | None = None
    triage_started_at: datetime | None = None
    triage_closed_at: datetime | None = None
    evidence_summary: dict | None = None
    iocs: list[IoCClientRead] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("evidence_summary", mode="before")
    @classmethod
    def sanitize_client_evidence(cls, value: dict | None) -> dict | None:
        return sanitize_secret_data(value)

    @model_validator(mode="after")
    def _fill_default_recommended_action(self) -> "AlertClientRead":
        if not self.recommended_action:
            self.recommended_action = build_alert_recommendation(
                self.severity,
                self.title,
                self.mitre_technique_id,
            )
        return self


class AlertAdminRead(BaseModel):
    """Full alert view for SOC analysts — includes all triage fields."""

    id: UUID
    client_id: UUID
    hunting_job_id: UUID | None = None
    asset_id: UUID | None = None
    threat_id: UUID | None = None
    severity: Severity
    status: AlertStatus
    title: str
    description: str | None = None
    raw_log_ref: str | None = None
    mitre_technique_id: str | None = None
    # Legacy validation fields
    validated_by: UUID | None = None
    validated_at: datetime | None = None
    # Triage fields
    verdict: AlertVerdict | None = None
    confidence_score: int | None = None
    # Auto-computed risk score (0-100). Filled at read time from the alert's
    # evidence/severity so the SOC table always shows a value.
    risk_score: int | None = None
    false_positive_reason: str | None = None
    analyst_note: str | None = None
    recommended_action: str | None = None
    assigned_to: UUID | None = None
    triage_started_at: datetime | None = None
    triage_closed_at: datetime | None = None
    escalated_to_case_id: str | None = None
    evidence_summary: dict | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("evidence_summary", mode="before")
    @classmethod
    def sanitize_admin_evidence(cls, value: dict | None) -> dict | None:
        return sanitize_secret_data(value)

    @model_validator(mode="after")
    def _fill_derived_scoring(self) -> "AlertAdminRead":
        """Populate risk_score / verdict / confidence from the scoring algorithm
        when an analyst hasn't set them, so the UI shows the system's assessment
        rather than blanks. Analyst-set values always win."""
        derived = derive_alert_scoring(self.severity, self.evidence_summary)
        if self.risk_score is None:
            self.risk_score = derived["risk_score"]
        if self.verdict is None:
            self.verdict = AlertVerdict(derived["verdict"])
        if self.confidence_score is None:
            self.confidence_score = derived["confidence"]
        if not self.recommended_action:
            self.recommended_action = build_alert_recommendation(
                self.severity,
                self.title,
                self.mitre_technique_id,
            )
        return self


# ---------------------------------------------------------------------------
# Triage update request
# ---------------------------------------------------------------------------


class AlertTriageUpdate(BaseModel):
    """Partial update for the triage endpoint — all fields optional."""

    status: AlertStatus | None = None
    verdict: AlertVerdict | None = None
    confidence_score: int | None = Field(default=None, ge=0, le=100)
    false_positive_reason: str | None = None
    recommended_action: str | None = None
    analyst_note: str | None = None
    assigned_to: UUID | None = None


class AlertNoteCreate(BaseModel):
    note: str = Field(..., min_length=1)


class AlertEscalateRequest(BaseModel):
    case_id: str = Field(..., min_length=1, description="External case ID (JIRA, ServiceNow, etc.)")
    note: str | None = None


class AlertCloseRequest(BaseModel):
    reason: str | None = None


# ---------------------------------------------------------------------------
# Feedback schemas
# ---------------------------------------------------------------------------


class AlertFeedbackCreate(BaseModel):
    verdict: AlertVerdict
    reason: str | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    notes: str | None = None


class AlertFeedbackRead(BaseModel):
    id: UUID
    alert_id: UUID
    analyst_id: UUID | None = None
    verdict: AlertVerdict
    reason: str | None = None
    confidence: int | None = None
    notes: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Verdict suggestion
# ---------------------------------------------------------------------------


class AlertVerdictSuggestion(BaseModel):
    suggested_verdict: str
    confidence: int
    reasons: list[str]
