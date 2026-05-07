"""Alert triage service — SOC lifecycle management for alerts.

Handles:
  - Status transitions with guard-rails
  - Triage field updates (verdict, note, confidence, assignment)
  - Feedback record creation
  - Verdict suggestion based on correlation evidence
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.alert_feedback import AlertFeedback
from backend.models.enums import AlertStatus, AlertVerdict


# ---------------------------------------------------------------------------
# Valid status transitions
# ---------------------------------------------------------------------------

_TRANSITIONS: dict[AlertStatus, set[AlertStatus]] = {
    AlertStatus.OPEN:           {AlertStatus.INVESTIGATING, AlertStatus.SUSPICIOUS, AlertStatus.CLOSED},
    AlertStatus.INVESTIGATING:  {AlertStatus.SUSPICIOUS, AlertStatus.TRUE_POSITIVE, AlertStatus.FALSE_POSITIVE, AlertStatus.ESCALATED, AlertStatus.RESOLVED, AlertStatus.CLOSED},
    AlertStatus.SUSPICIOUS:     {AlertStatus.INVESTIGATING, AlertStatus.TRUE_POSITIVE, AlertStatus.FALSE_POSITIVE, AlertStatus.ESCALATED, AlertStatus.CLOSED},
    AlertStatus.TRUE_POSITIVE:  {AlertStatus.ESCALATED, AlertStatus.RESOLVED, AlertStatus.CLOSED},
    AlertStatus.FALSE_POSITIVE: {AlertStatus.CLOSED},
    AlertStatus.ESCALATED:      {AlertStatus.RESOLVED, AlertStatus.CLOSED},
    AlertStatus.RESOLVED:       {AlertStatus.CLOSED},
    AlertStatus.CLOSED:         set(),
}


# ---------------------------------------------------------------------------
# Fetch helpers
# ---------------------------------------------------------------------------


async def get_alert_or_404(session: AsyncSession, alert_id: UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


async def get_scoped_alert_or_404(
    session: AsyncSession, alert_id: UUID, client_id: UUID
) -> Alert:
    alert = await get_alert_or_404(session, alert_id)
    if alert.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


# ---------------------------------------------------------------------------
# Triage operations
# ---------------------------------------------------------------------------


async def apply_triage(
    session: AsyncSession,
    alert: Alert,
    *,
    new_status: AlertStatus | None = None,
    verdict: str | None = None,
    confidence_score: int | None = None,
    false_positive_reason: str | None = None,
    recommended_action: str | None = None,
    analyst_note: str | None = None,
    assigned_to: UUID | None = None,
    analyst_id: UUID,
) -> Alert:
    """Apply triage fields to an alert. Validates status transitions."""
    now = datetime.now(timezone.utc)

    if new_status is not None and new_status != alert.status:
        current = AlertStatus(alert.status) if isinstance(alert.status, str) else alert.status
        allowed = _TRANSITIONS.get(current, set())
        if new_status not in allowed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Transition {current.value!r} → {new_status.value!r} is not allowed",
            )
        if alert.triage_started_at is None:
            alert.triage_started_at = now
        if new_status in (AlertStatus.RESOLVED, AlertStatus.CLOSED, AlertStatus.FALSE_POSITIVE):
            alert.validated_by = analyst_id
            alert.validated_at = now
        alert.status = new_status

    if verdict is not None:
        alert.verdict = verdict
    if confidence_score is not None:
        if not 0 <= confidence_score <= 100:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="confidence_score must be between 0 and 100",
            )
        alert.confidence_score = confidence_score
    if false_positive_reason is not None:
        alert.false_positive_reason = false_positive_reason
    if recommended_action is not None:
        alert.recommended_action = recommended_action
    if analyst_note is not None:
        alert.analyst_note = analyst_note
    if assigned_to is not None:
        alert.assigned_to = assigned_to

    await session.flush()
    return alert


async def add_note(
    session: AsyncSession,
    alert: Alert,
    note: str,
    analyst_id: UUID,
) -> Alert:
    """Append/replace SOC note on the alert."""
    alert.analyst_note = note
    if alert.triage_started_at is None:
        alert.triage_started_at = datetime.now(timezone.utc)
    if alert.status == AlertStatus.OPEN:
        alert.status = AlertStatus.INVESTIGATING
    alert.validated_by = analyst_id
    await session.flush()
    return alert


async def escalate_alert(
    session: AsyncSession,
    alert: Alert,
    case_id: str,
    analyst_id: UUID,
) -> Alert:
    """Move alert to ESCALATED and record external case ID."""
    now = datetime.now(timezone.utc)
    current = AlertStatus(alert.status) if isinstance(alert.status, str) else alert.status
    allowed = _TRANSITIONS.get(current, set())
    if AlertStatus.ESCALATED not in allowed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Cannot escalate alert in status {current.value!r}",
        )
    alert.status = AlertStatus.ESCALATED
    alert.escalated_to_case_id = case_id
    alert.validated_by = analyst_id
    alert.validated_at = now
    if alert.triage_started_at is None:
        alert.triage_started_at = now
    await session.flush()
    return alert


async def close_alert(
    session: AsyncSession,
    alert: Alert,
    analyst_id: UUID,
) -> Alert:
    """Move alert to CLOSED regardless of current status (admin override)."""
    now = datetime.now(timezone.utc)
    alert.status = AlertStatus.CLOSED
    alert.triage_closed_at = now
    alert.validated_by = analyst_id
    alert.validated_at = now
    await session.flush()
    return alert


# ---------------------------------------------------------------------------
# Feedback
# ---------------------------------------------------------------------------


async def create_feedback(
    session: AsyncSession,
    alert: Alert,
    *,
    verdict: AlertVerdict,
    reason: str | None,
    confidence: int | None,
    notes: str | None,
    analyst_id: UUID,
) -> AlertFeedback:
    """Append a feedback record and mirror verdict onto the alert."""
    if confidence is not None and not 0 <= confidence <= 100:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="confidence must be between 0 and 100",
        )
    fb = AlertFeedback(
        alert_id=alert.id,
        analyst_id=analyst_id,
        verdict=verdict,
        reason=reason,
        confidence=confidence,
        notes=notes,
    )
    session.add(fb)
    # Mirror latest verdict onto alert
    alert.verdict = verdict
    if confidence is not None:
        alert.confidence_score = confidence
    await session.flush()
    return fb


async def list_feedback(
    session: AsyncSession,
    alert_id: UUID,
) -> list[AlertFeedback]:
    stmt = (
        select(AlertFeedback)
        .where(AlertFeedback.alert_id == alert_id)
        .order_by(AlertFeedback.created_at.asc())
    )
    return list((await session.execute(stmt)).scalars().all())


# ---------------------------------------------------------------------------
# Verdict suggestion
# ---------------------------------------------------------------------------


def suggest_verdict(
    alert: Alert,
    *,
    risk_score: int | None = None,
    frequency: int | None = None,
    asset_criticality: str | None = None,
    is_cisa_kev: bool = False,
) -> dict[str, Any]:
    """Return a suggested verdict with reasoning based on alert evidence.

    Reads from alert.evidence_summary when available; caller may pass
    overrides for direct correlation-finding values.
    """
    evidence = alert.evidence_summary or {}
    scoring = evidence.get("scoring", {})
    r_score = risk_score if risk_score is not None else scoring.get("risk_score", 0)
    freq = frequency if frequency is not None else evidence.get("match", {}).get("frequency", 1)
    criticality = asset_criticality or evidence.get("asset", {}).get("criticality", "low")
    kev = is_cisa_kev or evidence.get("context", {}).get("is_cisa_kev", False)

    reasons: list[str] = []
    confidence = 50

    if kev:
        reasons.append("IoC is in CISA KEV — active exploitation confirmed")
        confidence = max(confidence, 90)
        suggested = AlertVerdict.TRUE_POSITIVE
    elif r_score >= 81:
        reasons.append(f"Risk score {r_score}/100 indicates critical threat")
        confidence = max(confidence, 85)
        suggested = AlertVerdict.TRUE_POSITIVE
    elif r_score >= 61:
        reasons.append(f"Risk score {r_score}/100 suggests high confidence threat")
        confidence = max(confidence, 75)
        suggested = AlertVerdict.SUSPICIOUS
    elif r_score >= 31:
        reasons.append(f"Risk score {r_score}/100 — medium confidence, further review needed")
        confidence = max(confidence, 60)
        suggested = AlertVerdict.SUSPICIOUS
    else:
        reasons.append(f"Risk score {r_score}/100 — low signal strength")
        suggested = AlertVerdict.UNDETERMINED

    if criticality in ("critical", "high"):
        reasons.append(f"Asset criticality: {criticality} — escalation recommended")
        confidence = min(100, confidence + 10)

    if freq >= 5:
        reasons.append(f"IoC seen {freq} times on this asset — repeated pattern")
        confidence = min(100, confidence + 5)

    return {
        "suggested_verdict": suggested.value,
        "confidence": confidence,
        "reasons": reasons,
    }
