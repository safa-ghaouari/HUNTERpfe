"""Alert triage routes (Phase 10).

Admin-only endpoints for the full SOC triage lifecycle:
  PATCH /admin/alerts/{id}/triage     — update status, verdict, assignment
  POST  /admin/alerts/{id}/notes      — add/replace SOC note
  POST  /admin/alerts/{id}/escalate   — escalate with external case ID
  POST  /admin/alerts/{id}/close      — force-close an alert
  GET   /admin/alerts/{id}/feedback   — list analyst feedback records
  POST  /admin/alerts/{id}/feedback   — submit analyst feedback
  GET   /admin/alerts/{id}/suggestion — get auto-generated verdict suggestion
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.user import User
from backend.schemas.alert_triage import (
    AlertAdminRead,
    AlertCloseRequest,
    AlertEscalateRequest,
    AlertFeedbackCreate,
    AlertFeedbackRead,
    AlertNoteCreate,
    AlertTriageUpdate,
    AlertVerdictSuggestion,
)
from backend.services import alert_triage as svc
from backend.services.audit.service import audit_admin_action

router = APIRouter(tags=["alert-triage"])


# ---------------------------------------------------------------------------
# PATCH /admin/alerts/{id}/triage
# ---------------------------------------------------------------------------


@router.patch("/admin/alerts/{alert_id}/triage", response_model=AlertAdminRead)
async def triage_alert(
    alert_id: UUID,
    payload: AlertTriageUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertAdminRead:
    alert = await svc.get_alert_or_404(session, alert_id)
    alert = await svc.apply_triage(
        session,
        alert,
        new_status=payload.status,
        verdict=payload.verdict.value if payload.verdict else None,
        confidence_score=payload.confidence_score,
        false_positive_reason=payload.false_positive_reason,
        recommended_action=payload.recommended_action,
        analyst_note=payload.analyst_note,
        assigned_to=payload.assigned_to,
        analyst_id=current_user.id,
    )
    await audit_admin_action(
        session,
        action="alert_triaged",
        actor=current_user,
        client_id=alert.client_id,
        resource_type="alert",
        resource_id=alert_id,
        request=request,
        details={
            "status": payload.status.value if payload.status else None,
            "verdict": payload.verdict.value if payload.verdict else None,
            "confidence_score": payload.confidence_score,
            "assigned_to": str(payload.assigned_to) if payload.assigned_to else None,
        },
    )
    await session.commit()
    await session.refresh(alert)
    return AlertAdminRead.model_validate(alert)


# ---------------------------------------------------------------------------
# POST /admin/alerts/{id}/notes
# ---------------------------------------------------------------------------


@router.post("/admin/alerts/{alert_id}/notes", response_model=AlertAdminRead)
async def add_note(
    alert_id: UUID,
    payload: AlertNoteCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertAdminRead:
    alert = await svc.get_alert_or_404(session, alert_id)
    alert = await svc.add_note(session, alert, payload.note, current_user.id)
    await audit_admin_action(
        session,
        action="alert_note_added",
        actor=current_user,
        client_id=alert.client_id,
        resource_type="alert",
        resource_id=alert_id,
        request=request,
        details={"note_length": len(payload.note)},
    )
    await session.commit()
    await session.refresh(alert)
    return AlertAdminRead.model_validate(alert)


# ---------------------------------------------------------------------------
# POST /admin/alerts/{id}/escalate
# ---------------------------------------------------------------------------


@router.post("/admin/alerts/{alert_id}/escalate", response_model=AlertAdminRead)
async def escalate_alert(
    alert_id: UUID,
    payload: AlertEscalateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertAdminRead:
    alert = await svc.get_alert_or_404(session, alert_id)
    if payload.note:
        alert.analyst_note = payload.note
    alert = await svc.escalate_alert(session, alert, payload.case_id, current_user.id)
    await audit_admin_action(
        session,
        action="alert_escalated",
        actor=current_user,
        client_id=alert.client_id,
        resource_type="alert",
        resource_id=alert_id,
        request=request,
        details={"case_id": payload.case_id, "note_length": len(payload.note or "")},
    )
    await session.commit()
    await session.refresh(alert)
    return AlertAdminRead.model_validate(alert)


# ---------------------------------------------------------------------------
# POST /admin/alerts/{id}/close
# ---------------------------------------------------------------------------


@router.post("/admin/alerts/{alert_id}/close", response_model=AlertAdminRead)
async def close_alert(
    alert_id: UUID,
    payload: AlertCloseRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertAdminRead:
    alert = await svc.get_alert_or_404(session, alert_id)
    if payload.reason:
        alert.analyst_note = (alert.analyst_note or "") + f"\nClosed: {payload.reason}"
    alert = await svc.close_alert(session, alert, current_user.id)
    await audit_admin_action(
        session,
        action="alert_closed",
        actor=current_user,
        client_id=alert.client_id,
        resource_type="alert",
        resource_id=alert_id,
        request=request,
        details={"reason_length": len(payload.reason or "")},
    )
    await session.commit()
    await session.refresh(alert)
    return AlertAdminRead.model_validate(alert)


# ---------------------------------------------------------------------------
# GET /admin/alerts/{id}/feedback
# ---------------------------------------------------------------------------


@router.get("/admin/alerts/{alert_id}/feedback", response_model=list[AlertFeedbackRead])
async def list_alert_feedback(
    alert_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[AlertFeedbackRead]:
    await svc.get_alert_or_404(session, alert_id)
    feedback = await svc.list_feedback(session, alert_id)
    return [AlertFeedbackRead.model_validate(fb) for fb in feedback]


# ---------------------------------------------------------------------------
# POST /admin/alerts/{id}/feedback
# ---------------------------------------------------------------------------


@router.post("/admin/alerts/{alert_id}/feedback", response_model=AlertFeedbackRead)
async def submit_feedback(
    alert_id: UUID,
    payload: AlertFeedbackCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertFeedbackRead:
    alert = await svc.get_alert_or_404(session, alert_id)
    fb = await svc.create_feedback(
        session,
        alert,
        verdict=payload.verdict,
        reason=payload.reason,
        confidence=payload.confidence,
        notes=payload.notes,
        analyst_id=current_user.id,
    )
    await audit_admin_action(
        session,
        action="alert_feedback_added",
        actor=current_user,
        client_id=alert.client_id,
        resource_type="alert",
        resource_id=alert_id,
        request=request,
        details={
            "verdict": payload.verdict.value,
            "confidence": payload.confidence,
            "notes_length": len(payload.notes or ""),
        },
    )
    await session.commit()
    await session.refresh(fb)
    return AlertFeedbackRead.model_validate(fb)


# ---------------------------------------------------------------------------
# GET /admin/alerts/{id}/suggestion
# ---------------------------------------------------------------------------


@router.get("/admin/alerts/{alert_id}/suggestion", response_model=AlertVerdictSuggestion)
async def get_verdict_suggestion(
    alert_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertVerdictSuggestion:
    alert = await svc.get_alert_or_404(session, alert_id)
    suggestion = svc.suggest_verdict(alert)
    return AlertVerdictSuggestion(**suggestion)
