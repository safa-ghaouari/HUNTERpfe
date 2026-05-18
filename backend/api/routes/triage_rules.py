"""Alert triage rule CRUD + manual evaluation trigger."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.alert import Alert
from backend.models.alert_triage_rule import AlertTriageRule
from backend.models.user import User
from backend.schemas.triage_rule import TriageRuleCreate, TriageRuleResponse, TriageRuleUpdate
from backend.services.hunting import auto_trigger as trigger_svc

router = APIRouter(prefix="/admin/triage-rules", tags=["triage-rules"])


# ── List ──────────────────────────────────────────────────────────────────

@router.get("", response_model=list[TriageRuleResponse])
async def list_triage_rules(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[TriageRuleResponse]:
    rules = (
        await session.execute(
            select(AlertTriageRule).order_by(
                AlertTriageRule.priority.asc(),
                AlertTriageRule.created_at.asc(),
            )
        )
    ).scalars().all()
    return [TriageRuleResponse.model_validate(r) for r in rules]


# ── Create ────────────────────────────────────────────────────────────────

@router.post("", response_model=TriageRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_triage_rule(
    body: TriageRuleCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TriageRuleResponse:
    rule = AlertTriageRule(**body.model_dump())
    session.add(rule)
    await session.commit()
    await session.refresh(rule)
    return TriageRuleResponse.model_validate(rule)


# ── Get single ────────────────────────────────────────────────────────────

@router.get("/{rule_id}", response_model=TriageRuleResponse)
async def get_triage_rule(
    rule_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TriageRuleResponse:
    rule = await session.get(AlertTriageRule, rule_id)
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Triage rule not found.")
    return TriageRuleResponse.model_validate(rule)


# ── Update ────────────────────────────────────────────────────────────────

@router.patch("/{rule_id}", response_model=TriageRuleResponse)
async def update_triage_rule(
    rule_id: str,
    body: TriageRuleUpdate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TriageRuleResponse:
    rule = await session.get(AlertTriageRule, rule_id)
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Triage rule not found.")

    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(rule, field, value)

    await session.commit()
    await session.refresh(rule)
    return TriageRuleResponse.model_validate(rule)


# ── Delete ────────────────────────────────────────────────────────────────

@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_triage_rule(
    rule_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    rule = await session.get(AlertTriageRule, rule_id)
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Triage rule not found.")
    await session.delete(rule)
    await session.commit()


# ── Manual: evaluate all pending alerts now ───────────────────────────────

@router.post("/evaluate-pending", status_code=status.HTTP_200_OK)
async def evaluate_pending(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    """Manually trigger evaluation of all alerts not yet checked against rules."""
    result = await trigger_svc.evaluate_pending_alerts(session)
    return result


# ── Manual: evaluate a single alert ──────────────────────────────────────

@router.post("/evaluate-alert/{alert_id}", status_code=status.HTTP_200_OK)
async def evaluate_single_alert(
    alert_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    """Evaluate triage rules against a specific alert and trigger a hunt if matched."""
    alert = (
        await session.execute(select(Alert).where(Alert.id == alert_id))
    ).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    # Reset evaluation flag so it can be re-evaluated
    alert.auto_hunt_evaluated = False
    job = await trigger_svc.evaluate_alert(session, alert)
    await session.commit()

    return {
        "alert_id": str(alert.id),
        "triggered": job is not None,
        "hunt_id": str(job.id) if job else None,
        "triggered_rule_id": alert.triggered_rule_id,
    }
