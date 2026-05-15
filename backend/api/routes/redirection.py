"""Defensive redirection / refraction API routes.

All recommendations require SOC analyst approval (REDIRECTION_REQUIRE_APPROVAL=true).
No automatic offensive action is ever taken.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.config import settings
from backend.db.database import get_db_session
from backend.models.redirection import RedirectionRecommendation
from backend.models.user import User
from backend.services.audit.service import log_action

router = APIRouter(prefix="/redirection", tags=["redirection"])


@router.get("/recommendations")
async def list_recommendations(
    client_id: UUID | None = None,
    status: str | None = None,
    limit: int = 50,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(RedirectionRecommendation)
    if client_id:
        stmt = stmt.where(RedirectionRecommendation.client_id == client_id)
    if status:
        stmt = stmt.where(RedirectionRecommendation.status == status)
    stmt = stmt.order_by(RedirectionRecommendation.created_at.desc()).limit(limit)
    recs = (await session.execute(stmt)).scalars().all()
    return [_rec_to_dict(r) for r in recs]


@router.post("/recommendations/{recommendation_id}/approve")
async def approve_recommendation(
    recommendation_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    if not settings.redirection_enabled:
        raise HTTPException(status_code=403, detail="Redirection module is disabled")

    rec = await session.get(RedirectionRecommendation, recommendation_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Recommendation not found")
    if rec.status != "proposed":
        raise HTTPException(status_code=400, detail=f"Cannot approve recommendation in status: {rec.status}")

    rec.status = "approved"
    rec.approved_by = current_user.id
    rec.approved_at = datetime.now(timezone.utc)

    await log_action(
        session,
        action="redirection_approved",
        user_id=current_user.id,
        client_id=rec.client_id,
        object_type="redirection_recommendation",
        object_id=str(recommendation_id),
        ip_address=request.client.host if request.client else None,
        details={"reason": rec.reason, "recommended_action": rec.recommended_action},
    )
    await session.commit()
    return _rec_to_dict(rec)


@router.post("/recommendations/{recommendation_id}/reject")
async def reject_recommendation(
    recommendation_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    rec = await session.get(RedirectionRecommendation, recommendation_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Recommendation not found")
    if rec.status != "proposed":
        raise HTTPException(status_code=400, detail=f"Cannot reject recommendation in status: {rec.status}")

    rec.status = "rejected"
    rec.approved_by = current_user.id
    rec.approved_at = datetime.now(timezone.utc)

    await log_action(
        session,
        action="redirection_rejected",
        user_id=current_user.id,
        client_id=rec.client_id,
        object_type="redirection_recommendation",
        object_id=str(recommendation_id),
        ip_address=request.client.host if request.client else None,
    )
    await session.commit()
    return _rec_to_dict(rec)


def _rec_to_dict(r: RedirectionRecommendation) -> dict:
    return {
        "id": str(r.id),
        "alert_id": str(r.alert_id) if r.alert_id else None,
        "client_id": str(r.client_id),
        "suspicious_source": r.suspicious_source,
        "target_asset": r.target_asset,
        "reason": r.reason,
        "recommended_action": r.recommended_action,
        "status": r.status,
        "approved_by": str(r.approved_by) if r.approved_by else None,
        "approved_at": r.approved_at.isoformat() if r.approved_at else None,
        "execution_result": r.execution_result,
        "created_at": r.created_at.isoformat(),
    }
