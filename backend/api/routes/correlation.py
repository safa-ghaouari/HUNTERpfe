"""Correlation findings API routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.db.database import get_session
from backend.models.correlation import CorrelationFinding
from backend.models.user import User

router = APIRouter(prefix="/correlation", tags=["correlation"])


@router.post("/run/{client_id}")
async def run_correlation(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    from backend.services.correlation_engine import correlate_for_client
    from backend.services.audit.service import log_action

    await log_action(
        session,
        action="correlation_run_started",
        user_id=current_user.id,
        client_id=client_id,
        ip_address=request.client.host if request.client else None,
    )

    result = await correlate_for_client(session, client_id=client_id)
    await session.commit()
    return {"status": "ok", **result}


@router.get("/findings")
async def list_correlation_findings(
    client_id: UUID | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    from backend.models.user import UserRole

    stmt = select(CorrelationFinding)

    # Scope to client
    if current_user.role == UserRole.CLIENT:
        if not current_user.client_id:
            return []
        stmt = stmt.where(CorrelationFinding.client_id == current_user.client_id)
    elif client_id:
        stmt = stmt.where(CorrelationFinding.client_id == client_id)

    if severity:
        stmt = stmt.where(CorrelationFinding.severity == severity)

    stmt = stmt.order_by(CorrelationFinding.risk_score.desc()).limit(limit).offset(offset)
    findings = (await session.execute(stmt)).scalars().all()
    return [_finding_to_dict(f) for f in findings]


@router.get("/findings/{finding_id}")
async def get_correlation_finding(
    finding_id: UUID,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    finding = await session.get(CorrelationFinding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    from backend.models.user import UserRole
    if current_user.role == UserRole.CLIENT and finding.client_id != current_user.client_id:
        raise HTTPException(status_code=403, detail="Access denied")

    return _finding_to_dict(finding)


def _finding_to_dict(f: CorrelationFinding) -> dict:
    return {
        "id": str(f.id),
        "client_id": str(f.client_id),
        "ioc_id": str(f.ioc_id) if f.ioc_id else None,
        "match_type": f.match_type,
        "matched_value": f.matched_value,
        "source_external": f.source_external,
        "source_internal": f.source_internal,
        "confidence": f.confidence,
        "risk_score": f.risk_score,
        "severity": f.severity,
        "explanation": f.explanation,
        "recommendation": f.recommendation,
        "score_breakdown": f.score_breakdown,
        "secureworks_alert_id": str(f.secureworks_alert_id) if f.secureworks_alert_id else None,
        "openvas_finding_id": str(f.openvas_finding_id) if f.openvas_finding_id else None,
        "asset_id": str(f.asset_id) if f.asset_id else None,
        "created_at": f.created_at.isoformat(),
    }
