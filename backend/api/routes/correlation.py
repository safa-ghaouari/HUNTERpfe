"""Correlation findings API routes.

Admin routes:
  POST /admin/hunts/{hunt_id}/correlate   — run correlation scoped to a hunt
  POST /admin/correlations/run/{client_id} — run correlation for a client
  GET  /admin/correlations                 — list findings (admin)
  GET  /admin/correlations/{id}            — get single finding (admin)

Legacy compat routes (kept for backward compatibility):
  POST /correlation/run/{client_id}
  GET  /correlation/findings
  GET  /correlation/findings/{finding_id}

Client routes:
  GET  /client/correlations               — client-scoped filtered list
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import get_current_user_with_rbac, require_admin_soc
from backend.db.database import get_db_session
from backend.models.client import Client
from backend.models.correlation import CorrelationFinding
from backend.models.user import User, UserRole

router = APIRouter(tags=["correlation"])


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _finding_to_dict(f: CorrelationFinding) -> dict:
    return {
        "id": str(f.id),
        "client_id": str(f.client_id),
        "client_name": f.client.name if f.client else None,
        "hunt_id": str(f.hunt_id) if f.hunt_id else None,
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
        "evidence": f.evidence,
        "event_ids": f.event_ids,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "frequency": f.frequency,
        "fingerprint": f.fingerprint,
        "secureworks_alert_id": str(f.secureworks_alert_id) if f.secureworks_alert_id else None,
        "openvas_finding_id": str(f.openvas_finding_id) if f.openvas_finding_id else None,
        "asset_id": str(f.asset_id) if f.asset_id else None,
        "created_at": f.created_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Admin routes — new canonical paths
# ---------------------------------------------------------------------------


@router.post("/admin/hunts/{hunt_id}/correlate")
async def correlate_for_hunt(
    hunt_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """Run correlation scoped to a specific hunt job."""
    from backend.models.hunting_job import HuntingJob
    from backend.services.audit.service import log_action
    from backend.correlation.engine import correlate_for_client

    hunt = await session.get(HuntingJob, hunt_id)
    if not hunt:
        raise HTTPException(status_code=404, detail="Hunt not found")

    await log_action(
        session,
        action="correlation_run_started",
        user_id=current_user.id,
        client_id=hunt.client_id,
        object_type="hunting_job",
        object_id=str(hunt_id),
        ip_address=request.client.host if request.client else None,
    )

    result = await correlate_for_client(
        session,
        client_id=hunt.client_id,
        hunting_job_id=hunt_id,
    )
    await session.commit()
    return {"status": "ok", "hunt_id": str(hunt_id), **result}


@router.post("/admin/correlations/run/{client_id}")
async def run_correlation_admin(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """Run correlation for a client (admin, no hunt context)."""
    from backend.services.audit.service import log_action
    from backend.correlation.engine import correlate_for_client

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


_SCALAR_COLS = (
    Client.name.label("client_name"),
    CorrelationFinding.id,
    CorrelationFinding.client_id,
    CorrelationFinding.hunt_id,
    CorrelationFinding.ioc_id,
    CorrelationFinding.match_type,
    CorrelationFinding.matched_value,
    CorrelationFinding.source_external,
    CorrelationFinding.source_internal,
    CorrelationFinding.confidence,
    CorrelationFinding.risk_score,
    CorrelationFinding.severity,
    CorrelationFinding.explanation,
    CorrelationFinding.recommendation,
    CorrelationFinding.score_breakdown,
    CorrelationFinding.evidence,
    CorrelationFinding.event_ids,
    CorrelationFinding.first_seen,
    CorrelationFinding.last_seen,
    CorrelationFinding.frequency,
    CorrelationFinding.fingerprint,
    CorrelationFinding.secureworks_alert_id,
    CorrelationFinding.openvas_finding_id,
    CorrelationFinding.asset_id,
    CorrelationFinding.created_at,
)


def _row_to_dict(r) -> dict:
    return {
        "id": str(r.id),
        "client_id": str(r.client_id),
        "client_name": r.client_name,
        "hunt_id": str(r.hunt_id) if r.hunt_id else None,
        "ioc_id": str(r.ioc_id) if r.ioc_id else None,
        "match_type": r.match_type,
        "matched_value": r.matched_value,
        "source_external": r.source_external,
        "source_internal": r.source_internal,
        "confidence": r.confidence,
        "risk_score": r.risk_score,
        "severity": r.severity,
        "explanation": r.explanation,
        "recommendation": r.recommendation,
        "score_breakdown": r.score_breakdown,
        "evidence": r.evidence,
        "event_ids": r.event_ids,
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        "frequency": r.frequency,
        "fingerprint": r.fingerprint,
        "secureworks_alert_id": str(r.secureworks_alert_id) if r.secureworks_alert_id else None,
        "openvas_finding_id": str(r.openvas_finding_id) if r.openvas_finding_id else None,
        "asset_id": str(r.asset_id) if r.asset_id else None,
        "created_at": r.created_at.isoformat(),
    }


def _row_to_client_dict(r) -> dict:
    return {
        "id": str(r.id),
        "match_type": r.match_type,
        "matched_value": r.matched_value,
        "risk_score": r.risk_score,
        "severity": r.severity,
        "explanation": r.explanation,
        "recommendation": r.recommendation,
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        "frequency": r.frequency,
        "asset_id": str(r.asset_id) if r.asset_id else None,
        "created_at": r.created_at.isoformat(),
    }


@router.get("/admin/correlations")
async def list_admin_correlations(
    client_id: UUID | None = None,
    severity: str | None = None,
    match_type: str | None = None,
    hunt_id: UUID | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """List correlation findings — admin only."""
    stmt = select(*_SCALAR_COLS).join(
        Client, Client.id == CorrelationFinding.client_id, isouter=True
    )

    if client_id:
        stmt = stmt.where(CorrelationFinding.client_id == client_id)
    if severity:
        stmt = stmt.where(CorrelationFinding.severity == severity)
    if match_type:
        stmt = stmt.where(CorrelationFinding.match_type == match_type)
    if hunt_id:
        stmt = stmt.where(CorrelationFinding.hunt_id == hunt_id)

    stmt = stmt.order_by(CorrelationFinding.risk_score.desc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()
    return [_row_to_dict(r) for r in rows]


@router.get("/admin/correlations/{finding_id}")
async def get_admin_correlation(
    finding_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """Get a single correlation finding — admin only."""
    finding = await session.get(CorrelationFinding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return _finding_to_dict(finding)


# ---------------------------------------------------------------------------
# Client route
# ---------------------------------------------------------------------------


@router.get("/client/correlations/{finding_id}")
async def get_client_correlation(
    finding_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get a single correlation finding scoped to the authenticated client."""
    if current_user.role != UserRole.CLIENT or not current_user.client_id:
        raise HTTPException(status_code=403, detail="Client access only")

    finding = await session.get(CorrelationFinding, finding_id)
    if not finding or finding.client_id != current_user.client_id:
        raise HTTPException(status_code=404, detail="Finding not found")

    return _client_finding_view(finding)


@router.get("/client/correlations")
async def list_client_correlations(
    severity: str | None = None,
    match_type: str | None = None,
    limit: int = Query(default=20, le=100),
    offset: int = 0,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """List correlation findings scoped to the authenticated client."""
    if current_user.role != UserRole.CLIENT or not current_user.client_id:
        raise HTTPException(status_code=403, detail="Client access only")

    stmt = select(*_SCALAR_COLS).where(
        CorrelationFinding.client_id == current_user.client_id
    )
    if severity:
        stmt = stmt.where(CorrelationFinding.severity == severity)
    if match_type:
        stmt = stmt.where(CorrelationFinding.match_type == match_type)

    stmt = stmt.order_by(CorrelationFinding.risk_score.desc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()
    return [_row_to_client_dict(r) for r in rows]


def _client_finding_view(f: CorrelationFinding) -> dict:
    return {
        "id": str(f.id),
        "match_type": f.match_type,
        "matched_value": f.matched_value,
        "risk_score": f.risk_score,
        "severity": f.severity,
        "explanation": f.explanation,
        "recommendation": f.recommendation,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "frequency": f.frequency,
        "asset_id": str(f.asset_id) if f.asset_id else None,
        "created_at": f.created_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Legacy backward-compat routes (prefix /correlation)
# ---------------------------------------------------------------------------

legacy_router = APIRouter(prefix="/correlation", tags=["correlation"])


@legacy_router.post("/run/{client_id}")
async def run_correlation_legacy(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """Legacy correlation trigger — kept for backward compat. Use /admin/correlations/run/{client_id}."""
    from backend.services.audit.service import log_action
    from backend.correlation.engine import correlate_for_client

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


@legacy_router.get("/findings")
async def list_correlation_findings_legacy(
    client_id: UUID | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    stmt = select(*_SCALAR_COLS)

    if current_user.role == UserRole.CLIENT:
        if not current_user.client_id:
            return []
        stmt = stmt.where(CorrelationFinding.client_id == current_user.client_id)
    elif client_id:
        stmt = stmt.where(CorrelationFinding.client_id == client_id)

    if severity:
        stmt = stmt.where(CorrelationFinding.severity == severity)

    stmt = stmt.order_by(CorrelationFinding.risk_score.desc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()
    return [_row_to_dict(r) for r in rows]


@legacy_router.get("/findings/{finding_id}")
async def get_correlation_finding_legacy(
    finding_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    finding = await session.get(CorrelationFinding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    if current_user.role == UserRole.CLIENT:
        if finding.client_id != current_user.client_id:
            raise HTTPException(status_code=404, detail="Finding not found")
        return _client_finding_view(finding)

    return _finding_to_dict(finding)
