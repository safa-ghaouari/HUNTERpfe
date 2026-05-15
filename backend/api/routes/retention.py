"""Admin-only data retention routes."""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import require_admin_soc
from backend.db.database import get_db_session
from backend.models.user import User
from backend.schemas.retention import RetentionPolicyRead, RetentionRunRequest, RetentionRunSummary
from backend.services.audit.service import audit_admin_action
from backend.services.retention import RetentionError, apply_retention, dry_run_retention, get_retention_policy

router = APIRouter(prefix="/admin/retention", tags=["retention"])


@router.get("/policy", response_model=RetentionPolicyRead, status_code=status.HTTP_200_OK)
async def get_policy(_: User = Depends(require_admin_soc)) -> RetentionPolicyRead:
    return RetentionPolicyRead.model_validate(asdict(get_retention_policy()))


@router.patch("/policy", response_model=RetentionPolicyRead, status_code=status.HTTP_200_OK)
async def update_policy(
    _: User = Depends(require_admin_soc),
) -> RetentionPolicyRead:
    """Retention policy is read from environment variables and cannot be changed
    at runtime. Returns the current effective policy. To change the policy,
    update the relevant environment variables and restart the service."""
    return RetentionPolicyRead.model_validate(asdict(get_retention_policy()))


@router.post("/dry-run", response_model=RetentionRunSummary, status_code=status.HTTP_200_OK)
async def retention_dry_run(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
) -> RetentionRunSummary:
    summary = await dry_run_retention(session)
    await audit_admin_action(
        session,
        action="retention_dry_run",
        actor=current_user,
        resource_type="retention",
        request=request,
        details={
            "status": summary.get("status"),
            "dry_run": True,
            "retention_enabled": summary.get("retention_enabled"),
        },
    )
    await session.commit()
    return RetentionRunSummary.model_validate(summary)


@router.post("/run", response_model=RetentionRunSummary, status_code=status.HTTP_200_OK)
async def run_retention(
    payload: RetentionRunRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
) -> RetentionRunSummary:
    try:
        summary = await _run_retention_with_audit(payload, request, session, current_user)
    except RetentionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return RetentionRunSummary.model_validate(summary)


async def _run_retention_with_audit(
    payload: RetentionRunRequest,
    request: Request,
    session: AsyncSession,
    current_user: User,
) -> dict:
    from backend.services.retention import validate_retention_confirmation

    validate_retention_confirmation(dry_run=payload.dry_run, confirm=payload.confirm)

    if payload.dry_run:
        summary = await dry_run_retention(session)
        await audit_admin_action(
            session,
            action="retention_dry_run",
            actor=current_user,
            resource_type="retention",
            request=request,
            details={
                "status": summary.get("status"),
                "dry_run": True,
                "retention_enabled": summary.get("retention_enabled"),
            },
        )
        await session.commit()
        return summary

    await audit_admin_action(
        session,
        action="retention_run_started",
        actor=current_user,
        resource_type="retention",
        request=request,
        details={"dry_run": False},
    )
    try:
        summary = await apply_retention(session, dry_run=False)
        await audit_admin_action(
            session,
            action="retention_run_completed",
            actor=current_user,
            resource_type="retention",
            request=request,
            details={
                "status": summary.get("status"),
                "retention_enabled": summary.get("retention_enabled"),
                "dry_run": False,
            },
        )
        await session.commit()
        return summary
    except Exception as exc:
        await session.rollback()
        await audit_admin_action(
            session,
            action="retention_run_failed",
            actor=current_user,
            resource_type="retention",
            request=request,
            details={"error_type": exc.__class__.__name__},
        )
        await session.commit()
        raise
