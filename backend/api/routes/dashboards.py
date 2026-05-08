"""Dashboard API routes — real metrics from database."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.db.database import get_session
from backend.models.alert import Alert
from backend.models.correlation import CorrelationFinding
from backend.models.enums import AlertStatus, Severity
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.report import Report
from backend.models.secureworks import SecureworksAlert
from backend.models.user import User, UserRole

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/soc")
async def soc_dashboard(
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    # Total alerts by severity
    severity_counts = {}
    for sev in Severity:
        count = (await session.execute(
            select(func.count()).select_from(Alert).where(Alert.severity == sev)
        )).scalar_one()
        severity_counts[sev.value] = count

    # Open alerts
    open_alerts = (await session.execute(
        select(func.count()).select_from(Alert).where(Alert.status == AlertStatus.OPEN)
    )).scalar_one()

    # Total IoCs
    total_iocs = (await session.execute(select(func.count()).select_from(IoC))).scalar_one()

    # Total correlation findings
    total_findings = (await session.execute(select(func.count()).select_from(CorrelationFinding))).scalar_one()

    # Recent hunting jobs
    recent_jobs_stmt = (
        select(HuntingJob)
        .order_by(HuntingJob.created_at.desc())
        .limit(5)
    )
    recent_jobs = (await session.execute(recent_jobs_stmt)).scalars().all()

    # Secureworks alerts
    sw_alerts = (await session.execute(select(func.count()).select_from(SecureworksAlert))).scalar_one()

    # Recent alerts
    recent_alerts_stmt = (
        select(Alert)
        .order_by(Alert.created_at.desc())
        .limit(10)
    )
    recent_alerts = (await session.execute(recent_alerts_stmt)).scalars().all()

    return {
        "severity_counts": severity_counts,
        "open_alerts": open_alerts,
        "total_iocs": total_iocs,
        "total_correlation_findings": total_findings,
        "secureworks_alerts": sw_alerts,
        "recent_jobs": [
            {
                "id": str(j.id),
                "type": j.type.value,
                "status": j.status.value,
                "created_at": j.created_at.isoformat(),
            }
            for j in recent_jobs
        ],
        "recent_alerts": [
            {
                "id": str(a.id),
                "title": a.title,
                "severity": a.severity.value,
                "status": a.status.value,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_alerts
        ],
    }


@router.get("/client")
async def client_dashboard(
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    if current_user.role == UserRole.CLIENT:
        client_id = current_user.client_id
        if not client_id:
            return {"error": "No client associated"}
    elif current_user.role == UserRole.ADMIN_SOC:
        # SOC admin can view any client; return aggregate
        return await soc_dashboard(session=session, current_user=current_user)
    else:
        return {"error": "Unauthorized"}

    # Client-specific metrics
    severity_counts = {}
    for sev in Severity:
        count = (await session.execute(
            select(func.count()).select_from(Alert).where(
                Alert.client_id == client_id, Alert.severity == sev
            )
        )).scalar_one()
        severity_counts[sev.value] = count

    open_alerts = (await session.execute(
        select(func.count()).select_from(Alert).where(
            Alert.client_id == client_id, Alert.status == AlertStatus.OPEN
        )
    )).scalar_one()

    total_reports = (await session.execute(
        select(func.count()).select_from(Report).where(
            Report.client_id == client_id,
            Report.published_to_client.is_(True),
            Report.review_status != "archived",
        )
    )).scalar_one()

    # Risk score from top correlation finding
    top_finding = (await session.execute(
        select(CorrelationFinding)
        .where(CorrelationFinding.client_id == client_id)
        .order_by(CorrelationFinding.risk_score.desc())
        .limit(1)
    )).scalar_one_or_none()

    recent_alerts = (await session.execute(
        select(Alert)
        .where(Alert.client_id == client_id)
        .order_by(Alert.created_at.desc())
        .limit(5)
    )).scalars().all()

    return {
        "client_id": str(client_id),
        "severity_counts": severity_counts,
        "open_alerts": open_alerts,
        "total_reports": total_reports,
        "top_risk_score": top_finding.risk_score if top_finding else 0,
        "top_risk_severity": top_finding.severity if top_finding else "low",
        "recent_alerts": [
            {
                "id": str(a.id),
                "title": a.title,
                "severity": a.severity.value,
                "status": a.status.value,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_alerts
        ],
    }
