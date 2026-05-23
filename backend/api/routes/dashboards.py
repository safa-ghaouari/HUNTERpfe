"""Dashboard API routes — real metrics from database."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.db.database import get_db_session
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
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    # Severity counts — scalar query, no relationship loading
    sev_rows = (await session.execute(
        select(Alert.severity, func.count()).group_by(Alert.severity)
    )).all()
    severity_counts = {row[0].value: row[1] for row in sev_rows}
    # Fill zeros for missing severities
    for sev in Severity:
        severity_counts.setdefault(sev.value, 0)

    # Open alerts count
    open_alerts = (await session.execute(
        select(func.count()).select_from(Alert).where(Alert.status == AlertStatus.OPEN)
    )).scalar_one()

    # Total IoCs
    total_iocs = (await session.execute(select(func.count()).select_from(IoC))).scalar_one()

    # Total correlation findings
    total_findings = (await session.execute(select(func.count()).select_from(CorrelationFinding))).scalar_one()

    # Recent hunting jobs — scalar columns only, no relationship joins
    job_rows = (await session.execute(
        select(
            HuntingJob.id, HuntingJob.type, HuntingJob.status,
            HuntingJob.created_at, HuntingJob.started_at, HuntingJob.finished_at,
            HuntingJob.result_summary,
        )
        .order_by(HuntingJob.created_at.desc())
        .limit(10)
    )).all()

    # Secureworks alert count
    sw_alerts = (await session.execute(select(func.count()).select_from(SecureworksAlert))).scalar_one()

    # Recent alerts — scalar columns only, no relationship joins
    alert_rows = (await session.execute(
        select(Alert.id, Alert.title, Alert.severity, Alert.status, Alert.created_at)
        .order_by(Alert.created_at.desc())
        .limit(10)
    )).all()

    return {
        "severity_counts": severity_counts,
        "open_alerts": open_alerts,
        "total_iocs": total_iocs,
        "total_correlation_findings": total_findings,
        "secureworks_alerts": sw_alerts,
        "recent_jobs": [
            {
                "id": str(r.id),
                "type": r.type.value,
                "status": r.status.value,
                "created_at": r.created_at.isoformat(),
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "nlp_ran": bool(
                    r.result_summary
                    and isinstance(r.result_summary.get("nlp"), dict)
                    and not r.result_summary["nlp"].get("error")
                ),
                # Surface the volumetric counters the Hunting Pipeline widget
                # uses to display real "articles ingested" / "docs classified"
                # numbers. Without these, the dashboard could only count jobs.
                "result_summary": {
                    "items_processed":   (r.result_summary or {}).get("items_processed", 0),
                    "sources_processed": (r.result_summary or {}).get("sources_processed", 0),
                    "iocs_extracted":    (r.result_summary or {}).get("iocs_extracted", 0),
                    "alerts_created":    (r.result_summary or {}).get("alerts_created", 0),
                    "matched_assets":    (r.result_summary or {}).get("matched_assets", 0),
                    "logs_ingested":     (r.result_summary or {}).get("logs_ingested", 0),
                    "correlation_findings_created": (r.result_summary or {}).get("correlation_findings_created", 0),
                    "report_ready":      bool((r.result_summary or {}).get("report_id")),
                } if r.result_summary else None,
            }
            for r in job_rows
        ],
        "recent_alerts": [
            {
                "id": str(r.id),
                "title": r.title,
                "severity": r.severity.value,
                "status": r.status.value,
                "created_at": r.created_at.isoformat(),
            }
            for r in alert_rows
        ],
    }


@router.get("/client")
async def client_dashboard(
    session: AsyncSession = Depends(get_db_session),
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

    # Client-specific metrics — scalar queries, no relationship loading
    sev_rows = (await session.execute(
        select(Alert.severity, func.count())
        .where(Alert.client_id == client_id)
        .group_by(Alert.severity)
    )).all()
    severity_counts = {row[0].value: row[1] for row in sev_rows}
    for sev in Severity:
        severity_counts.setdefault(sev.value, 0)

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

    alert_rows = (await session.execute(
        select(Alert.id, Alert.title, Alert.severity, Alert.status, Alert.created_at)
        .where(Alert.client_id == client_id)
        .order_by(Alert.created_at.desc())
        .limit(5)
    )).all()

    return {
        "client_id": str(client_id),
        "severity_counts": severity_counts,
        "open_alerts": open_alerts,
        "total_reports": total_reports,
        "top_risk_score": top_finding.risk_score if top_finding else 0,
        "top_risk_severity": top_finding.severity if top_finding else "low",
        "recent_alerts": [
            {
                "id": str(r.id),
                "title": r.title,
                "severity": r.severity.value,
                "status": r.status.value,
                "created_at": r.created_at.isoformat(),
            }
            for r in alert_rows
        ],
    }


@router.get("/ioc-stats")
async def ioc_stats(
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    """IoC breakdown by type, source, severity, and 7-day collection trend."""

    # Count by IoC type
    type_rows = (await session.execute(
        select(IoC.type, func.count()).group_by(IoC.type)
    )).all()
    by_type = {row[0].value.lower(): row[1] for row in type_rows}

    # Count by source_type
    source_rows = (await session.execute(
        select(IoC.source_type, func.count()).group_by(IoC.source_type)
    )).all()
    by_source = dict(sorted(
        {row[0]: row[1] for row in source_rows}.items(),
        key=lambda kv: kv[1], reverse=True
    ))

    # Count by severity (IoC severity, not alert severity)
    sev_rows = (await session.execute(
        select(IoC.severity, func.count()).group_by(IoC.severity)
    )).all()
    by_severity = {row[0].value.lower(): row[1] for row in sev_rows}

    # Daily collection trend — last 7 days.
    # One grouped query (date_trunc on the UTC day) instead of 7 sequential
    # COUNTs; missing days are back-filled with 0 so the chart always has 7
    # points. UTC-bucketed to match the day boundaries used below.
    now = datetime.now(timezone.utc)
    window_start = (now - timedelta(days=6)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    day_expr = func.date_trunc("day", func.timezone("UTC", IoC.first_seen_at))
    trend_rows = (await session.execute(
        select(day_expr.label("day"), func.count())
        .where(IoC.first_seen_at >= window_start)
        .group_by(day_expr)
    )).all()
    counts_by_day = {
        (row.day.date() if hasattr(row.day, "date") else row.day): row[1]
        for row in trend_rows
    }
    daily_trend = []
    for i in range(6, -1, -1):
        day_start = (now - timedelta(days=i)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        daily_trend.append({
            "date": day_start.strftime("%-d/%m"),
            "count": counts_by_day.get(day_start.date(), 0),
        })

    return {
        "by_type": by_type,
        "by_source": by_source,
        "by_severity": by_severity,
        "daily_trend": daily_trend,
    }
