"""OpenVAS / Greenbone API routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.config import settings
from backend.db.database import get_session
from backend.models.openvas import OpenVASFinding
from backend.models.user import User
from backend.services.audit.service import log_action
from backend.services.openvas_import import import_openvas_findings

router = APIRouter(prefix="/admin/openvas", tags=["openvas"])


@router.post("/import/{client_id}")
async def import_openvas(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    await log_action(
        session,
        action="openvas_import_started",
        user_id=current_user.id,
        client_id=client_id,
        ip_address=request.client.host if request.client else None,
    )

    count = await import_openvas_findings(
        session,
        client_id=client_id,
        mode=settings.openvas_mode,
        demo_data_path=settings.openvas_demo_data_path,
    )
    await session.commit()
    return {"status": "ok", "findings_imported": count}


@router.get("/findings/{client_id}")
async def list_openvas_findings(
    client_id: UUID,
    severity: str | None = None,
    limit: int = 50,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(OpenVASFinding).where(OpenVASFinding.client_id == client_id)
    if severity:
        stmt = stmt.where(OpenVASFinding.severity == severity)
    stmt = stmt.order_by(OpenVASFinding.cvss.desc().nullslast()).limit(limit)
    findings = (await session.execute(stmt)).scalars().all()
    return [
        {
            "id": str(f.id),
            "host": f.host,
            "port": f.port,
            "service": f.service,
            "cve_id": f.cve_id,
            "cvss": f.cvss,
            "severity": f.severity,
            "description": f.description,
            "solution": f.solution,
            "created_at": f.created_at.isoformat(),
        }
        for f in findings
    ]
