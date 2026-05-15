"""OpenVAS / Greenbone API routes."""

from __future__ import annotations

import asyncio
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.config import settings
from backend.db.database import get_db_session
from backend.integrations.openvas_client import pull_scan_results_for_client
from backend.models.client import Client
from backend.models.openvas import OpenVASFinding
from backend.models.user import User
from backend.services.audit.service import log_action
from backend.services.openvas_import import import_openvas_findings

router = APIRouter(prefix="/admin/openvas", tags=["openvas"])


@router.post("/import/{client_id}")
async def import_openvas(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    await log_action(
        session,
        action="openvas_import_started",
        user_id=current_user.id,
        client_id=client_id,
        ip_address=request.client.host if request.client else None,
    )

    raw_results = None
    if settings.openvas_mode == "demo":
        if not settings.connector_demo_enabled:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OpenVAS demo mode is disabled for production connector execution.",
            )
    else:
        client = await session.get(Client, client_id)
        if client is None or not client.is_active:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found or inactive")
        if not client.openvas_url:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Connector credentials are missing or invalid",
            )
        try:
            raw_results = await asyncio.to_thread(
                pull_scan_results_for_client,
                client.api_key_vault_path,
                client.openvas_url,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Connector credentials are missing or invalid",
            ) from exc

    count = await import_openvas_findings(
        session,
        client_id=client_id,
        mode=settings.openvas_mode,
        demo_data_path=settings.openvas_demo_data_path,
        raw_results=raw_results,
        allow_demo=settings.connector_demo_enabled,
    )
    await session.commit()
    return {"status": "ok", "findings_imported": count}


@router.get("/findings/{client_id}")
async def list_openvas_findings(
    client_id: UUID,
    severity: str | None = None,
    limit: int = 50,
    session: AsyncSession = Depends(get_db_session),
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
