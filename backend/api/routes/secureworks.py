"""Secureworks Taegis XDR API routes.

GET  /admin/secureworks/config/{client_id}
POST /admin/secureworks/config/{client_id}
POST /admin/secureworks/test/{client_id}
POST /admin/secureworks/sync/{client_id}
GET  /admin/secureworks/health/{client_id}
GET  /admin/secureworks/alerts/{client_id}
GET  /admin/secureworks/investigations/{client_id}
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.config import settings
from backend.db.database import get_db_session
from backend.integrations.vault_client import read_secret, write_secret
from backend.models.client import Client
from backend.models.secureworks import (
    SecureworksAlert,
    SecureworksConfig,
    SecureworksInvestigation,
)
from backend.models.user import User
from backend.services.audit.service import log_action
from backend.services.secureworks.exceptions import SecureworksDemoModeError
from backend.services.secrets import sanitize_error_message

router = APIRouter(prefix="/admin/secureworks", tags=["secureworks"])

_DEMO_MODE_DISABLED_DETAIL = (
    "Secureworks demo mode is disabled in production. "
    "Configure real credentials or enable demo only in dev/test mode."
)


class SecureworksConfigIn(BaseModel):
    enabled: bool = True
    mode: str = "production"
    region: str = "US1"
    api_base_url: str | None = None
    secureworks_client_id: str | None = None
    secureworks_client_secret: str | None = None
    tenant_id: str | None = None
    verify_ssl: bool = True
    timeout: int = 30


class SecureworksConfigOut(BaseModel):
    id: str
    client_id: str
    enabled: bool
    mode: str
    region: str
    api_base_url: str | None
    tenant_id: str | None
    verify_ssl: bool
    timeout: int
    status: str
    last_success_at: str | None
    last_error: str | None

    model_config = {"from_attributes": True}


@router.get("/config/{client_id}", response_model=SecureworksConfigOut)
async def get_secureworks_config(
    client_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(SecureworksConfig).where(SecureworksConfig.client_id == client_id)
    config = (await session.execute(stmt)).scalar_one_or_none()
    if not config:
        raise HTTPException(status_code=404, detail="No Secureworks config found for this client")
    return _config_to_out(config)


@router.post("/config/{client_id}", response_model=SecureworksConfigOut)
async def upsert_secureworks_config(
    client_id: UUID,
    body: SecureworksConfigIn,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(SecureworksConfig).where(SecureworksConfig.client_id == client_id)
    config = (await session.execute(stmt)).scalar_one_or_none()

    if config is None:
        config = SecureworksConfig(client_id=client_id)
        session.add(config)

    config.enabled = body.enabled
    config.mode = body.mode
    config.region = body.region
    config.api_base_url = body.api_base_url
    config.verify_ssl = body.verify_ssl
    config.timeout = body.timeout
    config.tenant_id = body.tenant_id

    # Store new credentials in Vault via the existing client secret path.
    if body.secureworks_client_id or body.secureworks_client_secret:
        client = await session.get(Client, client_id)
        if client is None:
            raise HTTPException(status_code=404, detail="Client not found")
        try:
            existing_secret = read_secret(client.api_key_vault_path) or {}
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to load existing client credentials from Vault.",
            ) from exc
        if body.secureworks_client_id:
            existing_secret["secureworks_client_id"] = body.secureworks_client_id
        if body.secureworks_client_secret:
            existing_secret["secureworks_client_secret"] = body.secureworks_client_secret
        try:
            write_secret(client.api_key_vault_path, existing_secret)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to write Secureworks credentials to Vault.",
            ) from exc

    await session.flush()

    await log_action(
        session,
        action="secureworks_config_updated",
        user_id=current_user.id,
        client_id=client_id,
        object_type="secureworks_config",
        object_id=str(config.id),
        ip_address=request.client.host if request.client else None,
        details={"mode": body.mode, "region": body.region, "enabled": body.enabled},
    )
    await session.commit()
    return _config_to_out(config)


@router.post("/test/{client_id}")
async def test_secureworks_connection(
    client_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(SecureworksConfig).where(SecureworksConfig.client_id == client_id)
    config = (await session.execute(stmt)).scalar_one_or_none()

    if not config:
        if not settings.secureworks_client_id or not settings.secureworks_client_secret:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "status": "error",
                    "message": "Connector credentials are missing or invalid",
                },
            )
        from backend.services.secureworks.client import SecureworksClient
        sw_client = SecureworksClient(
            client_id=settings.secureworks_client_id,
            client_secret=settings.secureworks_client_secret,
            region=settings.secureworks_region,
            mode=settings.secureworks_mode,
            demo_data_path=settings.secureworks_demo_data_path,
            allow_demo=settings.connector_demo_enabled,
        )
    else:
        from backend.services.secureworks.client import build_client_from_config
        client = await session.get(Client, client_id)
        credentials = {}
        if client is not None:
            try:
                credentials = read_secret(client.api_key_vault_path) or {}
            except Exception:
                credentials = {}
        sw_client = build_client_from_config(
            config,
            settings.secureworks_demo_data_path,
            credentials=credentials,
            allow_demo=settings.connector_demo_enabled,
        )

    try:
        result = sw_client.test_connection()
    except SecureworksDemoModeError as exc:
        if config:
            config.status = "error"
            config.last_error = _DEMO_MODE_DISABLED_DETAIL
            await session.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_DEMO_MODE_DISABLED_DETAIL,
        ) from exc

    # Update config status
    if config:
        config.status = result.get("status", "unknown")
        if result.get("status") == "ok":
            from datetime import datetime, timezone
            config.last_success_at = datetime.now(timezone.utc)
            config.last_error = None
        else:
            config.last_error = sanitize_error_message(result.get("message") or result.get("error") or "")
        await session.commit()

    return result


@router.post("/sync/{client_id}")
async def sync_secureworks(
    client_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    from backend.tasks.secureworks_tasks import sync_secureworks_all

    await log_action(
        session,
        action="secureworks_sync_started",
        user_id=current_user.id,
        client_id=client_id,
        object_type="client",
        object_id=str(client_id),
        ip_address=request.client.host if request.client else None,
    )
    await session.commit()

    task = sync_secureworks_all.delay(str(client_id))
    return {"task_id": task.id, "status": "started", "client_id": str(client_id)}


@router.get("/health/{client_id}")
async def get_secureworks_health(
    client_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(SecureworksConfig).where(SecureworksConfig.client_id == client_id)
    config = (await session.execute(stmt)).scalar_one_or_none()

    if not config:
        return {"status": "not_configured", "mode": settings.secureworks_mode}

    return {
        "status": config.status,
        "mode": config.mode,
        "region": config.region,
        "enabled": config.enabled,
        "last_success_at": config.last_success_at.isoformat() if config.last_success_at else None,
        "last_error": sanitize_error_message(config.last_error or "") if config.last_error else None,
    }


@router.get("/alerts/{client_id}")
async def list_secureworks_alerts(
    client_id: UUID,
    limit: int = 50,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = (
        select(SecureworksAlert)
        .where(SecureworksAlert.client_id == client_id)
        .order_by(SecureworksAlert.event_time.desc().nullslast())
        .limit(limit)
    )
    alerts = (await session.execute(stmt)).scalars().all()
    return [_sw_alert_to_dict(a) for a in alerts]


@router.get("/investigations/{client_id}")
async def list_secureworks_investigations(
    client_id: UUID,
    limit: int = 20,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = (
        select(SecureworksInvestigation)
        .where(SecureworksInvestigation.client_id == client_id)
        .order_by(SecureworksInvestigation.created_time.desc().nullslast())
        .limit(limit)
    )
    investigations = (await session.execute(stmt)).scalars().all()
    return [_sw_investigation_to_dict(i) for i in investigations]


# ── helpers ────────────────────────────────────────────────────────────────

def _config_to_out(config: SecureworksConfig) -> dict:
    return {
        "id": str(config.id),
        "client_id": str(config.client_id),
        "enabled": config.enabled,
        "mode": config.mode,
        "region": config.region,
        "api_base_url": config.api_base_url,
        "tenant_id": config.tenant_id,
        "verify_ssl": config.verify_ssl,
        "timeout": config.timeout,
        "status": config.status,
        "last_success_at": config.last_success_at.isoformat() if config.last_success_at else None,
        "last_error": sanitize_error_message(config.last_error or "") if config.last_error else None,
    }


def _sw_alert_to_dict(alert: SecureworksAlert) -> dict:
    return {
        "id": str(alert.id),
        "secureworks_alert_id": alert.secureworks_alert_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity_normalized,
        "status": alert.status,
        "confidence": alert.confidence,
        "event_time": alert.event_time.isoformat() if alert.event_time else None,
        "created_at": alert.created_at.isoformat(),
    }


def _sw_investigation_to_dict(inv: SecureworksInvestigation) -> dict:
    return {
        "id": str(inv.id),
        "secureworks_investigation_id": inv.secureworks_investigation_id,
        "short_id": inv.short_id,
        "title": inv.title,
        "description": inv.description,
        "key_findings": inv.key_findings,
        "status": inv.status,
        "severity": inv.severity_normalized,
        "created_time": inv.created_time.isoformat() if inv.created_time else None,
        "updated_time": inv.updated_time.isoformat() if inv.updated_time else None,
    }
