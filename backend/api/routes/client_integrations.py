"""Client self-service integrations API.

Client routes (require CLIENT role):
  GET  /client/integrations                    — full catalog with configured status
  GET  /client/integrations/{platform}         — single platform detail
  POST /client/integrations/{platform}         — save / update config + secrets
  DELETE /client/integrations/{platform}       — disable integration
  POST /client/integrations/{platform}/test    — test connection (stub)

Admin routes (require admin_soc):
  GET  /admin/clients/{client_id}/integrations — all integrations for a client (read-only)
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.integrations.vault_client import VaultSecretError, delete_secret, read_secret, write_secret
from backend.models.client_integration import ClientIntegration
from backend.models.user import User, UserRole
from backend.schemas.client_integration import (
    IntegrationRead,
    IntegrationTestResult,
    IntegrationUpsertRequest,
    IntegrationWithCatalog,
)
from backend.services.audit.service import audit_admin_action
from backend.services.integration_catalog import PLATFORM_CATALOG, get_platform
from backend.services.integration_tester import run_integration_probe
from backend.services.secrets import sanitize_error_message

router = APIRouter(tags=["integrations"])


# ── Helpers ───────────────────────────────────────────────────────────────────


def _require_client_scope(user: User) -> UUID:
    if user.role != UserRole.CLIENT or user.client_id is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Client access only.")
    return user.client_id


def _require_known_platform(platform: str) -> dict:
    catalog = get_platform(platform)
    if catalog is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown platform '{platform}'. Supported: {', '.join(PLATFORM_CATALOG.keys())}",
        )
    return catalog


def _vault_path(client_id: UUID, platform: str) -> str:
    return f"secret/integrations/{client_id}/{platform}"


async def _get_integration(
    session: AsyncSession,
    client_id: UUID,
    platform: str,
) -> ClientIntegration | None:
    stmt = select(ClientIntegration).where(
        ClientIntegration.client_id == client_id,
        ClientIntegration.platform == platform,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


# ── Client routes ─────────────────────────────────────────────────────────────


@router.get("/client/integrations", response_model=list[IntegrationWithCatalog])
async def list_client_integrations(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[IntegrationWithCatalog]:
    """Return the full platform catalog annotated with the client's configured integrations."""
    client_id = _require_client_scope(current_user)

    stmt = select(ClientIntegration).where(
        ClientIntegration.client_id == client_id,
        ClientIntegration.is_enabled == True,  # noqa: E712
    )
    existing = {r.platform: r for r in (await session.execute(stmt)).scalars().all()}

    result = []
    for platform_key, catalog in PLATFORM_CATALOG.items():
        integration = existing.get(platform_key)
        entry = IntegrationWithCatalog(
            platform=platform_key,
            display_name=catalog["display_name"],
            category=catalog["category"],
            description=catalog["description"],
            config_fields=catalog["config_fields"],
            secret_fields=catalog["secret_fields"],
            configured=integration is not None,
            integration=IntegrationRead.from_orm_safe(integration) if integration else None,
        )
        result.append(entry)
    return result


@router.get("/client/integrations/{platform}", response_model=IntegrationWithCatalog)
async def get_client_integration(
    platform: str,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> IntegrationWithCatalog:
    client_id = _require_client_scope(current_user)
    catalog = _require_known_platform(platform)
    integration = await _get_integration(session, client_id, platform)
    return IntegrationWithCatalog(
        platform=platform,
        display_name=catalog["display_name"],
        category=catalog["category"],
        description=catalog["description"],
        config_fields=catalog["config_fields"],
        secret_fields=catalog["secret_fields"],
        configured=integration is not None and integration.is_enabled,
        integration=IntegrationRead.from_orm_safe(integration) if integration else None,
    )


@router.post(
    "/client/integrations/{platform}",
    response_model=IntegrationRead,
    status_code=status.HTTP_200_OK,
)
async def upsert_client_integration(
    platform: str,
    payload: IntegrationUpsertRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> IntegrationRead:
    """Save or update the configuration for a platform integration.

    - Non-secret fields (URLs, regions, workspace IDs) are stored in `config` JSONB.
    - Secret fields (API keys, passwords) are written to Vault only and never returned.
    """
    client_id = _require_client_scope(current_user)
    _require_known_platform(platform)

    integration = await _get_integration(session, client_id, platform)
    vault_path = _vault_path(client_id, platform)

    if integration is None:
        integration = ClientIntegration(
            client_id=client_id,
            platform=platform,
            vault_path=vault_path,
        )
        session.add(integration)

    integration.is_enabled = payload.is_enabled
    integration.config = payload.config or {}
    integration.vault_path = vault_path
    integration.status = "unknown"

    if payload.secrets:
        try:
            write_secret(vault_path, payload.secrets)
        except Exception as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to store credentials in Vault. Check Vault connectivity.",
            ) from exc

    await session.commit()
    await session.refresh(integration)
    return IntegrationRead.from_orm_safe(integration)


@router.delete(
    "/client/integrations/{platform}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_client_integration(
    platform: str,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    """Disable an integration. Vault secrets are removed; DB row is soft-deleted (is_enabled=False)."""
    client_id = _require_client_scope(current_user)
    _require_known_platform(platform)

    integration = await _get_integration(session, client_id, platform)
    if integration is None:
        return

    if integration.vault_path:
        try:
            delete_secret(integration.vault_path)
        except Exception:
            pass

    integration.is_enabled = False
    integration.status = "unconfigured"
    integration.config = None
    integration.vault_path = None
    await session.commit()


@router.post(
    "/client/integrations/{platform}/test",
    response_model=IntegrationTestResult,
    status_code=status.HTTP_200_OK,
)
async def test_client_integration(
    platform: str,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> IntegrationTestResult:
    """Test connectivity for a configured integration."""
    client_id = _require_client_scope(current_user)
    _require_known_platform(platform)

    integration = await _get_integration(session, client_id, platform)
    if integration is None or not integration.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Integration '{platform}' is not configured. Save your credentials first.",
        )

    tested_at = datetime.now(timezone.utc)
    integration.last_tested_at = tested_at

    # Read secrets from Vault for the probe
    secrets: dict = {}
    if integration.vault_path:
        try:
            secrets = read_secret(integration.vault_path) or {}
        except VaultSecretError:
            integration.status = "error"
            integration.last_error = "Could not read credentials from Vault."
            await session.commit()
            return IntegrationTestResult(
                platform=platform,
                status="error",
                message="Could not read credentials from Vault. Check Vault connectivity.",
                tested_at=tested_at,
            )

    config = integration.config or {}
    ok, message = await run_integration_probe(platform, config, secrets)

    integration.status = "ok" if ok else "error"
    integration.last_error = None if ok else message
    await session.commit()

    return IntegrationTestResult(
        platform=platform,
        status="ok" if ok else "error",
        message=message,
        tested_at=tested_at,
    )


# ── Admin routes ──────────────────────────────────────────────────────────────


@router.get(
    "/admin/clients/{client_id}/integrations",
    response_model=list[IntegrationWithCatalog],
    status_code=status.HTTP_200_OK,
)
async def admin_list_client_integrations(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[IntegrationWithCatalog]:
    """Admin view: see which integrations a client has configured (no secrets returned)."""
    stmt = select(ClientIntegration).where(ClientIntegration.client_id == client_id)
    existing = {r.platform: r for r in (await session.execute(stmt)).scalars().all()}

    result = []
    for platform_key, catalog in PLATFORM_CATALOG.items():
        integration = existing.get(platform_key)
        entry = IntegrationWithCatalog(
            platform=platform_key,
            display_name=catalog["display_name"],
            category=catalog["category"],
            description=catalog["description"],
            config_fields=catalog["config_fields"],
            secret_fields=catalog["secret_fields"],
            configured=integration is not None and integration.is_enabled,
            integration=IntegrationRead.from_orm_safe(integration) if integration else None,
        )
        result.append(entry)
    return result
