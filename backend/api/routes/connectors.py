"""Generic connector configuration and operations."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.connectors.errors import ConnectorError
from backend.connectors.runner import ConnectorRunner
from backend.db.database import get_db_session
from backend.integrations.vault_client import write_secret
from backend.models.client import Client
from backend.models.connectors import (
    ClientConnector,
    ClientEnvironment,
    ConnectorAuthProfile,
    ConnectorEndpoint,
    ConnectorFieldMapping,
    ConnectorHealth,
    ConnectorTemplate,
)
from backend.models.user import User
from backend.models.vpn import VPNConnection
from backend.schemas.connectors import (
    AccessCheckResponse,
    ClientConnectorCreate,
    ClientConnectorRead,
    ClientConnectorUpdate,
    ClientEnvironmentCreate,
    ClientEnvironmentRead,
    ClientEnvironmentUpdate,
    ConnectorAuthProfileCreate,
    ConnectorAuthProfileRead,
    ConnectorAuthProfileUpdate,
    ConnectorEndpointCreate,
    ConnectorEndpointRead,
    ConnectorEndpointUpdate,
    ConnectorFieldMappingCreate,
    ConnectorFieldMappingRead,
    ConnectorFieldMappingUpdate,
    ConnectorHealthRead,
    ConnectorRunRequest,
    ConnectorRunRead,
    ConnectorRunResponse,
    ConnectorScheduleEnableRequest,
    ConnectorScheduleRead,
    ConnectorScheduleUpdate,
    ConnectorTemplateCreate,
    ConnectorTemplateRead,
    TemplateEndpointCreate,
    TemplateEndpointRead,
    TemplateMappingCreate,
    TemplateMappingRead,
)
from backend.models.connectors import ConnectorTemplateEndpoint, ConnectorTemplateMapping
from backend.services.access_methods.access_method_service import AccessMethodService
from backend.services.audit.service import audit_admin_action
from backend.services.connector_scheduler import (
    ConnectorScheduleError,
    disable_schedule,
    enable_schedule,
    get_due_connectors,
    get_scheduled_connectors,
    update_schedule,
)
from backend.services.secrets import (
    is_safe_secret_reference,
    is_sensitive_key,
    sanitize_error_message,
    sanitize_headers_config,
)

router = APIRouter(tags=["connectors"])
_VPN_CONNECTOR_MODES = {"API_VIA_VPN", "VPN"}


async def _get_active_client_or_404(session: AsyncSession, client_id: UUID) -> Client:
    client = await session.get(Client, client_id)
    if client is None or not client.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found or inactive")
    return client


async def _get_environment_or_404(session: AsyncSession, environment_id: UUID) -> ClientEnvironment:
    environment = await session.get(ClientEnvironment, environment_id)
    if environment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Environment not found")
    return environment


async def _get_connector_or_404(session: AsyncSession, connector_id: UUID) -> ClientConnector:
    connector = await session.get(ClientConnector, connector_id)
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    return connector


async def _get_connector_endpoint_or_404(
    session: AsyncSession,
    connector_id: UUID,
    endpoint_id: UUID,
) -> ConnectorEndpoint:
    endpoint = await session.get(ConnectorEndpoint, endpoint_id)
    if endpoint is None or endpoint.connector_id != connector_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector endpoint not found")
    return endpoint


async def _get_connector_mapping_or_404(
    session: AsyncSession,
    connector_id: UUID,
    mapping_id: UUID,
) -> ConnectorFieldMapping:
    mapping = await session.get(ConnectorFieldMapping, mapping_id)
    if mapping is None or mapping.connector_id != connector_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector mapping not found")
    return mapping


async def _get_template_or_404(session: AsyncSession, template_id: UUID) -> ConnectorTemplate:
    template = await session.get(ConnectorTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector template not found")
    return template


async def _validate_vpn_connection_reference(
    session: AsyncSession,
    *,
    environment_id: UUID,
    vpn_connection_id: UUID | None,
) -> VPNConnection | None:
    if vpn_connection_id is None:
        return None
    vpn_connection = await session.get(VPNConnection, vpn_connection_id)
    if vpn_connection is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="VPN connection not found")
    if vpn_connection.environment_id != environment_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="VPN connection does not belong to this connector environment.",
        )
    if vpn_connection.status in {"revoked", "disabled"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="VPN connection is not active and cannot be attached to a connector.",
        )
    return vpn_connection


def _apply_present_fields(target: object, payload: object) -> None:
    for field, value in payload.model_dump(exclude_unset=True).items():
        if field == "secret_values":
            continue
        setattr(target, field, value)


def _mask_headers_config(headers_config: dict[str, Any] | None) -> dict[str, Any] | None:
    return sanitize_headers_config(headers_config)


def _reject_raw_header_secrets(headers_config: dict[str, Any] | None) -> None:
    if not headers_config:
        return
    safe_config_keys = {"header_name", "api_key_header", "secret_key", "prefix"}
    for key, value in headers_config.items():
        key_lower = str(key).lower()
        if key_lower in safe_config_keys:
            continue
        if not is_sensitive_key(key_lower):
            continue
        if is_safe_secret_reference(value):
            continue
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "headers_config must not contain raw secret values. "
                "Use secret:<vault-key> references and provide secret_values for Vault storage."
            ),
        )


def _auth_profile_to_read(profile: ConnectorAuthProfile) -> ConnectorAuthProfileRead:
    return ConnectorAuthProfileRead(
        id=profile.id,
        connector_id=profile.connector_id,
        auth_type=profile.auth_type,
        vault_path=profile.vault_path,
        token_url=profile.token_url,
        oauth_grant_type=profile.oauth_grant_type,
        headers_config=_mask_headers_config(profile.headers_config),
        created_at=profile.created_at,
        updated_at=profile.updated_at,
    )


def _schedule_to_read(connector: ClientConnector) -> ConnectorScheduleRead:
    return ConnectorScheduleRead(
        connector_id=connector.id,
        schedule_enabled=connector.schedule_enabled,
        schedule_interval_minutes=connector.schedule_interval_minutes,
        last_run_at=connector.last_run_at,
        next_run_at=connector.next_run_at,
    )


async def _write_auth_secrets_if_present(
    profile: ConnectorAuthProfile,
    payload: ConnectorAuthProfileCreate | ConnectorAuthProfileUpdate,
) -> None:
    if not payload.secret_values:
        return
    vault_path = payload.vault_path or profile.vault_path
    if not vault_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="vault_path is required when secret_values are provided.",
        )
    try:
        write_secret(vault_path, payload.secret_values)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to write connector secrets to Vault.",
        ) from exc


@router.get(
    "/admin/connector-templates",
    response_model=list[ConnectorTemplateRead],
    status_code=status.HTTP_200_OK,
)
async def list_connector_templates(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConnectorTemplateRead]:
    statement = select(ConnectorTemplate).order_by(ConnectorTemplate.is_builtin.desc(), ConnectorTemplate.name.asc())
    templates = (await session.execute(statement)).scalars().all()
    return [ConnectorTemplateRead.model_validate(template) for template in templates]


@router.post(
    "/admin/connector-templates",
    response_model=ConnectorTemplateRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connector_template(
    payload: ConnectorTemplateCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorTemplateRead:
    existing = (
        await session.execute(select(ConnectorTemplate).where(ConnectorTemplate.name == payload.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Connector template already exists")
    template = ConnectorTemplate(**payload.model_dump())
    session.add(template)
    await session.flush()
    await audit_admin_action(
        session,
        action="connector_template_created",
        actor=current_user,
        resource_type="connector_template",
        resource_id=template.id,
        request=request,
        details={"name": template.name, "vendor": template.vendor, "category": template.category},
    )
    await session.commit()
    await session.refresh(template)
    return ConnectorTemplateRead.model_validate(template)


@router.get(
    "/admin/connector-templates/{template_id}",
    response_model=ConnectorTemplateRead,
    status_code=status.HTTP_200_OK,
)
async def get_connector_template(
    template_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorTemplateRead:
    template = await _get_template_or_404(session, template_id)
    return ConnectorTemplateRead.model_validate(template)


@router.put(
    "/admin/connector-templates/{template_id}",
    response_model=ConnectorTemplateRead,
    status_code=status.HTTP_200_OK,
)
async def update_connector_template(
    template_id: UUID,
    payload: ConnectorTemplateCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorTemplateRead:
    template = await _get_template_or_404(session, template_id)
    if template.is_builtin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Built-in templates cannot be modified.",
        )
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(template, field, value)
    await audit_admin_action(
        session,
        action="connector_template_updated",
        actor=current_user,
        resource_type="connector_template",
        resource_id=template.id,
        request=request,
        details={"name": template.name},
    )
    await session.commit()
    await session.refresh(template)
    return ConnectorTemplateRead.model_validate(template)


@router.delete(
    "/admin/connector-templates/{template_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_connector_template(
    template_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    template = await _get_template_or_404(session, template_id)
    if template.is_builtin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Built-in templates cannot be deleted.",
        )
    await audit_admin_action(
        session,
        action="connector_template_deleted",
        actor=current_user,
        resource_type="connector_template",
        resource_id=template.id,
        request=request,
        details={"name": template.name},
    )
    await session.delete(template)
    await session.commit()


# ── Template endpoints ─────────────────────────────────────────────────────────

@router.get(
    "/admin/connector-templates/{template_id}/endpoints",
    response_model=list[TemplateEndpointRead],
    status_code=status.HTTP_200_OK,
)
async def list_template_endpoints(
    template_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[TemplateEndpointRead]:
    await _get_template_or_404(session, template_id)
    stmt = (
        select(ConnectorTemplateEndpoint)
        .where(ConnectorTemplateEndpoint.template_id == template_id)
        .order_by(ConnectorTemplateEndpoint.data_type)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [TemplateEndpointRead.model_validate(r) for r in rows]


@router.post(
    "/admin/connector-templates/{template_id}/endpoints",
    response_model=TemplateEndpointRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_template_endpoint(
    template_id: UUID,
    payload: TemplateEndpointCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TemplateEndpointRead:
    await _get_template_or_404(session, template_id)
    ep = ConnectorTemplateEndpoint(template_id=template_id, **payload.model_dump())
    session.add(ep)
    await session.flush()
    await audit_admin_action(
        session,
        action="template_endpoint_created",
        actor=current_user,
        resource_type="connector_template_endpoint",
        resource_id=ep.id,
        request=request,
        details={"template_id": str(template_id), "path": ep.path, "data_type": ep.data_type},
    )
    await session.commit()
    await session.refresh(ep)
    return TemplateEndpointRead.model_validate(ep)


@router.put(
    "/admin/connector-template-endpoints/{endpoint_id}",
    response_model=TemplateEndpointRead,
    status_code=status.HTTP_200_OK,
)
async def update_template_endpoint(
    endpoint_id: UUID,
    payload: TemplateEndpointCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TemplateEndpointRead:
    ep = await session.get(ConnectorTemplateEndpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template endpoint not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(ep, field, value)
    await session.commit()
    await session.refresh(ep)
    return TemplateEndpointRead.model_validate(ep)


@router.delete(
    "/admin/connector-template-endpoints/{endpoint_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_template_endpoint(
    endpoint_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    ep = await session.get(ConnectorTemplateEndpoint, endpoint_id)
    if ep is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template endpoint not found")
    await session.delete(ep)
    await session.commit()


# ── Template field mappings ────────────────────────────────────────────────────

@router.get(
    "/admin/connector-templates/{template_id}/field-mappings",
    response_model=list[TemplateMappingRead],
    status_code=status.HTTP_200_OK,
)
async def list_template_mappings(
    template_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[TemplateMappingRead]:
    await _get_template_or_404(session, template_id)
    stmt = (
        select(ConnectorTemplateMapping)
        .where(ConnectorTemplateMapping.template_id == template_id)
        .order_by(ConnectorTemplateMapping.source_field)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [TemplateMappingRead.model_validate(r) for r in rows]


@router.post(
    "/admin/connector-templates/{template_id}/field-mappings",
    response_model=TemplateMappingRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_template_mapping(
    template_id: UUID,
    payload: TemplateMappingCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TemplateMappingRead:
    await _get_template_or_404(session, template_id)
    mp = ConnectorTemplateMapping(template_id=template_id, **payload.model_dump())
    session.add(mp)
    await session.flush()
    await audit_admin_action(
        session,
        action="template_mapping_created",
        actor=current_user,
        resource_type="connector_template_mapping",
        resource_id=mp.id,
        request=request,
        details={"template_id": str(template_id), "source_field": mp.source_field, "target_field": mp.target_field},
    )
    await session.commit()
    await session.refresh(mp)
    return TemplateMappingRead.model_validate(mp)


@router.put(
    "/admin/field-mappings/{mapping_id}",
    response_model=TemplateMappingRead,
    status_code=status.HTTP_200_OK,
)
async def update_template_mapping(
    mapping_id: UUID,
    payload: TemplateMappingCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> TemplateMappingRead:
    mp = await session.get(ConnectorTemplateMapping, mapping_id)
    if mp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template mapping not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(mp, field, value)
    await session.commit()
    await session.refresh(mp)
    return TemplateMappingRead.model_validate(mp)


@router.delete(
    "/admin/field-mappings/{mapping_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_template_mapping(
    mapping_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    mp = await session.get(ConnectorTemplateMapping, mapping_id)
    if mp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template mapping not found")
    await session.delete(mp)
    await session.commit()


# ── Environment access check ───────────────────────────────────────────────────

@router.post(
    "/admin/environments/{environment_id}/check-access",
    response_model=AccessCheckResponse,
    status_code=status.HTTP_200_OK,
)
async def check_environment_access(
    environment_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AccessCheckResponse:
    environment = await _get_environment_or_404(session, environment_id)
    # Use the first active connector's base_url for the network probe, or a
    # simple TCP check using the gateway_host if no connector is attached yet.
    stmt = (
        select(ClientConnector)
        .where(ClientConnector.environment_id == environment_id)
        .limit(1)
    )
    connector = (await session.execute(stmt)).scalar_one_or_none()
    svc = AccessMethodService(session)
    if connector is not None:
        result = await svc.check_connector_access(connector)
    else:
        # No connector yet — probe using gateway or notes acknowledgement
        access_method = environment.access_method or "public_api"
        if access_method == "wireguard":
            result = await svc.check_wireguard_access(environment, f"https://{environment.gateway_host or ''}")
        elif access_method == "manual":
            result = {
                "success": True,
                "status": "configured",
                "step": "network_access",
                "message": "Manual access: verified by network team. No automated probe run.",
                "checked_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            }
            environment.access_status = "configured"
            environment.last_access_check_status = "configured"
            environment.last_access_check_message = result["message"]
            environment.last_access_check_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            await session.commit()
        else:
            result = {
                "success": False,
                "status": "failed",
                "step": "network_access",
                "message": "No connector attached yet. Add a connector to test network access.",
                "checked_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            }
    await audit_admin_action(
        session,
        action="environment_access_checked",
        actor=current_user,
        client_id=environment.client_id,
        resource_type="client_environment",
        resource_id=environment.id,
        request=request,
        details={"access_method": environment.access_method, "result_status": result.get("status")},
    )
    await session.commit()
    return AccessCheckResponse(**result)


@router.post(
    "/admin/connectors/{connector_id}/check-reachability",
    response_model=AccessCheckResponse,
    status_code=status.HTTP_200_OK,
)
async def check_connector_reachability(
    connector_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AccessCheckResponse:
    connector = await _get_connector_or_404(session, connector_id)
    result = await AccessMethodService(session).check_connector_access(connector)
    await audit_admin_action(
        session,
        action="connector_reachability_checked",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={"result_status": result.get("status"), "message": result.get("message")},
    )
    await session.commit()
    return AccessCheckResponse(**result)


# ── Delete environment ─────────────────────────────────────────────────────────

@router.delete(
    "/admin/environments/{environment_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_environment(
    environment_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    environment = await _get_environment_or_404(session, environment_id)
    await audit_admin_action(
        session,
        action="environment_deleted",
        actor=current_user,
        client_id=environment.client_id,
        resource_type="client_environment",
        resource_id=environment.id,
        request=request,
        details={"name": environment.name},
    )
    await session.delete(environment)
    await session.commit()


# ── Delete connector ───────────────────────────────────────────────────────────

@router.delete(
    "/admin/connectors/{connector_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_connector(
    connector_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    connector = await _get_connector_or_404(session, connector_id)
    await audit_admin_action(
        session,
        action="connector_deleted",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={"name": connector.name},
    )
    await session.delete(connector)
    await session.commit()


@router.get(
    "/admin/clients/{client_id}/environments",
    response_model=list[ClientEnvironmentRead],
    status_code=status.HTTP_200_OK,
)
async def list_client_environments(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ClientEnvironmentRead]:
    await _get_active_client_or_404(session, client_id)
    statement = select(ClientEnvironment).where(ClientEnvironment.client_id == client_id).order_by(ClientEnvironment.name)
    environments = (await session.execute(statement)).scalars().all()
    return [ClientEnvironmentRead.model_validate(environment) for environment in environments]


@router.post(
    "/admin/clients/{client_id}/environments",
    response_model=ClientEnvironmentRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_client_environment(
    client_id: UUID,
    payload: ClientEnvironmentCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientEnvironmentRead:
    await _get_active_client_or_404(session, client_id)
    environment = ClientEnvironment(client_id=client_id, **payload.model_dump())
    session.add(environment)
    await session.flush()
    await audit_admin_action(
        session,
        action="environment_created",
        actor=current_user,
        client_id=client_id,
        resource_type="client_environment",
        resource_id=environment.id,
        request=request,
        details={"name": environment.name, "environment_type": environment.environment_type},
    )
    await session.commit()
    await session.refresh(environment)
    return ClientEnvironmentRead.model_validate(environment)


@router.get(
    "/admin/environments/{environment_id}",
    response_model=ClientEnvironmentRead,
    status_code=status.HTTP_200_OK,
)
async def get_environment(
    environment_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientEnvironmentRead:
    environment = await _get_environment_or_404(session, environment_id)
    return ClientEnvironmentRead.model_validate(environment)


@router.patch(
    "/admin/environments/{environment_id}",
    response_model=ClientEnvironmentRead,
    status_code=status.HTTP_200_OK,
)
async def update_environment(
    environment_id: UUID,
    payload: ClientEnvironmentUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientEnvironmentRead:
    environment = await _get_environment_or_404(session, environment_id)
    _apply_present_fields(environment, payload)
    await audit_admin_action(
        session,
        action="environment_updated",
        actor=current_user,
        client_id=environment.client_id,
        resource_type="client_environment",
        resource_id=environment.id,
        request=request,
        details={"fields": sorted(payload.model_dump(exclude_unset=True).keys())},
    )
    await session.commit()
    await session.refresh(environment)
    return ClientEnvironmentRead.model_validate(environment)


@router.get(
    "/admin/environments/{environment_id}/connectors",
    response_model=list[ClientConnectorRead],
    status_code=status.HTTP_200_OK,
)
async def list_environment_connectors(
    environment_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ClientConnectorRead]:
    await _get_environment_or_404(session, environment_id)
    statement = select(ClientConnector).where(ClientConnector.environment_id == environment_id).order_by(ClientConnector.name)
    connectors = (await session.execute(statement)).scalars().all()
    return [ClientConnectorRead.model_validate(connector) for connector in connectors]


@router.post(
    "/admin/environments/{environment_id}/connectors",
    response_model=ClientConnectorRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_environment_connector(
    environment_id: UUID,
    payload: ClientConnectorCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientConnectorRead:
    environment = await _get_environment_or_404(session, environment_id)
    await _get_template_or_404(session, payload.connector_template_id)
    if payload.vpn_connection_id is not None and payload.connection_mode not in _VPN_CONNECTOR_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="vpn_connection_id can only be set for API_VIA_VPN or VPN connectors.",
        )
    vpn_connection = await _validate_vpn_connection_reference(
        session,
        environment_id=environment_id,
        vpn_connection_id=payload.vpn_connection_id,
    )
    connector = ClientConnector(environment_id=environment_id, **payload.model_dump())
    session.add(connector)
    await session.flush()
    if vpn_connection is not None:
        vpn_connection.connector_id = connector.id
    await audit_admin_action(
        session,
        action="connector_created",
        actor=current_user,
        client_id=environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={
            "environment_id": str(environment_id),
            "connection_mode": connector.connection_mode,
            "template_id": str(connector.connector_template_id),
            "vault_path": connector.vault_path,
            "vpn_connection_id": str(connector.vpn_connection_id) if connector.vpn_connection_id else None,
        },
    )
    await session.commit()
    await session.refresh(connector)
    return ClientConnectorRead.model_validate(connector)


def _schedule_error_to_http(exc: ConnectorScheduleError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


@router.get(
    "/admin/connectors/scheduled",
    response_model=list[ConnectorScheduleRead],
    status_code=status.HTTP_200_OK,
)
async def list_scheduled_connectors(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConnectorScheduleRead]:
    connectors = await get_scheduled_connectors(session)
    return [_schedule_to_read(connector) for connector in connectors]


@router.get(
    "/admin/connectors/due",
    response_model=list[ConnectorScheduleRead],
    status_code=status.HTTP_200_OK,
)
async def list_due_connectors(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConnectorScheduleRead]:
    connectors = await get_due_connectors(session)
    return [_schedule_to_read(connector) for connector in connectors]


@router.patch(
    "/admin/connectors/{connector_id}/schedule",
    response_model=ConnectorScheduleRead,
    status_code=status.HTTP_200_OK,
)
async def patch_connector_schedule(
    connector_id: UUID,
    payload: ConnectorScheduleUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorScheduleRead:
    try:
        connector = await update_schedule(
            session,
            connector_id,
            schedule_enabled=payload.schedule_enabled,
            schedule_interval_minutes=payload.schedule_interval_minutes,
        )
    except ConnectorScheduleError as exc:
        raise _schedule_error_to_http(exc) from exc
    action = (
        "connector_schedule_enabled"
        if connector.schedule_enabled
        else "connector_schedule_disabled"
    )
    if payload.schedule_enabled is None:
        action = "connector_schedule_updated"
    await audit_admin_action(
        session,
        action=action,
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={
            "schedule_enabled": connector.schedule_enabled,
            "schedule_interval_minutes": connector.schedule_interval_minutes,
            "next_run_at": connector.next_run_at.isoformat() if connector.next_run_at else None,
        },
    )
    await session.commit()
    await session.refresh(connector)
    return _schedule_to_read(connector)


@router.post(
    "/admin/connectors/{connector_id}/schedule/enable",
    response_model=ConnectorScheduleRead,
    status_code=status.HTTP_200_OK,
)
async def enable_connector_schedule(
    connector_id: UUID,
    payload: ConnectorScheduleEnableRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorScheduleRead:
    try:
        connector = await enable_schedule(session, connector_id, payload.schedule_interval_minutes)
    except ConnectorScheduleError as exc:
        raise _schedule_error_to_http(exc) from exc
    await audit_admin_action(
        session,
        action="connector_schedule_enabled",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={
            "schedule_interval_minutes": connector.schedule_interval_minutes,
            "next_run_at": connector.next_run_at.isoformat() if connector.next_run_at else None,
        },
    )
    await session.commit()
    await session.refresh(connector)
    return _schedule_to_read(connector)


@router.post(
    "/admin/connectors/{connector_id}/schedule/disable",
    response_model=ConnectorScheduleRead,
    status_code=status.HTTP_200_OK,
)
async def disable_connector_schedule(
    connector_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorScheduleRead:
    try:
        connector = await disable_schedule(session, connector_id)
    except ConnectorScheduleError as exc:
        raise _schedule_error_to_http(exc) from exc
    await audit_admin_action(
        session,
        action="connector_schedule_disabled",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={"schedule_enabled": connector.schedule_enabled},
    )
    await session.commit()
    await session.refresh(connector)
    return _schedule_to_read(connector)


@router.get(
    "/admin/connectors/{connector_id}",
    response_model=ClientConnectorRead,
    status_code=status.HTTP_200_OK,
)
async def get_connector(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientConnectorRead:
    connector = await _get_connector_or_404(session, connector_id)
    return ClientConnectorRead.model_validate(connector)


@router.patch(
    "/admin/connectors/{connector_id}",
    response_model=ClientConnectorRead,
    status_code=status.HTTP_200_OK,
)
async def update_connector(
    connector_id: UUID,
    payload: ClientConnectorUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientConnectorRead:
    connector = await _get_connector_or_404(session, connector_id)
    payload_data = payload.model_dump(exclude_unset=True)
    vpn_connection_id_was_sent = "vpn_connection_id" in payload_data
    old_vpn_connection_id = connector.vpn_connection_id
    if vpn_connection_id_was_sent:
        effective_connection_mode = payload.connection_mode or connector.connection_mode
        if payload.vpn_connection_id is not None and effective_connection_mode not in _VPN_CONNECTOR_MODES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="vpn_connection_id can only be set for API_VIA_VPN or VPN connectors.",
            )
        await _validate_vpn_connection_reference(
            session,
            environment_id=connector.environment_id,
            vpn_connection_id=payload.vpn_connection_id,
        )
    _apply_present_fields(connector, payload)
    if vpn_connection_id_was_sent:
        if old_vpn_connection_id and old_vpn_connection_id != connector.vpn_connection_id:
            old_vpn_connection = await session.get(VPNConnection, old_vpn_connection_id)
            if old_vpn_connection is not None and old_vpn_connection.connector_id == connector.id:
                old_vpn_connection.connector_id = None
        if connector.vpn_connection_id:
            vpn_connection = await session.get(VPNConnection, connector.vpn_connection_id)
            if vpn_connection is not None:
                vpn_connection.connector_id = connector.id
    await audit_admin_action(
        session,
        action="connector_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={"fields": sorted(payload_data.keys()), "vault_path": connector.vault_path},
    )
    await session.commit()
    await session.refresh(connector)
    return ClientConnectorRead.model_validate(connector)


@router.get(
    "/admin/connectors/{connector_id}/endpoints",
    response_model=list[ConnectorEndpointRead],
    status_code=status.HTTP_200_OK,
)
async def list_connector_endpoints(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConnectorEndpointRead]:
    await _get_connector_or_404(session, connector_id)
    statement = select(ConnectorEndpoint).where(ConnectorEndpoint.connector_id == connector_id).order_by(ConnectorEndpoint.data_type)
    endpoints = (await session.execute(statement)).scalars().all()
    return [ConnectorEndpointRead.model_validate(endpoint) for endpoint in endpoints]


@router.post(
    "/admin/connectors/{connector_id}/endpoints",
    response_model=ConnectorEndpointRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connector_endpoint(
    connector_id: UUID,
    payload: ConnectorEndpointCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorEndpointRead:
    connector = await _get_connector_or_404(session, connector_id)
    endpoint = ConnectorEndpoint(connector_id=connector_id, **payload.model_dump())
    session.add(endpoint)
    await session.flush()
    await audit_admin_action(
        session,
        action="connector_endpoint_created",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_endpoint",
        resource_id=endpoint.id,
        request=request,
        details={"connector_id": str(connector_id), "data_type": endpoint.data_type, "method": endpoint.method},
    )
    await session.commit()
    await session.refresh(endpoint)
    return ConnectorEndpointRead.model_validate(endpoint)


@router.patch(
    "/admin/connectors/{connector_id}/endpoints/{endpoint_id}",
    response_model=ConnectorEndpointRead,
    status_code=status.HTTP_200_OK,
)
async def update_connector_endpoint(
    connector_id: UUID,
    endpoint_id: UUID,
    payload: ConnectorEndpointUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorEndpointRead:
    connector = await _get_connector_or_404(session, connector_id)
    endpoint = await _get_connector_endpoint_or_404(session, connector_id, endpoint_id)
    payload_data = payload.model_dump(exclude_unset=True)
    _apply_present_fields(endpoint, payload)
    await audit_admin_action(
        session,
        action="connector_endpoint_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_endpoint",
        resource_id=endpoint.id,
        request=request,
        details={"connector_id": str(connector_id), "fields": sorted(payload_data.keys())},
    )
    await session.commit()
    await session.refresh(endpoint)
    return ConnectorEndpointRead.model_validate(endpoint)


@router.delete(
    "/admin/connectors/{connector_id}/endpoints/{endpoint_id}",
    response_model=ConnectorEndpointRead,
    status_code=status.HTTP_200_OK,
)
async def disable_connector_endpoint(
    connector_id: UUID,
    endpoint_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorEndpointRead:
    connector = await _get_connector_or_404(session, connector_id)
    endpoint = await _get_connector_endpoint_or_404(session, connector_id, endpoint_id)
    endpoint.enabled = False
    await audit_admin_action(
        session,
        action="connector_endpoint_disabled",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_endpoint",
        resource_id=endpoint.id,
        request=request,
        details={"connector_id": str(connector_id)},
    )
    await session.commit()
    await session.refresh(endpoint)
    return ConnectorEndpointRead.model_validate(endpoint)


_SECUREWORKS_DATA_TYPES = frozenset({"alerts", "investigations", "entities"})


@router.patch(
    "/admin/connectors/{connector_id}/endpoints/by-type/{data_type}",
    response_model=ConnectorEndpointRead,
    status_code=status.HTTP_200_OK,
    summary="Enable or disable a Secureworks data-type endpoint by name",
)
async def patch_connector_endpoint_by_type(
    connector_id: UUID,
    data_type: str,
    payload: ConnectorEndpointUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorEndpointRead:
    if data_type not in _SECUREWORKS_DATA_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"data_type must be one of: {sorted(_SECUREWORKS_DATA_TYPES)}",
        )
    connector = await _get_connector_or_404(session, connector_id)
    result = await session.execute(
        select(ConnectorEndpoint)
        .where(
            ConnectorEndpoint.connector_id == connector_id,
            ConnectorEndpoint.data_type == data_type,
        )
    )
    endpoint = result.scalar_one_or_none()
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No endpoint record found for data_type '{data_type}' on this connector.",
        )
    payload_data = payload.model_dump(exclude_unset=True)
    _apply_present_fields(endpoint, payload)
    await audit_admin_action(
        session,
        action="connector_endpoint_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_endpoint",
        resource_id=endpoint.id,
        request=request,
        details={"connector_id": str(connector_id), "data_type": data_type, "fields": sorted(payload_data.keys())},
    )
    await session.commit()
    await session.refresh(endpoint)
    return ConnectorEndpointRead.model_validate(endpoint)


@router.get(
    "/admin/connectors/{connector_id}/mappings",
    response_model=list[ConnectorFieldMappingRead],
    status_code=status.HTTP_200_OK,
)
async def list_connector_mappings(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConnectorFieldMappingRead]:
    await _get_connector_or_404(session, connector_id)
    statement = select(ConnectorFieldMapping).where(ConnectorFieldMapping.connector_id == connector_id).order_by(ConnectorFieldMapping.target_field)
    mappings = (await session.execute(statement)).scalars().all()
    return [ConnectorFieldMappingRead.model_validate(mapping) for mapping in mappings]


@router.post(
    "/admin/connectors/{connector_id}/mappings",
    response_model=ConnectorFieldMappingRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connector_mapping(
    connector_id: UUID,
    payload: ConnectorFieldMappingCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorFieldMappingRead:
    connector = await _get_connector_or_404(session, connector_id)
    mapping = ConnectorFieldMapping(connector_id=connector_id, **payload.model_dump())
    session.add(mapping)
    await session.flush()
    await audit_admin_action(
        session,
        action="connector_mapping_created",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_field_mapping",
        resource_id=mapping.id,
        request=request,
        details={"connector_id": str(connector_id), "source_field": mapping.source_field, "target_field": mapping.target_field},
    )
    await session.commit()
    await session.refresh(mapping)
    return ConnectorFieldMappingRead.model_validate(mapping)


@router.patch(
    "/admin/connectors/{connector_id}/mappings/{mapping_id}",
    response_model=ConnectorFieldMappingRead,
    status_code=status.HTTP_200_OK,
)
async def update_connector_mapping(
    connector_id: UUID,
    mapping_id: UUID,
    payload: ConnectorFieldMappingUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorFieldMappingRead:
    connector = await _get_connector_or_404(session, connector_id)
    mapping = await _get_connector_mapping_or_404(session, connector_id, mapping_id)
    payload_data = payload.model_dump(exclude_unset=True)
    _apply_present_fields(mapping, payload)
    await audit_admin_action(
        session,
        action="connector_mapping_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_field_mapping",
        resource_id=mapping.id,
        request=request,
        details={"connector_id": str(connector_id), "fields": sorted(payload_data.keys())},
    )
    await session.commit()
    await session.refresh(mapping)
    return ConnectorFieldMappingRead.model_validate(mapping)


@router.delete(
    "/admin/connectors/{connector_id}/mappings/{mapping_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_connector_mapping(
    connector_id: UUID,
    mapping_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    connector = await _get_connector_or_404(session, connector_id)
    mapping = await _get_connector_mapping_or_404(session, connector_id, mapping_id)
    await audit_admin_action(
        session,
        action="connector_mapping_deleted",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_field_mapping",
        resource_id=mapping.id,
        request=request,
        details={"connector_id": str(connector_id)},
    )
    await session.delete(mapping)
    await session.commit()
    return None


@router.get(
    "/admin/connectors/{connector_id}/auth-profile",
    response_model=ConnectorAuthProfileRead,
    status_code=status.HTTP_200_OK,
)
async def get_connector_auth_profile(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorAuthProfileRead:
    await _get_connector_or_404(session, connector_id)
    profile = (
        await session.execute(select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id == connector_id))
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector auth profile not found")
    return _auth_profile_to_read(profile)


@router.post(
    "/admin/connectors/{connector_id}/auth-profile",
    response_model=ConnectorAuthProfileRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connector_auth_profile(
    connector_id: UUID,
    payload: ConnectorAuthProfileCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorAuthProfileRead:
    connector = await _get_connector_or_404(session, connector_id)
    _reject_raw_header_secrets(payload.headers_config)
    existing = (
        await session.execute(select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id == connector_id))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Connector auth profile already exists")

    data = payload.model_dump(exclude={"secret_values"})
    profile = ConnectorAuthProfile(connector_id=connector_id, **data)
    session.add(profile)
    await session.flush()
    await _write_auth_secrets_if_present(profile, payload)
    await audit_admin_action(
        session,
        action="connector_auth_profile_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_auth_profile",
        resource_id=profile.id,
        request=request,
        details={
            "connector_id": str(connector_id),
            "auth_type": profile.auth_type,
            "vault_path": profile.vault_path,
            "secret_write_requested": bool(payload.secret_values),
            "headers_config": payload.headers_config,
        },
    )
    await session.commit()
    await session.refresh(profile)
    return _auth_profile_to_read(profile)


@router.patch(
    "/admin/connectors/{connector_id}/auth-profile",
    response_model=ConnectorAuthProfileRead,
    status_code=status.HTTP_200_OK,
)
async def update_connector_auth_profile(
    connector_id: UUID,
    payload: ConnectorAuthProfileUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorAuthProfileRead:
    connector = await _get_connector_or_404(session, connector_id)
    _reject_raw_header_secrets(payload.headers_config)
    profile = (
        await session.execute(select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id == connector_id))
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector auth profile not found")

    _apply_present_fields(profile, payload)
    await session.flush()
    await _write_auth_secrets_if_present(profile, payload)
    await audit_admin_action(
        session,
        action="connector_auth_profile_updated",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="connector_auth_profile",
        resource_id=profile.id,
        request=request,
        details={
            "connector_id": str(connector_id),
            "fields": sorted(payload.model_dump(exclude_unset=True, exclude={"secret_values"}).keys()),
            "vault_path": profile.vault_path,
            "secret_write_requested": bool(payload.secret_values),
            "headers_config": payload.headers_config,
        },
    )
    await session.commit()
    await session.refresh(profile)
    return _auth_profile_to_read(profile)


@router.post("/admin/connectors/{connector_id}/test", status_code=status.HTTP_200_OK)
async def test_connector(
    connector_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    connector = await _get_connector_or_404(session, connector_id)
    try:
        result = await ConnectorRunner(session).test_connection(connector_id)
    except ConnectorError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=sanitize_error_message(exc)) from exc
    await audit_admin_action(
        session,
        action="connector_tested",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=request,
        details={"status": result.get("status"), "message": result.get("message")},
    )
    await session.commit()
    if result.get("status") == "error":
        return {"status": "error", "message": result.get("message") or "Connector test failed"}
    return result


@router.post(
    "/admin/connectors/{connector_id}/run",
    response_model=ConnectorRunResponse,
    status_code=status.HTTP_200_OK,
)
async def run_connector(
    connector_id: UUID,
    http_request: Request,
    payload: ConnectorRunRequest | None = None,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorRunResponse:
    connector = await _get_connector_or_404(session, connector_id)
    run_request = payload or ConnectorRunRequest()
    try:
        result = await ConnectorRunner(session).run(
            connector_id,
            data_types=run_request.data_types,
            start_time=run_request.start_time,
            end_time=run_request.end_time,
            created_by=current_user.id,
        )
    except ConnectorError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=sanitize_error_message(exc)) from exc
    await audit_admin_action(
        session,
        action="connector_run_completed",
        actor=current_user,
        client_id=connector.environment.client_id,
        resource_type="client_connector",
        resource_id=connector.id,
        request=http_request,
        details={
            "status": result.get("status"),
            "connector_run_id": result.get("connector_run_id"),
            "records_collected": result.get("records_collected"),
            "records_normalized": result.get("records_normalized"),
            "records_created": result.get("records_created"),
            "records_updated": result.get("records_updated"),
            "records_skipped": result.get("records_skipped"),
            "records_failed": result.get("records_failed"),
        },
    )
    await session.commit()

    if result.get("status") == "success":
        from backend.tasks.correlation_tasks import run_correlation_for_client
        run_correlation_for_client.delay(str(connector.environment.client_id))

    return ConnectorRunResponse.model_validate(result)


@router.get(
    "/admin/connectors/{connector_id}/runs",
    response_model=list[ConnectorRunRead],
    status_code=status.HTTP_200_OK,
)
async def list_connector_runs(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
    limit: int = 50,
    offset: int = 0,
) -> list[ConnectorRunRead]:
    await _get_connector_or_404(session, connector_id)
    safe_limit = max(1, min(limit, 200))
    safe_offset = max(0, offset)
    statement = (
        select(ConnectorRun)
        .where(ConnectorRun.connector_id == connector_id)
        .order_by(ConnectorRun.started_at.desc())
        .limit(safe_limit)
        .offset(safe_offset)
    )
    runs = (await session.execute(statement)).scalars().all()
    return [ConnectorRunRead.model_validate(run) for run in runs]


@router.get(
    "/admin/connectors/{connector_id}/health",
    response_model=ConnectorHealthRead,
    status_code=status.HTTP_200_OK,
)
async def get_connector_health(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorHealthRead:
    statement = select(ConnectorHealth).where(ConnectorHealth.connector_id == connector_id)
    health = (await session.execute(statement)).scalar_one_or_none()
    if health is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector health not found")
    return ConnectorHealthRead.model_validate(health)
