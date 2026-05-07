"""Generic connector configuration and operations."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.connectors.auth import mask_secret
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
    ConnectorFieldMappingCreate,
    ConnectorFieldMappingRead,
    ConnectorHealthRead,
    ConnectorRunRequest,
    ConnectorRunResponse,
    ConnectorTemplateCreate,
    ConnectorTemplateRead,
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
    if headers_config is None:
        return None
    masked: dict[str, Any] = {}
    secret_markers = ("auth", "key", "token", "secret", "password")
    for key, value in headers_config.items():
        key_lower = str(key).lower()
        if isinstance(value, str) and value.startswith("secret:"):
            masked[key] = value
        elif any(marker in key_lower for marker in secret_markers):
            masked[key] = mask_secret(str(value)) if value is not None else None
        else:
            masked[key] = value
    return masked


def _reject_raw_header_secrets(headers_config: dict[str, Any] | None) -> None:
    if not headers_config:
        return
    safe_config_keys = {"header_name", "api_key_header", "secret_key", "prefix"}
    secret_markers = ("authorization", "api-key", "api_key", "token", "secret", "password")
    for key, value in headers_config.items():
        key_lower = str(key).lower()
        if key_lower in safe_config_keys:
            continue
        if not any(marker in key_lower for marker in secret_markers):
            continue
        if isinstance(value, str) and value.startswith("secret:"):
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorTemplateRead:
    existing = (
        await session.execute(select(ConnectorTemplate).where(ConnectorTemplate.name == payload.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Connector template already exists")
    template = ConnectorTemplate(**payload.model_dump())
    session.add(template)
    await session.commit()
    await session.refresh(template)
    return ConnectorTemplateRead.model_validate(template)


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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientEnvironmentRead:
    await _get_active_client_or_404(session, client_id)
    environment = ClientEnvironment(client_id=client_id, **payload.model_dump())
    session.add(environment)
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientEnvironmentRead:
    environment = await _get_environment_or_404(session, environment_id)
    _apply_present_fields(environment, payload)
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientConnectorRead:
    await _get_environment_or_404(session, environment_id)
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
    await session.commit()
    await session.refresh(connector)
    return ClientConnectorRead.model_validate(connector)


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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorEndpointRead:
    await _get_connector_or_404(session, connector_id)
    endpoint = ConnectorEndpoint(connector_id=connector_id, **payload.model_dump())
    session.add(endpoint)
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorFieldMappingRead:
    await _get_connector_or_404(session, connector_id)
    mapping = ConnectorFieldMapping(connector_id=connector_id, **payload.model_dump())
    session.add(mapping)
    await session.commit()
    await session.refresh(mapping)
    return ConnectorFieldMappingRead.model_validate(mapping)


@router.post(
    "/admin/connectors/{connector_id}/auth-profile",
    response_model=ConnectorAuthProfileRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connector_auth_profile(
    connector_id: UUID,
    payload: ConnectorAuthProfileCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorAuthProfileRead:
    await _get_connector_or_404(session, connector_id)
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
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorAuthProfileRead:
    await _get_connector_or_404(session, connector_id)
    _reject_raw_header_secrets(payload.headers_config)
    profile = (
        await session.execute(select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id == connector_id))
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector auth profile not found")

    _apply_present_fields(profile, payload)
    await session.flush()
    await _write_auth_secrets_if_present(profile, payload)
    await session.commit()
    await session.refresh(profile)
    return _auth_profile_to_read(profile)


@router.post("/admin/connectors/{connector_id}/test", status_code=status.HTTP_200_OK)
async def test_connector(
    connector_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        result = await ConnectorRunner(session).test_connection(connector_id)
    except ConnectorError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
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
    payload: ConnectorRunRequest | None = None,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ConnectorRunResponse:
    request = payload or ConnectorRunRequest()
    try:
        result = await ConnectorRunner(session).run(
            connector_id,
            data_types=request.data_types,
            start_time=request.start_time,
            end_time=request.end_time,
            created_by=current_user.id,
        )
    except ConnectorError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ConnectorRunResponse.model_validate(result)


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
