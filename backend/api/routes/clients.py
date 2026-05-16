import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.password import get_password_hash
from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.integrations.vault_client import delete_secret, read_secret, write_secret
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment, ConnectorAuthProfile, ConnectorEndpoint, ConnectorTemplate
from backend.models.enums import ConnectionType
from backend.models.user import User, UserRole
from backend.schemas.client import (
    ClientCreateRequest,
    ClientOnboardRequest,
    ClientOnboardResponse,
    ClientProvisionRequest,
    ClientProvisionResponse,
    ClientResponse,
    ClientUpdateRequest,
    ConnectorOnboardConfig,
)
from backend.schemas.user import ClientUserCreateRequest, ClientUserResponse
from backend.services.audit.service import audit_admin_action
from backend.services.secrets import sanitize_error_message

router = APIRouter(prefix="/admin/clients", tags=["clients"])


async def _get_client_or_404(client_id: UUID, session: AsyncSession) -> Client:
    statement = select(Client).where(Client.id == client_id)
    client = (await session.execute(statement)).scalar_one_or_none()
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found.",
        )
    return client


async def _get_active_client_or_404(client_id: UUID, session: AsyncSession) -> Client:
    client = await _get_client_or_404(client_id, session)
    if not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Client is inactive.",
        )
    return client


def _build_vault_secret(payload: ClientCreateRequest | ClientUpdateRequest, existing: dict | None = None) -> dict:
    """Merge connection credentials into a single Vault secret dict."""
    secret = dict(existing or {})
    if isinstance(payload, ClientCreateRequest) and payload.api_key:
        secret["api_key"] = payload.api_key
    if payload.openvas_username is not None:
        secret["openvas_username"] = payload.openvas_username
    if payload.openvas_password is not None:
        secret["openvas_password"] = payload.openvas_password
    if payload.secureworks_client_id is not None:
        secret["secureworks_client_id"] = payload.secureworks_client_id
    if payload.secureworks_client_secret is not None:
        secret["secureworks_client_secret"] = payload.secureworks_client_secret
    return secret


@router.get("", response_model=list[ClientResponse], status_code=status.HTTP_200_OK)
async def list_clients(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ClientResponse]:
    statement = select(Client).order_by(Client.created_at.desc())
    clients = (await session.execute(statement)).scalars().all()
    return [ClientResponse.model_validate(client) for client in clients]


@router.post("", response_model=ClientResponse, status_code=status.HTTP_201_CREATED)
async def create_client(
    payload: ClientCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientResponse:
    client_id = uuid4()
    vault_path = f"secret/clients/{client_id}"
    client = Client(
        id=client_id,
        name=payload.name,
        description=payload.description,
        vpn_ip=payload.vpn_ip,
        api_key_vault_path=vault_path,
        connection_type=payload.connection_type.value if payload.connection_type else None,
        openvas_url=payload.openvas_url,
        secureworks_url=payload.secureworks_url,
    )

    session.add(client)
    try:
        await session.flush()
        write_secret(vault_path, _build_vault_secret(payload))
        await audit_admin_action(
            session,
            action="client_created",
            actor=current_user,
            client_id=client.id,
            resource_type="client",
            resource_id=client.id,
            request=request,
            details={
                "name": client.name,
                "connection_type": client.connection_type,
                "vault_path": vault_path,
                "secret_write_requested": bool(payload.api_key),
            },
        )
        await session.commit()
        await session.refresh(client)
    except Exception as exc:
        await session.rollback()
        try:
            delete_secret(vault_path)
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to create client and persist the Vault secret.",
        ) from exc

    return ClientResponse.model_validate(client)


@router.post(
    "/provision",
    response_model=ClientProvisionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a client + login user in one transaction (replaces the legacy 2-step flow)",
)
async def provision_client(
    payload: ClientProvisionRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientProvisionResponse:
    """Provision a new client with an attached login user in a single transaction.

    - Creates the Client row with company_name stored in description.
    - Creates a User row (role=CLIENT) linked via client_id.
    - Writes an empty Vault placeholder at the client's secret path (kept for
      backward compat with code that reads `client.api_key_vault_path`).
    - Does NOT generate an API key — clients authenticate via JWT only.
    - Connectors are configured later by the client via /client/integrations.
    """
    normalized_email = payload.email.lower().strip()

    existing_user = (
        await session.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists.",
        )

    client_id = uuid4()
    vault_path = f"secret/clients/{client_id}"

    client = Client(
        id=client_id,
        name=payload.name,
        description=payload.company_name,
        api_key_vault_path=vault_path,
    )
    session.add(client)

    user = User(
        email=normalized_email,
        hashed_password=get_password_hash(payload.password),
        role=UserRole.CLIENT,
        client_id=client_id,
        is_active=True,
    )
    session.add(user)

    try:
        await session.flush()
        write_secret(vault_path, {"provisioned": True})
        await audit_admin_action(
            session,
            action="client_provisioned",
            actor=current_user,
            client_id=client.id,
            resource_type="client",
            resource_id=client.id,
            request=request,
            details={
                "name": client.name,
                "company_name": payload.company_name,
                "user_email": normalized_email,
            },
        )
        await session.commit()
        await session.refresh(client)
        await session.refresh(user)
    except Exception as exc:
        await session.rollback()
        try:
            delete_secret(vault_path)
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to provision client.",
        ) from exc

    base_url = str(request.base_url).rstrip("/")
    if base_url.endswith("/api"):
        base_url = base_url[:-4]
    login_url = f"{base_url}/login"

    return ClientProvisionResponse(
        client=ClientResponse.model_validate(client),
        user_id=user.id,
        user_email=user.email,
        login_url=login_url,
    )


@router.get("/{client_id}", response_model=ClientResponse, status_code=status.HTTP_200_OK)
async def get_client(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientResponse:
    client = await _get_client_or_404(client_id, session)
    return ClientResponse.model_validate(client)


@router.patch("/{client_id}", response_model=ClientResponse, status_code=status.HTTP_200_OK)
async def update_client(
    client_id: UUID,
    payload: ClientUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientResponse:
    client = await _get_active_client_or_404(client_id, session)

    if payload.name is not None:
        client.name = payload.name
    if payload.description is not None:
        client.description = payload.description
    if payload.vpn_ip is not None:
        client.vpn_ip = payload.vpn_ip
    if payload.connection_type is not None:
        client.connection_type = payload.connection_type.value
    if payload.openvas_url is not None:
        client.openvas_url = payload.openvas_url
    if payload.secureworks_url is not None:
        client.secureworks_url = payload.secureworks_url

    has_new_creds = any([
        payload.openvas_username, payload.openvas_password,
        payload.secureworks_client_id, payload.secureworks_client_secret,
    ])
    if has_new_creds:
        try:
            existing_secret = read_secret(client.api_key_vault_path) or {}
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to load existing client credentials from Vault.",
            ) from exc
        try:
            write_secret(client.api_key_vault_path, _build_vault_secret(payload, existing_secret))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to update client credentials in Vault.",
            ) from exc

    await audit_admin_action(
        session,
        action="client_updated",
        actor=current_user,
        client_id=client.id,
        resource_type="client",
        resource_id=client.id,
        request=request,
        details={
            "fields": sorted(payload.model_dump(exclude_unset=True, exclude_none=True).keys()),
            "secret_write_requested": has_new_creds,
        },
    )
    await session.commit()
    await session.refresh(client)
    return ClientResponse.model_validate(client)


@router.delete("/{client_id}", response_model=ClientResponse, status_code=status.HTTP_200_OK)
async def delete_client(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientResponse:
    client = await _get_client_or_404(client_id, session)
    client.is_active = False
    await session.commit()
    await session.refresh(client)
    return ClientResponse.model_validate(client)


@router.get("/{client_id}/users", response_model=list[ClientUserResponse], status_code=status.HTTP_200_OK)
async def list_client_users(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[ClientUserResponse]:
    await _get_client_or_404(client_id, session)
    statement = (
        select(User)
        .where(User.client_id == client_id, User.role == UserRole.CLIENT)
        .order_by(User.created_at.desc())
    )
    users = (await session.execute(statement)).scalars().all()
    return [ClientUserResponse.model_validate(user) for user in users]


@router.post(
    "/{client_id}/users",
    response_model=ClientUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_client_user(
    client_id: UUID,
    payload: ClientUserCreateRequest,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientUserResponse:
    await _get_active_client_or_404(client_id, session)

    normalized_email = payload.email.lower()
    existing_user_statement = select(User).where(User.email == normalized_email)
    existing_user = (await session.execute(existing_user_statement)).scalar_one_or_none()
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists.",
        )

    user = User(
        email=normalized_email,
        hashed_password=get_password_hash(payload.password),
        role=UserRole.CLIENT,
        client_id=client_id,
        is_active=payload.is_active,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return ClientUserResponse.model_validate(user)


@router.post(
    "/{client_id}/test-connection",
    status_code=status.HTTP_200_OK,
)
async def test_client_connection(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    """Verify that HUNTER can reach the client's security environment."""
    client = await _get_active_client_or_404(client_id, session)

    if not client.connection_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No connection_type configured for this client.",
        )

    conn_type = client.connection_type

    if conn_type == ConnectionType.OPENVAS.value:
        if not client.openvas_url:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="openvas_url is not set for this client.",
            )
        try:
            from backend.integrations.openvas_client import pull_scan_results_for_client
            results = await asyncio.to_thread(
                pull_scan_results_for_client,
                client.api_key_vault_path,
                client.openvas_url,
            )
            return {
                "status": "ok",
                "connection_type": conn_type,
                "findings_count": len(results),
                "message": f"Connected to OpenVAS — {len(results)} findings returned.",
            }
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"OpenVAS connection failed: {sanitize_error_message(exc)}",
            ) from exc

    if conn_type == ConnectionType.SECUREWORKS.value:
        try:
            from backend.integrations.secureworks_client import pull_alerts_for_client
            alerts = await asyncio.to_thread(
                pull_alerts_for_client,
                client.api_key_vault_path,
                client.secureworks_url,
            )
            return {
                "status": "ok",
                "connection_type": conn_type,
                "alerts_count": len(alerts),
                "message": f"Connected to Secureworks Taegis XDR — {len(alerts)} open alerts returned.",
            }
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Secureworks connection failed: {sanitize_error_message(exc)}",
            ) from exc

    if conn_type == ConnectionType.WIREGUARD.value:
        if not client.vpn_ip or not client.wireguard_public_key:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="WireGuard peer not provisioned. Use POST /admin/vpn/{client_id}/provision first.",
            )
        from backend.integrations.wireguard_client import check_peer_reachability
        reachable = await asyncio.to_thread(check_peer_reachability, client.vpn_ip)
        return {
            "status": "ok" if reachable else "unreachable",
            "connection_type": conn_type,
            "peer_ip": client.vpn_ip,
            "reachable": reachable,
            "message": (
                f"VPN peer {client.vpn_ip} is reachable."
                if reachable
                else f"VPN peer {client.vpn_ip} did not respond — tunnel may be down."
            ),
        }

    return {
        "status": "ok",
        "connection_type": conn_type,
        "message": "On-premise connection type — no automated probe available.",
    }


# ── Onboarding wizard ──────────────────────────────────────────────────────────

_CONNECTOR_TYPE_TO_TEMPLATE: dict[str, str] = {
    "wazuh":              "Wazuh",
    "fortinet_fortigate": "Fortinet FortiGate",
    "openvas_greenbone":  "OpenVAS / Greenbone",
    "secureworks_taegis": "Secureworks Taegis XDR",
    "generic_rest_api":   "Generic REST API",
}

_CONNECTOR_TYPE_TO_AUTH: dict[str, str] = {
    "wazuh":              "BASIC_AUTH",
    "fortinet_fortigate": "API_KEY_HEADER",
    "openvas_greenbone":  "BASIC_AUTH",
    "secureworks_taegis": "OAUTH2_CLIENT_CREDENTIALS",
    "generic_rest_api":   "CUSTOM",
}

_VPN_CONNECTION_MODE = "API_VIA_VPN"
_DIRECT_CONNECTION_MODE = "DIRECT_API"


def _connector_vault_secret(connector_type: str, cfg: ConnectorOnboardConfig) -> dict:
    if connector_type in {"wazuh", "openvas_greenbone"}:
        return {"username": cfg.username or "", "password": cfg.password or ""}
    if connector_type == "fortinet_fortigate":
        return {"api_key": cfg.api_key or ""}
    if connector_type == "secureworks_taegis":
        return {
            "client_id": cfg.client_id or "",
            "client_secret": cfg.client_secret or "",
        }
    # generic_rest_api — store whatever credentials were supplied
    secret: dict = {}
    if cfg.username:
        secret["username"] = cfg.username
    if cfg.password:
        secret["password"] = cfg.password
    if cfg.api_key:
        secret["api_key"] = cfg.api_key
    if cfg.client_id:
        secret["client_id"] = cfg.client_id
    if cfg.client_secret:
        secret["client_secret"] = cfg.client_secret
    return secret


@router.post(
    "/onboard",
    response_model=ClientOnboardResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Onboard a new client with environment and connectors in one step",
)
async def onboard_client(
    payload: ClientOnboardRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ClientOnboardResponse:
    client_id = uuid4()
    vault_path = f"secret/clients/{client_id}"

    client = Client(
        id=client_id,
        name=payload.name,
        description=payload.description,
        api_key_vault_path=vault_path,
    )
    session.add(client)

    env_name = payload.environment_name or f"{payload.name} Environment"
    environment = ClientEnvironment(
        client_id=client_id,
        name=env_name,
        environment_type=payload.infrastructure_type,
        access_method=payload.access_method,
        access_status="unknown",
    )
    session.add(environment)

    try:
        await session.flush()
        write_secret(vault_path, {"api_key": payload.api_key})
    except Exception as exc:
        await session.rollback()
        try:
            delete_secret(vault_path)
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to create client or write credentials to Vault.",
        ) from exc

    connector_ids: list[UUID] = []
    connection_mode = _VPN_CONNECTION_MODE if payload.access_method == "wireguard" else _DIRECT_CONNECTION_MODE

    for cfg in payload.connectors:
        template_name = _CONNECTOR_TYPE_TO_TEMPLATE[cfg.connector_type]
        template = (
            await session.execute(
                select(ConnectorTemplate).where(ConnectorTemplate.name == template_name)
            )
        ).scalar_one_or_none()

        if template is None:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Connector template '{template_name}' not found. Ensure built-in templates are seeded.",
            )

        connector = ClientConnector(
            environment_id=environment.id,
            connector_template_id=template.id,
            name=cfg.name,
            base_url=cfg.base_url,
            connection_mode=connection_mode,
            status="pending",
            schedule_enabled=True,
            schedule_interval_minutes=cfg.schedule_interval_minutes,
            next_run_at=datetime.now(timezone.utc) + timedelta(minutes=cfg.schedule_interval_minutes),
        )
        session.add(connector)
        await session.flush()

        connector_vault_path = f"secret/connectors/{connector.id}"
        connector.vault_path = connector_vault_path

        auth_type = _CONNECTOR_TYPE_TO_AUTH.get(cfg.connector_type, "BASIC_AUTH")
        if cfg.connector_type == "generic_rest_api" and cfg.auth_type:
            auth_type = cfg.auth_type

        auth_profile = ConnectorAuthProfile(
            connector_id=connector.id,
            auth_type=auth_type,
            vault_path=connector_vault_path,
            token_url=cfg.token_url if cfg.connector_type == "secureworks_taegis" else None,
        )
        session.add(auth_profile)

        if cfg.connector_type == "secureworks_taegis":
            for _data_type in ("alerts", "investigations", "entities"):
                session.add(ConnectorEndpoint(
                    connector_id=connector.id,
                    data_type=_data_type,
                    method="POST",
                    path="/graphql",
                    enabled=True,
                ))

        try:
            write_secret(connector_vault_path, _connector_vault_secret(cfg.connector_type, cfg))
        except Exception as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to write connector credentials to Vault for '{cfg.name}'.",
            ) from exc

        connector_ids.append(connector.id)

    await audit_admin_action(
        session,
        action="client_onboarded",
        actor=current_user,
        client_id=client.id,
        resource_type="client",
        resource_id=client.id,
        request=request,
        details={
            "name": client.name,
            "access_method": payload.access_method,
            "infrastructure_type": payload.infrastructure_type,
            "connector_count": len(connector_ids),
            "vault_path": vault_path,
        },
    )

    await session.commit()
    await session.refresh(client)

    return ClientOnboardResponse(
        client=ClientResponse.model_validate(client),
        environment_id=environment.id,
        connector_ids=connector_ids,
    )
