import asyncio
import re
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.password import get_password_hash
from backend.auth.rbac import get_current_user_with_rbac
from backend.config import settings
from backend.db.database import get_db_session
from backend.integrations.vault_client import delete_secret, read_secret, write_secret
from backend.models.client import Client
from backend.models.enums import ConnectionType
from backend.models.user import User, UserRole
from backend.schemas.client import ClientCreateRequest, ClientResponse, ClientUpdateRequest
from backend.schemas.user import ClientUserCreateRequest, ClientUserResponse
from backend.services.audit.service import audit_admin_action
from backend.services.secrets import sanitize_error_message

router = APIRouter(prefix="/admin/clients", tags=["clients"])


def _thehive_org_name(client_name: str) -> str:
    """Derive a safe TheHive org name from a client display name."""
    slug = re.sub(r"[^a-zA-Z0-9_-]", "-", client_name).strip("-")
    return slug[:64] or "unnamed"


def _provision_thehive_org(client_name: str) -> None:
    """Best-effort: create the matching TheHive org for a new client."""
    import logging
    logger = logging.getLogger(__name__)
    try:
        from backend.integrations.thehive_client import TheHiveClient
        org_name = _thehive_org_name(client_name)
        TheHiveClient().ensure_organisation(
            org_name,
            f"HUNTER MSSP client: {client_name}",
        )
        logger.info("TheHive org provisioned: %s", org_name)
    except Exception as exc:
        logger.warning("TheHive org provisioning failed for %r: %s", client_name, exc)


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
    background_tasks: BackgroundTasks,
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

    if settings.thehive_enabled:
        background_tasks.add_task(_provision_thehive_org, client.name)

    return ClientResponse.model_validate(client)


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
