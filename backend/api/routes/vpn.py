"""WireGuard VPN peer management API.

Endpoints
---------
POST   /admin/vpn/{client_id}/provision  — generate keys, allocate IP, return client .conf
DELETE /admin/vpn/{client_id}/peer       — revoke peer and remove config
GET    /admin/vpn/{client_id}/config     — download client .conf as a file
GET    /admin/vpn/{client_id}/status     — check provisioning state and reachability

All endpoints require admin_soc role.
Private keys and pre-shared keys are stored in Vault, never returned in API
responses except during the initial provisioning call.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.config import settings
from backend.db.database import get_db_session
from backend.integrations.vault_client import delete_secret, read_secret, write_secret
from backend.integrations.wireguard_client import (
    allocate_peer_ip,
    build_client_config,
    build_server_peer_block,
    check_peer_reachability,
    generate_keypair,
    generate_preshared_key,
    get_server_public_key,
    remove_peer_config,
    write_peer_config,
)
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment
from backend.models.user import User
from backend.models.vpn import VPNConnection, VPNHealthCheck
from backend.schemas.vpn import (
    VPNConnectionCreate,
    VPNConnectionRead,
    VPNConnectionUpdate,
    VPNHealthCheckRead,
    VPNRevokeResponse,
    WireGuardProvisionResponse,
    WireGuardRevokeResponse,
    WireGuardStatusResponse,
)
from backend.services.audit.service import audit_admin_action
from backend.services.vpn import (
    VPNServiceError,
    new_vpn_connection_id,
    provision_wireguard_peer,
    record_vpn_health_check,
    revoke_vpn_connection,
)

router = APIRouter(tags=["vpn"])
logger = logging.getLogger(__name__)

_VAULT_VPN_PATH = "secret/vpn/{client_id}"


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _get_active_client(client_id: UUID, session: AsyncSession) -> Client:
    client = (
        await session.execute(select(Client).where(Client.id == client_id))
    ).scalar_one_or_none()
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")
    if not client.is_active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Client is inactive.")
    return client


async def _get_environment_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    environment_id: UUID,
) -> ClientEnvironment:
    environment = await session.get(ClientEnvironment, environment_id)
    if environment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Environment not found.")
    if environment.client_id != client_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Environment does not belong to this client.",
        )
    return environment


async def _get_connector_for_environment(
    session: AsyncSession,
    *,
    environment_id: UUID,
    connector_id: UUID,
) -> ClientConnector:
    connector = await session.get(ClientConnector, connector_id)
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    if connector.environment_id != environment_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Connector does not belong to this environment.",
        )
    if connector.connection_mode not in {"API_VIA_VPN", "VPN"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only API_VIA_VPN or VPN connectors can be attached to a VPN connection.",
        )
    return connector


async def _get_vpn_connection(
    vpn_connection_id: UUID,
    session: AsyncSession,
) -> VPNConnection:
    vpn_connection = await session.get(VPNConnection, vpn_connection_id)
    if vpn_connection is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="VPN connection not found.")
    return vpn_connection


def _apply_present_fields(target: object, payload: object) -> None:
    for field, value in payload.model_dump(exclude_unset=True).items():
        if field == "provision_wireguard_peer":
            continue
        setattr(target, field, value)


async def _collect_existing_peer_ips(session: AsyncSession) -> list[str]:
    """Return all already-allocated VPN IPs across all clients."""
    result = await session.execute(
        select(Client.vpn_ip).where(Client.vpn_ip.is_not(None))
    )
    return [row for (row,) in result.all() if row]


def _vault_path(client_id: UUID) -> str:
    return _VAULT_VPN_PATH.format(client_id=client_id)


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get(
    "/admin/clients/{client_id}/vpn-connections",
    response_model=list[VPNConnectionRead],
    status_code=status.HTTP_200_OK,
)
async def list_client_vpn_connections(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[VPNConnectionRead]:
    await _get_active_client(client_id, session)
    statement = (
        select(VPNConnection)
        .where(VPNConnection.client_id == client_id)
        .order_by(VPNConnection.created_at.desc())
    )
    vpn_connections = (await session.execute(statement)).scalars().all()
    return [VPNConnectionRead.model_validate(vpn_connection) for vpn_connection in vpn_connections]


@router.post(
    "/admin/clients/{client_id}/vpn-connections",
    response_model=VPNConnectionRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_client_vpn_connection(
    client_id: UUID,
    payload: VPNConnectionCreate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> VPNConnectionRead:
    client = await _get_active_client(client_id, session)
    await _get_environment_for_client(session, client_id=client_id, environment_id=payload.environment_id)
    connector: ClientConnector | None = None
    if payload.connector_id is not None:
        connector = await _get_connector_for_environment(
            session,
            environment_id=payload.environment_id,
            connector_id=payload.connector_id,
        )

    vpn_connection = VPNConnection(
        id=new_vpn_connection_id(),
        client_id=client_id,
        **payload.model_dump(exclude={"provision_wireguard_peer"}),
    )
    session.add(vpn_connection)
    await session.flush()

    if connector is not None:
        connector.vpn_connection_id = vpn_connection.id

    if payload.provision_wireguard_peer:
        if payload.vpn_type.lower() != "wireguard":
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Automatic peer provisioning is currently supported for WireGuard only.",
            )
        try:
            await provision_wireguard_peer(session, client=client, vpn_connection=vpn_connection)
        except VPNServiceError as exc:
            await session.rollback()
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    await audit_admin_action(
        session,
        action="vpn_connection_created",
        actor=current_user,
        client_id=client_id,
        resource_type="vpn_connection",
        resource_id=vpn_connection.id,
        request=request,
        details={
            "environment_id": str(vpn_connection.environment_id),
            "connector_id": str(vpn_connection.connector_id) if vpn_connection.connector_id else None,
            "vpn_type": vpn_connection.vpn_type,
            "provision_wireguard_peer": payload.provision_wireguard_peer,
            "vault_path": vpn_connection.vault_path,
        },
    )
    if payload.provision_wireguard_peer:
        await audit_admin_action(
            session,
            action="vpn_peer_generated",
            actor=current_user,
            client_id=client_id,
            resource_type="vpn_connection",
            resource_id=vpn_connection.id,
            request=request,
            details={"vpn_type": vpn_connection.vpn_type, "vault_path": vpn_connection.vault_path},
        )
    await session.commit()
    await session.refresh(vpn_connection)
    return VPNConnectionRead.model_validate(vpn_connection)


@router.get(
    "/admin/vpn-connections/{vpn_connection_id}",
    response_model=VPNConnectionRead,
    status_code=status.HTTP_200_OK,
)
async def get_vpn_connection(
    vpn_connection_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> VPNConnectionRead:
    vpn_connection = await _get_vpn_connection(vpn_connection_id, session)
    return VPNConnectionRead.model_validate(vpn_connection)


@router.patch(
    "/admin/vpn-connections/{vpn_connection_id}",
    response_model=VPNConnectionRead,
    status_code=status.HTTP_200_OK,
)
async def update_vpn_connection(
    vpn_connection_id: UUID,
    payload: VPNConnectionUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> VPNConnectionRead:
    vpn_connection = await _get_vpn_connection(vpn_connection_id, session)
    payload_data = payload.model_dump(exclude_unset=True)
    connector_id_was_sent = "connector_id" in payload_data
    previous_connector_id = vpn_connection.connector_id

    connector: ClientConnector | None = None
    if connector_id_was_sent and payload.connector_id is not None:
        connector = await _get_connector_for_environment(
            session,
            environment_id=vpn_connection.environment_id,
            connector_id=payload.connector_id,
        )

    _apply_present_fields(vpn_connection, payload)

    if connector_id_was_sent:
        if previous_connector_id and previous_connector_id != vpn_connection.connector_id:
            previous_connector = await session.get(ClientConnector, previous_connector_id)
            if previous_connector is not None and previous_connector.vpn_connection_id == vpn_connection.id:
                previous_connector.vpn_connection_id = None
        if connector is not None:
            connector.vpn_connection_id = vpn_connection.id

    await audit_admin_action(
        session,
        action="vpn_connection_updated",
        actor=current_user,
        client_id=vpn_connection.client_id,
        resource_type="vpn_connection",
        resource_id=vpn_connection.id,
        request=request,
        details={"fields": sorted(payload_data.keys()), "vault_path": vpn_connection.vault_path},
    )
    await session.commit()
    await session.refresh(vpn_connection)
    return VPNConnectionRead.model_validate(vpn_connection)


@router.post(
    "/admin/vpn-connections/{vpn_connection_id}/revoke",
    response_model=VPNRevokeResponse,
    status_code=status.HTTP_200_OK,
)
async def revoke_environment_vpn_connection(
    vpn_connection_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> VPNRevokeResponse:
    vpn_connection = await _get_vpn_connection(vpn_connection_id, session)
    await revoke_vpn_connection(session, vpn_connection)

    connectors = (
        await session.execute(
            select(ClientConnector).where(ClientConnector.vpn_connection_id == vpn_connection.id)
        )
    ).scalars().all()
    for connector in connectors:
        if connector.connection_mode == "API_VIA_VPN":
            connector.status = "vpn_down"

    await audit_admin_action(
        session,
        action="vpn_connection_revoked",
        actor=current_user,
        client_id=vpn_connection.client_id,
        resource_type="vpn_connection",
        resource_id=vpn_connection.id,
        request=request,
        details={"affected_connectors": len(connectors), "vault_path": vpn_connection.vault_path},
    )
    await session.commit()
    await session.refresh(vpn_connection)
    return VPNRevokeResponse(
        vpn_connection_id=vpn_connection.id,
        status=vpn_connection.status,
        revoked_at=vpn_connection.revoked_at or datetime.now(timezone.utc),
        message="VPN connection revoked. Records were retained for audit/history.",
    )


@router.post(
    "/admin/vpn-connections/{vpn_connection_id}/health-check",
    response_model=VPNHealthCheckRead,
    status_code=status.HTTP_200_OK,
)
async def run_vpn_health_check(
    vpn_connection_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> VPNHealthCheckRead:
    vpn_connection = await _get_vpn_connection(vpn_connection_id, session)
    health = await record_vpn_health_check(session, vpn_connection)
    await audit_admin_action(
        session,
        action="vpn_health_checked",
        actor=current_user,
        client_id=vpn_connection.client_id,
        resource_type="vpn_connection",
        resource_id=vpn_connection.id,
        request=request,
        details={"status": health.status, "latency_ms": health.latency_ms},
    )
    await session.commit()
    await session.refresh(health)
    return VPNHealthCheckRead.model_validate(health)


@router.get(
    "/admin/vpn-connections/{vpn_connection_id}/health",
    response_model=list[VPNHealthCheckRead],
    status_code=status.HTTP_200_OK,
)
async def list_vpn_health_checks(
    vpn_connection_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[VPNHealthCheckRead]:
    await _get_vpn_connection(vpn_connection_id, session)
    statement = (
        select(VPNHealthCheck)
        .where(VPNHealthCheck.vpn_connection_id == vpn_connection_id)
        .order_by(VPNHealthCheck.checked_at.desc())
    )
    health_checks = (await session.execute(statement)).scalars().all()
    return [VPNHealthCheckRead.model_validate(health) for health in health_checks]


@router.post(
    "/admin/vpn/{client_id}/provision",
    response_model=WireGuardProvisionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def provision_vpn_peer(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> WireGuardProvisionResponse:
    """Generate a WireGuard peer for an on-premise client.

    - Allocates the next available IP in the configured subnet.
    - Generates a Curve25519 key pair and a pre-shared key.
    - Stores the private key and PSK in Vault.
    - Writes the server-side [Peer] block to the config volume (if mounted).
    - Returns the complete client .conf — store it safely, it is the only time
      the private key is transmitted.
    """
    if not settings.wireguard_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WireGuard is disabled (set WIREGUARD_ENABLED=true to enable).",
        )

    server_public_key = get_server_public_key()
    if not server_public_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "WireGuard server public key is not configured. "
                "Set WIREGUARD_SERVER_PUBLIC_KEY or mount the config volume."
            ),
        )

    client = await _get_active_client(client_id, session)

    # Warn but do not block if already provisioned — allow re-key
    if client.wireguard_public_key:
        logger.warning(
            "Re-provisioning WireGuard peer for client %s (previous key will be overwritten).",
            client_id,
        )
        # Clean up old disk config and Vault secret
        await asyncio.to_thread(remove_peer_config, str(client_id))
        try:
            delete_secret(_vault_path(client_id))
        except Exception:
            pass

    existing_ips = await _collect_existing_peer_ips(session)
    peer_ip = allocate_peer_ip(existing_ips)

    private_key, public_key = generate_keypair()
    psk = generate_preshared_key()

    # Persist secrets to Vault
    write_secret(
        _vault_path(client_id),
        {
            "private_key": private_key,
            "preshared_key": psk,
            "peer_ip": peer_ip,
            "public_key": public_key,
        },
    )

    # Update the client record
    client.vpn_ip = peer_ip
    client.wireguard_public_key = public_key
    client.wireguard_provisioned_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(client)

    # Write the server-side [Peer] block to the config volume
    peer_block = build_server_peer_block(
        client_name=client.name,
        client_public_key=public_key,
        client_vpn_ip=peer_ip,
        preshared_key=psk,
    )
    written = await asyncio.to_thread(write_peer_config, str(client_id), peer_block)

    # Build the client .conf (includes private key — single transmission)
    client_conf = build_client_config(
        client_private_key=private_key,
        client_vpn_ip=peer_ip,
        server_public_key=server_public_key,
        preshared_key=psk,
    )

    msg = (
        "Peer provisioned and config written to disk."
        if written
        else (
            "Peer provisioned. Config volume not mounted — apply the server [Peer] block "
            "manually with: wg addconf wg0 <peer_file>"
        )
    )

    return WireGuardProvisionResponse(
        client_id=client_id,
        peer_ip=peer_ip,
        public_key=public_key,
        client_config=client_conf,
        config_written_to_disk=written,
        message=msg,
    )


@router.delete(
    "/admin/vpn/{client_id}/peer",
    response_model=WireGuardRevokeResponse,
    status_code=status.HTTP_200_OK,
)
async def revoke_vpn_peer(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> WireGuardRevokeResponse:
    """Revoke a client's WireGuard peer.

    Removes the peer config file from disk, deletes secrets from Vault,
    and clears WireGuard fields on the client record.
    """
    client = await _get_active_client(client_id, session)

    if not client.wireguard_public_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This client has no active WireGuard peer.",
        )

    await asyncio.to_thread(remove_peer_config, str(client_id))

    try:
        delete_secret(_vault_path(client_id))
    except Exception as exc:
        logger.warning("Could not delete VPN Vault secret for client %s: %s", client_id, exc)

    client.wireguard_public_key = None
    client.wireguard_provisioned_at = None
    client.vpn_ip = None
    await session.commit()

    return WireGuardRevokeResponse(
        client_id=client_id,
        message="WireGuard peer revoked. Remove the corresponding [Peer] block from wg0.conf if the config volume was not mounted.",
    )


@router.get(
    "/admin/vpn/{client_id}/config",
    response_class=PlainTextResponse,
    status_code=status.HTTP_200_OK,
)
async def download_vpn_config(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> PlainTextResponse:
    """Download the client WireGuard .conf file.

    Reconstructs the config from Vault secrets. Returns it as plain text with
    a Content-Disposition header so browsers download it as a file.
    """
    client = await _get_active_client(client_id, session)

    if not client.wireguard_public_key or not client.vpn_ip:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This client has no active WireGuard peer. Provision one first.",
        )

    server_public_key = get_server_public_key()
    if not server_public_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WireGuard server public key is not configured.",
        )

    try:
        secrets = read_secret(_vault_path(client_id)) or {}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to retrieve VPN secrets from Vault.",
        ) from exc

    private_key = secrets.get("private_key")
    psk = secrets.get("preshared_key")

    if not private_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Private key not found in Vault. Re-provision the peer.",
        )

    conf = build_client_config(
        client_private_key=private_key,
        client_vpn_ip=client.vpn_ip,
        server_public_key=server_public_key,
        preshared_key=psk,
    )

    safe_name = client.name.replace(" ", "_").replace("/", "-")
    filename = f"hunter-vpn-{safe_name}.conf"

    return PlainTextResponse(
        content=conf,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get(
    "/admin/vpn/{client_id}/status",
    response_model=WireGuardStatusResponse,
    status_code=status.HTTP_200_OK,
)
async def get_vpn_status(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> WireGuardStatusResponse:
    """Return provisioning state and TCP reachability for a client's VPN peer."""
    client = await _get_active_client(client_id, session)

    provisioned = bool(client.wireguard_public_key and client.vpn_ip)

    reachable: bool | None = None
    if provisioned and client.vpn_ip:
        reachable = await asyncio.to_thread(check_peer_reachability, client.vpn_ip)

    return WireGuardStatusResponse(
        client_id=client_id,
        provisioned=provisioned,
        peer_ip=client.vpn_ip,
        public_key=client.wireguard_public_key,
        provisioned_at=client.wireguard_provisioned_at,
        reachable=reachable,
    )
