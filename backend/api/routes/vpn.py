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

from fastapi import APIRouter, Depends, HTTPException, status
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
from backend.models.user import User
from backend.schemas.vpn import (
    WireGuardProvisionResponse,
    WireGuardRevokeResponse,
    WireGuardStatusResponse,
)

router = APIRouter(prefix="/admin/vpn", tags=["vpn"])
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


async def _collect_existing_peer_ips(session: AsyncSession) -> list[str]:
    """Return all already-allocated VPN IPs across all clients."""
    result = await session.execute(
        select(Client.vpn_ip).where(Client.vpn_ip.is_not(None))
    )
    return [row for (row,) in result.all() if row]


def _vault_path(client_id: UUID) -> str:
    return _VAULT_VPN_PATH.format(client_id=client_id)


# ── Routes ────────────────────────────────────────────────────────────────────

@router.post(
    "/{client_id}/provision",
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
    "/{client_id}/peer",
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
    "/{client_id}/config",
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
            detail=f"Failed to retrieve VPN secrets from Vault: {exc}",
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
    "/{client_id}/status",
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
