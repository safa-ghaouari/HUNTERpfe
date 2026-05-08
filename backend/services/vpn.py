"""VPN connection service helpers.

The service keeps the new environment-aware VPN model aligned with the legacy
WireGuard helper functions. It never returns private keys or preshared keys to
API callers; generated secret material is written to Vault only.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.integrations.vault_client import delete_secret, write_secret
from backend.integrations.wireguard_client import (
    allocate_peer_ip,
    build_server_peer_block,
    check_peer_reachability,
    generate_keypair,
    generate_preshared_key,
    get_server_public_key,
    remove_peer_config,
    write_peer_config,
)
from backend.models.client import Client
from backend.models.vpn import VPNConnection, VPNHealthCheck, VPNPeer
from backend.services.secrets import sanitize_error_message

logger = logging.getLogger(__name__)

VPN_SECRET_PATH_TEMPLATE = "secret/hunter/client-{client_id}/vpn/{vpn_connection_id}"


class VPNServiceError(RuntimeError):
    """Operational error that should become a clean API response."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def default_vpn_vault_path(client_id: UUID, vpn_connection_id: UUID) -> str:
    return VPN_SECRET_PATH_TEMPLATE.format(client_id=client_id, vpn_connection_id=vpn_connection_id)


async def collect_allocated_wireguard_ips(session: AsyncSession) -> list[str]:
    client_ips = (
        await session.execute(select(Client.vpn_ip).where(Client.vpn_ip.is_not(None)))
    ).scalars().all()
    peer_ips = (
        await session.execute(select(VPNPeer.peer_ip).where(VPNPeer.peer_ip.is_not(None)))
    ).scalars().all()
    return [ip for ip in [*client_ips, *peer_ips] if ip]


async def provision_wireguard_peer(
    session: AsyncSession,
    *,
    client: Client,
    vpn_connection: VPNConnection,
) -> bool:
    """Generate WireGuard peer material and store secrets in Vault.

    Returns True when the server-side peer block was written to disk. The client
    configuration is intentionally not returned by this service because it
    includes a private key.
    """
    if not settings.wireguard_enabled:
        raise VPNServiceError(
            "WireGuard is disabled (set WIREGUARD_ENABLED=true to enable).",
            status_code=503,
        )

    server_public_key = get_server_public_key()
    if not server_public_key:
        raise VPNServiceError(
            "WireGuard server public key is not configured.",
            status_code=503,
        )

    existing_ips = await collect_allocated_wireguard_ips(session)
    peer_ip = allocate_peer_ip(existing_ips)
    private_key, public_key = generate_keypair()
    preshared_key = generate_preshared_key()

    if vpn_connection.vault_path is None:
        vpn_connection.vault_path = default_vpn_vault_path(client.id, vpn_connection.id)

    peer = VPNPeer(
        vpn_connection_id=vpn_connection.id,
        name=f"{vpn_connection.name or client.name} WireGuard peer",
        peer_public_key=public_key,
        peer_ip=peer_ip,
        allowed_ips=f"{peer_ip}/32",
        status="pending",
        vault_path=vpn_connection.vault_path,
    )
    session.add(peer)

    try:
        write_secret(
            vpn_connection.vault_path,
            {
                "private_key": private_key,
                "preshared_key": preshared_key,
                "peer_ip": peer_ip,
                "public_key": public_key,
            },
        )
    except Exception as exc:
        raise VPNServiceError("Failed to write VPN secrets to Vault.", status_code=502) from exc

    peer_block = build_server_peer_block(
        client_name=f"{client.name} / {vpn_connection.name or vpn_connection.id}",
        client_public_key=public_key,
        client_vpn_ip=peer_ip,
        preshared_key=preshared_key,
    )
    written = await asyncio.to_thread(write_peer_config, str(vpn_connection.id), peer_block)

    vpn_connection.endpoint_host = vpn_connection.endpoint_host or peer_ip
    vpn_connection.allowed_ips = vpn_connection.allowed_ips or f"{peer_ip}/32"
    vpn_connection.status = "pending"

    # Keep legacy client-level status useful for existing routes, without
    # overwriting an already provisioned legacy peer.
    if not client.vpn_ip and not client.wireguard_public_key:
        client.vpn_ip = peer_ip
        client.wireguard_public_key = public_key
        client.wireguard_provisioned_at = datetime.now(timezone.utc)

    return written


async def revoke_vpn_connection(session: AsyncSession, vpn_connection: VPNConnection) -> None:
    now = datetime.now(timezone.utc)
    vpn_connection.status = "revoked"
    vpn_connection.revoked_at = now

    peers = (
        await session.execute(
            select(VPNPeer).where(VPNPeer.vpn_connection_id == vpn_connection.id)
        )
    ).scalars().all()

    deleted_paths: set[str] = set()
    for peer in peers:
        peer.status = "revoked"
        peer.revoked_at = now
        if peer.vault_path and peer.vault_path not in deleted_paths:
            try:
                delete_secret(peer.vault_path)
                deleted_paths.add(peer.vault_path)
            except Exception as exc:
                logger.warning("Could not delete VPN peer secret from Vault: %s", sanitize_error_message(exc))

    if vpn_connection.vault_path and vpn_connection.vault_path not in deleted_paths:
        try:
            delete_secret(vpn_connection.vault_path)
        except Exception as exc:
            logger.warning("Could not delete VPN connection secret from Vault: %s", sanitize_error_message(exc))

    if vpn_connection.vpn_type.lower() == "wireguard":
        await asyncio.to_thread(remove_peer_config, str(vpn_connection.id))


async def record_vpn_health_check(
    session: AsyncSession,
    vpn_connection: VPNConnection,
) -> VPNHealthCheck:
    """Record a health check without faking success.

    When there is no reachable target configured, the check is stored as
    "unavailable" instead of pretending the tunnel is healthy.
    """
    if vpn_connection.status in {"revoked", "disabled"}:
        health = VPNHealthCheck(
            vpn_connection_id=vpn_connection.id,
            status=vpn_connection.status,
            error_message=f"VPN connection is {vpn_connection.status}.",
        )
        session.add(health)
        return health

    peer = (
        await session.execute(
            select(VPNPeer)
            .where(VPNPeer.vpn_connection_id == vpn_connection.id, VPNPeer.revoked_at.is_(None))
            .order_by(VPNPeer.created_at.desc())
        )
    ).scalars().first()
    target_host = vpn_connection.endpoint_host or (peer.peer_ip if peer else None)

    if not target_host:
        health = VPNHealthCheck(
            vpn_connection_id=vpn_connection.id,
            status="unavailable",
            error_message="No endpoint_host or WireGuard peer IP is configured for reachability checks.",
        )
        session.add(health)
        return health

    started = time.perf_counter()
    reachable = await asyncio.to_thread(check_peer_reachability, target_host)
    latency_ms = int((time.perf_counter() - started) * 1000)
    status = "connected" if reachable else "vpn_down"
    error_message = None if reachable else f"VPN target {target_host} did not respond."

    health = VPNHealthCheck(
        vpn_connection_id=vpn_connection.id,
        status=status,
        latency_ms=latency_ms,
        error_message=error_message,
    )
    session.add(health)
    vpn_connection.status = status
    return health


def new_vpn_connection_id() -> uuid.UUID:
    return uuid.uuid4()
