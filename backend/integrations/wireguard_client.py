"""WireGuard VPN peer management for HUNTER on-premise client connectivity.

Responsibilities
----------------
- Generate Curve25519 (X25519) key pairs and pre-shared keys
- Allocate per-client VPN IP addresses from the configured subnet
- Build WireGuard config blocks (server-side [Peer] and downloadable client .conf)
- Write / remove peer config files to the shared config volume
- Check peer reachability via a TCP probe

Keys (private + PSK) are persisted to Vault by the callers.
Peer metadata (public key, allocated IP) is stored in PostgreSQL via the callers.

Config directory
----------------
Set WIREGUARD_CONFIG_DIR to the path where the backend can write WireGuard peer
files (e.g. the wireguard_config volume mounted into the backend container).
If the variable is unset or the path is not writable the module works in
"key-only" mode: keys and configs are generated and stored but not written to
disk. The admin can then apply them manually with `wg addconf`.

Server public key
-----------------
Set WIREGUARD_SERVER_PUBLIC_KEY in .env after starting the WireGuard container:
    docker exec hunter-wireguard cat /config/server_publickey
If unset, the module falls back to reading /config/server_publickey from the
config directory (when the volume is mounted).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from base64 import b64encode
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from backend.config import settings

logger = logging.getLogger(__name__)


# ── Key generation ────────────────────────────────────────────────────────────

def generate_keypair() -> tuple[str, str]:
    """Generate a WireGuard Curve25519 key pair.

    Returns (private_key_b64, public_key_b64).
    Both values are standard base64-encoded 32-byte keys, identical in format
    to the output of `wg genkey` / `wg pubkey`.
    """
    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes_raw()
    public_bytes = private_key.public_key().public_bytes_raw()
    return b64encode(private_bytes).decode(), b64encode(public_bytes).decode()


def generate_preshared_key() -> str:
    """Generate a 32-byte WireGuard pre-shared key (base64).

    Equivalent to `wg genpsk`.
    """
    return b64encode(os.urandom(32)).decode()


# ── IP allocation ─────────────────────────────────────────────────────────────

def allocate_peer_ip(existing_ips: list[str]) -> str:
    """Allocate the next available IP in the WireGuard subnet.

    The first host address (.1) is always reserved for the WireGuard server.
    Clients start at .2 and increment.

    Raises RuntimeError when the subnet is exhausted.
    """
    network = ipaddress.ip_network(settings.wireguard_internal_subnet, strict=False)
    hosts = list(network.hosts())

    # Reserve the first host for the server
    reserved = {str(hosts[0])} | set(existing_ips)

    for host in hosts[1:]:
        candidate = str(host)
        if candidate not in reserved:
            return candidate

    raise RuntimeError(
        f"WireGuard subnet {settings.wireguard_internal_subnet} is exhausted "
        f"({len(existing_ips)} peers already allocated)."
    )


def get_server_ip() -> str:
    """Return the WireGuard server's IP inside the VPN subnet (always .1)."""
    network = ipaddress.ip_network(settings.wireguard_internal_subnet, strict=False)
    return str(list(network.hosts())[0])


# ── Server public key resolution ──────────────────────────────────────────────

def get_server_public_key() -> str | None:
    """Resolve the WireGuard server's public key.

    Resolution order:
      1. WIREGUARD_SERVER_PUBLIC_KEY env / settings field
      2. {WIREGUARD_CONFIG_DIR}/server_publickey file (linuxserver/wireguard layout)
    Returns None if neither source is available.
    """
    if settings.wireguard_server_public_key:
        return settings.wireguard_server_public_key.strip()

    if settings.wireguard_config_dir:
        key_file = Path(settings.wireguard_config_dir) / "server_publickey"
        try:
            return key_file.read_text(encoding="utf-8").strip()
        except OSError:
            pass

    return None


# ── Config builders ───────────────────────────────────────────────────────────

def build_server_peer_block(
    *,
    client_name: str,
    client_public_key: str,
    client_vpn_ip: str,
    preshared_key: str | None = None,
) -> str:
    """Build the [Peer] block to add to the WireGuard server config.

    The returned string can be appended to wg0.conf or applied with:
        wg addconf wg0 <peer_file>
    """
    lines = [
        f"# HUNTER peer — {client_name}",
        "[Peer]",
        f"PublicKey = {client_public_key}",
    ]
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines.append(f"AllowedIPs = {client_vpn_ip}/32")
    return "\n".join(lines) + "\n"


def build_client_config(
    *,
    client_private_key: str,
    client_vpn_ip: str,
    server_public_key: str,
    preshared_key: str | None = None,
    dns: str = "1.1.1.1",
) -> str:
    """Build the complete WireGuard client .conf file.

    The returned string is ready for the end-user to import into a WireGuard
    client (desktop app, `wg-quick up`, etc.).
    """
    interface_lines = [
        "[Interface]",
        f"PrivateKey = {client_private_key}",
        f"Address = {client_vpn_ip}/32",
        f"DNS = {dns}",
    ]

    peer_lines = [
        "[Peer]",
        f"PublicKey = {server_public_key}",
        f"Endpoint = {settings.wireguard_server_url}:{settings.wireguard_server_port}",
        f"AllowedIPs = {settings.wireguard_allowed_ips}",
        "PersistentKeepalive = 25",
    ]
    if preshared_key:
        peer_lines.insert(2, f"PresharedKey = {preshared_key}")

    return "\n".join(interface_lines) + "\n\n" + "\n".join(peer_lines) + "\n"


# ── File management ───────────────────────────────────────────────────────────

def _peers_dir() -> Path | None:
    """Return the peers config directory path, creating it if needed.

    Returns None if WIREGUARD_CONFIG_DIR is unset or the path is not writable.
    """
    config_dir = settings.wireguard_config_dir
    if not config_dir:
        return None
    peers_dir = Path(config_dir) / "peers"
    try:
        peers_dir.mkdir(parents=True, exist_ok=True)
        return peers_dir
    except OSError as exc:
        logger.warning("WireGuard peers dir unavailable (%s): %s", peers_dir, exc)
        return None


def write_peer_config(client_id: str, peer_block: str) -> bool:
    """Write the server-side [Peer] block to the config volume.

    Returns True if written to disk, False if the config dir is unavailable
    (key-only mode — caller should inform the admin).
    """
    peers_dir = _peers_dir()
    if peers_dir is None:
        logger.info(
            "WireGuard config dir not mounted — peer %s stored in DB/Vault only.",
            client_id,
        )
        return False

    peer_file = peers_dir / f"peer_{client_id}.conf"
    peer_file.write_text(peer_block, encoding="utf-8")
    logger.info("WireGuard peer config written: %s", peer_file)
    return True


def remove_peer_config(client_id: str) -> bool:
    """Remove the server-side [Peer] file from the config volume.

    Returns True if the file was removed, False if not found or dir unavailable.
    """
    peers_dir = _peers_dir()
    if peers_dir is None:
        return False

    peer_file = peers_dir / f"peer_{client_id}.conf"
    if peer_file.exists():
        peer_file.unlink()
        logger.info("WireGuard peer config removed: %s", peer_file)
        return True
    return False


# ── Connectivity check ────────────────────────────────────────────────────────

def check_peer_reachability(vpn_ip: str, port: int = 22, timeout: int = 3) -> bool:
    """Probe VPN peer reachability with a TCP connection attempt.

    Port 22 (SSH) is used by default as it is commonly open on on-premise
    management hosts.  A ConnectionRefusedError is treated as reachable
    (host is up, port is simply closed).
    """
    try:
        sock = socket.create_connection((vpn_ip, port), timeout=timeout)
        sock.close()
        return True
    except ConnectionRefusedError:
        return True
    except (socket.timeout, OSError):
        return False
