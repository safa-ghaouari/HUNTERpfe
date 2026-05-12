"""Network utility functions for access method checks.

All subprocess calls use list arguments (never shell=True).
Raw errors are never exposed to callers — only safe messages.
"""

from __future__ import annotations

import ipaddress
import socket
import subprocess
from urllib.parse import urlparse


def parse_host_port_from_url(url: str) -> tuple[str, int]:
    """Return (host, port) from a URL string.

    Port resolution order:
    1. Explicit port in URL.
    2. HTTPS default → 443.
    3. HTTP default → 80.
    4. Fallback → 443.
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if parsed.port:
            return host, parsed.port
        if parsed.scheme == "https":
            return host, 443
        if parsed.scheme == "http":
            return host, 80
        return host, 443
    except Exception:
        return "", 443


def tcp_check(host: str, port: int, timeout: int = 5) -> bool:
    """Return True if host:port is TCP-reachable within *timeout* seconds."""
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def is_private_ip(host: str) -> bool:
    """Return True if *host* is an RFC-1918 private IPv4 address.

    Domain names always return False (no DNS resolution attempted here).
    """
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_private
    except ValueError:
        return False


def wireguard_interface_exists(interface_name: str) -> bool:
    """Return True if *interface_name* exists on the system."""
    if not interface_name or not _safe_interface_name(interface_name):
        return False
    try:
        result = subprocess.run(
            ["ip", "link", "show", interface_name],
            capture_output=True,
            timeout=5,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def wireguard_interface_is_up(interface_name: str) -> bool:
    """Return True if *interface_name* exists and its state is UP."""
    if not interface_name or not _safe_interface_name(interface_name):
        return False
    try:
        result = subprocess.run(
            ["ip", "link", "show", interface_name],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode != 0:
            return False
        return "state UP" in result.stdout or "state UNKNOWN" in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _safe_interface_name(name: str) -> bool:
    """Validate that interface name contains only safe characters."""
    import re
    return bool(re.match(r"^[a-zA-Z0-9_\-\.]{1,64}$", name))
