"""Network utility functions for access method checks.

Raw errors are never exposed to callers — only safe messages.
"""

from __future__ import annotations

import ipaddress
import socket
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
