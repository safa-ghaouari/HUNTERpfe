"""Real connectivity probes for client self-service integrations.

Each function receives the integration's non-secret config dict and a secrets
dict read from Vault, performs a lightweight connectivity check, and returns
(ok: bool, message: str).

All probes run synchronously inside asyncio.to_thread() so they never block
the event loop.  Timeouts are intentionally short (≤10 s) — these are live
health checks, not full data pulls.
"""

from __future__ import annotations

import asyncio
import socket
from urllib.parse import urlparse

import requests
import requests.exceptions


# ── Helpers ───────────────────────────────────────────────────────────────────


def _parse_host_port(url: str, default_port: int) -> tuple[str, int]:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or url
    port = parsed.port or default_port
    return host, port


def _tcp_probe(host: str, port: int, timeout: int = 8) -> tuple[bool, str]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return True, f"TCP connection to {host}:{port} succeeded."
    except ConnectionRefusedError:
        return True, f"TCP connection to {host}:{port} refused (host is reachable)."
    except socket.timeout:
        return False, f"Timeout connecting to {host}:{port}."
    except OSError as exc:
        return False, f"Cannot reach {host}:{port} — {exc}"


def _http_probe(url: str, timeout: int = 8, verify_ssl: bool = False) -> tuple[bool, str]:
    try:
        resp = requests.get(url, timeout=timeout, verify=verify_ssl, allow_redirects=True)
        return True, f"HTTP {resp.status_code} from {url}."
    except requests.exceptions.SSLError as exc:
        return False, f"TLS error: {exc}"
    except requests.exceptions.ConnectionError:
        return False, f"Connection refused to {url}."
    except requests.exceptions.Timeout:
        return False, f"Timeout reaching {url}."
    except Exception as exc:
        return False, str(exc)


# ── Platform probes ───────────────────────────────────────────────────────────


def _probe_secureworks(config: dict, secrets: dict) -> tuple[bool, str]:
    """Attempt an OAuth2 client_credentials token request against Taegis XDR."""
    region_bases = {
        "US1": "api.ctpx.secureworks.com",
        "US2": "api.us2.ctpx.secureworks.com",
        "US3": "api.us3.ctpx.secureworks.com",
        "EU1": "api.eu1.ctpx.secureworks.com",
        "EU2": "api.eu2.ctpx.secureworks.com",
    }
    region = (config.get("region") or "US1").upper()
    custom_url = config.get("api_base_url")
    base_host = custom_url or f"https://{region_bases.get(region, region_bases['US1'])}"
    token_url = f"{base_host.rstrip('/')}/auth/api/v1/oauth/token"

    client_id = secrets.get("client_id") or ""
    client_secret = secrets.get("client_secret") or ""
    if not client_id or not client_secret:
        return False, "Credentials not found in Vault. Save your Client ID and Client Secret first."

    try:
        resp = requests.post(
            token_url,
            data={"grant_type": "client_credentials"},
            auth=(client_id, client_secret),
            timeout=10,
            verify=True,
        )
        if resp.status_code == 200:
            return True, "OAuth token obtained — Secureworks Taegis XDR is reachable."
        if resp.status_code == 401:
            return False, "Authentication failed — verify Client ID and Client Secret."
        return False, f"Unexpected HTTP {resp.status_code} from token endpoint."
    except requests.exceptions.ConnectionError:
        return False, f"Cannot reach {token_url}. Check region and network connectivity."
    except requests.exceptions.Timeout:
        return False, "Timeout connecting to Secureworks OAuth endpoint."
    except Exception as exc:
        return False, f"Connection error: {exc}"


def _probe_openvas(config: dict, secrets: dict) -> tuple[bool, str]:
    """TCP probe against the OpenVAS/Greenbone GMP port."""
    url = config.get("url") or ""
    if not url:
        return False, "Scanner URL is not configured."
    host, port = _parse_host_port(url, default_port=9390)
    return _tcp_probe(host, port)


def _probe_wazuh(config: dict, secrets: dict) -> tuple[bool, str]:
    """GET to the Wazuh API root — any HTTP response means reachable."""
    url = config.get("url") or ""
    if not url:
        return False, "Manager URL is not configured."
    return _http_probe(url)


def _probe_elastic(config: dict, secrets: dict) -> tuple[bool, str]:
    url = config.get("url") or ""
    if not url:
        return False, "Elasticsearch URL is not configured."
    verify = config.get("verify_ssl", False)
    api_key = secrets.get("api_key") or ""
    username = secrets.get("username") or ""
    password = secrets.get("password") or ""
    try:
        kwargs: dict = {"timeout": 8, "verify": bool(verify), "allow_redirects": True}
        if api_key:
            kwargs["headers"] = {"Authorization": f"ApiKey {api_key}"}
        elif username and password:
            kwargs["auth"] = (username, password)
        resp = requests.get(url, **kwargs)
        return True, f"HTTP {resp.status_code} from Elastic — cluster is reachable."
    except Exception as exc:
        return False, f"Cannot reach {url}: {exc}"


def _probe_splunk(config: dict, secrets: dict) -> tuple[bool, str]:
    url = config.get("url") or ""
    if not url:
        return False, "Splunk URL is not configured."
    verify = config.get("verify_ssl", False)
    return _http_probe(f"{url.rstrip('/')}/services/server/info", verify_ssl=bool(verify))


def _probe_microsoft_sentinel(config: dict, secrets: dict) -> tuple[bool, str]:
    """OAuth2 client credentials token request against Microsoft Entra ID."""
    tenant_id = config.get("tenant_id") or ""
    client_id = secrets.get("client_id") or ""
    client_secret = secrets.get("client_secret") or ""
    if not tenant_id:
        return False, "Tenant ID is not configured."
    if not client_id or not client_secret:
        return False, "App Client ID and Client Secret are required."
    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    try:
        resp = requests.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://management.azure.com/.default",
            },
            timeout=10,
        )
        if resp.status_code == 200:
            return True, "Azure AD token obtained — Microsoft Sentinel is reachable."
        body = resp.json()
        err = body.get("error_description") or body.get("error") or f"HTTP {resp.status_code}"
        return False, f"Auth failed: {err}"
    except Exception as exc:
        return False, f"Cannot reach Microsoft login endpoint: {exc}"


def _probe_crowdstrike(config: dict, secrets: dict) -> tuple[bool, str]:
    """OAuth2 token request against CrowdStrike Falcon API."""
    region_hosts = {
        "us-1":     "api.crowdstrike.com",
        "us-2":     "api.us-2.crowdstrike.com",
        "eu-1":     "api.eu-1.crowdstrike.com",
        "us-gov-1": "api.laggar.gcw.crowdstrike.com",
    }
    region = (config.get("cloud_region") or "us-1").lower()
    host = region_hosts.get(region, "api.crowdstrike.com")
    token_url = f"https://{host}/oauth2/token"

    client_id = secrets.get("client_id") or ""
    client_secret = secrets.get("client_secret") or ""
    if not client_id or not client_secret:
        return False, "API Client ID and Client Secret are required."
    try:
        resp = requests.post(
            token_url,
            data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret},
            timeout=10,
        )
        if resp.status_code == 201:
            return True, "CrowdStrike OAuth token obtained — API is reachable."
        if resp.status_code == 401:
            return False, "Authentication failed — verify Client ID and Client Secret."
        return False, f"Unexpected HTTP {resp.status_code} from CrowdStrike token endpoint."
    except Exception as exc:
        return False, f"Cannot reach CrowdStrike API: {exc}"


def _probe_sentinelone(config: dict, secrets: dict) -> tuple[bool, str]:
    base_url = (config.get("base_url") or "").rstrip("/")
    if not base_url:
        return False, "Console URL is not configured."
    api_token = secrets.get("api_token") or ""
    headers = {"Authorization": f"ApiToken {api_token}"} if api_token else {}
    try:
        resp = requests.get(
            f"{base_url}/web/api/v2.1/system/status",
            headers=headers,
            timeout=8,
            verify=False,
        )
        return True, f"SentinelOne API responded with HTTP {resp.status_code}."
    except Exception as exc:
        return False, f"Cannot reach {base_url}: {exc}"


# ── Dispatch table ────────────────────────────────────────────────────────────

_PROBES = {
    "secureworks":       _probe_secureworks,
    "openvas":           _probe_openvas,
    "wazuh":             _probe_wazuh,
    "elastic":           _probe_elastic,
    "splunk":            _probe_splunk,
    "microsoft_sentinel": _probe_microsoft_sentinel,
    "crowdstrike":       _probe_crowdstrike,
    "sentinelone":       _probe_sentinelone,
}


async def run_integration_probe(
    platform: str,
    config: dict,
    secrets: dict,
) -> tuple[bool, str]:
    """Dispatch a connectivity probe for the given platform.

    Runs synchronously inside a thread so the async event loop is never blocked.
    Returns (ok: bool, message: str).
    """
    probe = _PROBES.get(platform)
    if probe is None:
        return False, f"No connectivity probe implemented for platform '{platform}'."
    return await asyncio.to_thread(probe, config, secrets)
