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

from backend.services.secrets import sanitize_error_message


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
    """Validate Taegis XDR credentials by running the real client's test_connection().

    If `config['region']` is empty or missing AND no custom api_base_url is
    set, iterates through every known Taegis region until one authenticates
    successfully, then persists the discovered region back into the mutable
    `config` dict so subsequent pulls hit the right endpoint directly.
    """
    from backend.services.secureworks.client import (
        SecureworksAuthError,
        SecureworksClient,
        _REGION_URLS,
    )

    client_id = secrets.get("client_id") or ""
    client_secret = secrets.get("client_secret") or ""
    if not client_id or not client_secret:
        return False, "Credentials not found in Vault. Save your Client ID and Client Secret first."

    custom_url = (config.get("api_base_url") or "").strip() or None
    tenant_id = (config.get("tenant_id") or "").strip() or None
    raw_region = (config.get("region") or "").strip().upper()

    if custom_url:
        regions_to_try = [raw_region or "US1"]
    elif raw_region:
        if raw_region not in _REGION_URLS:
            return False, f"Unknown region '{raw_region}'. Supported: {', '.join(_REGION_URLS)}."
        regions_to_try = [raw_region]
    else:
        regions_to_try = list(_REGION_URLS.keys())

    last_auth_error: str | None = None
    for region in regions_to_try:
        client = SecureworksClient(
            client_id=client_id,
            client_secret=client_secret,
            region=region,
            tenant_id=tenant_id,
            base_url=custom_url,
            verify_ssl=True,
            timeout=10,
        )
        # Step 1: authenticate. 401 here means wrong region for these
        # credentials — keep trying other regions.
        try:
            client.authenticate()
        except SecureworksAuthError as exc:
            last_auth_error = sanitize_error_message(exc)
            continue
        except Exception as exc:
            last_auth_error = f"{exc.__class__.__name__}: {exc}"
            continue

        # Step 2: auth succeeded — this IS the right region. Run the probe;
        # whatever it returns (ok or error) is what the user needs to see.
        try:
            result = client.test_connection()
        except Exception as exc:
            return False, (
                f"Authenticated on region {region}, but probe failed: "
                f"{sanitize_error_message(exc)}"
            )

        if result.get("status") == "ok":
            who = result.get("email") or result.get("user_id") or "current user"
            if len(regions_to_try) > 1:
                # Auto-discovered: persist region so the next pull skips
                # iteration. The route detects the mutation and saves it.
                config["region"] = region
                return True, (
                    f"OAuth + GraphQL OK — auto-detected region {region}, "
                    f"authenticated as {who}. Saved to integration config."
                )
            return True, f"OAuth + GraphQL OK — authenticated as {who} on region {region}."

        return False, (
            f"Authenticated on region {region}, but probe failed: "
            f"{result.get('message') or 'test_connection returned an error'}"
        )

    if len(regions_to_try) > 1:
        return False, (
            f"Authentication failed on every region "
            f"({', '.join(regions_to_try)}). Last error: {last_auth_error}. "
            f"Verify your Client ID and Client Secret."
        )
    return False, f"Secureworks test failed: {last_auth_error}"


def _probe_openvas(config: dict, secrets: dict) -> tuple[bool, str]:
    """TCP probe against the OpenVAS/Greenbone GMP port."""
    url = config.get("url") or ""
    if not url:
        return False, "Scanner URL is not configured."
    host, port = _parse_host_port(url, default_port=9390)
    return _tcp_probe(host, port)


def _probe_wazuh(config: dict, secrets: dict) -> tuple[bool, str]:
    """Probe the Wazuh management API AND the Indexer where alerts actually live.

    The management API (55000) has no alerts endpoint — hunts read alerts from
    the Wazuh Indexer (OpenSearch, 9200). A green check therefore must validate
    the Indexer, otherwise it falsely implies hunts will collect data.
    """
    url = config.get("url") or ""
    if not url:
        return False, "Manager URL is not configured."
    verify = bool(config.get("verify_tls", False))
    api_ok, api_msg = _http_probe(url, verify_ssl=verify)

    indexer_url = (config.get("indexer_url") or "").strip().rstrip("/")
    if not indexer_url:
        return api_ok, (
            f"Manager API: {api_msg} — but no Indexer URL is set, so hunts will "
            "collect 0 alerts. Add the Indexer URL (port 9200)."
        )

    iu = secrets.get("indexer_username") or secrets.get("username") or ""
    ip = secrets.get("indexer_password") or secrets.get("password") or ""
    try:
        resp = requests.get(
            f"{indexer_url}/_cluster/health",
            auth=(iu, ip) if iu and ip else None,
            timeout=8,
            verify=verify,
        )
    except requests.exceptions.SSLError as exc:
        return False, f"Manager API OK; Indexer TLS error: {exc}"
    except Exception as exc:
        return False, f"Manager API OK ({api_msg}); but Indexer at {indexer_url} is unreachable: {exc}"

    if resp.status_code == 200:
        return True, f"Manager API OK and Indexer reachable (HTTP 200) — alert collection ready."
    if resp.status_code in (401, 403):
        return False, (
            f"Manager API OK, but Indexer auth failed (HTTP {resp.status_code}) — "
            "check the Indexer Username/Password."
        )
    return True, f"Manager API OK; Indexer responded HTTP {resp.status_code}."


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
