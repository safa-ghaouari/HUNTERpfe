#!/usr/bin/env python3
"""
Bootstrap Cortex analyzers for HUNTER.

Creates the initial superAdmin, a "hunter" organisation, an org-level API
user, and enables VirusTotal_GetReport, Shodan_Host, and AbuseIPDB
analyzers with the API keys from the environment.

Usage:
    docker exec hunter-backend python scripts/setup_cortex.py
    # or from the host:
    CORTEX_URL=http://localhost:9001 python scripts/setup_cortex.py

Cortex 4 API notes (discovered from /opt/cortex/conf/routes):
  - GET  /api/analyzerdefinition          → list all available worker defs
  - POST /api/organization/analyzer/{id}  → enable worker for current org
                                            id = "{Name}_{version_dots_to_underscores}"
  - PATCH /api/analyzer/{orgAnalyzerId}   → update rate / config for enabled worker
  - PATCH /api/analyzerconfig/{name}      → set global API key for a config group
"""

from __future__ import annotations

import os
import sys
import time

import requests

CORTEX_URL = os.environ.get("CORTEX_URL", "http://cortex:9001").rstrip("/")
CORTEX_ADMIN_LOGIN = os.environ.get("CORTEX_ADMIN_LOGIN", "cortex.admin@hunter.local")
CORTEX_ADMIN_PASSWORD = os.environ.get("CORTEX_ADMIN_PASSWORD", "HunterCortex2026!")
CORTEX_ORG = os.environ.get("CORTEX_ORG", "hunter")
CORTEX_ORG_USER = os.environ.get("CORTEX_ORG_USER", "hunter.admin")

VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

# Definition name → configuration fields.
# The "id" in Cortex is "{name}_{version_with_dots_as_underscores}", e.g. AbuseIPDB_2_0.
# We discover the correct id at runtime from /api/analyzerdefinition.
ANALYZER_SPECS: list[dict] = [
    {
        "def_name": "VirusTotal_GetReport",
        "base_config": "VirusTotal",
        "enabled": lambda: bool(VIRUSTOTAL_API_KEY),
        "global_cfg": lambda: {"key": VIRUSTOTAL_API_KEY, "polling_interval": 60},
        "org_cfg": lambda: {"key": VIRUSTOTAL_API_KEY, "polling_interval": 60},
    },
    {
        "def_name": "Shodan_Host",
        "base_config": "Shodan",
        "enabled": lambda: bool(SHODAN_API_KEY),
        "global_cfg": lambda: {"key": SHODAN_API_KEY},
        "org_cfg": lambda: {"key": SHODAN_API_KEY},
    },
    {
        "def_name": "AbuseIPDB",
        "base_config": "AbuseIPDB",
        "enabled": lambda: bool(ABUSEIPDB_API_KEY),
        "global_cfg": lambda: {"key": ABUSEIPDB_API_KEY, "days": 90},
        "org_cfg": lambda: {"key": ABUSEIPDB_API_KEY, "days": 90},
    },
]


def _ok(label: str, msg: str) -> None:
    print(f"[OK]   {label}: {msg}", flush=True)


def _warn(label: str, msg: str) -> None:
    print(f"[WARN] {label}: {msg}", flush=True)


def _err(label: str, msg: str) -> None:
    print(f"[ERR]  {label}: {msg}", file=sys.stderr, flush=True)


# ── readiness ──────────────────────────────────────────────────────────────

def wait_for_cortex(timeout: int = 120) -> None:
    print(f"Waiting for Cortex at {CORTEX_URL} …", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = requests.get(f"{CORTEX_URL}/api/status", timeout=5)
            if r.status_code < 500:
                _ok("Cortex", "reachable")
                return
        except requests.RequestException:
            pass
        time.sleep(5)
    _err("Cortex", "did not become ready within timeout")
    sys.exit(1)


# ── initial setup ──────────────────────────────────────────────────────────

def initial_setup() -> None:
    """Create the initial superAdmin user (no-op if already done)."""
    r = requests.post(
        f"{CORTEX_URL}/api/user/initial",
        json={
            "login": CORTEX_ADMIN_LOGIN,
            "name": "HUNTER Admin",
            "password": CORTEX_ADMIN_PASSWORD,
            "organization": "cortex",
            "roles": ["superAdmin", "read", "analyze"],
        },
        timeout=15,
    )
    if r.status_code in (200, 201):
        _ok("initial_setup", f"superAdmin created: {CORTEX_ADMIN_LOGIN}")
    elif r.status_code in (400, 404, 409):
        _ok("initial_setup", "Cortex already initialised")
    else:
        _warn("initial_setup", f"HTTP {r.status_code}: {r.text[:200]}")


# ── superadmin key ─────────────────────────────────────────────────────────

def get_superadmin_key() -> str:
    """Return the superAdmin Bearer token (from env or by renewing)."""
    env_key = os.environ.get("CORTEX_API_KEY", "").strip()
    if env_key:
        r = requests.get(
            f"{CORTEX_URL}/api/user/current",
            headers={"Authorization": f"Bearer {env_key}"},
            timeout=10,
        )
        if r.ok and "superadmin" in str(r.json().get("roles", [])).lower():
            _ok("get_superadmin_key", "using CORTEX_API_KEY from environment")
            return env_key

    import base64
    from urllib.parse import quote

    auth = base64.b64encode(
        f"{CORTEX_ADMIN_LOGIN}:{CORTEX_ADMIN_PASSWORD}".encode()
    ).decode()
    r = requests.post(
        f"{CORTEX_URL}/api/user/{quote(CORTEX_ADMIN_LOGIN, safe='')}/key/renew",
        headers={"Authorization": f"Basic {auth}"},
        timeout=15,
    )
    if r.status_code >= 400:
        _err("get_superadmin_key", f"HTTP {r.status_code}: {r.text[:200]}")
        sys.exit(1)

    try:
        payload = r.json()
        key = payload if isinstance(payload, str) else (payload.get("key") or payload.get("apiKey") or "")
    except Exception:
        key = r.text.strip().strip('"')

    if not key:
        _err("get_superadmin_key", "empty key in response")
        sys.exit(1)

    _ok("get_superadmin_key", "superAdmin Bearer token obtained")
    return key


# ── organisation ───────────────────────────────────────────────────────────

def _is_conflict(r: requests.Response) -> bool:
    """Cortex 4 returns HTTP 400 ConflictError when a document already exists."""
    if r.status_code == 400:
        try:
            return r.json().get("type") == "ConflictError"
        except Exception:
            pass
    return False


def ensure_organisation(superkey: str) -> None:
    headers = {"Authorization": f"Bearer {superkey}", "Content-Type": "application/json"}
    r = requests.get(f"{CORTEX_URL}/api/organization/{CORTEX_ORG}", headers=headers, timeout=10)
    if r.status_code == 200:
        _ok("ensure_organisation", f"org already exists: {CORTEX_ORG}")
        return
    r = requests.post(
        f"{CORTEX_URL}/api/organization",
        headers=headers,
        json={"name": CORTEX_ORG, "description": "HUNTER MSSP platform", "status": "Active"},
        timeout=15,
    )
    if r.status_code in (200, 201) or _is_conflict(r):
        _ok("ensure_organisation", f"org ready: {CORTEX_ORG}")
    else:
        _warn("ensure_organisation", f"HTTP {r.status_code}: {r.text[:200]}")


# ── org-level user + key ───────────────────────────────────────────────────

def ensure_org_user_key(superkey: str) -> str:
    """Create the org-level user if needed and return their API key."""
    sa_headers = {"Authorization": f"Bearer {superkey}", "Content-Type": "application/json"}

    r = requests.get(f"{CORTEX_URL}/api/user/{CORTEX_ORG_USER}", headers=sa_headers, timeout=10)
    if r.status_code != 200:
        r = requests.post(
            f"{CORTEX_URL}/api/user",
            headers=sa_headers,
            json={
                "login": CORTEX_ORG_USER,
                "name": "HUNTER Org Admin",
                "roles": ["read", "analyze", "orgadmin"],
                "organization": CORTEX_ORG,
            },
            timeout=15,
        )
        if r.status_code in (200, 201):
            _ok("ensure_org_user", f"org user created: {CORTEX_ORG_USER}")
        else:
            _warn("ensure_org_user", f"HTTP {r.status_code}: {r.text[:200]}")

    r = requests.post(
        f"{CORTEX_URL}/api/user/{CORTEX_ORG_USER}/key/renew",
        headers=sa_headers,
        timeout=15,
    )
    if r.status_code >= 400:
        _err("ensure_org_user", f"key renewal HTTP {r.status_code}: {r.text[:200]}")
        sys.exit(1)

    try:
        key = r.json() if isinstance(r.json(), str) else (r.json().get("key") or r.json().get("apiKey") or "")
    except Exception:
        key = r.text.strip().strip('"')

    _ok("ensure_org_user", f"org user API key obtained for {CORTEX_ORG_USER}")
    return key


# ── global analyzerconfig ──────────────────────────────────────────────────

def set_global_configs(org_key: str) -> None:
    """Set API keys in the global analyzerconfig (base config level)."""
    headers = {"Authorization": f"Bearer {org_key}", "Content-Type": "application/json"}
    for spec in ANALYZER_SPECS:
        if not spec["enabled"]():
            continue
        r = requests.patch(
            f"{CORTEX_URL}/api/analyzerconfig/{spec['base_config']}",
            headers=headers,
            json={"config": spec["global_cfg"]()},
            timeout=20,
        )
        if r.ok:
            _ok(spec["base_config"], "global analyzerconfig API key set")
        else:
            _warn(spec["base_config"], f"analyzerconfig HTTP {r.status_code}: {r.text[:200]}")


# ── enable analyzers for org ───────────────────────────────────────────────

def enable_analyzers(org_key: str) -> None:
    """Enable and configure VirusTotal_GetReport, Shodan_Host, AbuseIPDB for the hunter org."""
    headers = {"Authorization": f"Bearer {org_key}", "Content-Type": "application/json"}

    # Discover versioned definition IDs from the live catalog.
    r = requests.get(f"{CORTEX_URL}/api/analyzerdefinition", headers=headers, timeout=30)
    if not r.ok:
        _err("enable_analyzers", f"could not list definitions (HTTP {r.status_code})")
        return

    defs: dict[str, str] = {}
    for entry in (r.json() if isinstance(r.json(), list) else []):
        name = entry.get("name", "")
        def_id = entry.get("id", "")
        for spec in ANALYZER_SPECS:
            if name == spec["def_name"] and def_id:
                defs[spec["def_name"]] = def_id

    # Already-enabled org analyzers (to avoid duplicates).
    r = requests.get(f"{CORTEX_URL}/api/analyzer?range=all", headers=headers, timeout=20)
    enabled: dict[str, str] = {}
    if r.ok and isinstance(r.json(), list):
        for entry in r.json():
            enabled[entry.get("name", "")] = entry.get("id", "")

    for spec in ANALYZER_SPECS:
        def_name = spec["def_name"]
        if not spec["enabled"]():
            _warn(def_name, "API key not set — skipping")
            continue

        def_id = defs.get(def_name)
        if not def_id:
            _warn(def_name, "definition not found in catalog — is Cortex catalog loaded?")
            continue

        if def_name in enabled:
            # Already enabled — just make sure rate is unlimited.
            org_id = enabled[def_name]
            requests.patch(
                f"{CORTEX_URL}/api/analyzer/{org_id}",
                headers=headers,
                json={"rate": None, "rateUnit": "Day"},
                timeout=15,
            )
            _ok(def_name, f"already enabled (org id={org_id[:8]}…); rate set to unlimited")
            continue

        r = requests.post(
            f"{CORTEX_URL}/api/organization/analyzer/{def_id}",
            headers=headers,
            json={
                "name": def_name,
                "configuration": spec["org_cfg"](),
                "rate": None,
                "rateUnit": "Day",
            },
            timeout=20,
        )
        if r.ok:
            org_id = r.json().get("id", "?")
            _ok(def_name, f"enabled (org id={str(org_id)[:8]}…)")
        elif _is_conflict(r):
            _ok(def_name, "already enabled (conflict = document exists)")
        else:
            _warn(def_name, f"enable HTTP {r.status_code}: {r.text[:200]}")


# ── entrypoint ─────────────────────────────────────────────────────────────

def main() -> None:
    wait_for_cortex()
    initial_setup()
    superkey = get_superadmin_key()
    ensure_organisation(superkey)
    org_key = ensure_org_user_key(superkey)
    set_global_configs(org_key)
    enable_analyzers(org_key)
    print("Cortex setup complete.", flush=True)


if __name__ == "__main__":
    main()
