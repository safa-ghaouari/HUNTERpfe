#!/usr/bin/env python3
"""
Bootstrap Shuffle SOAR for HUNTER.

Steps:
  1. Wait for the Shuffle backend to be reachable.
  2. Create the initial admin user + org (if first run).
  3. Obtain an API key for the admin user.
  4. Import the HUNTER alert workflow (upsert by workflow ID).

Usage:
    docker exec hunter-backend python scripts/setup_shuffle.py
    # or from the host with SHUFFLE_URL=http://localhost:5001
    python scripts/setup_shuffle.py

Environment variables:
  SHUFFLE_URL           default http://shuffle-backend:5001
  SHUFFLE_API_KEY       pre-existing API key (skips user creation if set)
  SHUFFLE_ADMIN_USER    default admin@hunter.local
  SHUFFLE_ADMIN_PASSWORD default HunterShuffle2026!
  SHUFFLE_ORG           default HUNTER
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import requests

SHUFFLE_URL = os.environ.get("SHUFFLE_URL", "http://shuffle-backend:5001").rstrip("/")
SHUFFLE_API_KEY = os.environ.get("SHUFFLE_API_KEY", "")
SHUFFLE_ADMIN_USER = os.environ.get("SHUFFLE_ADMIN_USER", "admin@hunter.local")
SHUFFLE_ADMIN_PASSWORD = os.environ.get("SHUFFLE_ADMIN_PASSWORD", "HunterShuffle2026!")
SHUFFLE_ORG = os.environ.get("SHUFFLE_ORG", "HUNTER")

WORKFLOW_PATH = Path(__file__).parent.parent / "shuffle" / "workflows" / "hunter_alert_workflow.json"


def _ok(label: str, msg: str) -> None:
    print(f"[OK]   {label}: {msg}", flush=True)


def _warn(label: str, msg: str) -> None:
    print(f"[WARN] {label}: {msg}", flush=True)


def _err(label: str, msg: str) -> None:
    print(f"[ERR]  {label}: {msg}", file=sys.stderr, flush=True)


# ── readiness ──────────────────────────────────────────────────────────────

def wait_for_shuffle(timeout: int = 120) -> None:
    print(f"Waiting for Shuffle at {SHUFFLE_URL} …", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = requests.get(f"{SHUFFLE_URL}/api/v1/health", timeout=5)
            # Shuffle returns 500 "Set up a user and org first" before init —
            # that is still "reachable".
            if r.status_code < 502:
                _ok("Shuffle", f"reachable (HTTP {r.status_code})")
                return
        except requests.RequestException:
            pass
        time.sleep(5)
    _err("Shuffle", "did not become ready within timeout")
    sys.exit(1)


# ── authentication ─────────────────────────────────────────────────────────

def get_api_key() -> str:
    """Return a valid API key: use env var if set, otherwise create admin."""
    if SHUFFLE_API_KEY:
        _ok("get_api_key", "using SHUFFLE_API_KEY from environment")
        return SHUFFLE_API_KEY

    # Attempt first-time admin registration.
    r = requests.post(
        f"{SHUFFLE_URL}/api/v1/users/register",
        json={
            "username": SHUFFLE_ADMIN_USER,
            "password": SHUFFLE_ADMIN_PASSWORD,
            "org": SHUFFLE_ORG,
        },
        timeout=20,
    )
    if r.status_code in (200, 201):
        _ok("register", f"admin user created: {SHUFFLE_ADMIN_USER}")
    elif r.status_code in (400, 409):
        _ok("register", "admin user already exists")
    else:
        _warn("register", f"HTTP {r.status_code}: {r.text[:200]}")

    # Log in and extract the API key.
    r = requests.post(
        f"{SHUFFLE_URL}/api/v1/users/login",
        json={"username": SHUFFLE_ADMIN_USER, "password": SHUFFLE_ADMIN_PASSWORD},
        timeout=20,
    )
    if r.status_code >= 400:
        _err("login", f"HTTP {r.status_code}: {r.text[:200]}")
        sys.exit(1)

    try:
        payload = r.json()
        key = payload.get("success") or payload.get("bearer") or payload.get("apikey") or ""
        if not key and isinstance(payload, dict):
            # Some Shuffle versions embed the key differently.
            for k in ("api_key", "key", "token"):
                key = payload.get(k, "")
                if key:
                    break
    except Exception:
        key = ""

    if not key:
        # Try the dedicated API key endpoint.
        r2 = requests.get(
            f"{SHUFFLE_URL}/api/v1/users/generateapikey",
            headers={"Authorization": f"Bearer {SHUFFLE_ADMIN_USER}:{SHUFFLE_ADMIN_PASSWORD}"},
            timeout=15,
        )
        try:
            key = r2.json().get("success", "")
        except Exception:
            key = ""

    if not key:
        _warn("get_api_key", "could not extract API key; proceeding without auth (import may fail)")
        return ""

    _ok("get_api_key", "API key obtained")
    return key


# ── workflow import ────────────────────────────────────────────────────────

def import_workflow(api_key: str) -> None:
    if not WORKFLOW_PATH.exists():
        _err("import_workflow", f"workflow file not found: {WORKFLOW_PATH}")
        sys.exit(1)

    workflow = json.loads(WORKFLOW_PATH.read_text())
    workflow_id = workflow.get("id", "")

    headers: dict[str, str] = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    # Check if it already exists.
    if workflow_id:
        r = requests.get(f"{SHUFFLE_URL}/api/v1/workflows/{workflow_id}", headers=headers, timeout=10)
        if r.status_code == 200:
            _ok("import_workflow", f"workflow already exists ({workflow_id}); updating")
            r = requests.put(
                f"{SHUFFLE_URL}/api/v1/workflows/{workflow_id}",
                json=workflow,
                headers=headers,
                timeout=30,
            )
            if r.ok:
                _ok("import_workflow", "workflow updated")
            else:
                _warn("import_workflow", f"update returned HTTP {r.status_code}: {r.text[:200]}")
            return

    # Create new.
    r = requests.post(
        f"{SHUFFLE_URL}/api/v1/workflows",
        json=workflow,
        headers=headers,
        timeout=30,
    )
    if r.status_code in (200, 201):
        _ok("import_workflow", f"workflow imported: {workflow.get('name')}")
    else:
        _warn("import_workflow", f"HTTP {r.status_code}: {r.text[:200]}")


# ── webhook activation ─────────────────────────────────────────────────────

def activate_webhook(api_key: str, workflow_id: str) -> None:
    """Ensure the webhook trigger is in 'running' state."""
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    r = requests.post(
        f"{SHUFFLE_URL}/api/v1/hooks/new",
        json={"type": "webhook", "workflow_id": workflow_id},
        headers=headers,
        timeout=15,
    )
    if r.status_code in (200, 201):
        _ok("activate_webhook", "webhook hook created/confirmed")
    elif r.status_code in (400, 409):
        _ok("activate_webhook", "webhook already active")
    else:
        _warn("activate_webhook", f"HTTP {r.status_code}: {r.text[:200]}")


# ── entrypoint ─────────────────────────────────────────────────────────────

def main() -> None:
    wait_for_shuffle()
    api_key = get_api_key()

    workflow = json.loads(WORKFLOW_PATH.read_text())
    import_workflow(api_key)
    activate_webhook(api_key, workflow["id"])

    print("Shuffle setup complete.", flush=True)


if __name__ == "__main__":
    main()
