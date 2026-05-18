"""Shared constants and utilities for HUNTER E2E tests."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import websockets

# ---------------------------------------------------------------------------
# Connection targets  (override via env vars in CI)
# ---------------------------------------------------------------------------
API_URL = os.environ.get("HUNTER_API_URL", "http://localhost:8000")
UI_URL  = os.environ.get("HUNTER_UI_URL",  "http://localhost:3002")
WS_URL  = API_URL.replace("http://", "ws://").replace("https://", "wss://")

# ---------------------------------------------------------------------------
# Default credentials
# ---------------------------------------------------------------------------
ADMIN_EMAIL    = os.environ.get("ADMIN_EMAIL",    "soc.admin@example.local")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "n8IRMiN3x4py7LGWW-umkEiM")
CLIENT_EMAIL    = os.environ.get("CLIENT_EMAIL",    "client@hunter.local")
CLIENT_PASSWORD = os.environ.get("CLIENT_PASSWORD", "clientpass123")

# ---------------------------------------------------------------------------
# WebSocket constants
# ---------------------------------------------------------------------------
TERMINAL_STATUSES: frozenset[str] = frozenset({"success", "failed", "cancelled"})
WS_JOB_TIMEOUT = int(os.environ.get("WS_JOB_TIMEOUT", "120"))


# ---------------------------------------------------------------------------
# WebSocket helper
# ---------------------------------------------------------------------------

async def _drain_ws_until_terminal(uri: str) -> dict[str, Any]:
    """Open a WebSocket connection and read messages until a terminal status."""
    last: dict[str, Any] = {}
    async with websockets.connect(uri) as ws:
        async for raw in ws:
            msg: dict[str, Any] = json.loads(raw)
            last = msg
            if msg.get("status") in TERMINAL_STATUSES:
                return msg
    return last


def wait_for_terminal_job_status(
    job_id: str,
    token: str,
    *,
    timeout: int = WS_JOB_TIMEOUT,
) -> dict[str, Any]:
    """Block until the job WebSocket reports a terminal status.

    Connects to /ws/jobs/{job_id}?token=<token>, collects messages, and
    returns the final message dict.

    Raises asyncio.TimeoutError if `timeout` seconds elapse first.
    Raises websockets.exceptions.WebSocketException on connection errors.
    """
    uri = f"{WS_URL}/ws/jobs/{job_id}?token={token}"
    coro = asyncio.wait_for(_drain_ws_until_terminal(uri), timeout=float(timeout))
    return asyncio.run(coro)
