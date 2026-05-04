"""Session-scoped pytest fixtures for HUNTER E2E tests.

Run the full suite against a live stack:

    pytest tests/e2e/ -v

Override any endpoint or credentials with env vars:
    HUNTER_API_URL, HUNTER_UI_URL
    ADMIN_EMAIL, ADMIN_PASSWORD, CLIENT_EMAIL, CLIENT_PASSWORD
"""

from __future__ import annotations

import httpx
import pytest

from helpers import (
    API_URL,
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    CLIENT_EMAIL,
    CLIENT_PASSWORD,
)


# ---------------------------------------------------------------------------
# JWT token fixtures  (session-scoped: one login per test run)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def admin_token() -> str:
    resp = httpx.post(
        f"{API_URL}/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


@pytest.fixture(scope="session")
def client_token() -> str:
    resp = httpx.post(
        f"{API_URL}/auth/login",
        json={"email": CLIENT_EMAIL, "password": CLIENT_PASSWORD},
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


# ---------------------------------------------------------------------------
# Header shortcuts
# ---------------------------------------------------------------------------

@pytest.fixture
def admin_headers(admin_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def client_headers(client_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {client_token}"}
