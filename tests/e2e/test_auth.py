"""E2E — Authentication tests.

Covers:
  - Admin and client login via REST API (200 with JWT)
  - Bad credentials rejected (401)
  - Unauthenticated access blocked (401)
  - Token refresh endpoint
  - Browser login UI: form renders, errors surface, successful submit redirects
"""

from __future__ import annotations

import httpx
import pytest
from playwright.sync_api import Page, expect

from helpers import (
    API_URL,
    UI_URL,
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    CLIENT_EMAIL,
    CLIENT_PASSWORD,
)


# ---------------------------------------------------------------------------
# REST API authentication
# ---------------------------------------------------------------------------

class TestLoginAPI:
    def test_admin_login_returns_jwt(self) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "bearer"
        assert body["role"] == "admin_soc"
        assert body["user"]["email"] == ADMIN_EMAIL.lower()

    def test_client_login_returns_jwt(self) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/login",
            json={"email": CLIENT_EMAIL, "password": CLIENT_PASSWORD},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["role"] == "client"

    def test_wrong_password_is_401(self) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/login",
            json={"email": ADMIN_EMAIL, "password": "totally-wrong-password"},
        )
        assert resp.status_code == 401

    def test_unknown_email_is_401(self) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/login",
            json={"email": "nobody@hunter.invalid", "password": "anything"},
        )
        assert resp.status_code == 401

    def test_missing_auth_header_is_401(self) -> None:
        resp = httpx.get(f"{API_URL}/admin/sources")
        assert resp.status_code == 401

    def test_garbage_bearer_token_is_401(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/sources",
            headers={"Authorization": "Bearer not.a.real.jwt"},
        )
        assert resp.status_code == 401

    def test_token_refresh_succeeds(self, admin_token: str) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/refresh",
            json={"token": admin_token},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "bearer"
        assert body["role"] == "admin_soc"

    def test_refresh_with_garbage_token_is_401(self) -> None:
        resp = httpx.post(
            f"{API_URL}/auth/refresh",
            json={"token": "garbage.jwt.token"},
        )
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Browser login UI (requires a running frontend at UI_URL)
# ---------------------------------------------------------------------------

@pytest.mark.browser
class TestLoginUI:
    def test_login_page_renders_form(self, page: Page) -> None:
        page.goto(f"{UI_URL}/")
        expect(page.locator("h2.login-form-title")).to_have_text("Sign in")
        expect(page.locator("#login-email")).to_be_visible()
        expect(page.locator("#login-password")).to_be_visible()
        expect(page.locator("button.login-submit-btn")).to_be_enabled()

    def test_wrong_credentials_show_error_message(self, page: Page) -> None:
        page.goto(f"{UI_URL}/")
        page.fill("#login-email", ADMIN_EMAIL)
        page.fill("#login-password", "definitely-wrong-password")
        page.click("button.login-submit-btn")
        expect(page.locator(".login-error")).to_be_visible(timeout=8_000)

    def test_admin_login_redirects_to_admin_dashboard(self, page: Page) -> None:
        page.goto(f"{UI_URL}/")
        page.fill("#login-email", ADMIN_EMAIL)
        page.fill("#login-password", ADMIN_PASSWORD)
        page.click("button.login-submit-btn")
        page.wait_for_url("**/admin/dashboard", timeout=12_000)
        assert "/admin/dashboard" in page.url

    def test_client_login_redirects_to_client_dashboard(self, page: Page) -> None:
        page.goto(f"{UI_URL}/")
        page.fill("#login-email", CLIENT_EMAIL)
        page.fill("#login-password", CLIENT_PASSWORD)
        page.click("button.login-submit-btn")
        page.wait_for_url("**/client/dashboard", timeout=12_000)
        assert "/client/dashboard" in page.url
