"""E2E — RBAC enforcement tests.

Verifies that role boundaries are enforced at the API level:

  - admin_soc token  → 403 on all /client/* endpoints
  - client token     → 403 on all /admin/* endpoints
  - no token         → 401 on every protected endpoint
  - client token     → 200 on their own /client/* read endpoints
"""

from __future__ import annotations

import httpx
import pytest

from helpers import API_URL


# ---------------------------------------------------------------------------
# Admin cannot reach client-scoped endpoints
# ---------------------------------------------------------------------------

class TestAdminBlockedFromClientEndpoints:
    def test_admin_blocked_from_client_iocs(self, admin_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/client/iocs", headers=admin_headers).status_code == 403

    def test_admin_blocked_from_client_alerts(self, admin_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/client/alerts", headers=admin_headers).status_code == 403

    def test_admin_blocked_from_client_reports(self, admin_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/client/reports", headers=admin_headers).status_code == 403

    def test_admin_blocked_from_client_assets(self, admin_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/client/assets", headers=admin_headers).status_code == 403


# ---------------------------------------------------------------------------
# Client cannot reach admin-only endpoints
# ---------------------------------------------------------------------------

class TestClientBlockedFromAdminEndpoints:
    def test_client_blocked_from_admin_hunting_list(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/hunting", headers=client_headers).status_code == 403

    def test_client_cannot_create_hunting_job(self, client_headers: dict) -> None:
        resp = httpx.post(
            f"{API_URL}/admin/hunting",
            json={"type": "collection"},
            headers=client_headers,
        )
        assert resp.status_code == 403

    def test_client_blocked_from_admin_reports(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/reports", headers=client_headers).status_code == 403

    def test_client_blocked_from_admin_sources(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/sources", headers=client_headers).status_code == 403

    def test_client_blocked_from_admin_alerts(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/alerts", headers=client_headers).status_code == 403

    def test_client_blocked_from_admin_clients(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/clients", headers=client_headers).status_code == 403

    def test_client_blocked_from_admin_iocs(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/admin/iocs", headers=client_headers).status_code == 403

    def test_client_blocked_from_audit_logs(self, client_headers: dict) -> None:
        assert httpx.get(f"{API_URL}/audit-logs", headers=client_headers).status_code == 403


# ---------------------------------------------------------------------------
# Client can read their own scoped endpoints
# ---------------------------------------------------------------------------

class TestClientCanAccessOwnEndpoints:
    def test_client_can_list_own_iocs(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/client/iocs", headers=client_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_client_can_list_own_alerts(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/client/alerts", headers=client_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_client_can_list_own_reports(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/client/reports", headers=client_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_client_can_list_own_assets(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/client/assets", headers=client_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_client_can_read_notifications(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/notifications", headers=client_headers)
        assert resp.status_code == 200

    def test_client_can_read_notification_unread_count(self, client_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/notifications/unread-count", headers=client_headers)
        assert resp.status_code == 200
        assert "unread_count" in resp.json()


# ---------------------------------------------------------------------------
# Admin can read all admin endpoints
# ---------------------------------------------------------------------------

class TestAdminCanAccessAdminEndpoints:
    def test_admin_can_list_hunting_jobs(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/hunting", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_admin_can_list_sources(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/sources", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_admin_can_list_clients(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/clients", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_admin_can_list_reports(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/reports", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_admin_can_list_iocs(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/iocs", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_admin_can_list_alerts(self, admin_headers: dict) -> None:
        resp = httpx.get(f"{API_URL}/admin/alerts", headers=admin_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)


# ---------------------------------------------------------------------------
# Unauthenticated requests are blocked (401, not 403)
# ---------------------------------------------------------------------------

class TestUnauthenticated:
    @pytest.mark.parametrize("path", [
        "/admin/hunting",
        "/admin/reports",
        "/admin/sources",
        "/admin/clients",
        "/admin/iocs",
        "/admin/alerts",
        "/client/iocs",
        "/client/alerts",
        "/client/reports",
    ])
    def test_no_token_returns_401(self, path: str) -> None:
        assert httpx.get(f"{API_URL}{path}").status_code == 401

    def test_malformed_bearer_scheme_is_401(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/hunting",
            headers={"Authorization": "Token some-opaque-value"},
        )
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# WebSocket: token required to open a job stream
# ---------------------------------------------------------------------------

class TestWebSocketAuth:
    def test_websocket_without_token_closes_4001(self) -> None:
        """WS server must reject connections that carry no valid JWT."""
        import asyncio
        import websockets
        from helpers import WS_URL

        async def _attempt() -> int:
            try:
                async with websockets.connect(
                    f"{WS_URL}/ws/jobs/00000000-0000-0000-0000-000000000000"
                ) as ws:
                    await ws.recv()
                return 1000
            except websockets.exceptions.InvalidStatusCode as exc:
                return exc.status_code
            except websockets.exceptions.ConnectionClosedError as exc:
                return exc.rcvd.code if exc.rcvd else 0

        code = asyncio.run(_attempt())
        # Server responds with HTTP 403/401 upgrade rejection or WS close 4001
        assert code in (401, 403, 4001), (
            f"Expected auth rejection code, got: {code}"
        )
