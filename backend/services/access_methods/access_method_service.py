"""Access method service — checks network reachability before connector ops."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from backend.services.access_methods.network_utils import (
    parse_host_port_from_url,
    tcp_check,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AccessMethodService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # ── Public API ─────────────────────────────────────────────────────────────

    async def check_public_api_access(self, base_url: str) -> dict[str, Any]:
        host, port = parse_host_port_from_url(base_url)
        reachable = await self._tcp(host, port)
        if reachable:
            return {
                "success": True,
                "status": "connected",
                "step": "network_access",
                "message": "Public API is reachable.",
                "checked_at": _now_iso(),
            }
        return {
            "success": False,
            "status": "failed",
            "step": "network_access",
            "message": "Public API is unreachable. Check URL, DNS, or firewall.",
            "checked_at": _now_iso(),
        }

    async def check_manual_access(self, base_url: str) -> dict[str, Any]:
        host, port = parse_host_port_from_url(base_url)
        reachable = await self._tcp(host, port)
        if reachable:
            return {
                "success": True,
                "status": "connected",
                "step": "network_access",
                "message": "Tool is reachable through existing network access.",
                "checked_at": _now_iso(),
            }
        return {
            "success": False,
            "status": "failed",
            "step": "network_access",
            "message": "Tool is unreachable. Check the external/manual network access configuration.",
            "checked_at": _now_iso(),
        }

    async def check_connector_access(self, connector: Any) -> dict[str, Any]:
        environment = getattr(connector, "environment", None)
        if environment is None:
            return {
                "success": False,
                "status": "failed",
                "step": "network_access",
                "message": "Connector has no associated environment.",
                "checked_at": _now_iso(),
            }

        access_method = getattr(environment, "access_method", "public_api") or "public_api"
        base_url = getattr(connector, "base_url", None) or ""

        if access_method == "public_api":
            result = await self.check_public_api_access(base_url)
        elif access_method == "manual":
            result = await self.check_manual_access(base_url)
        else:
            result = {
                "success": False,
                "status": "failed",
                "step": "network_access",
                "message": f"Unsupported access method: {access_method}",
                "checked_at": _now_iso(),
            }

        await self._persist_check_result(environment, result)
        return result

    # ── Helpers ────────────────────────────────────────────────────────────────

    async def _tcp(self, host: str, port: int) -> bool:
        import asyncio
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, tcp_check, host, port)

    async def _persist_check_result(self, environment: Any, result: dict[str, Any]) -> None:
        from datetime import datetime, timezone
        environment.last_access_check_status = result.get("status")
        environment.last_access_check_message = result.get("message")
        environment.last_access_check_at = datetime.now(timezone.utc)
        if result.get("success"):
            environment.access_status = "connected"
        else:
            environment.access_status = "failed"
        try:
            await self.session.commit()
        except Exception:
            await self.session.rollback()
