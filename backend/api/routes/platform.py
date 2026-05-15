from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.user import User
from backend.services.health import build_deep_health, components_to_legacy_services

router = APIRouter(prefix="/admin/platform", tags=["platform"])
client_router = APIRouter(prefix="/client/platform", tags=["platform"])


def _summarize_topbar_status(services: list[dict[str, Any]]) -> list[dict[str, str]]:
    service_by_name = {service["name"]: service for service in services}
    items = [
        ("API", "Backend API"),
        ("DB", "PostgreSQL"),
        ("Elastic", "Elasticsearch"),
        ("Storage", "MinIO"),
        ("Queue", "Redis"),
        ("Logs", "Logstash"),
    ]
    return [
        {
            "label": label,
            "tone": service_by_name.get(name, {}).get("status", "warn"),
            "detail": service_by_name.get(name, {}).get("detail", "No status returned"),
        }
        for label, name in items
    ]


@router.get("/health", status_code=status.HTTP_200_OK)
async def platform_health(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=True)
    return {**payload, "services": components_to_legacy_services(payload["components"])}


@router.get("/status", status_code=status.HTTP_200_OK)
async def admin_platform_status(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=False)
    services = components_to_legacy_services(payload["components"])
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "services": _summarize_topbar_status(services)}


@client_router.get("/status", status_code=status.HTTP_200_OK)
async def client_platform_status(
    _: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=False)
    services = components_to_legacy_services(payload["components"])
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "services": _summarize_topbar_status(services)}
