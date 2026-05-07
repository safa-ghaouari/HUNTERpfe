"""Connector health persistence helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.connectors import ClientConnector, ConnectorHealth


async def update_connector_health(
    session: AsyncSession,
    connector: ClientConnector,
    *,
    status: str,
    error: str | None = None,
    latency_ms: int | None = None,
) -> ConnectorHealth:
    statement = select(ConnectorHealth).where(ConnectorHealth.connector_id == connector.id)
    health = (await session.execute(statement)).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if health is None:
        health = ConnectorHealth(connector_id=connector.id)
        session.add(health)

    health.status = status
    health.checked_at = now
    health.average_latency_ms = latency_ms
    connector.status = status
    connector.last_tested_at = now

    if status in {"connected", "ok"}:
        connector.status = "connected"
        connector.last_success_at = now
        connector.last_error = None
        health.status = "connected"
        health.last_success_at = now
        health.last_error = None
        health.consecutive_failures = 0
    else:
        connector.last_error = error
        health.last_failure_at = now
        health.last_error = error
        health.consecutive_failures = (health.consecutive_failures or 0) + 1
    return health


def health_payload(health: ConnectorHealth | None) -> dict[str, Any]:
    if health is None:
        return {"status": "pending"}
    return {
        "status": health.status,
        "last_success_at": health.last_success_at.isoformat() if health.last_success_at else None,
        "last_failure_at": health.last_failure_at.isoformat() if health.last_failure_at else None,
        "last_error": health.last_error,
        "consecutive_failures": health.consecutive_failures,
        "average_latency_ms": health.average_latency_ms,
        "checked_at": health.checked_at.isoformat() if health.checked_at else None,
    }
