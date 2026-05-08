"""Connector scheduling helpers.

This service only updates scheduling metadata. It does not start Celery,
Redis, or connector execution by itself.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.connectors import ClientConnector

DISABLED_CONNECTOR_STATUSES = {"disabled"}


class ConnectorScheduleError(Exception):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_interval_minutes(interval_minutes: int | None) -> int:
    if interval_minutes is None or interval_minutes <= 0:
        raise ConnectorScheduleError("schedule_interval_minutes must be a positive integer.")
    return interval_minutes


def calculate_next_run(interval_minutes: int, from_time: datetime | None = None) -> datetime:
    base = from_time or utc_now()
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    return base + timedelta(minutes=validate_interval_minutes(interval_minutes))


def apply_schedule_update(
    connector: ClientConnector,
    *,
    schedule_enabled: bool | None = None,
    schedule_interval_minutes: int | None = None,
    now: datetime | None = None,
) -> ClientConnector:
    """Apply schedule changes to an already-loaded connector."""
    if schedule_enabled is None and schedule_interval_minutes is None:
        raise ConnectorScheduleError("No schedule changes were provided.")

    if schedule_interval_minutes is not None:
        connector.schedule_interval_minutes = validate_interval_minutes(schedule_interval_minutes)

    if schedule_enabled is False:
        connector.schedule_enabled = False
        connector.next_run_at = None
        return connector

    if schedule_enabled is True:
        interval = validate_interval_minutes(connector.schedule_interval_minutes)
        connector.schedule_enabled = True
        connector.next_run_at = calculate_next_run(interval, now)
        return connector

    if connector.schedule_enabled and schedule_interval_minutes is not None:
        connector.next_run_at = calculate_next_run(connector.schedule_interval_minutes, now)
    return connector


async def get_connector_or_error(session: AsyncSession, connector_id: UUID) -> ClientConnector:
    connector = await session.get(ClientConnector, connector_id)
    if connector is None:
        raise ConnectorScheduleError("Connector not found.", status_code=404)
    return connector


async def enable_schedule(
    session: AsyncSession,
    connector_id: UUID,
    interval_minutes: int,
    *,
    now: datetime | None = None,
) -> ClientConnector:
    connector = await get_connector_or_error(session, connector_id)
    return apply_schedule_update(
        connector,
        schedule_enabled=True,
        schedule_interval_minutes=interval_minutes,
        now=now,
    )


async def disable_schedule(session: AsyncSession, connector_id: UUID) -> ClientConnector:
    connector = await get_connector_or_error(session, connector_id)
    return apply_schedule_update(connector, schedule_enabled=False)


async def update_schedule(
    session: AsyncSession,
    connector_id: UUID,
    *,
    schedule_enabled: bool | None = None,
    schedule_interval_minutes: int | None = None,
    now: datetime | None = None,
) -> ClientConnector:
    connector = await get_connector_or_error(session, connector_id)
    return apply_schedule_update(
        connector,
        schedule_enabled=schedule_enabled,
        schedule_interval_minutes=schedule_interval_minutes,
        now=now,
    )


def due_connectors_statement(now: datetime | None = None):
    effective_now = now or utc_now()
    return (
        select(ClientConnector)
        .where(
            ClientConnector.schedule_enabled.is_(True),
            ClientConnector.next_run_at.is_not(None),
            ClientConnector.next_run_at <= effective_now,
            ClientConnector.status.notin_(DISABLED_CONNECTOR_STATUSES),
        )
        .order_by(ClientConnector.next_run_at.asc(), ClientConnector.name.asc())
    )


async def get_due_connectors(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    limit: int = 100,
) -> list[ClientConnector]:
    statement = due_connectors_statement(now).limit(limit)
    return list((await session.execute(statement)).scalars().all())


async def get_scheduled_connectors(session: AsyncSession, *, limit: int = 250) -> list[ClientConnector]:
    statement = (
        select(ClientConnector)
        .where(ClientConnector.schedule_enabled.is_(True))
        .order_by(ClientConnector.next_run_at.asc().nulls_last(), ClientConnector.name.asc())
        .limit(limit)
    )
    return list((await session.execute(statement)).scalars().all())


async def mark_schedule_run_started(session: AsyncSession, connector_id: UUID) -> ClientConnector:
    connector = await get_connector_or_error(session, connector_id)
    connector.last_run_at = utc_now()
    return connector


async def mark_schedule_run_completed(
    session: AsyncSession,
    connector_id: UUID,
    *,
    success: bool = True,
    now: datetime | None = None,
) -> ClientConnector:
    connector = await get_connector_or_error(session, connector_id)
    finished_at = now or utc_now()
    connector.last_run_at = finished_at
    if connector.schedule_enabled and connector.schedule_interval_minutes:
        connector.next_run_at = calculate_next_run(connector.schedule_interval_minutes, finished_at)
    else:
        connector.next_run_at = None
    if not success and connector.status != "disabled":
        connector.status = "failed"
    return connector
