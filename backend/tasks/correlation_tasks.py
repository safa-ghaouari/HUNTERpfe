"""Celery tasks for correlation engine."""

from __future__ import annotations

import asyncio
import logging
from uuid import UUID

from backend.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _run_async(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@celery_app.task(name="backend.tasks.run_correlation_for_client", bind=True, max_retries=3)
def run_correlation_for_client(self, client_id: str, hunting_job_id: str | None = None):
    return _run_async(_correlate(client_id, hunting_job_id))


@celery_app.task(name="backend.tasks.secureworks_sync_all_clients", bind=True)
def secureworks_sync_all_clients(self):
    return _run_async(_sync_all_clients())


@celery_app.task(name="backend.tasks.run_scheduled_hunts", bind=True)
def run_scheduled_hunts(self):
    return _run_async(_run_scheduled_hunts())


async def _correlate(client_id: str, hunting_job_id: str | None) -> dict:
    from backend.db.database import AsyncSessionLocal
    from backend.services.correlation_engine import correlate_for_client

    async with AsyncSessionLocal() as session:
        result = await correlate_for_client(
            session,
            client_id=UUID(client_id),
            hunting_job_id=UUID(hunting_job_id) if hunting_job_id else None,
        )
        await session.commit()

    logger.info("Correlation completed for client %s: %s", client_id, result)
    return result


async def _sync_all_clients() -> dict:
    from sqlalchemy import select
    from backend.db.database import AsyncSessionLocal
    from backend.models.secureworks import SecureworksConfig
    from backend.tasks.secureworks_tasks import sync_secureworks_recent

    async with AsyncSessionLocal() as session:
        stmt = select(SecureworksConfig).where(SecureworksConfig.enabled == True)
        configs = (await session.execute(stmt)).scalars().all()
        client_ids = [str(c.client_id) for c in configs]

    for client_id in client_ids:
        try:
            sync_secureworks_recent.delay(client_id)
        except Exception as exc:
            logger.warning("Failed to schedule Secureworks sync for client %s: %s", client_id, exc)

    return {"clients_scheduled": len(client_ids)}


async def _run_scheduled_hunts() -> dict:
    from datetime import datetime, timezone
    from sqlalchemy import select
    from backend.db.database import AsyncSessionLocal
    from backend.models.hunt_schedule import HuntSchedule

    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        stmt = select(HuntSchedule).where(
            HuntSchedule.enabled == True,
            HuntSchedule.next_run_at <= now,
        )
        schedules = (await session.execute(stmt)).scalars().all()

        triggered = 0
        for schedule in schedules:
            try:
                celery_app.send_task(
                    "backend.tasks.sync_secureworks_all",
                    args=[str(schedule.client_id)],
                )
                schedule.last_run_at = now
                # Calculate next run
                from datetime import timedelta
                if schedule.frequency == "daily":
                    schedule.next_run_at = now + timedelta(days=1)
                elif schedule.frequency == "weekly":
                    schedule.next_run_at = now + timedelta(weeks=1)
                elif schedule.frequency == "monthly":
                    schedule.next_run_at = now + timedelta(days=30)
                else:
                    schedule.next_run_at = None
                triggered += 1
            except Exception as exc:
                logger.warning("Failed to trigger scheduled hunt %s: %s", schedule.id, exc)

        await session.commit()

    return {"hunts_triggered": triggered}
