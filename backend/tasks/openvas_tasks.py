"""Celery tasks for OpenVAS data import."""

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


@celery_app.task(name="backend.tasks.import_openvas_for_client", bind=True, max_retries=3)
def import_openvas_for_client(self, client_id: str):
    return _run_async(_import_openvas(client_id))


async def _import_openvas(client_id: str) -> dict:
    from backend.config import settings
    from backend.db.database import AsyncSessionLocal
    from backend.services.openvas_import import import_openvas_findings

    async with AsyncSessionLocal() as session:
        count = await import_openvas_findings(
            session,
            client_id=UUID(client_id),
            mode=settings.openvas_mode,
            demo_data_path=settings.openvas_demo_data_path,
        )
        await session.commit()

    logger.info("OpenVAS import: %d findings for client %s", count, client_id)
    return {"status": "ok", "findings_imported": count}
