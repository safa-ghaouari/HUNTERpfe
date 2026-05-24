"""Celery tasks for OpenVAS data import."""

from __future__ import annotations

import asyncio
import logging
from uuid import UUID

from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.import_openvas_for_client", bind=True, max_retries=3)
def import_openvas_for_client(self, client_id: str):
    return run_async(_import_openvas(client_id))


async def _import_openvas(client_id: str) -> dict:
    from backend.config import settings
    from backend.db.database import AsyncSessionLocal
    from backend.integrations.openvas_client import pull_scan_results_for_client
    from backend.models.client import Client
    from backend.services.openvas_import import import_openvas_findings

    async with AsyncSessionLocal() as session:
        client = await session.get(Client, UUID(client_id))
        if client is None or not client.openvas_url:
            return {"status": "error", "message": "Connector credentials are missing or invalid"}
        try:
            raw_results = await asyncio.to_thread(
                pull_scan_results_for_client,
                client.api_key_vault_path,
                client.openvas_url,
            )
        except Exception:
            return {"status": "error", "message": "Connector credentials are missing or invalid"}

        count = await import_openvas_findings(
            session,
            client_id=UUID(client_id),
            raw_results=raw_results,
        )
        await session.commit()

    logger.info("OpenVAS import: %d findings for client %s", count, client_id)
    return {"status": "ok", "findings_imported": count}
