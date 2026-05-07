"""Celery tasks for Secureworks Taegis XDR data ingestion."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from backend.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _run_async(coro):
    """Run an async function in a new event loop (Celery context)."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@celery_app.task(name="backend.tasks.sync_secureworks_alerts", bind=True, max_retries=3)
def sync_secureworks_alerts(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks alerts for a client."""
    return _run_async(_sync_alerts(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_investigations", bind=True, max_retries=3)
def sync_secureworks_investigations(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks investigations for a client."""
    return _run_async(_sync_investigations(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_entities", bind=True, max_retries=3)
def sync_secureworks_entities(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks entities for a client."""
    return _run_async(_sync_entities(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_all", bind=True, max_retries=3)
def sync_secureworks_all(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest all Secureworks data types for a client, then trigger correlation."""
    return _run_async(_sync_all(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_recent", bind=True, max_retries=3)
def sync_secureworks_recent(self, client_id: str):
    """Ingest the last 24 hours of Secureworks data."""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=24)
    return _run_async(_sync_all(str(client_id), start_time.isoformat(), end_time.isoformat()))


# ── Async implementations ──────────────────────────────────────────────────

async def _get_sw_client_and_config(client_id: str):
    """Load SecureworksConfig and build client."""
    from sqlalchemy import select
    from backend.config import settings
    from backend.db.database import AsyncSessionLocal
    from backend.integrations.vault_client import read_secret
    from backend.models.client import Client
    from backend.models.secureworks import SecureworksConfig
    from backend.services.secureworks.client import SecureworksAuthError, build_client_from_config

    async with AsyncSessionLocal() as session:
        stmt = select(SecureworksConfig).where(
            SecureworksConfig.client_id == UUID(client_id),
            SecureworksConfig.enabled == True,
        )
        config = (await session.execute(stmt)).scalar_one_or_none()
        client = await session.get(Client, UUID(client_id))

    if config is None:
        if not settings.secureworks_client_id or not settings.secureworks_client_secret:
            raise SecureworksAuthError("Connector credentials are missing or invalid")
        from backend.services.secureworks.client import SecureworksClient
        sw_client = SecureworksClient(
            client_id=settings.secureworks_client_id,
            client_secret=settings.secureworks_client_secret,
            region=settings.secureworks_region,
            base_url=settings.secureworks_api_base_url,
            verify_ssl=settings.secureworks_verify_ssl,
            timeout=settings.secureworks_timeout,
            mode=settings.secureworks_mode,
            demo_data_path=settings.secureworks_demo_data_path,
            allow_demo=settings.connector_demo_enabled,
        )
        return sw_client, None

    credentials = {}
    if client is not None:
        try:
            credentials = read_secret(client.api_key_vault_path) or {}
        except Exception:
            credentials = {}

    return build_client_from_config(
        config,
        settings.secureworks_demo_data_path,
        credentials=credentials,
        allow_demo=settings.connector_demo_enabled,
    ), config


async def _update_source_health(client_id: str, status: str, error: str | None = None, records: int = 0):
    """Update SecureworksConfig health status."""
    from sqlalchemy import select
    from datetime import datetime, timezone
    from backend.db.database import AsyncSessionLocal
    from backend.models.secureworks import SecureworksConfig

    async with AsyncSessionLocal() as session:
        stmt = select(SecureworksConfig).where(
            SecureworksConfig.client_id == UUID(client_id),
        )
        config = (await session.execute(stmt)).scalar_one_or_none()
        if config:
            config.status = status
            if status == "ok":
                config.last_success_at = datetime.now(timezone.utc)
                config.last_error = None
            else:
                config.last_error = error
            await session.commit()


async def _sync_alerts(client_id: str, start_time: str | None, end_time: str | None) -> dict:
    from backend.db.database import AsyncSessionLocal
    from backend.services.secureworks.service import upsert_secureworks_alert

    sw_client, config = await _get_sw_client_and_config(client_id)
    start = datetime.fromisoformat(start_time) if start_time else datetime.now(timezone.utc) - timedelta(hours=24)
    end = datetime.fromisoformat(end_time) if end_time else datetime.now(timezone.utc)

    try:
        raw_alerts = sw_client.get_alerts(start_time=start, end_time=end, limit=100)
    except Exception as exc:
        await _update_source_health(client_id, "error", str(exc))
        logger.error("Secureworks alert sync failed for client %s: %s", client_id, exc)
        return {"status": "error", "message": str(exc), "error": str(exc)}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_alerts:
            try:
                await upsert_secureworks_alert(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert alert %s: %s", raw.get("id"), exc)
        await session.commit()

    await _update_source_health(client_id, "ok", records=created)
    logger.info("Secureworks alerts synced: %d for client %s", created, client_id)
    return {"status": "ok", "alerts_synced": created}


async def _sync_investigations(client_id: str, start_time: str | None, end_time: str | None) -> dict:
    from backend.db.database import AsyncSessionLocal
    from backend.services.secureworks.service import upsert_secureworks_investigation

    sw_client, config = await _get_sw_client_and_config(client_id)
    start = datetime.fromisoformat(start_time) if start_time else datetime.now(timezone.utc) - timedelta(hours=24)
    end = datetime.fromisoformat(end_time) if end_time else datetime.now(timezone.utc)

    try:
        raw_investigations = sw_client.get_investigations(start_time=start, end_time=end, limit=100)
    except Exception as exc:
        await _update_source_health(client_id, "error", str(exc))
        return {"status": "error", "error": str(exc)}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_investigations:
            try:
                await upsert_secureworks_investigation(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert investigation %s: %s", raw.get("id"), exc)
        await session.commit()

    return {"status": "ok", "investigations_synced": created}


async def _sync_entities(client_id: str, start_time: str | None, end_time: str | None) -> dict:
    from backend.db.database import AsyncSessionLocal
    from backend.services.secureworks.service import upsert_secureworks_entity

    sw_client, config = await _get_sw_client_and_config(client_id)
    start = datetime.fromisoformat(start_time) if start_time else datetime.now(timezone.utc) - timedelta(hours=24)
    end = datetime.fromisoformat(end_time) if end_time else datetime.now(timezone.utc)

    try:
        raw_entities = sw_client.get_entities(start_time=start, end_time=end, limit=100)
    except Exception as exc:
        return {"status": "error", "error": str(exc)}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_entities:
            try:
                await upsert_secureworks_entity(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert entity %s: %s", raw.get("id"), exc)
        await session.commit()

    return {"status": "ok", "entities_synced": created}


async def _sync_all(client_id: str, start_time: str | None, end_time: str | None) -> dict:
    alerts_result = await _sync_alerts(client_id, start_time, end_time)
    inv_result = await _sync_investigations(client_id, start_time, end_time)
    entities_result = await _sync_entities(client_id, start_time, end_time)

    # Trigger correlation after successful sync
    if alerts_result.get("status") == "ok":
        from backend.tasks.celery_app import celery_app
        celery_app.send_task(
            "backend.tasks.run_correlation_for_client",
            args=[client_id],
        )

    return {
        "status": "ok",
        "alerts": alerts_result,
        "investigations": inv_result,
        "entities": entities_result,
    }
