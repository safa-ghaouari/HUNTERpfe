"""Celery tasks for Secureworks Taegis XDR data ingestion."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from backend.db.database import AsyncSessionLocal
from backend.integrations.vault_client import read_secret
from backend.services.secrets import sanitize_error_message
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.sync_secureworks_alerts", bind=True, max_retries=3)
def sync_secureworks_alerts(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks alerts for a client."""
    return run_async(_sync_alerts(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_investigations", bind=True, max_retries=3)
def sync_secureworks_investigations(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks investigations for a client."""
    return run_async(_sync_investigations(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_entities", bind=True, max_retries=3)
def sync_secureworks_entities(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest Secureworks entities for a client."""
    return run_async(_sync_entities(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_all", bind=True, max_retries=3)
def sync_secureworks_all(self, client_id: str, start_time: str | None = None, end_time: str | None = None):
    """Ingest all Secureworks data types for a client, then trigger correlation."""
    return run_async(_sync_all(client_id, start_time, end_time))


@celery_app.task(name="backend.tasks.sync_secureworks_recent", bind=True, max_retries=3)
def sync_secureworks_recent(self, client_id: str):
    """Ingest the last 24 hours of Secureworks data."""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=24)
    return run_async(_sync_all(str(client_id), start_time.isoformat(), end_time.isoformat()))


# ── Async implementations ──────────────────────────────────────────────────

async def _get_sw_client_and_config(client_id: str):
    """Load the client's Vault-based Secureworks integration and build a live client.

    Prefer ClientIntegration (configured via the client Integrations page),
    pulling credentials from Vault. Fall back to the deprecated
    SecureworksConfig row for older deployments; this is a per-client read
    fallback only and never uses global environment credentials.
    """
    from sqlalchemy import select
    from backend.config import settings
    from backend.models.client import Client
    from backend.models.client_integration import ClientIntegration
    from backend.models.secureworks import SecureworksConfig
    from backend.services.secureworks.client import (
        SecureworksAuthError,
        SecureworksClient,
        build_client_from_config,
    )

    async with AsyncSessionLocal() as session:
        stmt = select(ClientIntegration).where(
            ClientIntegration.client_id == UUID(client_id),
            ClientIntegration.platform == "secureworks",
            ClientIntegration.is_enabled == True,
        )
        integration = (await session.execute(stmt)).scalar_one_or_none()

        legacy_stmt = select(SecureworksConfig).where(
            SecureworksConfig.client_id == UUID(client_id),
            SecureworksConfig.enabled == True,
        )
        legacy_config = (await session.execute(legacy_stmt)).scalar_one_or_none()
        client = await session.get(Client, UUID(client_id))

    if integration is not None:
        secrets: dict = {}
        if integration.vault_path:
            try:
                secrets = read_secret(integration.vault_path) or {}
            except Exception as exc:
                raise SecureworksAuthError(
                    f"Could not read Secureworks credentials from Vault: "
                    f"{sanitize_error_message(str(exc))}"
                ) from exc

        config = integration.config or {}
        sw_client = SecureworksClient(
            client_id=secrets.get("client_id", ""),
            client_secret=secrets.get("client_secret", ""),
            region=(config.get("region") or "US1"),
            tenant_id=config.get("tenant_id"),
            base_url=(config.get("api_base_url") or None),
            verify_ssl=True,
            timeout=settings.secureworks_timeout,
            mode="demo" if settings.connector_demo_enabled else "live",
            demo_data_path=settings.secureworks_demo_data_path,
            allow_demo=settings.connector_demo_enabled,
        )
        return sw_client, integration

    if legacy_config is not None:
        credentials: dict = {}
        if client is not None and client.api_key_vault_path:
            try:
                credentials = read_secret(client.api_key_vault_path) or {}
            except Exception:
                credentials = {}

        sw_client = build_client_from_config(
            legacy_config,
            settings.secureworks_demo_data_path,
            credentials=credentials,
            allow_demo=settings.connector_demo_enabled,
        )
        return sw_client, legacy_config

    if integration is None:
        raise SecureworksAuthError(
            f"Client {client_id} has no active Secureworks configuration. "
            "Connect Secureworks Taegis XDR from the client Integrations page."
        )


async def _update_source_health(client_id: str, status: str, error: str | None = None, records: int = 0):
    """Update the ClientIntegration health status."""
    from sqlalchemy import select
    from datetime import datetime, timezone
    from backend.db.database import AsyncSessionLocal
    from backend.models.client_integration import ClientIntegration

    async with AsyncSessionLocal() as session:
        stmt = select(ClientIntegration).where(
            ClientIntegration.client_id == UUID(client_id),
            ClientIntegration.platform == "secureworks",
        )
        integration = (await session.execute(stmt)).scalar_one_or_none()
        if integration:
            integration.status = status
            integration.last_tested_at = datetime.now(timezone.utc)
            integration.last_error = None if status == "ok" else error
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
        safe_msg = sanitize_error_message(str(exc))
        await _update_source_health(client_id, "error", safe_msg)
        logger.error("Secureworks alert sync failed for client %s: %s", client_id, safe_msg)
        return {"status": "error", "message": safe_msg, "error": safe_msg}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_alerts:
            try:
                await upsert_secureworks_alert(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert alert %s: %s", raw.get("id"), sanitize_error_message(str(exc)))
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
        safe_msg = sanitize_error_message(str(exc))
        await _update_source_health(client_id, "error", safe_msg)
        return {"status": "error", "error": safe_msg}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_investigations:
            try:
                await upsert_secureworks_investigation(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert investigation %s: %s", raw.get("id"), sanitize_error_message(str(exc)))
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
        safe_msg = sanitize_error_message(str(exc))
        await _update_source_health(client_id, "error", safe_msg)
        return {"status": "error", "error": safe_msg}

    created = 0
    async with AsyncSessionLocal() as session:
        for raw in raw_entities:
            try:
                await upsert_secureworks_entity(session, client_id=UUID(client_id), raw=raw)
                created += 1
            except Exception as exc:
                logger.warning("Failed to upsert entity %s: %s", raw.get("id"), sanitize_error_message(str(exc)))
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
