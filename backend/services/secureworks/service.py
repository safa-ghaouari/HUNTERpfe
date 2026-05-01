"""Secureworks ingestion service.

Handles upsert of alerts, investigations, entities, and telemetry events
into the HUNTER PostgreSQL database.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import Asset
from backend.models.enums import AssetType, AssetCriticality
from backend.models.secureworks import (
    InternalTelemetryEvent,
    SecureworksAlert,
    SecureworksConfig,
    SecureworksEntity,
    SecureworksInvestigation,
)
from backend.services.secureworks.mapper import map_alert, map_entity, map_investigation

logger = logging.getLogger(__name__)


async def upsert_secureworks_alert(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> SecureworksAlert:
    mapped = map_alert(raw)
    alert_id = mapped["secureworks_alert_id"]

    stmt = select(SecureworksAlert).where(
        SecureworksAlert.client_id == client_id,
        SecureworksAlert.secureworks_alert_id == alert_id,
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing:
        existing.title = mapped["title"] or existing.title
        existing.description = mapped.get("description") or existing.description
        existing.severity_normalized = mapped["severity_normalized"]
        existing.severity_original = mapped.get("severity_original")
        existing.status = mapped.get("status") or existing.status
        existing.raw_data = mapped["raw_data"]
        return existing

    alert = SecureworksAlert(
        client_id=client_id,
        secureworks_alert_id=alert_id,
        title=mapped["title"],
        description=mapped.get("description"),
        severity_original=mapped.get("severity_original"),
        severity_normalized=mapped["severity_normalized"],
        status=mapped.get("status"),
        confidence=mapped.get("confidence"),
        event_time=mapped.get("event_time"),
        raw_data=mapped["raw_data"],
    )
    session.add(alert)
    await session.flush()

    # Create corresponding telemetry event
    event = InternalTelemetryEvent(
        client_id=client_id,
        source="secureworks",
        source_ref_id=alert_id,
        event_type="alert",
        timestamp=mapped.get("event_time") or datetime.now(timezone.utc),
        hostname=mapped.get("hostname"),
        username=mapped.get("username"),
        src_ip=mapped.get("src_ip"),
        dst_ip=mapped.get("dst_ip"),
        domain=mapped.get("domain"),
        url=mapped.get("url"),
        file_hash=mapped.get("file_hash"),
        hash_type=mapped.get("hash_type"),
        process_name=mapped.get("process_name"),
        command_line=mapped.get("command_line"),
        cve_id=mapped["cves"][0] if mapped.get("cves") else None,
        mitre_technique=mapped["mitre_techniques"][0] if mapped.get("mitre_techniques") else None,
        severity=mapped["severity_normalized"],
        raw_data={"alert_id": alert_id, "cves": mapped.get("cves"), "mitre": mapped.get("mitre_techniques")},
    )
    session.add(event)

    # Auto-discover asset
    if mapped.get("hostname") or mapped.get("src_ip"):
        await _upsert_asset(
            session,
            client_id=client_id,
            hostname=mapped.get("hostname"),
            ip_address=mapped.get("src_ip"),
        )

    return alert


async def upsert_secureworks_investigation(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> SecureworksInvestigation:
    mapped = map_investigation(raw)
    inv_id = mapped["secureworks_investigation_id"]

    stmt = select(SecureworksInvestigation).where(
        SecureworksInvestigation.client_id == client_id,
        SecureworksInvestigation.secureworks_investigation_id == inv_id,
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing:
        existing.title = mapped["title"] or existing.title
        existing.description = mapped.get("description") or existing.description
        existing.key_findings = mapped.get("key_findings") or existing.key_findings
        existing.status = mapped.get("status") or existing.status
        existing.severity_normalized = mapped["severity_normalized"]
        existing.raw_data = mapped["raw_data"]
        return existing

    investigation = SecureworksInvestigation(
        client_id=client_id,
        **{k: v for k, v in mapped.items() if k not in ("cves", "mitre_techniques")},
    )
    session.add(investigation)
    return investigation


async def upsert_secureworks_entity(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> SecureworksEntity:
    mapped = map_entity(raw)
    entity_id = mapped["secureworks_entity_id"]

    stmt = select(SecureworksEntity).where(
        SecureworksEntity.client_id == client_id,
        SecureworksEntity.secureworks_entity_id == entity_id,
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing:
        existing.hostname = mapped.get("hostname") or existing.hostname
        existing.ip_address = mapped.get("ip_address") or existing.ip_address
        existing.username = mapped.get("username") or existing.username
        existing.raw_data = mapped["raw_data"]
        return existing

    entity = SecureworksEntity(client_id=client_id, **mapped)
    session.add(entity)
    await session.flush()

    # Auto-discover asset from entity
    if mapped.get("hostname") or mapped.get("ip_address"):
        await _upsert_asset(
            session,
            client_id=client_id,
            hostname=mapped.get("hostname"),
            ip_address=mapped.get("ip_address"),
        )

    return entity


async def _upsert_asset(
    session: AsyncSession,
    *,
    client_id: UUID,
    hostname: str | None,
    ip_address: str | None,
) -> Asset | None:
    if not hostname and not ip_address:
        return None

    from sqlalchemy import or_, cast
    from sqlalchemy.dialects.postgresql import INET

    filters = []
    if hostname:
        filters.append(Asset.hostname == hostname)
    if ip_address:
        try:
            filters.append(Asset.ip_address == cast(ip_address, INET))
        except Exception:
            pass

    if not filters:
        return None

    stmt = select(Asset).where(Asset.client_id == client_id, or_(*filters))
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing:
        return existing

    asset = Asset(
        client_id=client_id,
        hostname=hostname,
        ip_address=ip_address,
        asset_type=AssetType.OTHER,
        criticality=AssetCriticality.MEDIUM,
        discovered_at=datetime.now(timezone.utc),
    )
    session.add(asset)
    await session.flush()
    return asset
