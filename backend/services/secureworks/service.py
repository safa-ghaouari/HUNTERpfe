"""Secureworks ingestion service.

Handles upsert of alerts, investigations, entities, and telemetry events
into the HUNTER PostgreSQL database.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.enums import AlertStatus, AssetType, AssetCriticality, Severity
from backend.models.secureworks import (
    InternalTelemetryEvent,
    SecureworksAlert,
    SecureworksEntity,
    SecureworksInvestigation,
)
from backend.services.secureworks.mapper import map_alert, map_entity, map_investigation

logger = logging.getLogger(__name__)

_SEVERITY_ENUM = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _alert_fingerprint(secureworks_alert_id: str) -> str:
    return hashlib.sha256(f"secureworks:{secureworks_alert_id}".encode()).hexdigest()


async def _promote_to_unified_alert(
    session: AsyncSession,
    *,
    client_id: UUID,
    mapped: dict[str, Any],
) -> None:
    """Mirror a Secureworks alert into the unified `alerts` table so it surfaces
    on the client Alerts page and dashboard. Idempotent on a sha256 fingerprint."""
    fingerprint = _alert_fingerprint(mapped["secureworks_alert_id"])
    exists = (await session.execute(
        select(Alert.id).where(
            Alert.client_id == client_id,
            Alert.fingerprint == fingerprint,
        )
    )).scalar_one_or_none()
    if exists:
        return

    techniques = mapped.get("mitre_techniques") or []
    session.add(Alert(
        client_id=client_id,
        title=(mapped.get("title") or "(untitled Secureworks alert)")[:500],
        description=mapped.get("description"),
        severity=_SEVERITY_ENUM.get(mapped["severity_normalized"], Severity.MEDIUM),
        status=AlertStatus.OPEN,
        mitre_technique_id=(techniques[0] if techniques else None),
        fingerprint=fingerprint,
        created_at=mapped.get("event_time") or datetime.now(timezone.utc),
    ))


async def upsert_secureworks_alert(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> None:
    mapped = map_alert(raw)
    alert_id = mapped["secureworks_alert_id"]

    # Atomic upsert — eliminates TOCTOU race on concurrent syncs.
    # Requires migration uq_secureworks_alerts_client_alert to be applied.
    insert_stmt = pg_insert(SecureworksAlert).values(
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
    await session.execute(
        insert_stmt.on_conflict_do_update(
            constraint="uq_secureworks_alerts_client_alert",
            set_={
                "title": insert_stmt.excluded.title,
                "description": insert_stmt.excluded.description,
                "severity_normalized": insert_stmt.excluded.severity_normalized,
                "severity_original": insert_stmt.excluded.severity_original,
                "status": insert_stmt.excluded.status,
                "raw_data": insert_stmt.excluded.raw_data,
                "updated_at": func.now(),
            },
        )
    )

    # Create telemetry event only once per alert (idempotent on re-sync)
    telemetry_exists = (await session.execute(
        select(func.count()).select_from(InternalTelemetryEvent).where(
            InternalTelemetryEvent.client_id == client_id,
            InternalTelemetryEvent.source == "secureworks",
            InternalTelemetryEvent.source_ref_id == alert_id,
        )
    )).scalar_one()

    if not telemetry_exists:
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

        if mapped.get("hostname") or mapped.get("src_ip"):
            await _upsert_asset(
                session,
                client_id=client_id,
                hostname=mapped.get("hostname"),
                ip_address=mapped.get("src_ip"),
            )

    await _promote_to_unified_alert(session, client_id=client_id, mapped=mapped)


async def upsert_secureworks_investigation(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> None:
    mapped = map_investigation(raw)

    # Atomic upsert — requires migration uq_secureworks_investigations_client_inv.
    insert_stmt = pg_insert(SecureworksInvestigation).values(
        client_id=client_id,
        secureworks_investigation_id=mapped["secureworks_investigation_id"],
        short_id=mapped.get("short_id"),
        title=mapped["title"],
        description=mapped.get("description"),
        key_findings=mapped.get("key_findings"),
        status=mapped.get("status"),
        severity_original=mapped.get("severity_original"),
        severity_normalized=mapped["severity_normalized"],
        created_time=mapped.get("created_time"),
        updated_time=mapped.get("updated_time"),
        raw_data=mapped["raw_data"],
    )
    await session.execute(
        insert_stmt.on_conflict_do_update(
            constraint="uq_secureworks_investigations_client_inv",
            set_={
                "title": insert_stmt.excluded.title,
                "description": insert_stmt.excluded.description,
                "key_findings": insert_stmt.excluded.key_findings,
                "status": insert_stmt.excluded.status,
                "severity_normalized": insert_stmt.excluded.severity_normalized,
                "raw_data": insert_stmt.excluded.raw_data,
                "updated_at": func.now(),
            },
        )
    )


async def upsert_secureworks_entity(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> None:
    mapped = map_entity(raw)

    # Atomic upsert — requires migration uq_secureworks_entities_client_entity.
    insert_stmt = pg_insert(SecureworksEntity).values(client_id=client_id, **mapped)
    await session.execute(
        insert_stmt.on_conflict_do_update(
            constraint="uq_secureworks_entities_client_entity",
            set_={
                "hostname": insert_stmt.excluded.hostname,
                "ip_address": insert_stmt.excluded.ip_address,
                "username": insert_stmt.excluded.username,
                "raw_data": insert_stmt.excluded.raw_data,
                "updated_at": func.now(),
            },
        )
    )

    if mapped.get("hostname") or mapped.get("ip_address"):
        await _upsert_asset(
            session,
            client_id=client_id,
            hostname=mapped.get("hostname"),
            ip_address=mapped.get("ip_address"),
        )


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
