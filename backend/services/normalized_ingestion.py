"""Universal normalized ingestion service."""

from __future__ import annotations

import csv
import io
import json
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.connectors.mapping import apply_field_mappings
from backend.connectors.normalization import (
    extract_observables,
    normalize_asset,
    normalize_event,
    normalize_vulnerability,
)
from backend.models.asset import Asset
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ConnectorFieldMapping
from backend.models.normalized import NormalizedEvent, NormalizedObservable, Vulnerability
from backend.services.deduplication import normalize_observable_value, stable_hash


class IngestionError(ValueError):
    pass


def parse_records(
    *,
    payload_records: list[dict[str, Any]] | None,
    raw_text: str | None,
    input_format: str,
) -> list[dict[str, Any]]:
    if payload_records:
        return payload_records
    if not raw_text:
        return []
    fmt = input_format.lower()
    if fmt == "ndjson":
        return [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    if fmt == "csv":
        return [dict(row) for row in csv.DictReader(io.StringIO(raw_text))]
    if fmt in {"syslog", "cef", "leef"}:
        return [{"message": line, "raw_message": line, "format": fmt} for line in raw_text.splitlines() if line.strip()]
    if fmt in {"json", "elastic_ecs", "windows_event_json"}:
        parsed = json.loads(raw_text)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    raise IngestionError(f"Unsupported ingestion format: {input_format}")


async def validate_client(session: AsyncSession, client_id: UUID) -> Client:
    client = await session.get(Client, client_id)
    if client is None or not client.is_active:
        raise IngestionError("Client not found or inactive")
    return client


async def load_connector_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    connector_id: UUID | None,
) -> ClientConnector | None:
    if connector_id is None:
        return None
    connector = await session.get(ClientConnector, connector_id)
    if connector is None or connector.environment.client_id != client_id:
        raise IngestionError("Connector does not belong to this client")
    return connector


async def load_field_mappings(session: AsyncSession, connector_id: UUID | None) -> list[ConnectorFieldMapping]:
    if connector_id is None:
        return []
    statement = select(ConnectorFieldMapping).where(ConnectorFieldMapping.connector_id == connector_id)
    return list((await session.execute(statement)).scalars().all())


async def ingest_records(
    session: AsyncSession,
    *,
    client_id: UUID,
    connector_id: UUID | None,
    data_type: str,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    await validate_client(session, client_id)
    connector = await load_connector_for_client(session, client_id=client_id, connector_id=connector_id)
    mappings = await load_field_mappings(session, connector_id)
    result = await store_connector_records(
        session,
        connector=connector,
        client_id=client_id,
        data_type=data_type,
        raw_records=records,
        mappings=mappings,
    )
    await session.commit()
    return result


async def store_connector_records(
    session: AsyncSession,
    *,
    connector: ClientConnector | None,
    data_type: str,
    raw_records: list[dict[str, Any]],
    mappings: list[ConnectorFieldMapping],
    client_id: UUID | None = None,
) -> dict[str, Any]:
    resolved_client_id = client_id or (connector.environment.client_id if connector else None)
    if resolved_client_id is None:
        raise IngestionError("client_id is required for normalized ingestion")

    environment_id = connector.environment_id if connector else None
    connector_id = connector.id if connector else None
    normalized = 0
    created = 0
    updated = 0
    skipped = 0
    failed = 0
    errors: list[dict[str, Any]] = []

    for index, raw in enumerate(raw_records):
        try:
            mapped = apply_field_mappings(raw, mappings) if mappings else {**raw, "raw_event": raw}
            if data_type in {"assets", "devices"}:
                _, action = await _upsert_asset(session, mapped, client_id=resolved_client_id, connector_id=connector_id)
            elif data_type == "vulnerabilities":
                _, action = await _upsert_vulnerability(session, mapped, client_id=resolved_client_id, connector_id=connector_id)
            else:
                _, action = await _upsert_event(
                    session,
                    mapped,
                    client_id=resolved_client_id,
                    environment_id=environment_id,
                    connector_id=connector_id,
                    source_type=data_type,
                )
            normalized += 1
            if action == "created":
                created += 1
            elif action == "updated":
                updated += 1
            else:
                skipped += 1
        except Exception as exc:
            failed += 1
            errors.append({"index": index, "message": str(exc)})

    return {
        "status": "success" if failed == 0 else "partial_success",
        "records_received": len(raw_records),
        "records_normalized": normalized,
        "records_created": created,
        "records_updated": updated,
        "records_skipped": skipped,
        "records_failed": failed,
        "errors": errors[:25],
    }


async def _upsert_event(
    session: AsyncSession,
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    environment_id: UUID | None,
    connector_id: UUID | None,
    source_type: str,
) -> tuple[NormalizedEvent, str]:
    data = normalize_event(
        mapped,
        client_id=client_id,
        environment_id=environment_id,
        connector_id=connector_id,
        source_type=source_type,
    )
    existing = await _find_event(session, data)
    if existing is not None:
        changed = _refresh_event(existing, data)
        if changed:
            await _store_observables(session, client_id=client_id, event=existing, record=data)
        return existing, "updated" if changed else "skipped"
    event = NormalizedEvent(**data)
    session.add(event)
    await session.flush()
    await _store_observables(session, client_id=client_id, event=event, record=data)
    return event, "created"


async def _upsert_asset(
    session: AsyncSession,
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    connector_id: UUID | None,
) -> tuple[Asset, str]:
    data = normalize_asset(mapped, client_id=client_id, connector_id=connector_id)
    existing = await _find_asset(session, client_id=client_id, fingerprint=data["fingerprint"], hostname=data["hostname"], ip_address=data["ip_address"])
    created = existing is None
    if existing is None:
        existing = Asset(
            client_id=client_id,
            hostname=data["hostname"],
            ip_address=data["ip_address"],
            asset_type=data["asset_type"],
            criticality=data["criticality"],
        )
        session.add(existing)
    before = _asset_snapshot(existing)
    existing.asset_id = data["asset_id"] or existing.asset_id
    existing.mac_address = data["mac_address"] or existing.mac_address
    existing.os = data["os"] or existing.os
    existing.owner = data["owner"] or existing.owner
    existing.first_seen = data["first_seen"] or existing.first_seen
    existing.last_seen = data["last_seen"] or existing.last_seen
    existing.source_connector_id = data["source_connector_id"] or existing.source_connector_id
    existing.fingerprint = data["fingerprint"] or existing.fingerprint
    return existing, "created" if created else "updated" if before != _asset_snapshot(existing) else "skipped"


async def _upsert_vulnerability(
    session: AsyncSession,
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    connector_id: UUID | None,
) -> tuple[Vulnerability, str]:
    asset = await _resolve_asset_from_vulnerability(session, mapped, client_id=client_id, connector_id=connector_id)
    data = normalize_vulnerability(mapped, client_id=client_id, connector_id=connector_id, asset_id=asset.id if asset else None)
    existing = await _find_vulnerability(session, data)
    if existing is not None:
        changed = _refresh_vulnerability(existing, data)
        if changed:
            await _store_observables(session, client_id=client_id, vulnerability=existing, record=data)
        return existing, "updated" if changed else "skipped"
    vulnerability = Vulnerability(**data)
    session.add(vulnerability)
    await session.flush()
    await _store_observables(session, client_id=client_id, vulnerability=vulnerability, record=data)
    return vulnerability, "created"


async def _resolve_asset_from_vulnerability(
    session: AsyncSession,
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    connector_id: UUID | None,
) -> Asset | None:
    host = mapped.get("hostname") or mapped.get("host") or mapped.get("asset")
    ip = mapped.get("ip_address") or mapped.get("ip") or mapped.get("host_ip")
    if not host and not ip:
        return None
    asset_data = {
        "hostname": host,
        "ip_address": ip,
        "asset_type": "server",
        "criticality": mapped.get("criticality"),
    }
    asset, _ = await _upsert_asset(session, asset_data, client_id=client_id, connector_id=connector_id)
    return asset


async def _store_observables(
    session: AsyncSession,
    *,
    client_id: UUID,
    record: dict[str, Any],
    event: NormalizedEvent | None = None,
    vulnerability: Vulnerability | None = None,
) -> None:
    for observable in extract_observables(record):
        fingerprint = stable_hash(
            "observable",
            client_id,
            event.id if event else None,
            vulnerability.id if vulnerability else None,
            observable["observable_type"],
            normalize_observable_value(observable["observable_type"], observable["observable_value"]),
        )
        existing = await _get_by_fingerprint(session, NormalizedObservable, fingerprint)
        if existing is not None:
            continue
        session.add(
            NormalizedObservable(
                client_id=client_id,
                event_id=event.id if event else None,
                vulnerability_id=vulnerability.id if vulnerability else None,
                observable_type=observable["observable_type"],
                observable_value=observable["observable_value"],
                source_field=observable["source_field"],
                fingerprint=fingerprint,
            )
        )


async def _find_asset(
    session: AsyncSession,
    *,
    client_id: UUID,
    fingerprint: str | None,
    hostname: str | None,
    ip_address: str | None,
) -> Asset | None:
    if fingerprint:
        found = await _get_by_fingerprint(session, Asset, fingerprint)
        if found is not None:
            return found
    filters = [Asset.client_id == client_id]
    if hostname:
        statement = select(Asset).where(*filters, Asset.hostname == hostname)
        found = (await session.execute(statement)).scalar_one_or_none()
        if found is not None:
            return found
    if ip_address:
        statement = select(Asset).where(*filters, Asset.ip_address == ip_address)
        return (await session.execute(statement)).scalar_one_or_none()
    return None


async def _get_by_fingerprint(session: AsyncSession, model: Any, fingerprint: str | None) -> Any | None:
    if not fingerprint:
        return None
    statement = select(model).where(model.fingerprint == fingerprint)
    return (await session.execute(statement)).scalar_one_or_none()


async def _find_event(session: AsyncSession, data: dict[str, Any]) -> NormalizedEvent | None:
    existing = await _get_by_fingerprint(session, NormalizedEvent, data["fingerprint"])
    if existing is not None:
        return existing
    if data.get("connector_id") and data.get("external_event_id"):
        statement = select(NormalizedEvent).where(
            NormalizedEvent.client_id == data["client_id"],
            NormalizedEvent.connector_id == data["connector_id"],
            NormalizedEvent.external_event_id == data["external_event_id"],
        )
        return (await session.execute(statement)).scalar_one_or_none()
    return None


def _refresh_event(existing: NormalizedEvent, data: dict[str, Any]) -> bool:
    changed = False
    for field in (
        "event_time",
        "hostname",
        "user_name",
        "source_ip",
        "destination_ip",
        "domain",
        "url",
        "file_hash",
        "process_name",
        "command_line",
        "event_category",
        "event_action",
        "severity",
        "raw_event",
        "fingerprint",
    ):
        value = data.get(field)
        if value not in (None, "") and getattr(existing, field) != value:
            setattr(existing, field, value)
            changed = True
    return changed


def _asset_snapshot(asset: Asset) -> tuple[Any, ...]:
    return (
        asset.asset_id,
        asset.mac_address,
        asset.os,
        asset.owner,
        asset.first_seen,
        asset.last_seen,
        asset.source_connector_id,
        asset.fingerprint,
    )


async def _find_vulnerability(session: AsyncSession, data: dict[str, Any]) -> Vulnerability | None:
    existing = await _get_by_fingerprint(session, Vulnerability, data["fingerprint"])
    if existing is not None:
        return existing
    if data.get("cve_id") is None and data.get("vulnerability_id") is None:
        return None
    statement = select(Vulnerability).where(
        Vulnerability.client_id == data["client_id"],
        Vulnerability.asset_id == data["asset_id"],
        Vulnerability.connector_id == data["connector_id"],
        Vulnerability.port == data["port"],
        Vulnerability.service == data["service"],
    )
    if data.get("cve_id"):
        statement = statement.where(Vulnerability.cve_id == data["cve_id"])
    else:
        statement = statement.where(Vulnerability.vulnerability_id == data["vulnerability_id"])
    return (await session.execute(statement)).scalar_one_or_none()


def _refresh_vulnerability(existing: Vulnerability, data: dict[str, Any]) -> bool:
    changed = False
    for field in (
        "vulnerability_id",
        "cvss_score",
        "severity",
        "service",
        "port",
        "protocol",
        "description",
        "solution",
        "detected_at",
        "raw_finding",
        "fingerprint",
    ):
        value = data.get(field)
        if value not in (None, "") and getattr(existing, field) != value:
            setattr(existing, field, value)
            changed = True
    return changed
