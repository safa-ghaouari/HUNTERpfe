"""Secureworks ingestion service.

Handles upsert of alerts, investigations, entities, and telemetry events
into the HUNTER PostgreSQL database.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.connectors.normalization import normalize_event
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.enums import AlertStatus, AssetType, AssetCriticality, Severity
from backend.models.normalized import NormalizedEvent, NormalizedObservable
from backend.models.secureworks import (
    InternalTelemetryEvent,
    SecureworksAlert,
    SecureworksEntity,
    SecureworksInvestigation,
)
from backend.services.deduplication import normalize_observable_value, stable_hash
from backend.services.risk_scoring import build_alert_recommendation
from backend.services.secureworks.mapper import (
    extract_secureworks_observables,
    map_alert,
    map_entity,
    map_investigation,
)

logger = logging.getLogger(__name__)

_SEVERITY_ENUM = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

# Secureworks tags identity/heuristic detections "low" or "medium", which buries
# genuine account-compromise signals under login noise. This triage classifier
# re-prioritises an alert from its title so the SOC queue reflects real risk:
#   - account compromise (stolen credential / phishing executing / impossible
#     travel) is elevated to HIGH
#   - persistence / exploitable-config findings → MEDIUM
#   - benign login churn ("unseen IP from user login") and Win11 TPM/SecureBoot
#     bypass reg values → INFO so they drop out of the active queue
# Anything that doesn't match keeps the vendor-provided severity.
_TRIAGE_SEVERITY_RULES: tuple[tuple[Severity, tuple[str, ...]], ...] = (
    (Severity.HIGH, (
        "stolen user credential", "stolen credential", "compromised credential",
        "phishing attachment payload executing", "payload executing",
        "impossible travel",
    )),
    (Severity.MEDIUM, (
        "anydesk persistence", "remote access", "persistence",
        "unquoted service path", "web shell", "lsass",
    )),
    (Severity.INFO, (
        "unseen ip address", "unseen ip from", "from user login",
        "bypasstpmcheckregvalue", "bypasssecurebootcheckregvalue",
        "tpm check", "secureboot check",
    )),
)


def triage_alert_severity(title: str | None, base_severity: Severity) -> Severity:
    """Re-prioritise a Secureworks detection by title (see _TRIAGE_SEVERITY_RULES).

    Returns the highest matching triage severity, otherwise the vendor severity.
    Account-compromise titles are never downgraded below the matched level.
    """
    text = (title or "").lower()
    for severity, needles in _TRIAGE_SEVERITY_RULES:
        if any(needle in text for needle in needles):
            return severity
    return base_severity


def _alert_fingerprint(secureworks_alert_id: str) -> str:
    return hashlib.sha256(f"secureworks:{secureworks_alert_id}".encode()).hexdigest()


def _normalized_event_fingerprint(
    *,
    client_id: UUID,
    event_category: str,
    external_event_id: str | None,
    fallback: str,
) -> str:
    return stable_hash(
        "secureworks_normalized_event",
        client_id,
        event_category,
        external_event_id or fallback,
    )


def _observable_extraction_record(record: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    """Build a broad extraction surface without changing the stored raw event."""
    extraction_record = {**record, "raw_event": raw}
    try:
        extraction_record["_raw_event_text"] = json.dumps(
            raw,
            default=str,
            ensure_ascii=True,
            sort_keys=True,
        )
    except (TypeError, ValueError):
        extraction_record["_raw_event_text"] = str(raw)
    return extraction_record


def _first_observable_value(
    observables: list[dict[str, str]],
    *observable_types: str,
) -> str | None:
    wanted = {observable_type.strip().lower() for observable_type in observable_types}
    for observable in observables:
        observable_type = str(observable.get("observable_type") or "").strip().lower()
        value = str(observable.get("observable_value") or "").strip()
        if observable_type in wanted and value:
            return value
    return None


def _enrich_record_from_observables(
    record: dict[str, Any],
    observables: list[dict[str, str]],
) -> dict[str, Any]:
    """Use extracted observables to fill universal event columns."""
    enriched = dict(record)
    if not enriched.get("hostname"):
        hostname = _first_observable_value(observables, "hostname")
        if hostname:
            enriched["hostname"] = hostname
    if not enriched.get("user_name") and not enriched.get("username"):
        user_name = _first_observable_value(observables, "user", "email")
        if user_name:
            enriched["user_name"] = user_name
    if not enriched.get("source_ip") and not enriched.get("ip_address"):
        source_ip = _first_observable_value(observables, "ip", "ipv4", "ipv6")
        if source_ip:
            enriched["source_ip"] = source_ip
    if not enriched.get("domain"):
        domain = _first_observable_value(observables, "domain")
        if domain:
            enriched["domain"] = domain
    if not enriched.get("url"):
        url = _first_observable_value(observables, "url")
        if url:
            enriched["url"] = url
    if not enriched.get("file_hash"):
        file_hash = _first_observable_value(observables, "hash", "md5", "sha1", "sha256")
        if file_hash:
            enriched["file_hash"] = file_hash
    process = _first_observable_value(observables, "process")
    if process:
        if not enriched.get("command_line"):
            enriched["command_line"] = process
        if not enriched.get("process_name") and " " not in process:
            enriched["process_name"] = process
    return enriched


async def _find_normalized_event(
    session: AsyncSession,
    *,
    client_id: UUID,
    fingerprint: str,
    external_event_id: str | None,
    event_category: str | None,
) -> NormalizedEvent | None:
    found = (
        await session.execute(
            select(NormalizedEvent).where(NormalizedEvent.fingerprint == fingerprint)
        )
    ).scalar_one_or_none()
    if found is not None:
        return found
    if not external_event_id:
        return None
    statement = select(NormalizedEvent).where(
        NormalizedEvent.client_id == client_id,
        NormalizedEvent.source_type == "secureworks",
        NormalizedEvent.external_event_id == external_event_id,
    )
    if event_category:
        statement = statement.where(NormalizedEvent.event_category == event_category)
    return (await session.execute(statement)).scalar_one_or_none()


def _refresh_normalized_event(existing: NormalizedEvent, data: dict[str, Any]) -> bool:
    changed = False
    for field in (
        "event_id",
        "external_event_id",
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


async def _store_normalized_observables(
    session: AsyncSession,
    *,
    client_id: UUID,
    event: NormalizedEvent,
    observables: list[dict[str, str]],
) -> int:
    created = 0
    for observable in observables:
        observable_type = str(observable.get("observable_type") or "").strip().lower()
        if not observable_type:
            continue
        observable_value = normalize_observable_value(
            observable_type,
            observable.get("observable_value"),
        )
        if not observable_value:
            continue
        fingerprint = stable_hash(
            "observable",
            client_id,
            event.id,
            None,
            observable_type,
            observable_value,
        )
        existing = (
            await session.execute(
                select(NormalizedObservable.id).where(
                    NormalizedObservable.fingerprint == fingerprint
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            continue
        session.add(
            NormalizedObservable(
                client_id=client_id,
                event_id=event.id,
                observable_type=observable_type,
                observable_value=observable_value,
                source_field=observable.get("source_field") or "secureworks.raw",
                fingerprint=fingerprint,
            )
        )
        created += 1
    return created


async def _upsert_secureworks_normalized_event(
    session: AsyncSession,
    *,
    client_id: UUID,
    record: dict[str, Any],
    observables: list[dict[str, str]],
    data_type: str,
) -> dict[str, int | str]:
    event_category = str(record.get("event_category") or f"secureworks_{data_type}")
    raw_event = record.get("raw_event") if isinstance(record.get("raw_event"), dict) else dict(record)
    normalize_input = {**record, "raw_event": raw_event}
    data = normalize_event(
        normalize_input,
        client_id=client_id,
        environment_id=None,
        connector_id=None,
        source_type="secureworks",
    )
    data["event_category"] = event_category
    data["event_action"] = record.get("event_action") or record.get("status") or data.get("event_action")
    data["raw_event"] = raw_event
    external_event_id = data.get("external_event_id") or data.get("event_id")
    data["fingerprint"] = _normalized_event_fingerprint(
        client_id=client_id,
        event_category=event_category,
        external_event_id=external_event_id,
        fallback=data["fingerprint"],
    )

    event = await _find_normalized_event(
        session,
        client_id=client_id,
        fingerprint=data["fingerprint"],
        external_event_id=external_event_id,
        event_category=event_category,
    )
    if event is None:
        event = NormalizedEvent(**data)
        session.add(event)
        await session.flush()
        action = "created"
    else:
        action = "updated" if _refresh_normalized_event(event, data) else "skipped"
        await session.flush()

    observables_created = await _store_normalized_observables(
        session,
        client_id=client_id,
        event=event,
        observables=observables,
    )
    logger.debug(
        "Secureworks normalized %s for client %s: event=%s observables_created=%d",
        data_type,
        client_id,
        action,
        observables_created,
    )
    return {"event": action, "observables_created": observables_created}


def _alert_normalized_record(mapped: dict[str, Any]) -> dict[str, Any]:
    return {
        "external_event_id": mapped.get("secureworks_alert_id"),
        "event_id": mapped.get("secureworks_alert_id"),
        "event_time": mapped.get("event_time"),
        "hostname": mapped.get("hostname"),
        "user_name": mapped.get("username"),
        "source_ip": mapped.get("src_ip"),
        "destination_ip": mapped.get("dst_ip"),
        "domain": mapped.get("domain"),
        "url": mapped.get("url"),
        "file_hash": mapped.get("file_hash"),
        "process_name": mapped.get("process_name"),
        "command_line": mapped.get("command_line"),
        "event_category": "secureworks_alert",
        "event_action": mapped.get("status"),
        "severity": mapped.get("severity_normalized"),
        "title": mapped.get("title"),
        "description": mapped.get("description"),
        "raw_event": mapped.get("raw_data") or {},
    }


def _investigation_normalized_record(mapped: dict[str, Any]) -> dict[str, Any]:
    return {
        "external_event_id": mapped.get("secureworks_investigation_id"),
        "event_id": mapped.get("secureworks_investigation_id"),
        "event_time": mapped.get("created_time"),
        "event_category": "secureworks_investigation",
        "event_action": mapped.get("status"),
        "severity": mapped.get("severity_normalized"),
        "title": mapped.get("title"),
        "description": mapped.get("description"),
        "raw_event": mapped.get("raw_data") or {},
    }


def _entity_normalized_record(mapped: dict[str, Any]) -> dict[str, Any]:
    return {
        "external_event_id": mapped.get("secureworks_entity_id"),
        "event_id": mapped.get("secureworks_entity_id"),
        "hostname": mapped.get("hostname") or mapped.get("value"),
        "user_name": mapped.get("username"),
        "source_ip": mapped.get("ip_address"),
        "event_category": "secureworks_entity",
        "event_action": mapped.get("entity_type"),
        "raw_event": mapped.get("raw_data") or {},
    }


async def upsert_secureworks_normalized_record(
    session: AsyncSession,
    *,
    client_id: UUID,
    record: dict[str, Any],
    data_type: str,
) -> dict[str, int | str]:
    """Normalize a mapped Secureworks connector record into universal tables."""
    raw = record.get("raw_event") if isinstance(record.get("raw_event"), dict) else record
    extraction_record = _observable_extraction_record(record, raw)
    observables = extract_secureworks_observables(
        extraction_record,
        mapped=extraction_record,
    )
    event_record = {
        **_enrich_record_from_observables(record, observables),
        "external_event_id": (
            record.get("external_event_id")
            or record.get("external_id")
            or record.get("event_id")
            or record.get("id")
            or record.get("asset_id")
        ),
        "event_id": (
            record.get("event_id")
            or record.get("external_event_id")
            or record.get("external_id")
            or record.get("asset_id")
        ),
        "event_category": record.get("event_category") or f"secureworks_{data_type}",
        "raw_event": raw,
    }
    return await _upsert_secureworks_normalized_event(
        session,
        client_id=client_id,
        record=event_record,
        observables=observables,
        data_type=data_type,
    )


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
    title = (mapped.get("title") or "(untitled Secureworks alert)")[:500]
    severity = triage_alert_severity(
        title,
        _SEVERITY_ENUM.get(mapped["severity_normalized"], Severity.MEDIUM),
    )
    session.add(Alert(
        client_id=client_id,
        title=title,
        description=mapped.get("description"),
        severity=severity,
        status=AlertStatus.OPEN,
        mitre_technique_id=(techniques[0] if techniques else None),
        recommended_action=build_alert_recommendation(
            severity,
            title,
            techniques[0] if techniques else None,
        ),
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
    await _upsert_secureworks_normalized_event(
        session,
        client_id=client_id,
        record=_alert_normalized_record(mapped),
        observables=mapped.get("observables") or [],
        data_type="alert",
    )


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
    await _upsert_secureworks_normalized_event(
        session,
        client_id=client_id,
        record=_investigation_normalized_record(mapped),
        observables=mapped.get("observables") or [],
        data_type="investigation",
    )


async def upsert_secureworks_entity(
    session: AsyncSession,
    *,
    client_id: UUID,
    raw: dict[str, Any],
) -> None:
    mapped = map_entity(raw)
    observables = mapped.pop("observables", [])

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
    await _upsert_secureworks_normalized_event(
        session,
        client_id=client_id,
        record=_entity_normalized_record(mapped),
        observables=observables,
        data_type="entity",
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
