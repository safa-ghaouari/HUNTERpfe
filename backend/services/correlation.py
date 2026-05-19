import asyncio
import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import cast, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from backend.integrations.elasticsearch_client import search_client_logs_by_ioc
from backend.integrations.enrichment_client import enrich_ioc
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment
from backend.models.enums import (
    AlertStatus,
    AssetCriticality,
    AssetType,
    Severity,
)
from backend.models.ioc import IoC
from backend.models.threat import Threat
from backend.services.deduplication import alert_fingerprint
from backend.services.email_service import notify_alert_created

_logger = logging.getLogger(__name__)

_CONNECTOR_STALE_AFTER = timedelta(hours=2)
_CONNECTOR_NEVER_SUCCEEDED_GRACE = timedelta(hours=1)
_CONNECTOR_ERROR_STATUSES = {"error", "failed"}

_SEVERITY_RANK = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}
_SEVERITY_BY_RANK = {rank: severity for severity, rank in _SEVERITY_RANK.items()}
_CRITICALITY_BOOST = {
    AssetCriticality.LOW: 0,
    AssetCriticality.MEDIUM: 0,
    AssetCriticality.HIGH: 1,
    AssetCriticality.CRITICAL: 2,
}


def _asset_label(hostname: str | None, ip_address: str | None) -> str:
    return hostname or ip_address or "unknown-asset"


def _default_asset_criticality(asset_type: AssetType | None) -> AssetCriticality:
    if asset_type == AssetType.SERVER:
        return AssetCriticality.HIGH
    if asset_type == AssetType.NETWORK_DEVICE:
        return AssetCriticality.HIGH
    return AssetCriticality.MEDIUM


def _score_severity(base_severity: Severity, criticality: AssetCriticality) -> Severity:
    ranked = _SEVERITY_RANK[base_severity] + _CRITICALITY_BOOST[criticality]
    return _SEVERITY_BY_RANK[min(ranked, max(_SEVERITY_BY_RANK))]


async def _get_or_create_asset(
    session: AsyncSession,
    *,
    client_id: UUID,
    hostname: str | None,
    ip_address: str | None,
    asset_type_value: str | None,
    os_value: str | None,
) -> Asset | None:
    if not hostname and not ip_address:
        return None

    filters = []
    if hostname:
        filters.append(Asset.hostname == hostname)
    if ip_address:
        filters.append(Asset.ip_address == cast(ip_address, INET))

    statement = select(Asset).where(Asset.client_id == client_id, or_(*filters))
    asset = (await session.execute(statement)).scalar_one_or_none()

    asset_type = AssetType(asset_type_value) if asset_type_value in AssetType._value2member_map_ else AssetType.OTHER

    if asset is None:
        asset = Asset(
            client_id=client_id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type=asset_type,
            os=os_value,
            criticality=_default_asset_criticality(asset_type),
            discovered_at=datetime.now(timezone.utc),
        )
        session.add(asset)
        await session.flush()
        return asset

    if hostname and not asset.hostname:
        asset.hostname = hostname
    if ip_address and not asset.ip_address:
        asset.ip_address = ip_address
    if os_value and not asset.os:
        asset.os = os_value
    if asset.asset_type == AssetType.OTHER and asset_type != AssetType.OTHER:
        asset.asset_type = asset_type
    if asset.discovered_at is None:
        asset.discovered_at = datetime.now(timezone.utc)

    return asset


def _build_alert_description(hit_source: dict, matched_iocs: list[IoC]) -> str:
    message_excerpt = str(hit_source.get("message", "")).strip().replace("\n", " ")
    if len(message_excerpt) > 400:
        message_excerpt = f"{message_excerpt[:397]}..."

    matched_values = ", ".join(
        f"{ioc.type.value}:{ioc.value_normalized}" for ioc in matched_iocs
    )

    lines = [
        f"Matched IoCs: {matched_values}",
        f"Log source: {hit_source.get('source', 'unknown')}",
        f"Event type: {hit_source.get('event_type', 'generic')}",
        f"Observed at: {hit_source.get('@timestamp', 'unknown')}",
    ]
    if message_excerpt:
        lines.append(f"Message: {message_excerpt}")
    return "\n".join(lines)


def _summarize_enrichment(ioc: IoC) -> str | None:
    enrichment = ioc.enrichment or {}
    providers: list[str] = []

    virustotal = enrichment.get("virustotal")
    if isinstance(virustotal, dict) and virustotal.get("found"):
        providers.append(
            "virustotal "
            f"malicious={virustotal.get('malicious', 0)} "
            f"suspicious={virustotal.get('suspicious', 0)}"
        )

    shodan = enrichment.get("shodan")
    if isinstance(shodan, dict) and shodan.get("found"):
        open_ports = shodan.get("open_ports", [])
        providers.append(f"shodan ports={len(open_ports)}")

    abuseipdb = enrichment.get("abuseipdb")
    if isinstance(abuseipdb, dict) and abuseipdb.get("found"):
        providers.append(
            "abuseipdb "
            f"score={abuseipdb.get('abuse_confidence_score', 0)} "
            f"reports={abuseipdb.get('total_reports', 0)}"
        )

    if not providers:
        return None

    return f"{ioc.type.value}:{ioc.value_normalized} -> {'; '.join(providers)}"


async def _enrich_matched_iocs(matched_iocs: list[IoC]) -> list[str]:
    summaries: list[str] = []

    for ioc in matched_iocs:
        if not ioc.enrichment:
            ioc.enrichment = await asyncio.to_thread(enrich_ioc, ioc.type, ioc.value_normalized)
            flag_modified(ioc, "enrichment")

        summary = _summarize_enrichment(ioc)
        if summary:
            summaries.append(summary)

    return summaries


async def _resolve_client_name(session: AsyncSession, client_id: UUID) -> str | None:
    statement = select(Client.name).where(Client.id == client_id)
    return (await session.execute(statement)).scalar_one_or_none()


async def correlate_iocs_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID,
    iocs: list[IoC],
    threat: Threat | None = None,
) -> list[Alert]:
    grouped_hits: dict[str, dict] = {}
    client_name = await _resolve_client_name(session, client_id)

    for ioc in iocs:
        hits = await asyncio.to_thread(
            search_client_logs_by_ioc,
            client_id,
            ioc_type=ioc.type,
            value=ioc.value_normalized,
        )
        for hit in hits:
            hit_id = f"{hit.get('_index')}:{hit.get('_id')}"
            bucket = grouped_hits.setdefault(
                hit_id,
                {
                    "hit": hit,
                    "iocs": [],
                },
            )
            bucket["iocs"].append(ioc)

    created_alerts: list[Alert] = []
    primary_technique = threat.mitre_techniques[0] if threat and threat.mitre_techniques else None

    for bucket in grouped_hits.values():
        hit = bucket["hit"]
        hit_source = hit.get("_source", {})
        matched_iocs = list({ioc.id: ioc for ioc in bucket["iocs"]}.values())
        hostname = hit_source.get("hostname")
        ip_address = hit_source.get("ip_address")

        asset = await _get_or_create_asset(
            session,
            client_id=client_id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type_value=hit_source.get("asset_type"),
            os_value=hit_source.get("os"),
        )

        primary_ioc = max(matched_iocs, key=lambda candidate: _SEVERITY_RANK[candidate.severity])
        asset_criticality = asset.criticality if asset is not None else AssetCriticality.MEDIUM
        severity = _score_severity(primary_ioc.severity, asset_criticality)
        asset_name = _asset_label(hostname, ip_address)
        enrichment_lines = await _enrich_matched_iocs(matched_iocs)
        description = _build_alert_description(hit_source, matched_iocs)
        if enrichment_lines:
            description = f"{description}\nEnrichment:\n" + "\n".join(enrichment_lines)

        fingerprint = alert_fingerprint(
            client_id=client_id,
            matched_value=primary_ioc.value_normalized,
            severity=severity.value,
            bucket=datetime.now(timezone.utc).date().isoformat(),
        )
        existing_alert = (
            await session.execute(
                select(Alert).where(
                    Alert.client_id == client_id,
                    Alert.fingerprint == fingerprint,
                    Alert.status != AlertStatus.FALSE_POSITIVE,
                )
            )
        ).scalar_one_or_none()
        if existing_alert is not None:
            continue

        alert = Alert(
            client_id=client_id,
            hunting_job_id=hunting_job_id,
            asset_id=asset.id if asset is not None else None,
            threat_id=threat.id if threat is not None else None,
            severity=severity,
            status=AlertStatus.OPEN,
            title=f"{primary_ioc.type.value.upper()} {primary_ioc.value_normalized} detected on {asset_name}",
            description=description,
            raw_log_ref=f"{hit.get('_index')}:{hit.get('_id')}",
            mitre_technique_id=primary_technique,
            fingerprint=fingerprint,
        )
        alert.iocs = matched_iocs
        session.add(alert)
        created_alerts.append(alert)

    if created_alerts:
        await session.flush()
        client_obj = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        for created_alert in created_alerts:
            await notify_alert_created(session, created_alert, client_obj)

    return created_alerts


async def collect_connector_warnings(
    session: AsyncSession,
    client_id: UUID,
) -> list[dict]:
    """Return warnings for connectors that are erroring or stale for the given client.

    A connector triggers a warning when any of:
      - status is "error" or "failed"
      - last_success_at is older than 2 hours
      - last_success_at is None and the connector was created more than 1 hour ago
    """
    try:
        statement = (
            select(ClientConnector)
            .join(ClientEnvironment, ClientConnector.environment_id == ClientEnvironment.id)
            .where(ClientEnvironment.client_id == client_id)
        )
        connectors = list((await session.execute(statement)).scalars().all())
    except Exception as exc:
        _logger.warning("collect_connector_warnings query failed for client %s: %s", client_id, exc)
        return []

    now = datetime.now(timezone.utc)
    warnings: list[dict] = []

    for connector in connectors:
        status = (connector.status or "").lower()
        last_success = connector.last_success_at
        created_at = connector.created_at
        reason: str | None = None

        if status in _CONNECTOR_ERROR_STATUSES:
            reason = (
                "authentication failure"
                if connector.last_error and "auth" in connector.last_error.lower()
                else f"connector reporting status '{status}'"
            )
        elif last_success is not None and (now - last_success) > _CONNECTOR_STALE_AFTER:
            reason = "no successful collection in the last 2 hours"
        elif last_success is None and created_at is not None and (now - created_at) > _CONNECTOR_NEVER_SUCCEEDED_GRACE:
            reason = "connector has never completed a successful collection"

        if reason is None:
            continue

        warnings.append({
            "connector_id": str(connector.id),
            "connector_name": connector.name,
            "status": status or "unknown",
            "last_success_at": last_success.isoformat() if last_success is not None else None,
            "last_error": connector.last_error,
            "reason": reason,
        })

    return warnings
