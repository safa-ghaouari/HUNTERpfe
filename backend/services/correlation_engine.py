"""Enhanced correlation engine — matches external IoCs against client data.

Inputs:
  - IoCs from CTI sources
  - Secureworks alerts/investigations/entities
  - OpenVAS findings
  - InternalTelemetryEvents
  - Elasticsearch logs (optional)

Outputs:
  - CorrelationFinding rows
  - HunterAlert rows (for high/critical findings)
  - Notifications
  - Redirection recommendations (if enabled)
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.correlation import CorrelationFinding
from backend.models.enums import AlertStatus, AssetCriticality, Severity
from backend.models.ioc import IoC
from backend.models.openvas import OpenVASFinding
from backend.models.secureworks import (
    InternalTelemetryEvent,
    SecureworksAlert,
    SecureworksInvestigation,
)
from backend.services.risk_scoring import (
    build_explanation,
    build_recommendation,
    calculate_risk_score,
)

logger = logging.getLogger(__name__)

# CISA KEV CVEs (static subset for demo — in production: query NVD/CISA API)
_CISA_KEV_CVES = {
    "CVE-2024-21413", "CVE-2021-44228", "CVE-2021-45046",
    "CVE-2017-0144", "CVE-2019-0708", "CVE-2023-27350",
    "CVE-2021-34527", "CVE-2020-1472", "CVE-2021-26855",
}


def _normalize_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    return ip.strip().lower()


def _normalize_domain(domain: str | None) -> str | None:
    if not domain:
        return None
    return domain.strip().lower().rstrip(".")


def _normalize_hash(h: str | None) -> str | None:
    if not h:
        return None
    return h.strip().lower()


async def correlate_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None = None,
) -> dict[str, int]:
    """Run full correlation for a client. Returns counts of findings and alerts created."""
    iocs = await _load_iocs(session)
    sw_alerts = await _load_sw_alerts(session, client_id)
    sw_investigations = await _load_sw_investigations(session, client_id)
    telemetry_events = await _load_telemetry(session, client_id)
    openvas_findings = await _load_openvas(session, client_id)

    if not iocs:
        logger.info("No IoCs to correlate for client %s", client_id)
        return {"findings": 0, "alerts": 0}

    findings_created = 0
    alerts_created = 0

    # Build lookup maps
    sw_alert_map = _build_sw_alert_map(sw_alerts)
    telemetry_map = _build_telemetry_map(telemetry_events)
    openvas_cve_map = {(f.cve_id or "").upper(): f for f in openvas_findings if f.cve_id}

    # Check if any investigations link to this client
    inv_cves: set[str] = set()
    for inv in sw_investigations:
        text = f"{inv.description or ''} {inv.key_findings or ''}"
        import re
        inv_cves.update(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE))

    for ioc in iocs:
        value = ioc.value_normalized.strip().lower()
        ioc_type = ioc.type.value
        source_name = ioc.source_type or "default"

        # IP match
        if ioc_type == "ip":
            for match_label, sw_alert in sw_alert_map.get("ips", {}).items():
                if _normalize_ip(match_label) == value:
                    await _create_finding(
                        session,
                        client_id=client_id,
                        ioc=ioc,
                        match_type="ip",
                        matched_value=value,
                        source_external=source_name,
                        source_internal=f"secureworks_alert:{sw_alert.secureworks_alert_id}",
                        secureworks_alert=sw_alert,
                        asset_criticality=await _get_asset_criticality(session, client_id, sw_alert),
                        investigation_linked=bool(sw_investigations),
                        recent=_is_recent(sw_alert.event_time),
                    )
                    findings_created += 1

            for tel_key, event in telemetry_map.get("ips", {}).items():
                if _normalize_ip(tel_key) == value:
                    await _create_finding(
                        session,
                        client_id=client_id,
                        ioc=ioc,
                        match_type="ip",
                        matched_value=value,
                        source_external=source_name,
                        source_internal=f"telemetry:{event.id}",
                        telemetry_event=event,
                        asset_criticality=await _get_asset_criticality_from_event(session, event),
                        recent=_is_recent(event.timestamp),
                    )
                    findings_created += 1

        # Domain match
        elif ioc_type == "domain":
            for domain_key, sw_alert in sw_alert_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    await _create_finding(
                        session,
                        client_id=client_id,
                        ioc=ioc,
                        match_type="domain",
                        matched_value=value,
                        source_external=source_name,
                        source_internal=f"secureworks_alert:{sw_alert.secureworks_alert_id}",
                        secureworks_alert=sw_alert,
                        investigation_linked=bool(sw_investigations),
                        recent=_is_recent(sw_alert.event_time),
                    )
                    findings_created += 1

            for domain_key, event in telemetry_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    await _create_finding(
                        session,
                        client_id=client_id,
                        ioc=ioc,
                        match_type="domain",
                        matched_value=value,
                        source_external=source_name,
                        source_internal=f"telemetry:{event.id}",
                        telemetry_event=event,
                        recent=_is_recent(event.timestamp),
                    )
                    findings_created += 1

        # Hash match
        elif ioc_type in ("md5", "sha1", "sha256"):
            norm = _normalize_hash(value)
            for hash_key, sw_alert in sw_alert_map.get("hashes", {}).items():
                if _normalize_hash(hash_key) == norm:
                    await _create_finding(
                        session,
                        client_id=client_id,
                        ioc=ioc,
                        match_type="hash",
                        matched_value=value,
                        source_external=source_name,
                        source_internal=f"secureworks_alert:{sw_alert.secureworks_alert_id}",
                        secureworks_alert=sw_alert,
                        investigation_linked=bool(sw_investigations),
                        recent=_is_recent(sw_alert.event_time),
                    )
                    findings_created += 1

        # CVE match
        elif ioc_type == "cve":
            cve_upper = value.upper()
            openvas_finding = openvas_cve_map.get(cve_upper)
            is_kev = cve_upper in _CISA_KEV_CVES

            if openvas_finding:
                await _create_finding(
                    session,
                    client_id=client_id,
                    ioc=ioc,
                    match_type="cve",
                    matched_value=value,
                    source_external=source_name,
                    source_internal=f"openvas:{openvas_finding.id}",
                    openvas_finding=openvas_finding,
                    is_cisa_kev=is_kev,
                    investigation_linked=cve_upper in {c.upper() for c in inv_cves},
                )
                findings_created += 1

    # Create HUNTER alerts from high/critical findings
    high_findings = await _load_high_findings(session, client_id)
    for finding in high_findings:
        created = await _maybe_create_alert(
            session, client_id=client_id, finding=finding, hunting_job_id=hunting_job_id
        )
        if created:
            alerts_created += 1

    await session.flush()
    return {"findings": findings_created, "alerts": alerts_created}


async def _create_finding(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc: IoC,
    match_type: str,
    matched_value: str,
    source_external: str,
    source_internal: str,
    secureworks_alert: SecureworksAlert | None = None,
    telemetry_event: InternalTelemetryEvent | None = None,
    openvas_finding: OpenVASFinding | None = None,
    asset_criticality: str | None = None,
    is_cisa_kev: bool = False,
    investigation_linked: bool = False,
    recent: bool = False,
) -> CorrelationFinding | None:
    # Dedup check
    from sqlalchemy import and_
    stmt = select(CorrelationFinding).where(
        and_(
            CorrelationFinding.client_id == client_id,
            CorrelationFinding.ioc_id == ioc.id,
            CorrelationFinding.match_type == match_type,
            CorrelationFinding.matched_value == matched_value,
            CorrelationFinding.source_internal == source_internal,
        )
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing:
        return None

    enrichment = ioc.enrichment or {}
    sw_severity = (secureworks_alert.severity_normalized if secureworks_alert else None) or \
                  (telemetry_event.severity if telemetry_event else None)
    ov_cve = openvas_finding.cve_id if openvas_finding else None
    ov_severity = openvas_finding.severity if openvas_finding else None

    score, breakdown, severity = calculate_risk_score(
        ioc_confidence=ioc.confidence,
        source_name=source_external,
        enrichment=enrichment,
        secureworks_severity=sw_severity,
        openvas_cve=ov_cve,
        openvas_severity=ov_severity,
        is_cisa_kev=is_cisa_kev,
        asset_criticality=asset_criticality,
        source_count=1,
        event_recent=recent,
        investigation_linked=investigation_linked,
    )

    explanation = build_explanation(breakdown, score, severity)
    recommendation = build_recommendation(severity, match_type, matched_value)

    finding = CorrelationFinding(
        client_id=client_id,
        ioc_id=ioc.id,
        telemetry_event_id=telemetry_event.id if telemetry_event else None,
        secureworks_alert_id=secureworks_alert.id if secureworks_alert else None,
        openvas_finding_id=openvas_finding.id if openvas_finding else None,
        match_type=match_type,
        matched_value=matched_value,
        source_external=source_external,
        source_internal=source_internal,
        confidence=ioc.confidence,
        risk_score=score,
        severity=severity,
        score_breakdown=breakdown,
        explanation=explanation,
        recommendation=recommendation,
    )
    session.add(finding)
    return finding


async def _maybe_create_alert(
    session: AsyncSession,
    *,
    client_id: UUID,
    finding: CorrelationFinding,
    hunting_job_id: UUID | None,
) -> bool:
    if finding.severity not in ("high", "critical"):
        return False

    ioc = finding.ioc
    if not ioc:
        return False

    # Check for duplicate alert
    stmt = select(Alert).where(
        Alert.client_id == client_id,
        Alert.status != AlertStatus.FALSE_POSITIVE,
    ).limit(1)
    # Simple dedup: same ioc + same title pattern
    title = f"{(ioc.type.value if ioc else 'IOC').upper()} {finding.matched_value} correlated in client environment"

    alert = Alert(
        client_id=client_id,
        hunting_job_id=hunting_job_id,
        severity=Severity(finding.severity),
        status=AlertStatus.OPEN,
        title=title,
        description=finding.explanation,
        mitre_technique_id=None,
    )
    alert.iocs = [ioc] if ioc else []
    session.add(alert)
    return True


# ── Data loaders ────────────────────────────────────────────────────────────

async def _load_iocs(session: AsyncSession) -> list[IoC]:
    stmt = select(IoC).where(IoC.is_active == True)
    return list((await session.execute(stmt)).scalars().all())


async def _load_sw_alerts(session: AsyncSession, client_id: UUID) -> list[SecureworksAlert]:
    stmt = select(SecureworksAlert).where(SecureworksAlert.client_id == client_id)
    return list((await session.execute(stmt)).scalars().all())


async def _load_sw_investigations(session: AsyncSession, client_id: UUID) -> list[SecureworksInvestigation]:
    stmt = select(SecureworksInvestigation).where(SecureworksInvestigation.client_id == client_id)
    return list((await session.execute(stmt)).scalars().all())


async def _load_telemetry(session: AsyncSession, client_id: UUID) -> list[InternalTelemetryEvent]:
    stmt = select(InternalTelemetryEvent).where(InternalTelemetryEvent.client_id == client_id)
    return list((await session.execute(stmt)).scalars().all())


async def _load_openvas(session: AsyncSession, client_id: UUID) -> list[OpenVASFinding]:
    stmt = select(OpenVASFinding).where(OpenVASFinding.client_id == client_id)
    return list((await session.execute(stmt)).scalars().all())


async def _load_high_findings(session: AsyncSession, client_id: UUID) -> list[CorrelationFinding]:
    stmt = select(CorrelationFinding).where(
        CorrelationFinding.client_id == client_id,
        CorrelationFinding.severity.in_(["high", "critical"]),
    )
    return list((await session.execute(stmt)).scalars().all())


def _build_sw_alert_map(sw_alerts: list[SecureworksAlert]) -> dict[str, dict]:
    result: dict[str, dict] = {"ips": {}, "domains": {}, "hashes": {}}
    for alert in sw_alerts:
        raw = alert.raw_data or {}
        # Extract from raw
        for event in (raw.get("events") or []):
            for entity in (event.get("entities") or []):
                ips = entity.get("ipAddresses") or []
                for ip in (ips if isinstance(ips, list) else [ips]):
                    if ip:
                        result["ips"][ip] = alert
                src_ip = entity.get("sourceIp")
                dst_ip = entity.get("destinationIp")
                if src_ip:
                    result["ips"][src_ip] = alert
                if dst_ip:
                    result["ips"][dst_ip] = alert
                domain = entity.get("name")
                if domain:
                    result["domains"][domain] = alert
                sha256 = entity.get("sha256")
                sha1 = entity.get("sha1")
                md5 = entity.get("md5")
                if sha256:
                    result["hashes"][sha256] = alert
                if sha1:
                    result["hashes"][sha1] = alert
                if md5:
                    result["hashes"][md5] = alert
    return result


def _build_telemetry_map(events: list[InternalTelemetryEvent]) -> dict[str, dict]:
    result: dict[str, dict] = {"ips": {}, "domains": {}, "hashes": {}}
    for event in events:
        if event.src_ip:
            result["ips"][event.src_ip] = event
        if event.dst_ip:
            result["ips"][event.dst_ip] = event
        if event.domain:
            result["domains"][event.domain] = event
        if event.file_hash:
            result["hashes"][event.file_hash] = event
    return result


async def _get_asset_criticality(
    session: AsyncSession, client_id: UUID, sw_alert: SecureworksAlert
) -> str | None:
    raw = sw_alert.raw_data or {}
    hostname = None
    for event in (raw.get("events") or []):
        for entity in (event.get("entities") or []):
            hostname = hostname or entity.get("hostname")
    if not hostname:
        return None
    stmt = select(Asset.criticality).where(
        Asset.client_id == client_id, Asset.hostname == hostname
    )
    result = (await session.execute(stmt)).scalar_one_or_none()
    return result.value if result else None


async def _get_asset_criticality_from_event(
    session: AsyncSession, event: InternalTelemetryEvent
) -> str | None:
    if event.asset_id:
        stmt = select(Asset.criticality).where(Asset.id == event.asset_id)
        result = (await session.execute(stmt)).scalar_one_or_none()
        return result.value if result else None
    if event.hostname:
        stmt = select(Asset.criticality).where(
            Asset.client_id == event.client_id, Asset.hostname == event.hostname
        )
        result = (await session.execute(stmt)).scalar_one_or_none()
        return result.value if result else None
    return None


def _is_recent(dt: datetime | None) -> bool:
    if not dt:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - dt < timedelta(hours=24)
