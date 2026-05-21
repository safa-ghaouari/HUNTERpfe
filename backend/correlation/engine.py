"""Centralized correlation engine for HUNTER.

Replaces the scattered logic in services/correlation.py and
services/correlation_engine.py with a single authoritative implementation.

Data sources matched (in order of priority):
  1. NormalizedObservable / NormalizedEvent — universal normalized client telemetry
  2. SecureworksAlert / InternalTelemetryEvent — legacy vendor tables
  3. Vulnerability / OpenVASFinding — CVE correlation (both models)
  4. Elasticsearch client logs — fallback inside the normalized matcher
  5. Sigma detections — async stub (no-op if sigma-cli unavailable)

For each IoC → match pair, the engine:
  a. Computes a fingerprint for dedup.
  b. Checks for an existing CorrelationFinding (by UniqueConstraint).
  c. Creates a new finding or updates an existing one.
  d. Scores the finding with an explainable risk score.
  e. Builds a structured evidence block.
  f. Creates an Alert for high/critical findings (minimal, no triage yet).

backward compatibility:
  services/correlation_engine.py delegates here.
  Existing Celery tasks and routes continue to work unchanged.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.associations import hunt_ioc_links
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
from backend.services.sources.cisa_kev import get_cisa_kev_set
from backend.services.deduplication import alert_fingerprint
from backend.services.email_service import notify_alert_created
from backend.models.client import Client

from .dedup import (
    compute_fingerprint,
    find_existing_by_fingerprint,
    find_existing_by_unique_constraint,
    update_existing_finding,
)
from .evidence import build_evidence, extract_reasons
from .matchers import MatchResult
from .matchers.cve_vs_vulnerabilities import match_cve_vs_vulnerabilities
from .matchers.ioc_vs_events import match_ioc_vs_events
from .matchers.sigma_vs_logs import match_sigma_vs_logs
from .scoring import build_explanation, build_recommendation, calculate_risk_score

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def correlate_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None = None,
    iocs: list[IoC] | None = None,
    include_sigma: bool = True,
) -> dict[str, int]:
    """Run full correlation for a client.

    Returns a dict with finding/alert counts:
        {"findings_created": N, "findings_updated": N, "alerts_created": N}
    """
    if iocs is None:
        iocs = await _load_active_iocs(session, hunting_job_id=hunting_job_id)
    else:
        iocs = [ioc for ioc in iocs if getattr(ioc, "is_active", True)]

    if not iocs:
        logger.info(
            "No active IoCs — skipping correlation for client %s hunt %s",
            client_id,
            hunting_job_id,
        )
        return {"findings_created": 0, "findings_updated": 0, "alerts_created": 0, "iocs_correlated": 0}

    logger.info(
        "Correlation starting for client %s hunt %s: iocs=%d sample=%s",
        client_id,
        hunting_job_id,
        len(iocs),
        [getattr(ioc, "value_normalized", "") for ioc in iocs[:5]],
    )

    cisa_kev_set = await get_cisa_kev_set()

    # Load legacy data for backward compatibility
    sw_alerts = await _load_sw_alerts(session, client_id)
    sw_investigations = await _load_sw_investigations(session, client_id)
    telemetry_events = await _load_telemetry(session, client_id)
    investigation_cves = _extract_cves_from_investigations(sw_investigations)

    sw_alert_map = _build_sw_alert_map(sw_alerts)
    telemetry_map = _build_telemetry_map(telemetry_events)

    findings_created = 0
    findings_updated = 0
    alerts_created = 0

    for ioc in iocs:
        ioc_type = ioc.type.value
        value = ioc.value_normalized.strip().lower()
        source_name = ioc.source_type or "default"
        is_kev = ioc_type == "cve" and value.upper() in cisa_kev_set
        inv_linked = ioc_type == "cve" and value.upper() in investigation_cves

        # --- 1. NormalizedEvent matches ---
        try:
            norm_matches = await match_ioc_vs_events(session, client_id=client_id, ioc=ioc)
        except Exception as exc:
            logger.warning("NormalizedEvent matcher failed for IoC %s: %s", ioc.id, exc)
            norm_matches = []

        for match in norm_matches:
            created, updated = await _process_match(
                session,
                client_id=client_id,
                ioc=ioc,
                match=match,
                source_external=source_name,
                hunt_id=hunting_job_id,
                repeated_matches=match.frequency - 1,
                investigation_linked=inv_linked,
            )
            findings_created += created
            findings_updated += updated

        # --- 2. Legacy Secureworks / telemetry matches ---
        if ioc_type == "ip":
            for ip_key, sw_alert in sw_alert_map.get("ips", {}).items():
                if _normalize_ip(ip_key) == value:
                    match = _sw_alert_to_match(value, "ip", sw_alert, session, client_id)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for ip_key, event in telemetry_map.get("ips", {}).items():
                if _normalize_ip(ip_key) == value:
                    match = _telemetry_to_match(value, "ip", event)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                    )
                    findings_created += c; findings_updated += u

        elif ioc_type == "domain":
            for domain_key, sw_alert in sw_alert_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    match = _sw_alert_to_match(value, "domain", sw_alert, session, client_id)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for domain_key, event in telemetry_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    match = _telemetry_to_match(value, "domain", event)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                    )
                    findings_created += c; findings_updated += u

        elif ioc_type in ("md5", "sha1", "sha256"):
            norm_hash = value
            for hash_key, sw_alert in sw_alert_map.get("hashes", {}).items():
                if _normalize_hash(hash_key) == norm_hash:
                    match = _sw_alert_to_match(norm_hash, "hash", sw_alert, session, client_id)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

        elif ioc_type == "url":
            norm_url = _normalize_url(value)
            for url_key, sw_alert in sw_alert_map.get("urls", {}).items():
                if _normalize_url(url_key) == norm_url:
                    match = _sw_alert_to_match(value, "url", sw_alert, session, client_id)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for url_key, event in telemetry_map.get("urls", {}).items():
                if _normalize_url(url_key) == norm_url:
                    match = _telemetry_to_match(value, "url", event)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                    )
                    findings_created += c; findings_updated += u

        elif ioc_type == "email":
            norm_email = _normalize_email(value)
            for email_key, sw_alert in sw_alert_map.get("emails", {}).items():
                if _normalize_email(email_key) == norm_email:
                    match = _sw_alert_to_match(value, "email", sw_alert, session, client_id)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for email_key, event in telemetry_map.get("emails", {}).items():
                if _normalize_email(email_key) == norm_email:
                    match = _telemetry_to_match(value, "email", event)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                    )
                    findings_created += c; findings_updated += u

        # --- 3. CVE / vulnerability matches ---
        elif ioc_type == "cve":
            try:
                cve_matches = await match_cve_vs_vulnerabilities(
                    session,
                    client_id=client_id,
                    ioc=ioc,
                    is_cisa_kev=is_kev,
                    investigation_linked=inv_linked,
                )
            except Exception as exc:
                logger.warning("CVE matcher failed for IoC %s: %s", ioc.id, exc)
                cve_matches = []

            for match in cve_matches:
                c, u = await _process_match(
                    session, client_id=client_id, ioc=ioc, match=match,
                    source_external=source_name, hunt_id=hunting_job_id,
                    is_cisa_kev=is_kev, investigation_linked=inv_linked,
                )
                findings_created += c; findings_updated += u

            # Also match CVEs observed directly in telemetry events (from alert descriptions)
            for cve_key, event in telemetry_map.get("cves", {}).items():
                if cve_key == value:  # both are already .upper()
                    match = _telemetry_to_match(value, "cve", event)
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        is_cisa_kev=is_kev, investigation_linked=inv_linked,
                    )
                    findings_created += c; findings_updated += u

    # --- 4. Sigma detections (source-independent, not per-IoC) ---
    if include_sigma:
        sigma_matches = await match_sigma_vs_logs(session, client_id=client_id)
        for match in sigma_matches:
            c, u = await _process_sigma_match(
                session, client_id=client_id, match=match, hunt_id=hunting_job_id
            )
            findings_created += c; findings_updated += u

    # --- 5. Create Alerts for high/critical findings ---
    alerts_created = await _create_alerts_for_high_findings(
        session, client_id=client_id, hunting_job_id=hunting_job_id
    )

    await session.flush()
    logger.info(
        "Correlation complete for client %s hunt %s: iocs=%d created=%d updated=%d alerts=%d",
        client_id, hunting_job_id, len(iocs), findings_created, findings_updated, alerts_created,
    )
    return {
        "findings_created": findings_created,
        "findings_updated": findings_updated,
        "alerts_created": alerts_created,
        "iocs_correlated": len(iocs),
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


async def _process_match(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc: IoC,
    match: MatchResult,
    source_external: str,
    hunt_id: UUID | None,
    repeated_matches: int = 0,
    is_cisa_kev: bool = False,
    investigation_linked: bool = False,
) -> tuple[int, int]:
    """Create or update a CorrelationFinding for one match. Returns (created, updated)."""
    openvas_finding_id = match.openvas_finding_id
    openvas_severity = match.extra.get("severity") if openvas_finding_id else None
    openvas_cve = match.matched_value if match.match_type == "cve" else None

    score, breakdown, severity = calculate_risk_score(
        ioc_confidence=ioc.confidence,
        source_name=source_external,
        enrichment=ioc.enrichment or {},
        openvas_cve=openvas_cve,
        openvas_severity=openvas_severity,
        is_cisa_kev=match.is_cisa_kev or is_cisa_kev,
        asset_criticality=match.asset_criticality,
        source_count=1,
        event_recent=match.is_recent,
        repeated_matches=match.frequency - 1 + repeated_matches,
        investigation_linked=match.investigation_linked or investigation_linked,
    )

    explanation = build_explanation(breakdown, score, severity)
    recommendation = build_recommendation(severity, match.match_type, match.matched_value)
    reasons = extract_reasons(breakdown)
    evidence = build_evidence(
        ioc=ioc,
        match_result=match,
        risk_score=score,
        severity=severity,
        breakdown=breakdown,
        reasons=reasons,
    )
    source_internal = _scoped_source_internal(match.source_internal, hunt_id)

    fingerprint = compute_fingerprint(
        client_id=client_id,
        matched_value=match.matched_value,
        asset_id=match.asset_id,
        match_type=match.match_type,
        dedup_bucket=f"hunt:{hunt_id}" if hunt_id else None,
    )

    # Check by fingerprint first (fastest path for NormalizedEvent findings)
    existing = await find_existing_by_fingerprint(session, fingerprint=fingerprint)

    if existing is None:
        # Fall back to UniqueConstraint-based lookup for legacy paths
        existing = await find_existing_by_unique_constraint(
            session,
            client_id=client_id,
            ioc_id=ioc.id,
            match_type=match.match_type,
            matched_value=match.matched_value,
            source_internal=source_internal,
        )

    if existing:
        update_existing_finding(
            existing,
            frequency=existing.frequency + match.frequency,
            first_seen=match.first_seen,
            last_seen=match.last_seen,
            risk_score=score,
            severity=severity,
            score_breakdown=breakdown,
            explanation=explanation,
            evidence=evidence,
            hunt_id=hunt_id,
        )
        return 0, 1

    finding = CorrelationFinding(
        client_id=client_id,
        hunt_id=hunt_id,
        ioc_id=ioc.id,
        asset_id=match.asset_id,
        telemetry_event_id=match.telemetry_event_id,
        secureworks_alert_id=match.secureworks_alert_id,
        openvas_finding_id=openvas_finding_id,
        match_type=match.match_type,
        matched_value=match.matched_value,
        source_external=source_external,
        source_internal=source_internal,
        confidence=ioc.confidence,
        risk_score=score,
        severity=severity,
        score_breakdown=breakdown,
        explanation=explanation,
        recommendation=recommendation,
        event_ids=match.event_ids[:50] if match.event_ids else None,
        first_seen=match.first_seen,
        last_seen=match.last_seen,
        frequency=match.frequency,
        evidence=evidence,
        fingerprint=fingerprint,
    )

    try:
        session.add(finding)
        await session.flush()
        await _try_auto_map_correlation_finding(session, finding)
    except IntegrityError:
        await session.rollback()
        logger.debug(
            "Duplicate finding skipped: %s / %s / %s",
            client_id, match.match_type, match.matched_value,
        )
        return 0, 0

    return 1, 0


def _scoped_source_internal(source_internal: str, hunt_id: UUID | None) -> str:
    if not hunt_id:
        return source_internal
    return f"{source_internal}:hunt:{hunt_id}"


async def _process_sigma_match(
    session: AsyncSession,
    *,
    client_id: UUID,
    match: MatchResult,
    hunt_id: UUID | None,
) -> tuple[int, int]:
    """Store a Sigma detection as a CorrelationFinding (no IoC link)."""
    score, breakdown, severity = calculate_risk_score(
        ioc_confidence=70,
        source_name="sigma",
        sigma_matched=True,
        asset_criticality=match.asset_criticality,
        event_recent=True,
    )
    explanation = build_explanation(breakdown, score, severity)
    recommendation = build_recommendation(severity, "sigma", match.matched_value)
    fingerprint = compute_fingerprint(
        client_id=client_id,
        matched_value=match.matched_value,
        asset_id=match.asset_id,
        match_type="sigma",
        dedup_bucket=f"hunt:{hunt_id}" if hunt_id else None,
    )

    existing = await find_existing_by_fingerprint(session, fingerprint=fingerprint)
    if existing:
        return 0, 1

    finding = CorrelationFinding(
        client_id=client_id,
        hunt_id=hunt_id,
        ioc_id=None,
        match_type="sigma",
        matched_value=match.matched_value,
        source_external="sigma",
        source_internal=_scoped_source_internal(match.source_internal, hunt_id),
        confidence=70,
        risk_score=score,
        severity=severity,
        score_breakdown=breakdown,
        explanation=explanation,
        recommendation=recommendation,
        event_ids=match.event_ids[:10] if match.event_ids else None,
        frequency=1,
        evidence={
            "sigma": match.extra,
            "scoring": {"risk_score": score, "severity": severity, "breakdown": breakdown},
        },
        fingerprint=fingerprint,
    )
    try:
        session.add(finding)
        await session.flush()
    except IntegrityError:
        await session.rollback()
        return 0, 0

    return 1, 0


async def _create_alerts_for_high_findings(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None,
) -> int:
    """Create minimal Alert rows for any unflagged high/critical findings."""
    stmt = select(CorrelationFinding).where(
        CorrelationFinding.client_id == client_id,
        CorrelationFinding.severity.in_(["high", "critical"]),
    )
    if hunting_job_id is not None:
        stmt = stmt.where(CorrelationFinding.hunt_id == hunting_job_id)
    findings = list((await session.execute(stmt)).scalars().all())

    created = 0
    for finding in findings:
        if not await _alert_exists_for_finding(session, finding):
            alert_created = await _create_minimal_alert(session, finding, hunting_job_id)
            if alert_created:
                created += 1

    return created


async def _alert_exists_for_finding(session: AsyncSession, finding: CorrelationFinding) -> bool:
    """Return True if a non-false-positive alert already exists for this finding."""
    fingerprint = alert_fingerprint(
        client_id=finding.client_id,
        correlation_finding_id=finding.id,
        matched_value=finding.matched_value,
        severity=finding.severity,
    )
    fingerprint_stmt = select(Alert).where(
        Alert.client_id == finding.client_id,
        Alert.fingerprint == fingerprint,
        Alert.status != AlertStatus.FALSE_POSITIVE,
    )
    if (await session.execute(fingerprint_stmt)).scalar_one_or_none() is not None:
        return True
    if not finding.ioc_id:
        return False

    stmt = select(Alert).where(
        Alert.client_id == finding.client_id,
        Alert.status != AlertStatus.FALSE_POSITIVE,
    )
    if finding.asset_id:
        stmt = stmt.where(Alert.asset_id == finding.asset_id)

    # Use the finding's matched_value in the title as a loose dedup
    alerts = list((await session.execute(stmt)).scalars().all())
    title_fragment = finding.matched_value
    return any(title_fragment in (a.title or "") for a in alerts)


async def _create_minimal_alert(
    session: AsyncSession,
    finding: CorrelationFinding,
    hunting_job_id: UUID | None,
) -> bool:
    """Create a minimal Alert from a high/critical finding."""
    ioc = finding.ioc
    match_type_label = finding.match_type.upper()
    title = (
        f"{match_type_label} {finding.matched_value} correlated in client environment"
    )
    try:
        severity = Severity(finding.severity)
    except ValueError:
        severity = Severity.HIGH

    alert = Alert(
        client_id=finding.client_id,
        hunting_job_id=hunting_job_id,
        asset_id=finding.asset_id,
        severity=severity,
        status=AlertStatus.OPEN,
        title=title,
        description=finding.explanation,
        mitre_technique_id=None,
        recommended_action=finding.recommendation,
        evidence_summary=finding.evidence,
        fingerprint=alert_fingerprint(
            client_id=finding.client_id,
            correlation_finding_id=finding.id,
            matched_value=finding.matched_value,
            severity=finding.severity,
        ),
    )
    if ioc:
        alert.iocs = [ioc]

    try:
        session.add(alert)
        await session.flush()
        await _try_auto_map_alert(session, alert)
    except IntegrityError:
        await session.rollback()
        return False

    client_obj = (
        await session.execute(
            select(Client).where(Client.id == finding.client_id)
        )
    ).scalar_one_or_none()
    await notify_alert_created(session, alert, client_obj)
    return True


async def _try_auto_map_correlation_finding(
    session: AsyncSession,
    finding: CorrelationFinding,
) -> None:
    """Best-effort MITRE mapping hook.

    Mapping failures must not block core correlation output or alert creation.
    """
    try:
        from backend.services.mitre.mapping import auto_map_correlation_finding

        await auto_map_correlation_finding(session, finding)
    except Exception as exc:
        logger.warning("Automatic MITRE mapping skipped for finding %s: %s", finding.id, exc)


async def _try_auto_map_alert(session: AsyncSession, alert: Alert) -> None:
    """Best-effort MITRE mapping hook for alerts created from correlation."""
    try:
        from backend.services.mitre.mapping import auto_map_alert

        await auto_map_alert(session, alert)
    except Exception as exc:
        logger.warning("Automatic MITRE mapping skipped for alert %s: %s", alert.id, exc)


# ---------------------------------------------------------------------------
# Data loaders
# ---------------------------------------------------------------------------


async def _load_active_iocs(session: AsyncSession, hunting_job_id: UUID | None = None) -> list[IoC]:
    stmt = select(IoC).where(IoC.is_active == True)  # noqa: E712
    if hunting_job_id is not None:
        stmt = stmt.where(
            or_(
                IoC.hunting_job_id == hunting_job_id,
                IoC.id.in_(
                    select(hunt_ioc_links.c.ioc_id).where(
                        hunt_ioc_links.c.hunting_job_id == hunting_job_id
                    )
                ),
            )
        )
    return list((await session.execute(stmt)).scalars().all())


async def _load_sw_alerts(session: AsyncSession, client_id: UUID) -> list[SecureworksAlert]:
    stmt = select(SecureworksAlert).where(SecureworksAlert.client_id == client_id)
    return list((await session.execute(stmt)).scalars().all())


async def _load_sw_investigations(
    session: AsyncSession, client_id: UUID
) -> list[SecureworksInvestigation]:
    stmt = select(SecureworksInvestigation).where(
        SecureworksInvestigation.client_id == client_id
    )
    return list((await session.execute(stmt)).scalars().all())


async def _load_telemetry(
    session: AsyncSession, client_id: UUID
) -> list[InternalTelemetryEvent]:
    stmt = select(InternalTelemetryEvent).where(
        InternalTelemetryEvent.client_id == client_id
    )
    return list((await session.execute(stmt)).scalars().all())


def _extract_cves_from_investigations(investigations: list[SecureworksInvestigation]) -> set[str]:
    cves: set[str] = set()
    for inv in investigations:
        text = f"{inv.description or ''} {inv.key_findings or ''}"
        cves.update(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE))
    return {c.upper() for c in cves}


# ---------------------------------------------------------------------------
# Normalisers & legacy map builders
# ---------------------------------------------------------------------------


def _normalize_ip(ip: str | None) -> str | None:
    return ip.strip().lower() if ip else None


def _normalize_domain(domain: str | None) -> str | None:
    return domain.strip().lower().rstrip(".") if domain else None


def _normalize_hash(h: str | None) -> str | None:
    return h.strip().lower() if h else None


def _normalize_url(url: str | None) -> str | None:
    return url.strip().lower().rstrip("/") if url else None


def _normalize_email(email: str | None) -> str | None:
    return email.strip().lower() if email else None


def _build_sw_alert_map(sw_alerts: list[SecureworksAlert]) -> dict[str, dict]:
    result: dict[str, dict] = {"ips": {}, "domains": {}, "hashes": {}, "urls": {}, "emails": {}}
    for alert in sw_alerts:
        raw = alert.raw_data or {}
        for event in raw.get("events") or []:
            for entity in event.get("entities") or []:
                etype = entity.get("__typename", "")

                # IPs — from endpoint ipAddresses list and network traffic fields
                for ip in (entity.get("ipAddresses") or []):
                    if ip:
                        result["ips"][ip] = alert
                for field_name in ("sourceIp", "destinationIp"):
                    ip = entity.get(field_name)
                    if ip:
                        result["ips"][ip] = alert

                # Domains — ONLY AlertEntityDomain; prevents process names leaking in
                if etype == "AlertEntityDomain":
                    domain = entity.get("name")
                    if domain:
                        result["domains"][domain] = alert

                # File hashes
                for h_field in ("sha256", "sha1", "md5"):
                    h = entity.get(h_field)
                    if h:
                        result["hashes"][h] = alert

                # URLs
                if etype == "AlertEntityUrl":
                    url = entity.get("url")
                    if url:
                        result["urls"][url] = alert

                # Email addresses from user entities
                if etype == "AlertEntityUser":
                    email = entity.get("emailAddress")
                    if email:
                        result["emails"][email.lower()] = alert

    return result


def _build_telemetry_map(events: list[InternalTelemetryEvent]) -> dict[str, dict]:
    result: dict[str, dict] = {"ips": {}, "domains": {}, "hashes": {}, "urls": {}, "cves": {}, "emails": {}}
    for ev in events:
        if ev.src_ip:
            result["ips"][ev.src_ip] = ev
        if ev.dst_ip:
            result["ips"][ev.dst_ip] = ev
        if ev.domain:
            result["domains"][ev.domain] = ev
        if ev.file_hash:
            result["hashes"][ev.file_hash] = ev
        if ev.url:
            result["urls"][ev.url] = ev
        if ev.cve_id:
            result["cves"][ev.cve_id.upper()] = ev
        # username field stores emailAddress when source is Secureworks
        if ev.username and "@" in ev.username:
            result["emails"][ev.username.lower()] = ev
    return result


def _sw_alert_to_match(
    value: str,
    match_type: str,
    sw_alert: SecureworksAlert,
    session: AsyncSession,
    client_id: UUID,
) -> MatchResult:
    return MatchResult(
        matched_value=value,
        match_type=match_type,
        source_internal=f"secureworks_alert:{sw_alert.secureworks_alert_id}",
        asset_id=None,
        asset_criticality=None,
        event_ids=[],
        first_seen=sw_alert.event_time,
        last_seen=sw_alert.event_time,
        frequency=1,
        is_recent=_is_recent_dt(sw_alert.event_time),
        secureworks_alert_id=sw_alert.id,
    )


def _telemetry_to_match(
    value: str,
    match_type: str,
    event: InternalTelemetryEvent,
) -> MatchResult:
    return MatchResult(
        matched_value=value,
        match_type=match_type,
        source_internal=f"telemetry:{event.id}",
        asset_id=event.asset_id if hasattr(event, "asset_id") else None,
        asset_criticality=None,
        event_ids=[str(event.id)],
        first_seen=event.timestamp if hasattr(event, "timestamp") else None,
        last_seen=event.timestamp if hasattr(event, "timestamp") else None,
        frequency=1,
        is_recent=_is_recent_dt(event.timestamp if hasattr(event, "timestamp") else None),
        telemetry_event_id=event.id,
    )


def _is_recent_dt(dt: datetime | None) -> bool:
    if not dt:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - dt < timedelta(hours=24)
