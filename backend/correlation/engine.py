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
  f. Creates an Alert for high/critical findings after behavioral correlation.

backward compatibility:
  services/correlation_engine.py delegates here.
  Existing Celery tasks and routes continue to work unchanged.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.associations import hunt_ioc_links
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.correlation import CorrelationFinding
from backend.models.enums import AlertStatus, AssetCriticality, Severity
from backend.models.ioc import IoC
from backend.models.normalized import NormalizedEvent, NormalizedObservable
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
from backend.services.risk_scoring import score_correlation_evidence

logger = logging.getLogger(__name__)

_HASH_IOC_TYPES = {"md5", "sha1", "sha256"}
_COMPATIBLE_OBSERVABLE_TYPES = {
    "ip": {"ip", "ipv4", "ipv6", "ip_address"},
    "domain": {"domain", "hostname", "url", "url_host"},
    "url": {"url", "domain", "hostname", "url_host"},
    "hash": {"hash", "md5", "sha1", "sha256"},
    "email": {"email"},
    "cve": {"cve"},
}


def _canonical_ioc_type(ioc_type: str) -> str:
    normalized = str(ioc_type or "").strip().lower()
    return "hash" if normalized in _HASH_IOC_TYPES else normalized


def _has_compatible_observable(ioc_type: str, available_types: set[str]) -> bool:
    compatible = _COMPATIBLE_OBSERVABLE_TYPES.get(_canonical_ioc_type(ioc_type), {ioc_type})
    return bool(compatible & available_types)


async def _observable_type_counts(session: AsyncSession, client_id: UUID) -> dict[str, int]:
    try:
        result = await session.execute(
            select(
                func.lower(NormalizedObservable.observable_type),
                func.count(NormalizedObservable.id),
            )
            .where(NormalizedObservable.client_id == client_id)
            .group_by(func.lower(NormalizedObservable.observable_type))
        )
        rows = result.all()
        if hasattr(rows, "__await__"):
            close = getattr(rows, "close", None)
            if callable(close):
                close()
            return {}
        return {str(observable_type): int(count) for observable_type, count in rows}
    except Exception as exc:
        logger.debug("Unable to count normalized observable types for client %s: %s", client_id, exc)
        return {}


async def _normalized_event_signal_counts(session: AsyncSession, client_id: UUID) -> dict[str, int]:
    empty = {"ip": 0, "domain": 0, "url": 0, "hash": 0, "email": 0, "cve": 0}
    try:
        result = await session.execute(
            select(
                func.count(NormalizedEvent.id)
                .filter(or_(NormalizedEvent.source_ip.is_not(None), NormalizedEvent.destination_ip.is_not(None)))
                .label("ip"),
                func.count(NormalizedEvent.domain).label("domain"),
                func.count(NormalizedEvent.url).label("url"),
                func.count(NormalizedEvent.file_hash).label("hash"),
                func.count(NormalizedEvent.user_name).label("email"),
            ).where(NormalizedEvent.client_id == client_id)
        )
        row = result.one()
        if hasattr(row, "__await__"):
            close = getattr(row, "close", None)
            if callable(close):
                close()
            return empty
        return {
            "ip": int(row.ip or 0),
            "domain": int(row.domain or 0),
            "url": int(row.url or 0),
            "hash": int(row.hash or 0),
            "email": int(row.email or 0),
            "cve": 0,
        }
    except Exception as exc:
        logger.debug("Unable to count normalized event signals for client %s: %s", client_id, exc)
        return empty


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
) -> dict[str, Any]:
    """Run full correlation for a client.

    Returns a dict with finding/alert counts:
        {"findings_created": N, "findings_updated": N, "alerts_created": N}
    """
    if iocs is None:
        iocs = await _load_active_iocs(session, hunting_job_id=hunting_job_id)
    else:
        iocs = [ioc for ioc in iocs if getattr(ioc, "is_active", True)]

    if not iocs:
        if hunting_job_id is None:
            logger.info(
                "No active IoCs — skipping unscoped correlation for client %s",
                client_id,
            )
            return {"findings_created": 0, "findings_updated": 0, "alerts_created": 0, "iocs_correlated": 0}

        logger.info(
            "No active IoCs — running behavioral correlation only for client %s hunt %s",
            client_id,
            hunting_job_id,
        )
        mitre_findings = await _correlate_mitre_techniques(
            session, client_id=client_id, hunting_job_id=hunting_job_id
        )
        alerts_created = await _create_alerts_for_high_findings(
            session, client_id=client_id, hunting_job_id=hunting_job_id
        )
        identity_findings = await _correlate_identity_alerts(
            session, client_id=client_id, hunting_job_id=hunting_job_id
        )
        await session.flush()
        return {
            "findings_created": mitre_findings + identity_findings,
            "findings_updated": 0,
            "alerts_created": alerts_created,
            "iocs_correlated": 0,
            "matches_by_type": {},
            "ioc_types": {},
            "normalized_observable_types": await _observable_type_counts(session, client_id),
            "normalized_event_signals": await _normalized_event_signal_counts(session, client_id),
            "skipped_normalized_ioc_types": [],
            "zero_match_reason": None if mitre_findings or identity_findings else (
                "0 matches because no active IoCs were available and no behavioral MITRE or identity correlation matched."
            ),
            "mitre_findings": mitre_findings,
            "identity_findings": identity_findings,
        }

    ioc_type_counts = Counter(ioc.type.value for ioc in iocs)
    observable_counts = await _observable_type_counts(session, client_id)
    available_observable_types = set(observable_counts)
    event_signal_counts = await _normalized_event_signal_counts(session, client_id)
    skip_normalized_types = {
        ioc_type
        for ioc_type in ioc_type_counts
        if not _has_compatible_observable(ioc_type, available_observable_types)
        and event_signal_counts.get(_canonical_ioc_type(ioc_type), 0) == 0
    }

    logger.info(
        "Correlation starting for client %s hunt %s: iocs=%d ioc_types=%s "
        "normalized_observable_types=%s normalized_event_signals=%s "
        "skip_normalized_for_ioc_types=%s sample=%s",
        client_id,
        hunting_job_id,
        len(iocs),
        dict(sorted(ioc_type_counts.items())),
        dict(sorted(observable_counts.items())),
        dict(sorted(event_signal_counts.items())),
        sorted(skip_normalized_types),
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
    matches_by_ioc_type: Counter[str] = Counter()

    for ioc in iocs:
        ioc_type = ioc.type.value
        value = ioc.value_normalized.strip().lower()
        source_name = ioc.source_type or "default"
        is_kev = ioc_type == "cve" and value.upper() in cisa_kev_set
        inv_linked = ioc_type == "cve" and value.upper() in investigation_cves

        # --- 1. NormalizedEvent matches ---
        try:
            norm_matches = await match_ioc_vs_events(
                session,
                client_id=client_id,
                ioc=ioc,
                skip_normalized=ioc_type in skip_normalized_types,
            )
        except Exception as exc:
            logger.warning("NormalizedEvent matcher failed for IoC %s: %s", ioc.id, exc)
            norm_matches = []

        for match in norm_matches:
            matches_by_ioc_type[ioc_type] += 1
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
                    matches_by_ioc_type[ioc_type] += 1
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for ip_key, event in telemetry_map.get("ips", {}).items():
                if _normalize_ip(ip_key) == value:
                    match = _telemetry_to_match(value, "ip", event)
                    matches_by_ioc_type[ioc_type] += 1
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                    )
                    findings_created += c; findings_updated += u

        elif ioc_type == "domain":
            for domain_key, sw_alert in sw_alert_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    match = _sw_alert_to_match(value, "domain", sw_alert, session, client_id)
                    matches_by_ioc_type[ioc_type] += 1
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for domain_key, event in telemetry_map.get("domains", {}).items():
                if _normalize_domain(domain_key) == value:
                    match = _telemetry_to_match(value, "domain", event)
                    matches_by_ioc_type[ioc_type] += 1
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
                    matches_by_ioc_type[ioc_type] += 1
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
                    matches_by_ioc_type[ioc_type] += 1
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for url_key, event in telemetry_map.get("urls", {}).items():
                if _normalize_url(url_key) == norm_url:
                    match = _telemetry_to_match(value, "url", event)
                    matches_by_ioc_type[ioc_type] += 1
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
                    matches_by_ioc_type[ioc_type] += 1
                    c, u = await _process_match(
                        session, client_id=client_id, ioc=ioc, match=match,
                        source_external=source_name, hunt_id=hunting_job_id,
                        investigation_linked=bool(sw_investigations),
                    )
                    findings_created += c; findings_updated += u

            for email_key, event in telemetry_map.get("emails", {}).items():
                if _normalize_email(email_key) == norm_email:
                    match = _telemetry_to_match(value, "email", event)
                    matches_by_ioc_type[ioc_type] += 1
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
                matches_by_ioc_type[ioc_type] += 1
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
                    matches_by_ioc_type[ioc_type] += 1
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

    # --- 5. MITRE technique correlation ---
    # Correlate the hunt's intended MITRE techniques against techniques the
    # client's own data exhibits (normalized 'mitre' observables, mostly from
    # Secureworks detections). This is real behavioral correlation even when no
    # OSINT IoC overlaps the client environment (IoC overlap can be 0 yet the
    # client clearly shows the hunted technique). High/critical MITRE findings
    # are promoted to client-visible alerts below.
    mitre_findings = await _correlate_mitre_techniques(
        session, client_id=client_id, hunting_job_id=hunting_job_id
    )
    findings_created += mitre_findings

    # --- 6. Create Alerts for high/critical findings ---
    alerts_created = await _create_alerts_for_high_findings(
        session, client_id=client_id, hunting_job_id=hunting_job_id
    )

    # --- 7. Identity-compromise correlation ---
    # Group corroborating client identity alerts (stolen credential + impossible
    # travel for the same user) into a single CorrelationFinding so likely
    # account-compromise surfaces in the Correlations view even when no OSINT IoC
    # matches. Runs AFTER alert creation so it does NOT spawn duplicate alerts —
    # the underlying T1078 identity alerts already exist.
    identity_findings = await _correlate_identity_alerts(
        session, client_id=client_id, hunting_job_id=hunting_job_id
    )
    findings_created += identity_findings

    await session.flush()
    zero_match_reason = None
    if findings_created == 0 and findings_updated == 0:
        zero_match_reason = (
            "0 matches because no scoped IoC values overlapped client "
            "normalized observables, normalized events, legacy telemetry, vulnerabilities, or ES fallback logs."
        )
        logger.info(
            "Correlation zero-match explanation for client %s hunt %s: %s "
            "ioc_types=%s normalized_observable_types=%s normalized_event_signals=%s "
            "skip_normalized_for_ioc_types=%s",
            client_id,
            hunting_job_id,
            zero_match_reason,
            dict(sorted(ioc_type_counts.items())),
            dict(sorted(observable_counts.items())),
            dict(sorted(event_signal_counts.items())),
            sorted(skip_normalized_types),
        )
    logger.info(
        "Correlation complete for client %s hunt %s: iocs=%d created=%d updated=%d alerts=%d matches_by_type=%s",
        client_id,
        hunting_job_id,
        len(iocs),
        findings_created,
        findings_updated,
        alerts_created,
        dict(sorted(matches_by_ioc_type.items())),
    )
    return {
        "findings_created": findings_created,
        "findings_updated": findings_updated,
        "alerts_created": alerts_created,
        "iocs_correlated": len(iocs),
        "matches_by_type": dict(sorted(matches_by_ioc_type.items())),
        "ioc_types": dict(sorted(ioc_type_counts.items())),
        "normalized_observable_types": dict(sorted(observable_counts.items())),
        "normalized_event_signals": dict(sorted(event_signal_counts.items())),
        "skipped_normalized_ioc_types": sorted(skip_normalized_types),
        "zero_match_reason": zero_match_reason,
        "mitre_findings": mitre_findings,
        "identity_findings": identity_findings,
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
        await _try_auto_map_correlation_finding(session, existing)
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
        await _try_auto_map_correlation_finding(session, existing)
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
        await _try_auto_map_correlation_finding(session, finding)
    except IntegrityError:
        await session.rollback()
        return 0, 0

    return 1, 0


def _identity_alert_username(title: str | None) -> str | None:
    """Pull the account name from a Secureworks identity alert title."""
    m = re.search(r"for user (\S+)", title or "", re.IGNORECASE)
    if m:
        return m.group(1).strip().lower()
    m = re.search(r"\(([^)]+)\)\s*$", title or "")
    return m.group(1).strip().lower() if m else None


# Account-takeover signals recognised by detection title across identity
# sources (Secureworks Taegis, Azure AD/Entra, Okta, Google Workspace, …) so
# compromise surfaces even when the source doesn't tag a MITRE technique. All
# map to MITRE T1078 (Valid Accounts).
_HIGH_VALUE_IDENTITY_SIGNALS = {
    "stolen_credential", "impossible_travel", "account_takeover", "mfa_abuse",
}
# Title substrings used to pre-filter candidate alerts in SQL (Python
# classification via _identity_signal is authoritative).
_IDENTITY_TITLE_TERMS = (
    "stolen", "impossible travel", "credential theft", "compromised credential",
    "leaked credential", "account takeover", "account compromise", "suspicious sign",
    "anomalous sign", "anomalous login", "risky sign", "mfa fatigue", "mfa bombing",
    "prompt bombing", "push fatigue", "mfa interception", "unseen ip",
)


def _identity_signal(title: str) -> str | None:
    """Classify an alert title into an account-takeover signal (MITRE T1078)."""
    t = (title or "").lower()
    if ("stolen" in t and "credential" in t) or "credential theft" in t \
            or "compromised credential" in t or "leaked credential" in t:
        return "stolen_credential"
    if "impossible travel" in t:
        return "impossible_travel"
    if any(p in t for p in ("account takeover", "account compromise", "suspicious sign",
                            "anomalous sign", "anomalous login", "risky sign")):
        return "account_takeover"
    if any(p in t for p in ("mfa fatigue", "mfa bombing", "prompt bombing",
                            "push fatigue", "mfa interception")):
        return "mfa_abuse"
    if "unseen ip" in t:
        return "unseen_ip"
    return None


async def _correlate_identity_alerts(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None,
    window_days: int = 30,
) -> int:
    """Correlate the client's own identity alerts into per-user findings.

    Secureworks reports identity anomalies (stolen credential, impossible travel,
    unseen-IP login) as separate low-context detections. This groups them by
    account and raises a CorrelationFinding when an account shows a high-value
    signal — CRITICAL when both stolen-credential AND impossible-travel
    corroborate (a likely compromised account), HIGH otherwise. Deduped per
    user per hunt via fingerprint so re-runs update rather than duplicate.
    """
    since = datetime.now(timezone.utc) - timedelta(days=window_days)
    # Match on the signal itself (title) OR an existing T1078 tag, so this works
    # for any client/connector — not only sources that pre-tag MITRE techniques.
    title_filters = [Alert.title.ilike(f"%{term}%") for term in _IDENTITY_TITLE_TERMS]
    rows = list((await session.execute(
        select(Alert).where(
            Alert.client_id == client_id,
            Alert.created_at >= since,
            or_(Alert.mitre_technique_id == "T1078", *title_filters),
        )
    )).scalars().all())

    by_user: dict[str, dict[str, Any]] = {}
    for alert in rows:
        user = _identity_alert_username(alert.title)
        signal = _identity_signal(alert.title or "")
        if not user or signal is None:
            continue
        info = by_user.setdefault(
            user,
            {"signals": set(), "alerts": [], "first": alert.created_at, "last": alert.created_at},
        )
        info["signals"].add(signal)
        info["alerts"].append(alert)
        if alert.created_at:
            info["first"] = min(info["first"], alert.created_at)
            info["last"] = max(info["last"], alert.created_at)

    created = 0
    for user, info in by_user.items():
        signals: set[str] = info["signals"]
        high_value = signals & _HIGH_VALUE_IDENTITY_SIGNALS
        if not high_value:
            continue  # unseen-IP login alone is noise — needs a real compromise signal
        alerts = info["alerts"]
        # Evidence-based scoring (see docs/identity_compromise_scoring.md).
        #   S = distinct STRONG signal types, A = grouped alert count,
        #   U = unseen-IP supporting signal present.
        S = len(high_value)
        A = len(alerts)
        U = 1 if "unseen_ip" in signals else 0
        corroborated = S >= 2  # ≥2 distinct strong signals = likely compromise
        severity = "critical" if corroborated else "high"
        # Risk: corroboration sets the band, volume + supporting signal tune within it.
        if corroborated:
            risk_score = min(100, 85 + 5 * (S - 2) + min(10, 2 * (A - S)) + 3 * U)
        else:
            risk_score = min(80, 65 + min(13, 2 * (A - 1)) + 3 * U)
        # Confidence rises with independent corroboration and observation volume.
        confidence = max(60, min(99, 60 + 12 * (S - 1) + min(12, 3 * A) + 3 * U))
        signal_label = ", ".join(s.replace("_", " ") for s in sorted(signals))
        explanation = (
            f"Account '{user}' triggered {len(alerts)} identity alert(s) "
            f"({signal_label}) — MITRE T1078 (Valid Accounts). "
            + (
                "Multiple corroborating account-compromise indicators — treat as a "
                "likely compromised account."
                if corroborated
                else "Anomalous valid-account activity warranting review."
            )
        )
        recommendation = (
            f"Reset {user}'s password, revoke active sessions, verify MFA enrollment, "
            "and review recent sign-in locations and inbox/forwarding-rule changes."
        )
        evidence = {
            "account": user,
            "mitre_technique": "T1078",
            "signal_types": sorted(signals),
            "alert_count": len(alerts),
            "alerts": [
                {
                    "id": str(a.id),
                    "title": a.title,
                    "at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in alerts[:25]
            ],
        }
        fingerprint = compute_fingerprint(
            client_id=client_id,
            matched_value=user,
            asset_id=None,
            match_type="identity_compromise",
            dedup_bucket=f"hunt:{hunting_job_id}" if hunting_job_id else None,
        )
        existing = await find_existing_by_fingerprint(session, fingerprint=fingerprint)
        if existing is not None:
            existing.severity = severity
            existing.risk_score = risk_score
            existing.confidence = confidence
            existing.frequency = len(alerts)
            existing.first_seen = info["first"]
            existing.last_seen = info["last"]
            existing.explanation = explanation
            existing.recommendation = recommendation
            existing.evidence = evidence
            await _try_auto_map_correlation_finding(session, existing)
            await _try_identity_enrichment(session, existing)
            continue
        finding = CorrelationFinding(
            client_id=client_id,
            hunt_id=hunting_job_id,
            match_type="identity_compromise",
            matched_value=user,
            source_external="secureworks",
            source_internal=f"identity:{user}",
            confidence=confidence,
            risk_score=risk_score,
            severity=severity,
            explanation=explanation,
            recommendation=recommendation,
            evidence=evidence,
            fingerprint=fingerprint,
            first_seen=info["first"],
            last_seen=info["last"],
            frequency=len(alerts),
        )
        session.add(finding)
        await session.flush()
        await _try_auto_map_correlation_finding(session, finding)
        await _try_identity_enrichment(session, finding)
        created += 1
    return created


_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


async def _hunt_mitre_techniques(session: AsyncSession, hunting_job_id: UUID) -> set[str]:
    """Collect the MITRE techniques this hunt targets, from its Threat row and
    its job params (hypothesis techniques). Uppercased + format-validated."""
    from backend.models.hunting_job import HuntingJob
    from backend.models.threat import Threat

    techniques: set[str] = set()

    threat_lists = (
        await session.execute(
            select(Threat.mitre_techniques).where(Threat.hunting_job_id == hunting_job_id)
        )
    ).scalars().all()
    for techs in threat_lists:
        for t in (techs or []):
            techniques.add(str(t).strip().upper())

    params = await session.scalar(
        select(HuntingJob.params).where(HuntingJob.id == hunting_job_id)
    )
    if isinstance(params, dict):
        for key in ("hypothesis_mitre_techniques", "hypothesis_mitre"):
            val = params.get(key)
            if isinstance(val, str):
                techniques.add(val.strip().upper())
            elif isinstance(val, (list, tuple)):
                for t in val:
                    techniques.add(str(t).strip().upper())

    return {t for t in techniques if _MITRE_TECHNIQUE_RE.match(t)}


async def _correlate_mitre_techniques(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None,
) -> int:
    """Correlate the hunt's MITRE techniques against techniques the client's own
    data exhibits (normalized 'mitre' observables, primarily from Secureworks
    detections). Creates one CorrelationFinding per technique present on BOTH
    sides — behavioral correlation that does NOT require any OSINT IoC overlap.

    Deduped per hunt via fingerprint, so re-running a hunt updates rather than
    duplicates. High/critical results are later promoted to Alert rows.
    """
    if hunting_job_id is None:
        return 0

    await session.flush()

    from backend.models.hunting_job import HuntingJob

    hunt_techniques = await _hunt_mitre_techniques(session, hunting_job_id)
    if not hunt_techniques:
        return 0

    observed_rows = (
        await session.execute(
            select(NormalizedObservable.observable_value, func.count())
            .where(
                NormalizedObservable.client_id == client_id,
                NormalizedObservable.observable_type == "mitre",
            )
            .group_by(NormalizedObservable.observable_value)
        )
    ).all()
    observed: dict[str, int] = {}
    for value, count in observed_rows:
        key = str(value or "").strip().upper()
        if key:
            observed[key] = observed.get(key, 0) + int(count or 0)
    if not observed:
        return 0

    # Does this hunt target critical-severity hypotheses? (adds the
    # critical_hypothesis weight in the unified scorer.)
    hunt_critical = False
    job_params = await session.scalar(
        select(HuntingJob.params).where(HuntingJob.id == hunting_job_id)
    )
    if isinstance(job_params, dict):
        hunt_critical = str(job_params.get("hypothesis_severity_hint") or "").strip().lower() == "critical"

    created = 0
    now = datetime.now(timezone.utc)
    for technique in sorted(hunt_techniques & set(observed)):
        detections = observed[technique]
        # Unified correlation scoring: same MITRE technique + native Secureworks
        # detection (+ critical hypothesis), with a detection-volume bonus.
        evidence_flags = {"same_mitre", "native_secureworks"}
        if hunt_critical:
            evidence_flags.add("critical_hypothesis")
        score, breakdown, severity = score_correlation_evidence(
            evidence_flags, volume=detections * 4
        )
        explanation = (
            f"Hunt technique {technique} matches {detections} client detection(s) "
            f"tagged {technique} (MITRE ATT&CK behavioral correlation). No OSINT "
            "IoC overlap was required — the client's own telemetry exhibits the "
            "hunted technique."
        )
        recommendation = (
            f"Review MITRE ATT&CK {technique} activity in the client environment, "
            "scope the affected assets/users, and confirm whether the detections "
            "are part of the same activity."
        )
        evidence = {
            "mitre_technique": technique,
            "match_type": "mitre_technique",
            "client_detections": detections,
            "source": "secureworks_normalized_observables",
        }
        fingerprint = compute_fingerprint(
            client_id=client_id,
            matched_value=technique,
            asset_id=None,
            match_type="mitre_technique",
            dedup_bucket=f"hunt:{hunting_job_id}",
        )
        existing = await find_existing_by_fingerprint(session, fingerprint=fingerprint)
        if existing is not None:
            existing.severity = severity
            existing.risk_score = score
            existing.confidence = 80
            existing.frequency = detections
            existing.last_seen = now
            existing.explanation = explanation
            existing.recommendation = recommendation
            existing.evidence = evidence
            existing.score_breakdown = breakdown
            await _try_auto_map_correlation_finding(session, existing)
            continue
        finding = CorrelationFinding(
            client_id=client_id,
            hunt_id=hunting_job_id,
            match_type="mitre_technique",
            matched_value=technique,
            source_external="secureworks",
            source_internal=f"mitre:{technique}",
            confidence=80,
            risk_score=score,
            severity=severity,
            score_breakdown=breakdown,
            explanation=explanation,
            recommendation=recommendation,
            evidence=evidence,
            fingerprint=fingerprint,
            first_seen=now,
            last_seen=now,
            frequency=detections,
        )
        session.add(finding)
        await session.flush()
        await _try_auto_map_correlation_finding(session, finding)
        created += 1
    return created


async def _create_alerts_for_high_findings(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None,
) -> int:
    """Create minimal Alert rows for any unflagged high/critical findings."""
    await session.flush()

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
    technique = _mitre_technique_for_finding(finding)
    if technique and finding.hunt_id is not None:
        technique_stmt = select(Alert).where(
            Alert.client_id == finding.client_id,
            Alert.status != AlertStatus.FALSE_POSITIVE,
            Alert.mitre_technique_id == technique,
            Alert.hunting_job_id == finding.hunt_id,
        )
        if finding.asset_id is not None:
            technique_stmt = technique_stmt.where(Alert.asset_id == finding.asset_id)
        if (await session.execute(technique_stmt.limit(1))).scalar_one_or_none() is not None:
            return True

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
    existing_alert = (await session.execute(fingerprint_stmt)).scalar_one_or_none()
    if existing_alert is not None:
        if finding.hunt_id is not None and existing_alert.hunting_job_id is None:
            existing_alert.hunting_job_id = finding.hunt_id
            existing_alert.mitre_technique_id = technique
            existing_alert.title = _alert_title_for_finding(finding, technique)
        return True

    if technique and finding.hunt_id is None:
        technique_stmt = select(Alert).where(
            Alert.client_id == finding.client_id,
            Alert.status != AlertStatus.FALSE_POSITIVE,
            Alert.mitre_technique_id == technique,
        )
        if finding.asset_id is not None:
            technique_stmt = technique_stmt.where(Alert.asset_id == finding.asset_id)
        if (await session.execute(technique_stmt.limit(1))).scalar_one_or_none() is not None:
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


def _mitre_technique_for_finding(finding: CorrelationFinding) -> str | None:
    """Return the primary ATT&CK technique represented by a finding, if any."""
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    candidates = [
        evidence.get("mitre_technique"),
        evidence.get("mitre"),
    ]
    if finding.match_type in {"mitre", "mitre_technique", "pattern_match"}:
        candidates.append(finding.matched_value)
    if isinstance(finding.source_internal, str) and finding.source_internal.startswith("mitre:"):
        candidates.append(finding.source_internal.split(":", 1)[1])

    for candidate in candidates:
        value = str(candidate or "").strip().upper()
        if _MITRE_TECHNIQUE_RE.match(value):
            return value
    return None


def _alert_title_for_finding(finding: CorrelationFinding, technique: str | None) -> str:
    if finding.match_type == "mitre_technique" and technique:
        return f"MITRE {technique} activity correlated in client environment"

    match_type_label = finding.match_type.replace("_", " ").upper()
    return f"{match_type_label} {finding.matched_value} correlated in client environment"


async def _create_minimal_alert(
    session: AsyncSession,
    finding: CorrelationFinding,
    hunting_job_id: UUID | None,
) -> bool:
    """Create a minimal Alert from a high/critical finding."""
    ioc = finding.ioc
    mitre_technique_id = _mitre_technique_for_finding(finding)
    title = _alert_title_for_finding(finding, mitre_technique_id)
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
        mitre_technique_id=mitre_technique_id,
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


async def _try_identity_enrichment(
    session: AsyncSession,
    finding: CorrelationFinding,
) -> None:
    """Best-effort local identity-risk enrichment for identity findings."""
    try:
        from backend.services.enrichment_service import ensure_identity_correlation_enrichment

        await ensure_identity_correlation_enrichment(session, finding)
    except Exception as exc:
        logger.warning("Automatic identity enrichment skipped for finding %s: %s", finding.id, exc)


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
