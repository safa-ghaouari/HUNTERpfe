"""Structured report content builder.

The builder collects already-stored HUNTER evidence for a single report's
client scope. It never invents findings; optional sections are empty when the
corresponding backend data is absent.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from backend.models.associations import hunt_ioc_links
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.correlation import CorrelationFinding
from backend.models.enrichment import EnrichmentResult
from backend.models.ioc import IoC
from backend.models.mitre import AlertMitreMapping, CorrelationMitreMapping
from backend.models.normalized import Vulnerability
from backend.models.report import Report
from backend.models.sigma import SigmaExecution, SigmaMatch
from backend.services.mitre.mapping import sanitize_evidence

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if hasattr(value, "value"):
        return value.value
    return value


def _severity(value: Any) -> str:
    return str(_value(value) or "unknown").lower()


# Correlation finding categories — so the report distinguishes IoC overlap from
# MITRE / behavioral / pattern correlation (0 IoC matches != 0 investigation value).
_IOC_MATCH_TYPES = {"ip", "domain", "url", "hash", "md5", "sha1", "sha256", "email", "cve"}
_CATEGORY_ORDER = ("ioc", "mitre", "behavioral", "pattern", "sigma", "other")
_CATEGORY_LABELS = {
    "ioc": "IoC correlation",
    "mitre": "MITRE technique correlation",
    "behavioral": "Behavioral / identity correlation",
    "pattern": "Pattern correlation",
    "sigma": "Sigma detection correlation",
    "other": "Other correlation",
}

_PUBLIC_MATCH_LABELS = {
    "identity_compromise": "identity-risk detection",
    "mitre_technique": "MITRE technique detection",
    "pattern_match": "attack-pattern detection",
    "sigma": "Sigma detection",
    "ip": "network indicator",
    "domain": "domain indicator",
    "url": "URL indicator",
    "hash": "file hash indicator",
    "md5": "file hash indicator",
    "sha1": "file hash indicator",
    "sha256": "file hash indicator",
    "email": "email indicator",
    "cve": "vulnerability indicator",
}


def _correlation_category(match_type: Any) -> str:
    mt = str(match_type or "").strip().lower()
    if mt == "mitre_technique":
        return "mitre"
    if mt == "identity_compromise":
        return "behavioral"
    if mt == "pattern_match":
        return "pattern"
    if mt == "sigma":
        return "sigma"
    if mt in _IOC_MATCH_TYPES:
        return "ioc"
    return "other"


def _public_match_label(match_type: Any) -> str:
    return _PUBLIC_MATCH_LABELS.get(str(match_type or "").strip().lower(), "security finding")


def _clean_public_text(text: str | None) -> str:
    if not text:
        return ""
    return (
        str(text)
        .replace("IDENTITY COMPROMISE", "Identity compromise")
        .replace("unknown-asset", "environment")
        .replace("127.0.0.1", "the affected host")
        .replace("client environment", "the client environment")
        .replace("the the client environment", "the client environment")
    )


def _top_severity(values: list[str]) -> str:
    if not values:
        return "low"
    return max(values, key=lambda item: _SEVERITY_RANK.get(item, 0))


def _section(key: str, title: str, *, summary: str | None = None, items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "key": key,
        "title": title,
        "summary": summary,
        "items": sanitize_evidence(items or []),
    }


def _risk_reasons(evidence: dict[str, Any] | None) -> list[str]:
    if not isinstance(evidence, dict):
        return []
    reasons = evidence.get("risk_score_reasons") or evidence.get("reasons")
    if isinstance(reasons, list):
        return [str(reason) for reason in reasons[:10]]
    score = evidence.get("score")
    if isinstance(score, dict) and isinstance(score.get("reasons"), list):
        return [str(reason) for reason in score["reasons"][:10]]
    return []


async def build_report_content(session: AsyncSession, report: Report) -> dict[str, Any]:
    """Build client-scoped structured report sections for a report."""
    hunt = report.hunting_job
    client = report.client

    iocs = await _load_iocs(session, report)
    alerts = await _load_alerts(session, report)
    findings = await _load_correlations(session, report)
    assets = await _load_impacted_assets(session, report, alerts, findings)
    vulnerabilities = await _load_vulnerabilities(session, report, assets)
    sigma_matches = await _load_sigma_matches(session, report)
    direct_enrichments = await _load_direct_enrichments(session, report)

    hunt_result = hunt.result_summary or {} if hunt else {}
    alert_severities = [_severity(alert.severity) for alert in alerts]
    finding_severities = [_severity(finding.severity) for finding in findings]
    global_risk = _top_severity(alert_severities + finding_severities)
    max_risk_score = max([int(f.risk_score or 0) for f in findings] + [0])
    ioc_scope_count = int(hunt_result.get("iocs_linked_total") or len(iocs) or 0)

    # Correlation breakdown by type — IoC overlap is only ONE kind of evidence.
    correlation_breakdown = Counter(_correlation_category(f.match_type) for f in findings)
    ioc_findings = correlation_breakdown.get("ioc", 0)
    non_ioc_findings = len(findings) - ioc_findings
    correlation_line = ", ".join(
        f"{correlation_breakdown[k]} {_CATEGORY_LABELS[k].lower()}"
        for k in _CATEGORY_ORDER
        if correlation_breakdown.get(k)
    ) or "no correlation findings"

    recommendations = _build_recommendations(findings, alerts, vulnerabilities, assets)
    executive_summary = (
        f"{client.name} is assessed at {global_risk} risk for this hunt window. "
        f"The report scope contains {len(alerts)} alert(s), {len(findings)} confirmed correlation finding(s), "
        f"and {len(assets)} impacted asset(s)."
    )
    if len(findings) and ioc_findings == 0 and non_ioc_findings:
        executive_summary += (
            " No direct external IoC overlap was found in client telemetry; the detections are based on "
            f"{non_ioc_findings} behavioral, identity, MITRE-technique and/or attack-pattern finding(s)."
        )
    technical_summary = (
        f"Evidence reviewed for this hunt includes {ioc_scope_count} collected indicator(s), "
        f"{len(alerts)} alert(s), {len(findings)} correlation finding(s), "
        f"{len(sigma_matches)} Sigma match(es), and {len(vulnerabilities)} vulnerability finding(s). "
        f"Finding categories: {correlation_line}."
    )
    risk_summary = {
        "global_risk_level": global_risk,
        "max_risk_score": max_risk_score,
        "iocs_total": ioc_scope_count,
        "correlation_findings": len(findings),
        "correlation_breakdown": {k: int(correlation_breakdown.get(k, 0)) for k in _CATEGORY_ORDER if correlation_breakdown.get(k)},
        "alerts": len(alerts),
        "impacted_assets": len(assets),
        "severity_counts": dict(Counter(alert_severities + finding_severities)),
    }

    sections = [
        _section(
            "executive_summary",
            "Executive Summary",
            summary=executive_summary,
            items=[
                {
                    "client_name": client.name,
                    "hunt_name": getattr(hunt, "name", None) or getattr(hunt, "type", None),
                    "global_risk_level": global_risk,
                    "alerts": len(alerts),
                    "findings": len(findings),
                    "iocs_total": ioc_scope_count,
                    "assets_impacted": len(assets),
                    "top_recommendations": [item["title"] for item in recommendations[:5]],
                }
            ],
        ),
        _section(
            "hunt_scope",
            "Hunt Scope",
            items=[
                {
                    "client_id": str(report.client_id),
                    "client_name": client.name,
                    "hunt_id": str(report.hunting_job_id) if report.hunting_job_id else None,
                    "period_start": _value(report.period_start),
                    "period_end": _value(report.period_end),
                    "job_type": _value(getattr(hunt, "type", None)) if hunt else None,
                    "job_status": _value(getattr(hunt, "status", None)) if hunt else None,
                    "sources_processed": hunt_result.get("sources_processed") if hunt else None,
                    "items_processed": hunt_result.get("items_processed") if hunt else None,
                }
            ],
        ),
        _section(
            "threat_summary",
            "Threat Summary",
            items=[
                {
                    "threat_category": (hunt.result_summary or {}).get("theme") if hunt else None,
                    "related_iocs": ioc_scope_count,
                    "confidence": _average([ioc.confidence for ioc in iocs]),
                }
            ],
        ),
        _section("iocs_detected", "IoCs Detected", items=[_ioc_item(ioc) for ioc in iocs]),
        _section(
            "correlation_breakdown",
            "Correlation Breakdown",
            summary=(
                "Findings grouped by correlation type. A low or zero IoC count does "
                "NOT mean low investigation value — MITRE-technique, behavioral and "
                "pattern correlation can be strong even with no OSINT IoC overlap."
            ),
            items=[
                {"category": _CATEGORY_LABELS[k], "findings": int(correlation_breakdown.get(k, 0))}
                for k in _CATEGORY_ORDER
                if correlation_breakdown.get(k)
            ],
        ),
        _section("correlation_results", "Correlation Results", items=[_finding_item(finding) for finding in findings]),
        _section(
            "impacted_assets",
            "Impacted Assets",
            items=[_asset_item(asset, findings, alerts, vulnerabilities) for asset in assets],
        ),
        _section(
            "risk_score_breakdown",
            "Risk Score Breakdown",
            summary=f"Maximum risk score in scope is {max_risk_score}.",
            items=[_risk_item(finding) for finding in findings],
        ),
        _section("alert_triage", "Alert Triage", items=[_alert_item(alert) for alert in alerts]),
        _section("mitre_mapping", "MITRE ATT&CK Mapping", items=_mitre_items(alerts, findings)),
        _section("sigma_evidence", "Sigma Evidence", items=[_sigma_item(match) for match in sigma_matches]),
        _section(
            "enrichment_summary",
            "Enrichment Summary",
            items=_enrichment_items(alerts, findings, direct_enrichments),
        ),
        _section("recommendations", "Recommendations", items=recommendations),
        _section(
            "appendix",
            "Appendix",
            items=[
                {
                    "ioc_count": len(iocs),
                    "correlation_reference_count": len(findings),
                    "alert_reference_count": len(alerts),
                    "sigma_reference_count": len(sigma_matches),
                }
            ],
        ),
    ]

    return {
        "executive_summary": executive_summary,
        "technical_summary": technical_summary,
        "recommendations": recommendations,
        "risk_summary": risk_summary,
        "report_sections": sections,
    }


async def populate_report_content(session: AsyncSession, report: Report) -> Report:
    content = await build_report_content(session, report)
    report.executive_summary = content["executive_summary"]
    report.technical_summary = content["technical_summary"]
    report.recommendations = content["recommendations"]
    report.risk_summary = content["risk_summary"]
    report.report_sections = content["report_sections"]
    if report.review_status in {None, "draft"}:
        report.review_status = "generated"
    return report


async def _load_iocs(session: AsyncSession, report: Report) -> list[IoC]:
    if report.hunting_job_id is None:
        return []
    statement = (
        select(IoC)
        .where(
            or_(
                IoC.hunting_job_id == report.hunting_job_id,
                IoC.id.in_(
                    select(hunt_ioc_links.c.ioc_id).where(
                        hunt_ioc_links.c.hunting_job_id == report.hunting_job_id
                    )
                ),
            )
        )
        .order_by(IoC.last_seen_at.desc())
        .limit(500)
    )
    return list((await session.execute(statement)).scalars().all())


async def _load_alerts(session: AsyncSession, report: Report) -> list[Alert]:
    statement = (
        select(Alert)
        .where(Alert.client_id == report.client_id)
        .options(
            selectinload(Alert.asset),
            selectinload(Alert.iocs),
            selectinload(Alert.mitre_mappings).selectinload(AlertMitreMapping.technique),
            selectinload(Alert.enrichment_results),
        )
        .order_by(Alert.created_at.desc())
        .limit(500)
    )
    if report.hunting_job_id is not None:
        statement = statement.where(Alert.hunting_job_id == report.hunting_job_id)
    return list((await session.execute(statement)).scalars().all())


async def _load_correlations(session: AsyncSession, report: Report) -> list[CorrelationFinding]:
    statement = (
        select(CorrelationFinding)
        .where(CorrelationFinding.client_id == report.client_id)
        .options(
            selectinload(CorrelationFinding.asset),
            selectinload(CorrelationFinding.ioc),
            selectinload(CorrelationFinding.mitre_mappings).selectinload(CorrelationMitreMapping.technique),
            selectinload(CorrelationFinding.enrichment_results),
        )
        .order_by(CorrelationFinding.risk_score.desc())
        .limit(500)
    )
    if report.hunting_job_id is not None:
        statement = statement.where(CorrelationFinding.hunt_id == report.hunting_job_id)
    return list((await session.execute(statement)).scalars().all())


async def _load_impacted_assets(
    session: AsyncSession,
    report: Report,
    alerts: list[Alert],
    findings: list[CorrelationFinding],
) -> list[Asset]:
    asset_ids = {alert.asset_id for alert in alerts if alert.asset_id}
    asset_ids.update(finding.asset_id for finding in findings if finding.asset_id)
    if not asset_ids:
        return []
    statement = select(Asset).where(Asset.client_id == report.client_id, Asset.id.in_(asset_ids))
    return list((await session.execute(statement)).scalars().all())


async def _load_vulnerabilities(session: AsyncSession, report: Report, assets: list[Asset]) -> list[Vulnerability]:
    asset_ids = [asset.id for asset in assets]
    if not asset_ids:
        return []
    statement = (
        select(Vulnerability)
        .where(Vulnerability.client_id == report.client_id, Vulnerability.asset_id.in_(asset_ids))
        .order_by(Vulnerability.severity.desc())
        .limit(500)
    )
    return list((await session.execute(statement)).scalars().all())


async def _load_sigma_matches(session: AsyncSession, report: Report) -> list[SigmaMatch]:
    statement = (
        select(SigmaMatch)
        .where(SigmaMatch.client_id == report.client_id)
        .options(selectinload(SigmaMatch.rule))
        .order_by(SigmaMatch.created_at.desc())
        .limit(250)
    )
    if report.hunting_job_id is not None:
        statement = statement.join(SigmaExecution, SigmaMatch.execution_id == SigmaExecution.id).where(
            SigmaExecution.hunt_id == report.hunting_job_id
        )
    return list((await session.execute(statement)).scalars().all())


async def _load_direct_enrichments(session: AsyncSession, report: Report) -> list[EnrichmentResult]:
    statement = (
        select(EnrichmentResult)
        .where(
            EnrichmentResult.client_id == report.client_id,
            EnrichmentResult.alert_id.is_(None),
            EnrichmentResult.correlation_finding_id.is_(None),
        )
        .order_by(EnrichmentResult.created_at.desc())
        .limit(250)
    )
    return list((await session.execute(statement)).scalars().all())


def _ioc_item(ioc: IoC) -> dict[str, Any]:
    return {
        "value": ioc.value_normalized,
        "type": _value(ioc.type),
        "source": ioc.source_type,
        "severity": _value(ioc.severity),
        "confidence": ioc.confidence,
        "first_seen": _value(ioc.first_seen_at),
        "last_seen": _value(ioc.last_seen_at),
    }


def _finding_item(finding: CorrelationFinding) -> dict[str, Any]:
    return {
        "finding_id": str(finding.id),
        "matched_ioc": finding.matched_value,
        "match_type": finding.match_type,
        "correlation_category": _CATEGORY_LABELS[_correlation_category(finding.match_type)],
        "internal_source": finding.source_internal,
        "external_source": finding.source_external,
        "affected_asset": str(finding.asset_id) if finding.asset_id else None,
        "frequency": finding.frequency,
        "first_seen": _value(finding.first_seen),
        "last_seen": _value(finding.last_seen),
        "risk_score": finding.risk_score,
        "severity": finding.severity,
        "recommendation": finding.recommendation,
    }


def _asset_item(
    asset: Asset,
    findings: list[CorrelationFinding],
    alerts: list[Alert],
    vulnerabilities: list[Vulnerability],
) -> dict[str, Any]:
    asset_findings = [finding for finding in findings if finding.asset_id == asset.id]
    asset_alerts = [alert for alert in alerts if alert.asset_id == asset.id]
    asset_vulns = [vuln for vuln in vulnerabilities if vuln.asset_id == asset.id]
    return {
        "asset_id": str(asset.id),
        "hostname": asset.hostname,
        "ip_address": str(asset.ip_address) if asset.ip_address is not None else None,
        "asset_type": _value(asset.asset_type),
        "criticality": _value(asset.criticality),
        "related_findings": len(asset_findings),
        "related_alerts": len(asset_alerts),
        "vulnerabilities": [
            {
                "cve_id": vuln.cve_id,
                "severity": vuln.severity,
                "cvss_score": vuln.cvss_score,
                "service": vuln.service,
                "port": vuln.port,
            }
            for vuln in asset_vulns[:20]
        ],
    }


def _risk_item(finding: CorrelationFinding) -> dict[str, Any]:
    return {
        "finding_id": str(finding.id),
        "matched_value": finding.matched_value,
        "risk_score": finding.risk_score,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "score_breakdown": sanitize_evidence(finding.score_breakdown),
        "scoring_reasons": _risk_reasons(finding.evidence),
    }


def _alert_item(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": str(alert.id),
        "title": alert.title,
        "severity": _value(alert.severity),
        "status": _value(alert.status),
        "verdict": alert.verdict,
        "confidence_score": alert.confidence_score,
        "recommended_action": alert.recommended_action,
        "asset_id": str(alert.asset_id) if alert.asset_id else None,
    }


def _mitre_items(alerts: list[Alert], findings: list[CorrelationFinding]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for alert in alerts:
        for mapping in alert.mitre_mappings:
            items.append(_mitre_item(mapping, "alert", alert.id))
    for finding in findings:
        for mapping in finding.mitre_mappings:
            items.append(_mitre_item(mapping, "correlation", finding.id))
    return items


def _mitre_item(mapping: AlertMitreMapping | CorrelationMitreMapping, source_type: str, source_id: UUID) -> dict[str, Any]:
    technique = mapping.technique
    return {
        "source_type": source_type,
        "source_id": str(source_id),
        "technique_id": mapping.technique_id,
        "name": technique.name if technique else None,
        "tactic": technique.tactic if technique else None,
        "confidence": mapping.confidence,
        "source": mapping.source,
        "evidence": sanitize_evidence(mapping.evidence),
    }


def _sigma_item(match: SigmaMatch) -> dict[str, Any]:
    return {
        "match_id": str(match.id),
        "rule_title": match.rule.title if match.rule else None,
        "level": match.rule.level if match.rule else None,
        "severity": match.severity,
        "mitre_tags": match.rule.mitre_techniques if match.rule else [],
        "matched_at": _value(match.matched_at),
        "asset_id": str(match.asset_id) if match.asset_id else None,
    }


def _enrichment_items(
    alerts: list[Alert],
    findings: list[CorrelationFinding],
    direct_enrichments: list[EnrichmentResult],
) -> list[dict[str, Any]]:
    results: list[tuple[str, UUID | None, EnrichmentResult]] = []
    for alert in alerts:
        results.extend(("alert", alert.id, result) for result in alert.enrichment_results)
    for finding in findings:
        results.extend(("correlation", finding.id, result) for result in finding.enrichment_results)
    results.extend(("manual", None, result) for result in direct_enrichments)
    return [
        {
            "source_type": source_type,
            "source_id": str(source_id) if source_id else None,
            "observable": result.observable_value,
            "observable_type": result.observable_type,
            "provider": result.provider,
            "status": result.status,
            "malicious": result.malicious,
            "score": result.score,
            "confidence": result.confidence,
            "summary": result.summary,
        }
        for source_type, source_id, result in results
    ]


def _build_recommendations(
    findings: list[CorrelationFinding],
    alerts: list[Alert],
    vulnerabilities: list[Vulnerability],
    assets: list[Asset],
) -> list[dict[str, Any]]:
    recommendations: list[dict[str, Any]] = []
    critical_assets = [asset for asset in assets if _value(asset.criticality) == "critical"]
    critical_or_high_vulns = [vuln for vuln in vulnerabilities if str(vuln.severity or "").lower() in {"critical", "high"}]

    for finding in findings[:10]:
        if finding.recommendation:
            label = _public_match_label(finding.match_type)
            recommendations.append(
                {
                    "priority": 1 if finding.severity in {"critical", "high"} else 2,
                    "title": _clean_public_text(f"Investigate {label}: {finding.matched_value}"),
                    "body": _clean_public_text(finding.recommendation),
                }
            )

    for alert in alerts:
        if alert.recommended_action:
            recommendations.append(
                {
                    "priority": 1 if _severity(alert.severity) in {"critical", "high"} else 2,
                    "title": _clean_public_text(f"Review detection: {alert.title}"),
                    "body": _clean_public_text(alert.recommended_action),
                }
            )

    if critical_or_high_vulns:
        recommendations.append(
            {
                "priority": 1,
                "title": "Prioritize remediation of high-risk vulnerabilities",
                "body": (
                    f"{len(critical_or_high_vulns)} critical/high vulnerability finding(s) affect impacted assets. "
                    "Patch exposed services, restrict access, and validate exploit indicators in logs."
                ),
            }
        )

    if critical_assets:
        recommendations.append(
            {
                "priority": 1,
                "title": "Treat findings on critical assets as high priority",
                "body": (
                    f"{len(critical_assets)} impacted asset(s) are marked critical. "
                    "Prioritize containment, credential review, and post-remediation monitoring."
                ),
            }
        )

    if not recommendations:
        recommendations.append(
            {
                "priority": 3,
                "title": "Continue monitoring and periodic threat hunts",
                "body": "No specific high-risk actions were identified in the current report scope.",
            }
        )

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    seen_bodies: set[str] = set()
    for item in recommendations:
        key = (item["title"], item["body"])
        body_key = str(item["body"]).strip().lower()
        if key in seen or body_key in seen_bodies:
            continue
        seen.add(key)
        seen_bodies.add(body_key)
        deduped.append(item)
    return sorted(deduped, key=lambda item: item["priority"])[:10]


def _average(values: list[int]) -> int | None:
    if not values:
        return None
    return int(sum(values) / len(values))
