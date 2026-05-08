"""Safe data retention service.

Retention is dry-run first and disabled by default. Actual deletion only
executes when `RETENTION_ENABLED=true`, `dry_run=false`, and the caller has
already provided the route-level confirmation token.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.models.audit_log import AuditLog
from backend.models.connectors import ConnectorHealth, ConnectorRun
from backend.models.enrichment import EnrichmentResult
from backend.models.normalized import NormalizedEvent, NormalizedObservable, Vulnerability
from backend.models.report import Report
from backend.models.sigma import SigmaExecution, SigmaMatch
from backend.models.vpn import VPNHealthCheck
from backend.services.secrets import sanitize_secret_data

RETENTION_CONFIRMATION = "APPLY_RETENTION"


class RetentionError(ValueError):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class RetentionPolicy:
    retention_enabled: bool
    raw_log_retention_days: int
    normalized_event_retention_days: int
    connector_run_retention_days: int
    connector_health_retention_days: int
    audit_log_retention_days: int
    report_retention_days: int
    enrichment_retention_days: int
    sigma_execution_retention_days: int
    health_check_retention_days: int
    vpn_health_retention_days: int
    report_file_auto_delete_enabled: bool


def get_retention_policy() -> RetentionPolicy:
    return RetentionPolicy(
        retention_enabled=settings.retention_enabled,
        raw_log_retention_days=max(settings.raw_log_retention_days, 1),
        normalized_event_retention_days=max(settings.normalized_event_retention_days, 1),
        connector_run_retention_days=max(settings.connector_run_retention_days, 1),
        connector_health_retention_days=max(settings.connector_health_retention_days, 1),
        audit_log_retention_days=max(settings.audit_log_retention_days, 1),
        report_retention_days=max(settings.report_retention_days, 1),
        enrichment_retention_days=max(settings.enrichment_retention_days, 1),
        sigma_execution_retention_days=max(settings.sigma_execution_retention_days, 1),
        health_check_retention_days=max(settings.health_check_retention_days, 1),
        vpn_health_retention_days=max(settings.vpn_health_retention_days, 1),
        report_file_auto_delete_enabled=settings.report_file_auto_delete_enabled,
    )


def calculate_cutoff(days: int, *, now: datetime | None = None) -> datetime:
    base = now or datetime.now(timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    return base - timedelta(days=max(days, 1))


def validate_retention_confirmation(*, dry_run: bool, confirm: str | None) -> None:
    if not dry_run and confirm != RETENTION_CONFIRMATION:
        raise RetentionError("confirm must be APPLY_RETENTION when dry_run=false.", status_code=400)


async def dry_run_retention(session: AsyncSession, *, now: datetime | None = None) -> dict[str, Any]:
    return await apply_retention(session, dry_run=True, now=now)


async def apply_retention(
    session: AsyncSession,
    *,
    dry_run: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    policy = get_retention_policy()
    effective_now = now or datetime.now(timezone.utc)
    should_delete = (not dry_run) and policy.retention_enabled

    items: dict[str, dict[str, Any]] = {}

    await _normalized_event_items(session, items, policy, effective_now, should_delete)
    await _connector_run_item(session, items, policy, effective_now, should_delete)
    await _connector_health_item(items, policy, effective_now)
    await _audit_log_item(session, items, policy, effective_now, should_delete)
    await _enrichment_item(session, items, policy, effective_now, should_delete)
    await _sigma_items(session, items, policy, effective_now, should_delete)
    await _vpn_health_item(session, items, policy, effective_now, should_delete)
    await _reports_item(session, items, policy, effective_now)
    _health_history_item(items, policy, effective_now)

    summary = {
        "status": "dry_run" if dry_run else "completed" if policy.retention_enabled else "disabled",
        "retention_enabled": policy.retention_enabled,
        "dry_run": dry_run,
        "policy": asdict(policy),
        "generated_at": effective_now.isoformat(),
        "items": items,
        "totals": _totals(items),
    }
    if not dry_run and not policy.retention_enabled:
        summary["message"] = "Retention is disabled. Set RETENTION_ENABLED=true before applying cleanup."
    return sanitize_secret_data(summary)


async def _normalized_event_items(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    event_cutoff = calculate_cutoff(policy.normalized_event_retention_days, now=now)
    observable_cutoff = calculate_cutoff(policy.raw_log_retention_days, now=now)
    vuln_cutoff = calculate_cutoff(policy.normalized_event_retention_days, now=now)

    old_observables = NormalizedObservable.first_seen < observable_cutoff
    items["normalized_observables"] = await _count_or_delete(
        session,
        NormalizedObservable,
        old_observables,
        cutoff=observable_cutoff,
        should_delete=should_delete,
    )

    old_events = func.coalesce(NormalizedEvent.event_time, NormalizedEvent.ingested_at) < event_cutoff
    items["normalized_events"] = await _count_or_delete(
        session,
        NormalizedEvent,
        old_events,
        cutoff=event_cutoff,
        should_delete=should_delete,
    )

    old_vulnerabilities = Vulnerability.detected_at.is_not(None) & (Vulnerability.detected_at < vuln_cutoff)
    items["vulnerabilities"] = await _count_or_delete(
        session,
        Vulnerability,
        old_vulnerabilities,
        cutoff=vuln_cutoff,
        should_delete=should_delete,
    )


async def _connector_run_item(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    cutoff = calculate_cutoff(policy.connector_run_retention_days, now=now)
    condition = func.coalesce(ConnectorRun.finished_at, ConnectorRun.started_at) < cutoff
    items["connector_runs"] = await _count_or_delete(
        session,
        ConnectorRun,
        condition,
        cutoff=cutoff,
        should_delete=should_delete,
    )


def _connector_health_item(items: dict[str, dict[str, Any]], policy: RetentionPolicy, now: datetime) -> None:
    cutoff = calculate_cutoff(policy.connector_health_retention_days, now=now)
    items["connector_health"] = {
        "cutoff": cutoff.isoformat(),
        "would_delete": 0,
        "deleted": 0,
        "skipped": True,
        "reason": "connector_health stores current state, not historical health records.",
    }


async def _audit_log_item(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    cutoff = calculate_cutoff(policy.audit_log_retention_days, now=now)
    items["audit_logs"] = await _count_or_delete(
        session,
        AuditLog,
        AuditLog.created_at < cutoff,
        cutoff=cutoff,
        should_delete=should_delete,
    )


async def _enrichment_item(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    cutoff = calculate_cutoff(policy.enrichment_retention_days, now=now)
    old_results = EnrichmentResult.created_at < cutoff
    linked = old_results & (
        EnrichmentResult.alert_id.is_not(None) | EnrichmentResult.correlation_finding_id.is_not(None)
    )
    unlinked = old_results & EnrichmentResult.alert_id.is_(None) & EnrichmentResult.correlation_finding_id.is_(None)
    item = await _count_or_delete(session, EnrichmentResult, unlinked, cutoff=cutoff, should_delete=should_delete)
    item["linked_manual_review_required"] = await _count(session, EnrichmentResult, linked)
    item["note"] = "Linked enrichment results are counted for manual review and not deleted automatically."
    items["enrichment_results"] = item


async def _sigma_items(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    cutoff = calculate_cutoff(policy.sigma_execution_retention_days, now=now)
    items["sigma_matches"] = await _count_or_delete(
        session,
        SigmaMatch,
        SigmaMatch.created_at < cutoff,
        cutoff=cutoff,
        should_delete=should_delete,
    )
    items["sigma_executions"] = await _count_or_delete(
        session,
        SigmaExecution,
        SigmaExecution.started_at < cutoff,
        cutoff=cutoff,
        should_delete=should_delete,
    )


async def _vpn_health_item(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
    should_delete: bool,
) -> None:
    cutoff = calculate_cutoff(policy.vpn_health_retention_days, now=now)
    items["vpn_health_checks"] = await _count_or_delete(
        session,
        VPNHealthCheck,
        VPNHealthCheck.checked_at < cutoff,
        cutoff=cutoff,
        should_delete=should_delete,
    )


async def _reports_item(
    session: AsyncSession,
    items: dict[str, dict[str, Any]],
    policy: RetentionPolicy,
    now: datetime,
) -> None:
    cutoff = calculate_cutoff(policy.report_retention_days, now=now)
    condition = (Report.created_at < cutoff) & (Report.review_status == "archived")
    items["reports"] = {
        "cutoff": cutoff.isoformat(),
        "would_delete": await _count(session, Report, condition),
        "deleted": 0,
        "manual_review_required": True,
        "reason": "Reports and MinIO objects are never deleted automatically in this phase.",
        "report_file_auto_delete_enabled": policy.report_file_auto_delete_enabled,
    }


def _health_history_item(items: dict[str, dict[str, Any]], policy: RetentionPolicy, now: datetime) -> None:
    cutoff = calculate_cutoff(policy.health_check_retention_days, now=now)
    items["health_history"] = {
        "cutoff": cutoff.isoformat(),
        "would_delete": 0,
        "deleted": 0,
        "skipped": True,
        "reason": "No general platform health history table exists yet.",
    }


async def _count_or_delete(
    session: AsyncSession,
    model,
    condition,
    *,
    cutoff: datetime,
    should_delete: bool,
) -> dict[str, Any]:
    would_delete = await _count(session, model, condition)
    deleted = 0
    if should_delete and would_delete:
        result = await session.execute(delete(model).where(condition))
        deleted = int(result.rowcount or 0)
    return {"cutoff": cutoff.isoformat(), "would_delete": would_delete, "deleted": deleted}


async def _count(session: AsyncSession, model, condition) -> int:
    result = await session.execute(select(func.count()).select_from(model).where(condition))
    return int(result.scalar_one() or 0)


def _totals(items: dict[str, dict[str, Any]]) -> dict[str, int]:
    return {
        "would_delete": sum(int(item.get("would_delete") or 0) for item in items.values()),
        "deleted": sum(int(item.get("deleted") or 0) for item in items.values()),
        "manual_review_required": sum(
            int(item.get("linked_manual_review_required") or 0) for item in items.values()
        ),
    }
