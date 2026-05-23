"""Auto-hunt trigger service — Gap 2: Alert → Auto-Hunt.

Evaluates all active AlertTriageRules against a newly created alert and,
if a rule matches, automatically dispatches a HuntingJob for the same client.

Severity ordering (higher index = higher severity):
  info < low < medium < high < critical
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.alert_triage_rule import AlertTriageRule
from backend.models.enums import JobStatus, JobType
from backend.models.hunting_job import HuntingJob
from backend.models.user import User, UserRole

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _severity_gte(alert_sev: str, min_sev: str) -> bool:
    try:
        return _SEVERITY_ORDER.index(alert_sev.lower()) >= _SEVERITY_ORDER.index(min_sev.lower())
    except ValueError:
        return False


def _rule_matches(rule: AlertTriageRule, alert: Alert) -> bool:
    """Return True if all non-null conditions in the rule match the alert."""
    # Severity check
    if rule.severity_min:
        sev = alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
        if not _severity_gte(sev, rule.severity_min):
            return False

    # Title keyword check — any keyword suffices
    if rule.title_keywords:
        title_lower = (alert.title or "").lower()
        if not any(kw.lower() in title_lower for kw in rule.title_keywords):
            return False

    # MITRE technique check
    if rule.mitre_technique_id:
        if alert.mitre_technique_id != rule.mitre_technique_id:
            return False

    return True


async def _within_cooldown(
    session: AsyncSession,
    rule: AlertTriageRule,
    client_id,
) -> bool:
    """Return True if the same (rule, client) pair fired within cooldown_minutes."""
    if rule.cooldown_minutes <= 0:
        return False
    if rule.last_triggered_at is None:
        return False

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=rule.cooldown_minutes)

    # Check for a recent job triggered by this rule for this client
    stmt = (
        select(HuntingJob)
        .where(
            HuntingJob.client_id == client_id,
            HuntingJob.params["triggered_rule_id"].astext == str(rule.id),
            HuntingJob.created_at >= cutoff,
        )
        .limit(1)
    )
    result = (await session.execute(stmt)).scalar_one_or_none()
    return result is not None


async def _resolve_initiator(session: AsyncSession, alert: Alert):
    """Pick a real user id for the auto-hunt's required initiated_by FK.

    Prefers the initiator of the hunt that produced the alert; otherwise any
    active admin user. Returns None when no suitable user exists (caller skips).
    """
    if alert.hunting_job_id is not None:
        uid = await session.scalar(
            select(HuntingJob.initiated_by).where(HuntingJob.id == alert.hunting_job_id)
        )
        if uid is not None:
            return uid
    return await session.scalar(
        select(User.id)
        .where(User.role == UserRole.ADMIN_SOC, User.is_active.is_(True))
        .limit(1)
    )


async def evaluate_alert(
    session: AsyncSession,
    alert: Alert,
) -> HuntingJob | None:
    """Evaluate all active rules against one alert. Dispatch a hunt on first match.

    Returns the HuntingJob if one was created, otherwise None.
    Marks alert.auto_hunt_evaluated = True regardless of match.
    """
    # Load active rules ordered by priority
    rules = (
        await session.execute(
            select(AlertTriageRule)
            .where(AlertTriageRule.is_active.is_(True))
            .order_by(AlertTriageRule.priority.asc())
        )
    ).scalars().all()

    job: HuntingJob | None = None

    for rule in rules:
        if not _rule_matches(rule, alert):
            continue

        if await _within_cooldown(session, rule, alert.client_id):
            logger.info(
                "Rule %s matched alert %s but cooldown is active for client %s",
                rule.id, alert.id, alert.client_id,
            )
            continue

        # Build hunt params
        params: dict = {
            "period_days": rule.period_days,
            "client_id": str(alert.client_id),
            "triggered_rule_id": str(rule.id),
            "triggered_alert_id": str(alert.id),
        }
        if rule.hypothesis_id:
            params["hypothesis_id"] = rule.hypothesis_id

        # hunting_jobs.initiated_by is a NOT NULL FK to users.id. An auto-hunt
        # has no human initiator, so attribute it to the initiator of the hunt
        # that produced the alert, falling back to an active admin. Without this
        # the INSERT violates the NOT NULL constraint and crashes the trigger.
        initiator_id = await _resolve_initiator(session, alert)
        if initiator_id is None:
            logger.warning(
                "Auto-hunt for rule %s / alert %s skipped: no user available for initiated_by",
                rule.id, alert.id,
            )
            continue

        job = HuntingJob(
            type=JobType(rule.hunt_type),
            status=JobStatus.PENDING,
            client_id=alert.client_id,
            hypothesis_id=rule.hypothesis_id,
            initiated_by=initiator_id,
            params=params,
        )
        session.add(job)
        await session.flush()

        # Dispatch to Celery
        try:
            from backend.tasks.collection import run_hunting_job_task
            task = run_hunting_job_task.delay(str(job.id))
            job.celery_task_id = task.id
        except Exception as exc:
            logger.warning("Could not dispatch auto-hunt to Celery: %s", exc)
            job.status = JobStatus.FAILED
            job.error_message = f"Auto-trigger Celery dispatch failed: {exc}"

        # Record on alert
        alert.triggered_rule_id = str(rule.id)
        alert.triggered_hunt_id = str(job.id)

        # Update rule stats
        rule.trigger_count = (rule.trigger_count or 0) + 1
        rule.last_triggered_at = datetime.now(timezone.utc)

        logger.info(
            "Auto-hunt triggered: rule=%s alert=%s client=%s job=%s",
            rule.name, alert.id, alert.client_id, job.id,
        )
        break  # first matching rule wins

    alert.auto_hunt_evaluated = True
    await session.flush()
    return job


async def evaluate_pending_alerts(session: AsyncSession) -> dict:
    """Batch-evaluate all open alerts not yet checked against triage rules.

    Called by the periodic Celery beat task.
    """
    stmt = (
        select(Alert)
        .where(Alert.auto_hunt_evaluated.is_(False))
        .order_by(Alert.created_at.asc())
        .limit(200)
    )
    alerts = (await session.execute(stmt)).scalars().all()

    triggered = 0
    evaluated = 0

    for alert in alerts:
        alert_id = alert.id
        try:
            job = await evaluate_alert(session, alert)
            evaluated += 1
            if job:
                triggered += 1
        except Exception as exc:
            # One bad alert must not wedge the whole batch (or fail the beat task).
            logger.error("Auto-hunt evaluation failed for alert %s: %s", alert_id, exc)
            await session.rollback()
            # Mark it evaluated so the batch doesn't reprocess (and re-crash) it.
            try:
                await session.execute(
                    update(Alert).where(Alert.id == alert_id).values(auto_hunt_evaluated=True)
                )
                await session.commit()
            except Exception:
                await session.rollback()

    await session.commit()
    return {"evaluated": evaluated, "triggered": triggered}
