"""SMTP email service for HUNTER alert notifications.

The service is intentionally minimal: it wraps Python's built-in ``smtplib``
behind an async-friendly ``send_email`` helper, and provides a higher-level
``notify_alert_created`` hook that the alert creation paths can call after
persisting a new alert.

Design notes:
  * SMTP is optional. If ``SMTP_HOST`` is not configured the helpers log a
    warning and return ``False`` — they never raise. Alert creation must not
    break because email delivery is unavailable.
  * Sending runs in a worker thread (``asyncio.to_thread``) so the FastAPI
    event loop is not blocked by blocking socket I/O.
  * For ``Critical`` alerts the related client's primary user email (if any)
    is added as a second recipient, in addition to ``ALERT_NOTIFICATION_EMAIL``.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
from email.message import EmailMessage
from types import SimpleNamespace

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.models.asset import Asset
from backend.models.associations import alert_iocs
from backend.models.alert import Alert
from backend.models.client import Client
from backend.models.enums import Severity
from backend.models.ioc import IoC
from backend.models.user import User, UserRole
from backend.services.email_templates import build_alert_email

logger = logging.getLogger(__name__)


def _smtp_configured() -> bool:
    return bool(settings.email_enabled and settings.smtp_host and settings.smtp_from_email)


def _send_email_sync(to_email: str, subject: str, body: str) -> None:
    message = EmailMessage()
    message["From"] = f"{settings.smtp_from_name} <{settings.smtp_from_email}>"
    message["To"] = to_email
    message["Subject"] = subject
    message.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        smtp.ehlo()
        if settings.smtp_use_tls:
            smtp.starttls()
            smtp.ehlo()
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(message)


async def send_email(to_email: str, subject: str, body: str) -> bool:
    """Send a plain-text email. Returns True on success, False otherwise.

    Never raises — SMTP failures are logged and swallowed so callers can use
    this helper without protecting their own logic with try/except.
    """
    if not settings.email_enabled:
        logger.debug("Email disabled (EMAIL_ENABLED=false); skipping '%s'", subject)
        return False
    if not to_email:
        logger.warning("send_email called without a recipient; skipping")
        return False
    if not _smtp_configured():
        logger.warning(
            "SMTP is not configured (SMTP_HOST/SMTP_FROM_EMAIL missing); "
            "skipping email '%s' to %s",
            subject,
            to_email,
        )
        return False

    try:
        await asyncio.to_thread(_send_email_sync, to_email, subject, body)
    except Exception as exc:
        logger.error("Failed to send email to %s: %s", to_email, exc)
        return False

    logger.info("Email sent to %s: %s", to_email, subject)
    return True


async def _resolve_client_email(session: AsyncSession, client_id) -> str | None:
    statement = (
        select(User.email)
        .where(User.client_id == client_id, User.role == UserRole.CLIENT)
        .order_by(User.created_at.asc())
        .limit(1)
    )
    return (await session.execute(statement)).scalar_one_or_none()


async def _build_alert_email_snapshot(
    session: AsyncSession,
    alert: Alert,
    client: Client | None,
) -> tuple[SimpleNamespace, SimpleNamespace | None]:
    """Copy notification fields into plain objects.

    The template reads relationship-like attributes such as `asset` and `iocs`.
    Passing live async ORM objects can trigger lazy loading outside SQLAlchemy's
    greenlet context. Explicitly load the small amount of related data needed
    for the email, then render from inert snapshots.
    """
    asset_snapshot = None
    if alert.asset_id is not None:
        asset = await session.get(Asset, alert.asset_id)
        if asset is not None:
            asset_snapshot = SimpleNamespace(
                hostname=asset.hostname,
                name=getattr(asset, "name", None),
                ip_address=str(asset.ip_address) if asset.ip_address is not None else None,
            )

    ioc_rows = (
        await session.execute(
            select(IoC)
            .join(alert_iocs, alert_iocs.c.ioc_id == IoC.id)
            .where(alert_iocs.c.alert_id == alert.id)
            .limit(10)
        )
    ).scalars().all()
    ioc_snapshots = [
        SimpleNamespace(
            type=ioc.type,
            value=ioc.value,
            value_normalized=ioc.value_normalized,
        )
        for ioc in ioc_rows
    ]

    alert_snapshot = SimpleNamespace(
        id=alert.id,
        severity=alert.severity,
        title=alert.title,
        description=alert.description,
        raw_log_ref=alert.raw_log_ref,
        mitre_technique_id=alert.mitre_technique_id,
        created_at=alert.created_at,
        detected_at=getattr(alert, "detected_at", None),
        hunting_job_id=alert.hunting_job_id,
        asset=asset_snapshot,
        iocs=ioc_snapshots,
    )
    client_snapshot = None
    if client is not None:
        client_snapshot = SimpleNamespace(id=client.id, name=client.name)
    return alert_snapshot, client_snapshot


async def notify_alert_created(
    session: AsyncSession,
    alert: Alert,
    client: Client | None = None,
) -> None:
    """No-op: per-alert emails were removed.

    Alert notifications are now delivered as a SINGLE summary email per hunt
    (see ``notify_hunt_summary``) instead of one email per alert. This stub is
    kept so the alert-creation paths can keep calling it harmlessly.
    """
    return None


async def notify_hunt_summary(session: AsyncSession, job) -> None:
    """Send ONE summary email when a hunt finishes, with the run stats.

    Replaces the per-alert email flood: instead of an email per alert, the SOC
    inbox gets a single message per hunt ("a hunt ran, here is what it found").
    Best-effort and never raises so it can't break the hunt pipeline.
    """
    try:
        if not settings.email_enabled:
            return
        recipient = settings.alert_notification_email
        if not recipient:
            logger.warning("ALERT_NOTIFICATION_EMAIL not set; skipping hunt summary email")
            return

        # ── Idempotency guard ────────────────────────────────────────────────
        # Claim the notification slot with a single atomic UPDATE so that
        # concurrent or repeated invocations for the same job (double dispatch,
        # Celery retry, re-run after transient failure) cannot produce duplicate
        # inbox entries.  The UPDATE succeeds—and returns the row—only when the
        # flag is not yet set; a no-op UPDATE means another caller already sent.
        job_id = getattr(job, "id", None)
        if job_id is not None:
            claimed = (
                await session.execute(
                    text(
                        "UPDATE hunting_jobs"
                        " SET result_summary = jsonb_set("
                        "   coalesce(result_summary, '{}'),"
                        "   '{notification_sent}',"
                        "   'true'::jsonb,"
                        "   true"
                        " )"
                        " WHERE id = :job_id"
                        " AND coalesce(result_summary->>'notification_sent', 'false') != 'true'"
                        " RETURNING id"
                    ),
                    {"job_id": str(job_id)},
                )
            ).scalar_one_or_none()
            await session.commit()
            if claimed is None:
                logger.info(
                    "Hunt summary email already sent for job %s; skipping duplicate",
                    job_id,
                )
                return

        rs = job.result_summary or {}
        status = getattr(getattr(job, "status", None), "value", getattr(job, "status", "unknown"))
        theme = rs.get("theme") or (job.params or {}).get("theme") or "threat hunt"

        # Critical alert count for this hunt (the only severity worth surfacing here).
        critical = await session.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.hunting_job_id == job.id, Alert.severity == Severity.CRITICAL)
        ) or 0

        subject = f"HUNTER — Hunt completed: {str(theme)[:80]} ({status})"
        lines = [
            "A threat hunt has finished. Summary below.",
            "",
            f"Hunt:    {theme}",
            f"Status:  {status}",
            f"Hunt ID: {job.id}",
            "",
            "Stats",
            f"  Intelligence items processed : {rs.get('items_processed', 0)}",
            f"  IoCs extracted               : {rs.get('iocs_extracted', 0)}",
            f"  Correlation findings         : {rs.get('correlation_findings_created', 0)}",
            f"  Alerts raised (total)        : {rs.get('alerts_created', 0)}",
            f"  Critical alerts              : {critical}",
            f"  Impacted assets              : {rs.get('matched_assets', 0)}",
        ]
        if job.error_message:
            lines += ["", f"Error: {str(job.error_message)[:300]}"]
        if rs.get("report_id"):
            lines += ["", f"Report ID: {rs.get('report_id')}"]
        body = "\n".join(lines)

        await send_email(recipient, subject, body)
    except Exception as exc:
        logger.error("notify_hunt_summary failed for job %s: %s", getattr(job, "id", "<unknown>"), exc)
