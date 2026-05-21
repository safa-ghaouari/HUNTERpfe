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

from sqlalchemy import select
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
    return bool(settings.smtp_host and settings.smtp_from_email)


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
    """Send SOC notifications for newly created High / Critical alerts.

    Safe to call unconditionally — non-eligible severities are skipped and any
    failure is contained inside this function so alert creation flows are
    never broken by notification problems.
    """
    try:
        if alert.severity not in (Severity.HIGH, Severity.CRITICAL):
            return

        recipients: list[str] = []
        if settings.alert_notification_email:
            recipients.append(settings.alert_notification_email)
        else:
            logger.warning(
                "ALERT_NOTIFICATION_EMAIL not set; SOC analyst will not be "
                "notified for alert %s",
                alert.id,
            )

        if alert.severity == Severity.CRITICAL and client is not None:
            client_email = await _resolve_client_email(session, client.id)
            if client_email and client_email not in recipients:
                recipients.append(client_email)

        if not recipients:
            return

        alert_snapshot, client_snapshot = await _build_alert_email_snapshot(session, alert, client)
        subject, body = build_alert_email(alert_snapshot, client_snapshot)
        for recipient in recipients:
            await send_email(recipient, subject, body)
    except Exception as exc:
        logger.error(
            "notify_alert_created failed for alert %s: %s",
            getattr(alert, "id", "<unknown>"),
            exc,
        )
