"""Plain-text email templates for HUNTER notifications.

Kept in a separate module so the templates can evolve (HTML, branding,
localisation) without touching the SMTP transport in ``email_service``.
"""

from __future__ import annotations

from backend.models.alert import Alert
from backend.models.client import Client


def _alert_source(alert: Alert) -> str:
    """Best-effort label for where the alert originated."""
    raw_ref = (alert.raw_log_ref or "").strip()
    if raw_ref.startswith("sigma:"):
        return "Sigma rule scan"
    if alert.hunting_job_id is not None:
        return "Correlation engine"
    if raw_ref:
        return raw_ref.split(":", 1)[0] or "HUNTER"
    return "HUNTER"


def build_alert_email(
    alert: Alert,
    client: Client | None = None,
) -> tuple[str, str]:
    """Return ``(subject, body)`` for a new-alert notification."""
    severity = alert.severity.value.upper() if alert.severity else "UNKNOWN"
    client_name = client.name if client is not None else "N/A"
    source = _alert_source(alert)
    description = (alert.description or "No description provided.").strip()
    created_at = (
        alert.created_at.isoformat()
        if alert.created_at is not None
        else "unknown"
    )

    subject = f"[HUNTER][{severity}] {alert.title}"

    body = (
        f"A new {severity} alert has been raised in HUNTER.\n"
        "\n"
        f"Title       : {alert.title}\n"
        f"Severity    : {severity}\n"
        f"Source      : {source}\n"
        f"Client      : {client_name}\n"
        f"Created at  : {created_at}\n"
        "\n"
        "Description\n"
        "-----------\n"
        f"{description}\n"
        "\n"
        "-- \n"
        "HUNTER SOC platform — automated notification\n"
    )

    return subject, body
