"""Standalone smoke-test for the HUNTER SMTP notification path.

Builds a representative fake alert, renders it through
``backend.services.email_templates.build_alert_email``, and sends it to
``ALERT_NOTIFICATION_EMAIL`` using the same ``send_email`` helper the alert
flow uses. A successful run proves both the template and the SMTP transport
are working end-to-end.

Usage (inside the backend container):

    docker compose exec backend python -m backend.scripts.send_test_email
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from backend.config import settings
from backend.services.email_service import send_email
from backend.services.email_templates import build_alert_email


def _fake_alert() -> tuple[SimpleNamespace, SimpleNamespace]:
    ioc_ip = SimpleNamespace(
        type=SimpleNamespace(value="ip"),
        value_normalized="185.220.101.37",
    )
    ioc_domain = SimpleNamespace(
        type=SimpleNamespace(value="domain"),
        value_normalized="malicious-c2.example.com",
    )
    asset = SimpleNamespace(
        hostname="web-prod-04",
        ip_address="10.0.13.42",
    )
    alert = SimpleNamespace(
        id=uuid4(),
        title="Suspicious outbound connection to known C2 infrastructure",
        severity=SimpleNamespace(value="critical"),
        description=(
            "Wazuh agent flagged outbound traffic from web-prod-04 to a "
            "known C2 host."
        ),
        raw_log_ref="wazuh-alerts-2026.05.19:abc123",
        mitre_technique_id="T1071.001",
        created_at=datetime.now(timezone.utc),
        asset=asset,
        iocs=[ioc_ip, ioc_domain],
        hunting_job_id=None,
    )
    client = SimpleNamespace(name="Acme Manufacturing (test)")
    return alert, client


async def _main() -> int:
    recipient = settings.alert_notification_email
    if not recipient:
        print("ERROR: ALERT_NOTIFICATION_EMAIL is not set in the environment.")
        return 2

    if not (settings.smtp_host and settings.smtp_from_email):
        print(
            "ERROR: SMTP_HOST / SMTP_FROM_EMAIL are not configured. "
            "Fill them in .env and restart the container."
        )
        return 2

    alert, client = _fake_alert()
    subject, body = build_alert_email(alert, client)

    print(f"Sending test alert email to {recipient} via {settings.smtp_host}…")
    print("-" * 72)
    print(f"SUBJECT: {subject}")
    print("-" * 72)
    print(body, end="")
    print("-" * 72)

    ok = await send_email(recipient, subject, body)
    if ok:
        print("OK — email accepted by the SMTP server.")
        return 0
    print("FAILED — see logs above for the underlying SMTP error.")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
