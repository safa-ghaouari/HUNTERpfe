from __future__ import annotations

from dataclasses import dataclass, field
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from backend.models.asset import Asset
from backend.models.alert import Alert
from backend.models.client import Client
from backend.models.enums import AlertStatus, JobStatus, JobType, Severity
from backend.models.hunting_job import HuntingJob
from backend.services.correlation import run_hypothesis_hunts_for_client

pytestmark = pytest.mark.asyncio


@dataclass
class _Hypothesis:
    attack_name: str = "LOLBins Execution"
    mitre_technique_id: str = "T1218"
    severity_hint: str = "medium"
    search_keywords: list[str] = field(default_factory=lambda: ["rundll32", "regsvr32"])


async def test_hypothesis_hunt_reports_duplicate_suppression(db_session, admin_user, monkeypatch):
    client = Client(name="Pattern Client", api_key_vault_path="secret/clients/pattern")
    db_session.add(client)
    await db_session.flush()
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={},
    )
    db_session.add(job)
    await db_session.commit()

    hit = {
        "_index": "client-pattern-logs",
        "_id": "event-1",
        "_source": {
            "message": "rundll32 launched from suspicious path",
            "source": "secureworks",
            "event_type": "secureworks_alert",
            "@timestamp": "2026-05-20T10:00:00Z",
        },
    }

    monkeypatch.setattr(
        "backend.services.correlation.search_client_logs_by_keywords",
        lambda *args, **kwargs: [hit],
    )

    first_alerts, first_notes, first_stats = await run_hypothesis_hunts_for_client(
        db_session,
        client_id=client.id,
        hunting_job_id=job.id,
        hypotheses=[_Hypothesis()],
        period_days=1,
    )
    assert len(first_alerts) == 1
    assert first_stats["pattern_log_matches"] == 1
    assert first_stats["pattern_unique_log_matches"] == 1
    assert first_stats["pattern_duplicate_alerts_skipped"] == 0
    assert "matched 1 client log event" in " ".join(first_notes)

    second_alerts, second_notes, second_stats = await run_hypothesis_hunts_for_client(
        db_session,
        client_id=client.id,
        hunting_job_id=job.id,
        hypotheses=[_Hypothesis()],
        period_days=1,
    )
    assert second_alerts == []
    assert second_stats["pattern_log_matches"] == 1
    assert second_stats["pattern_unique_log_matches"] == 1
    assert second_stats["pattern_duplicate_alerts_skipped"] == 1
    assert "duplicate suppression skipped 1 existing alert" in " ".join(second_notes)


async def test_hypothesis_hunt_trusts_secureworks_mitre_tags(db_session, admin_user, monkeypatch):
    client = Client(name="MITRE Pattern Client", api_key_vault_path="secret/clients/mitre-pattern")
    db_session.add(client)
    await db_session.flush()
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={},
    )
    db_session.add(job)
    await db_session.commit()

    hit = {
        "_index": "client-pattern-logs",
        "_id": "event-unquoted-service-path",
        "_source": {
            "message": (
                "A registry event associated with a Windows service with an "
                "unquoted service path vulnerability was identified. Exploit Process"
            ),
            "source": "secureworks",
            "event_type": "secureworks_native_query",
            "@timestamp": "2026-05-20T10:00:00Z",
            "raw_event": {
                "attack_technique_ids": ["T1543", "T1543.003", "T1574", "T1574.009"],
            },
        },
    }

    monkeypatch.setattr(
        "backend.services.correlation.search_client_logs_by_keywords",
        lambda *args, **kwargs: [hit],
    )

    alerts, notes, stats = await run_hypothesis_hunts_for_client(
        db_session,
        client_id=client.id,
        hunting_job_id=job.id,
        hypotheses=[
            _Hypothesis(
                attack_name="Exploit Public-Facing Application (CVE)",
                mitre_technique_id="T1190",
                severity_hint="critical",
                search_keywords=["exploit", "cve-", "rce", "vulnerable", "patch"],
            )
        ],
        period_days=1,
    )

    assert alerts == []
    assert stats["pattern_candidate_log_matches"] == 1
    assert stats["pattern_log_matches"] == 0
    assert "after validating 1 keyword candidate" in " ".join(notes)


async def test_hypothesis_hunt_accepts_matching_secureworks_mitre_tag(db_session, admin_user, monkeypatch):
    client = Client(name="MITRE Accepted Client", api_key_vault_path="secret/clients/mitre-accepted")
    db_session.add(client)
    await db_session.flush()
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={},
    )
    db_session.add(job)
    await db_session.commit()

    hit = {
        "_index": "client-pattern-logs",
        "_id": "event-public-facing-exploit",
        "_source": {
            "message": "Exploit attempt against public-facing VPN appliance",
            "source": "secureworks",
            "event_type": "secureworks_native_query",
            "@timestamp": "2026-05-20T10:00:00Z",
            "raw_event": {"attack_technique_ids": ["T1190"]},
        },
    }

    monkeypatch.setattr(
        "backend.services.correlation.search_client_logs_by_keywords",
        lambda *args, **kwargs: [hit],
    )
    monkeypatch.setattr(
        "backend.services.correlation.notify_alert_created",
        AsyncMock(return_value=None),
    )

    alerts, _notes, stats = await run_hypothesis_hunts_for_client(
        db_session,
        client_id=client.id,
        hunting_job_id=job.id,
        hypotheses=[
            _Hypothesis(
                attack_name="Exploit Public-Facing Application (CVE)",
                mitre_technique_id="T1190",
                severity_hint="critical",
                search_keywords=["exploit", "cve-", "rce", "vulnerable", "patch"],
            )
        ],
        period_days=1,
    )

    assert len(alerts) == 1
    assert stats["pattern_candidate_log_matches"] == 1
    assert stats["pattern_log_matches"] == 1
    assert alerts[0].mitre_technique_id == "T1190"


async def test_hypothesis_hunt_attributes_user_when_no_host_or_ip(db_session, admin_user, monkeypatch):
    client = Client(name="User Attribution Client", api_key_vault_path="secret/clients/user-attribution")
    db_session.add(client)
    await db_session.flush()
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={},
    )
    db_session.add(job)
    await db_session.commit()

    hit = {
        "_index": "client-pattern-logs",
        "_id": "event-user-only",
        "_source": {
            "message": "rundll32 launched from suspicious path",
            "source": "secureworks",
            "event_type": "secureworks_native_query",
            "@timestamp": "2026-05-20T10:00:00Z",
            "raw_event": {"username": "mohamed.tah"},
        },
    }

    monkeypatch.setattr(
        "backend.services.correlation.search_client_logs_by_keywords",
        lambda *args, **kwargs: [hit],
    )
    monkeypatch.setattr(
        "backend.services.correlation.notify_alert_created",
        AsyncMock(return_value=None),
    )

    alerts, _notes, _stats = await run_hypothesis_hunts_for_client(
        db_session,
        client_id=client.id,
        hunting_job_id=job.id,
        hypotheses=[_Hypothesis()],
        period_days=1,
    )

    assert len(alerts) == 1
    assert alerts[0].asset_id is not None
    assert "user:mohamed.tah" in alerts[0].title
    assert "User: mohamed.tah" in alerts[0].description

    asset = (await db_session.execute(select(Asset).where(Asset.id == alerts[0].asset_id))).scalar_one()
    assert asset.asset_id == "user:mohamed.tah"
    assert asset.owner == "mohamed.tah"


async def test_notify_alert_created_uses_plain_snapshot(db_session, monkeypatch):
    from backend.services import email_service

    client = Client(
        name="Email Snapshot Client",
        api_key_vault_path="secret/clients/email-snapshot",
    )
    db_session.add(client)
    await db_session.flush()

    alert = Alert(
        client_id=client.id,
        severity=Severity.CRITICAL,
        status=AlertStatus.OPEN,
        title="Critical pattern match",
        description="Log source: secureworks\nSuspicious activity detected",
        raw_log_ref="hunter-client-logs:test-alert",
    )
    db_session.add(alert)
    await db_session.flush()

    sent: list[tuple[str, str, str]] = []

    async def fake_send_email(to_email, subject, body):
        sent.append((to_email, subject, body))
        return True

    monkeypatch.setattr(email_service.settings, "alert_notification_email", "soc@example.test")
    monkeypatch.setattr(email_service, "send_email", fake_send_email)

    await email_service.notify_alert_created(db_session, alert, client)

    # Per-alert emails were removed — notifications are now a single per-hunt
    # summary (notify_hunt_summary), so notify_alert_created must NOT send.
    assert sent == []
