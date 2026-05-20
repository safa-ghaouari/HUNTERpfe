from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from backend.models.client import Client
from backend.models.enums import JobStatus, JobType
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
