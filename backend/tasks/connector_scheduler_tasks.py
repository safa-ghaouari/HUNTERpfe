"""Celery tasks for scheduled connector runs.

The task definitions are safe to import without starting workers. Execution is
only triggered by Celery Beat/worker or explicit test invocation.
"""

from __future__ import annotations

import asyncio
from typing import Any

from backend.connectors.runner import ConnectorRunner
from backend.db.database import AsyncSessionLocal
from backend.services.audit.service import audit_event
from backend.services.connector_scheduler import (
    get_due_connectors,
    mark_schedule_run_completed,
    mark_schedule_run_started,
)
from backend.tasks.celery_app import celery_app


def _run_async(coro):
    return asyncio.run(coro)


@celery_app.task(name="backend.tasks.dispatch_due_connector_runs", bind=True)
def dispatch_due_connector_runs(self, limit: int = 50) -> dict[str, Any]:
    return _run_async(_dispatch_due_connector_runs(limit=limit, celery_task_id=self.request.id))


async def _dispatch_due_connector_runs(*, limit: int = 50, celery_task_id: str | None = None) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "celery_task_id": celery_task_id,
        "due_connectors": 0,
        "runs_started": 0,
        "runs_completed": 0,
        "runs_failed": 0,
        "errors": [],
    }

    async with AsyncSessionLocal() as session:
        due_connectors = await get_due_connectors(session, limit=limit)
        summary["due_connectors"] = len(due_connectors)

        for connector in due_connectors:
            connector_id = connector.id
            client_id = connector.environment.client_id
            try:
                await mark_schedule_run_started(session, connector_id)
                await audit_event(
                    session,
                    action="scheduled_connector_run_started",
                    client_id=client_id,
                    resource_type="client_connector",
                    resource_id=connector_id,
                    details={"trigger": "schedule", "celery_task_id": celery_task_id},
                )
                await session.commit()
                summary["runs_started"] += 1

                result = await ConnectorRunner(session).run(connector_id)
                success = result.get("status") == "success"
                await mark_schedule_run_completed(session, connector_id, success=success)
                await audit_event(
                    session,
                    action="scheduled_connector_run_completed" if success else "scheduled_connector_run_failed",
                    client_id=client_id,
                    resource_type="client_connector",
                    resource_id=connector_id,
                    details={
                        "trigger": "schedule",
                        "status": result.get("status"),
                        "connector_run_id": result.get("connector_run_id"),
                        "records_collected": result.get("records_collected"),
                        "records_normalized": result.get("records_normalized"),
                        "records_created": result.get("records_created"),
                        "records_updated": result.get("records_updated"),
                        "records_skipped": result.get("records_skipped"),
                        "records_failed": result.get("records_failed"),
                        "error_message": result.get("error_message"),
                    },
                )
                await session.commit()
                if success:
                    summary["runs_completed"] += 1
                    # Trigger correlation immediately after a successful sync so
                    # newly ingested events are matched against IoCs, CVEs, MITRE
                    # techniques, and hunt hypotheses without waiting for the next
                    # scheduled hunt.
                    from backend.tasks.correlation_tasks import run_correlation_for_client
                    run_correlation_for_client.delay(str(client_id))
                else:
                    summary["runs_failed"] += 1
            except Exception as exc:
                await session.rollback()
                try:
                    await mark_schedule_run_completed(session, connector_id, success=False)
                    await audit_event(
                        session,
                        action="scheduled_connector_run_failed",
                        client_id=client_id,
                        resource_type="client_connector",
                        resource_id=connector_id,
                        details={"trigger": "schedule", "error": exc.__class__.__name__},
                    )
                    await session.commit()
                except Exception:
                    await session.rollback()
                summary["runs_failed"] += 1
                summary["errors"].append({"connector_id": str(connector_id), "error": exc.__class__.__name__})

    return summary
