"""Celery task definition for safe retention cleanup.

The task is intentionally not scheduled by default. It can be invoked manually
or wired to Celery Beat later when `RETENTION_ENABLED=true` is part of the
operational policy.
"""

from __future__ import annotations

from typing import Any

from backend.db.database import AsyncSessionLocal
from backend.services.audit.service import audit_event
from backend.services.retention import apply_retention
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async


async def _run_retention_cleanup_async(*, dry_run: bool = True) -> dict[str, Any]:
    async with AsyncSessionLocal() as session:
        if not dry_run:
            await audit_event(
                session,
                action="retention_run_started",
                actor_role="system",
                resource_type="retention",
                details={"dry_run": False, "trigger": "celery_task"},
            )
        try:
            summary = await apply_retention(session, dry_run=dry_run)
            await audit_event(
                session,
                action="retention_dry_run" if dry_run else "retention_run_completed",
                actor_role="system",
                resource_type="retention",
                details={
                    "status": summary.get("status"),
                    "dry_run": dry_run,
                    "retention_enabled": summary.get("retention_enabled"),
                    "trigger": "celery_task",
                },
            )
            await session.commit()
            return summary
        except Exception as exc:
            await session.rollback()
            await audit_event(
                session,
                action="retention_run_failed",
                actor_role="system",
                resource_type="retention",
                details={"error_type": exc.__class__.__name__, "trigger": "celery_task"},
            )
            await session.commit()
            raise


@celery_app.task(name="backend.tasks.run_retention_cleanup")
def run_retention_cleanup_task(dry_run: bool = True) -> dict[str, Any]:
    return run_async(_run_retention_cleanup_async(dry_run=dry_run))
