"""Celery task: periodic evaluation of new alerts against triage rules."""

from __future__ import annotations

import logging

from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.evaluate_alert_triage_rules", bind=True)
def evaluate_alert_triage_rules(self):
    """Evaluate all unevaluated alerts against active triage rules.

    Runs every 2 minutes via Celery beat. Dispatches hunts for matching alerts.
    """
    return run_async(_evaluate_pending())


async def _evaluate_pending() -> dict:
    from backend.db.database import AsyncSessionLocal
    from backend.services.hunting.auto_trigger import evaluate_pending_alerts

    async with AsyncSessionLocal() as session:
        result = await evaluate_pending_alerts(session)

    if result["evaluated"] > 0:
        logger.info(
            "Triage rule evaluation: checked=%d triggered=%d",
            result["evaluated"],
            result["triggered"],
        )
    return result
