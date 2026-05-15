"""Celery task: weekly sync of MITRE ATT&CK technique catalog."""

from __future__ import annotations

import logging

from backend.services.mitre_sync import sync_mitre_attack
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.sync_mitre_attack")
def sync_mitre_attack_task() -> dict:
    """Download the MITRE ATT&CK STIX bundle and upsert all techniques."""
    result = run_async(sync_mitre_attack())
    logger.info("MITRE ATT&CK sync task complete: %s", result)
    return result
