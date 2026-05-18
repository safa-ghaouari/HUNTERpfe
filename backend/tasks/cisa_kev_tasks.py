"""Celery task: daily refresh of the CISA KEV cache in Redis."""

from __future__ import annotations

import logging

from backend.services.sources.cisa_kev import refresh_kev_cache
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.refresh_cisa_kev_cache")
def refresh_cisa_kev_cache_task() -> dict[str, int]:
    """Fetch the latest CISA KEV feed and store it in Redis."""
    count = run_async(refresh_kev_cache())
    logger.info("CISA KEV cache refreshed: %d CVEs", count)
    return {"cve_count": count}
