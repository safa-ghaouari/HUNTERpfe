"""Backward-compatible shim — delegates to the centralized correlation engine.

All logic now lives in backend/correlation/engine.py.
This module is kept so that existing imports from tasks/correlation_tasks.py
and any external callers continue to work without modification.

Do not add new logic here. Extend backend/correlation/engine.py instead.
"""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.ioc import IoC

logger = logging.getLogger(__name__)


async def correlate_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None = None,
    iocs: list[IoC] | None = None,
    include_sigma: bool = True,
) -> dict[str, int]:
    """Delegate to the centralized correlation engine.

    Return value keys changed from the old implementation:
      Old: {"findings": N, "alerts": N}
      New: {"findings_created": N, "findings_updated": N, "alerts_created": N}

    Both formats are accepted by the Celery task (it only logs the result dict).
    """
    from backend.correlation.engine import correlate_for_client as _engine

    return await _engine(
        session,
        client_id=client_id,
        hunting_job_id=hunting_job_id,
        iocs=iocs,
        include_sigma=include_sigma,
    )
