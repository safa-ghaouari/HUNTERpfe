"""Public health endpoints.

`/health` is intentionally lightweight and does not touch external services.
`/health/deep` performs safe dependency checks with short timeouts and returns
degraded/unavailable statuses instead of raising for optional integrations.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.database import get_db_session
from backend.services.health import build_deep_health

router = APIRouter(tags=["health"])


@router.get("/health", status_code=status.HTTP_200_OK)
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "hunter-backend"}


@router.get("/health/deep", status_code=status.HTTP_200_OK)
async def health_deep(session: AsyncSession = Depends(get_db_session)) -> dict:
    return await build_deep_health(session)
