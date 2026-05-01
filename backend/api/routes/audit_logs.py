"""Audit log API routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.db.database import get_session
from backend.models.audit_log import AuditLog
from backend.models.user import User

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("")
async def list_audit_logs(
    client_id: UUID | None = None,
    action: str | None = None,
    limit: int = 100,
    offset: int = 0,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc())

    if client_id:
        stmt = stmt.where(AuditLog.client_id == client_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)

    stmt = stmt.limit(limit).offset(offset)
    logs = (await session.execute(stmt)).scalars().all()
    return [
        {
            "id": str(log.id),
            "user_id": str(log.user_id) if log.user_id else None,
            "client_id": str(log.client_id) if log.client_id else None,
            "action": log.action,
            "object_type": log.object_type,
            "object_id": log.object_id,
            "ip_address": log.ip_address,
            "details": log.details,
            "created_at": log.created_at.isoformat(),
        }
        for log in logs
    ]
