"""Audit log API routes."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import require_admin_soc
from backend.db.database import get_db_session
from backend.models.audit_log import AuditLog
from backend.models.user import User
from backend.schemas.audit import AuditLogRead

router = APIRouter(tags=["audit"])


def _audit_to_read(log: AuditLog) -> AuditLogRead:
    return AuditLogRead(
        id=log.id,
        actor_user_id=log.actor_user_id or log.user_id,
        actor_role=log.actor_role,
        action=log.action,
        resource_type=log.resource_type or log.object_type,
        resource_id=log.resource_id or log.object_id,
        client_id=log.client_id,
        ip_address=log.ip_address,
        user_agent=log.user_agent,
        details=log.details,
        created_at=log.created_at,
    )


async def _list_audit_logs(
    *,
    actor_user_id: UUID | None,
    client_id: UUID | None,
    action: str | None,
    resource_type: str | None,
    resource_id: str | None,
    date_from: datetime | None,
    date_to: datetime | None,
    limit: int,
    offset: int,
    session: AsyncSession,
) -> list[AuditLogRead]:
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc())

    if actor_user_id:
        stmt = stmt.where((AuditLog.actor_user_id == actor_user_id) | (AuditLog.user_id == actor_user_id))
    if client_id:
        stmt = stmt.where(AuditLog.client_id == client_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where((AuditLog.resource_type == resource_type) | (AuditLog.object_type == resource_type))
    if resource_id:
        stmt = stmt.where((AuditLog.resource_id == resource_id) | (AuditLog.object_id == resource_id))
    if date_from:
        stmt = stmt.where(AuditLog.created_at >= date_from)
    if date_to:
        stmt = stmt.where(AuditLog.created_at <= date_to)

    stmt = stmt.limit(limit).offset(offset)
    logs = (await session.execute(stmt)).scalars().all()
    return [_audit_to_read(log) for log in logs]


@router.get("/admin/audit-logs", response_model=list[AuditLogRead], status_code=status.HTTP_200_OK)
async def list_audit_logs(
    actor_user_id: UUID | None = None,
    client_id: UUID | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(require_admin_soc),
) -> list[AuditLogRead]:
    return await _list_audit_logs(
        actor_user_id=actor_user_id,
        client_id=client_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
        session=session,
    )


@router.get("/audit-logs", response_model=list[AuditLogRead], status_code=status.HTTP_200_OK)
async def list_audit_logs_legacy(
    actor_user_id: UUID | None = None,
    client_id: UUID | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(require_admin_soc),
) -> list[AuditLogRead]:
    return await _list_audit_logs(
        actor_user_id=actor_user_id,
        client_id=client_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
        session=session,
    )
