"""Audit log service — records security-relevant actions."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.audit_log import AuditLog


async def log_action(
    session: AsyncSession,
    *,
    action: str,
    user_id: UUID | None = None,
    client_id: UUID | None = None,
    object_type: str | None = None,
    object_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        client_id=client_id,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id is not None else None,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
    )
    session.add(entry)
    return entry
