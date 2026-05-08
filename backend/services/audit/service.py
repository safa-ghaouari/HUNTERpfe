"""Audit log service — records security-relevant actions."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.audit_log import AuditLog
from backend.models.user import User
from backend.services.secrets import sanitize_secret_data


def _request_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",", 1)[0].strip()
    return request.client.host


def _request_user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    return request.headers.get("user-agent")


async def audit_event(
    session: AsyncSession,
    *,
    action: str,
    actor: User | None = None,
    actor_user_id: UUID | None = None,
    actor_role: str | None = None,
    client_id: UUID | None = None,
    resource_type: str | None = None,
    resource_id: str | UUID | None = None,
    request: Request | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Create a sanitized audit event.

    The caller controls transaction boundaries. Details are sanitized before
    they touch the ORM object so secret-like values are never persisted.
    """
    effective_actor_user_id = actor_user_id or getattr(actor, "id", None)
    effective_actor_role = actor_role or getattr(getattr(actor, "role", None), "value", None)
    effective_client_id = client_id if client_id is not None else getattr(actor, "client_id", None)
    safe_details = sanitize_secret_data(details) if details is not None else None
    entry = AuditLog(
        user_id=effective_actor_user_id,
        actor_user_id=effective_actor_user_id,
        actor_role=effective_actor_role,
        client_id=effective_client_id,
        action=action,
        object_type=resource_type,
        object_id=str(resource_id) if resource_id is not None else None,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address or _request_ip(request),
        user_agent=user_agent or _request_user_agent(request),
        details=safe_details,
    )
    session.add(entry)
    return entry


async def audit_admin_action(
    session: AsyncSession,
    *,
    action: str,
    actor: User,
    resource_type: str | None = None,
    resource_id: str | UUID | None = None,
    client_id: UUID | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    return await audit_event(
        session,
        action=action,
        actor=actor,
        client_id=client_id,
        resource_type=resource_type,
        resource_id=resource_id,
        request=request,
        details=details,
    )


async def audit_client_action(
    session: AsyncSession,
    *,
    action: str,
    actor: User,
    resource_type: str | None = None,
    resource_id: str | UUID | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    return await audit_event(
        session,
        action=action,
        actor=actor,
        client_id=actor.client_id,
        resource_type=resource_type,
        resource_id=resource_id,
        request=request,
        details=details,
    )


async def audit_security_event(
    session: AsyncSession,
    *,
    action: str,
    request: Request | None = None,
    actor: User | None = None,
    actor_user_id: UUID | None = None,
    actor_role: str | None = None,
    client_id: UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    return await audit_event(
        session,
        action=action,
        actor=actor,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        client_id=client_id,
        resource_type="auth",
        request=request,
        details=details,
    )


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
    return await audit_event(
        session,
        actor_user_id=user_id,
        client_id=client_id,
        action=action,
        resource_type=object_type,
        resource_id=object_id,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
    )
