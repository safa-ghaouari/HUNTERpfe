"""Notification service — creates in-app user notifications."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.notification import Notification
from backend.models.user import User, UserRole


async def notify_user(
    session: AsyncSession,
    *,
    user_id: UUID,
    title: str,
    message: str,
    notification_type: str = "info",
    severity: str = "low",
    client_id: UUID | None = None,
) -> Notification:
    notification = Notification(
        user_id=user_id,
        client_id=client_id,
        title=title,
        message=message,
        type=notification_type,
        severity=severity,
    )
    session.add(notification)
    return notification


async def notify_all_soc(
    session: AsyncSession,
    *,
    title: str,
    message: str,
    notification_type: str = "warning",
    severity: str = "high",
    client_id: UUID | None = None,
) -> list[Notification]:
    stmt = select(User).where(User.role == UserRole.ADMIN_SOC, User.is_active == True)
    users = (await session.execute(stmt)).scalars().all()

    notifications = []
    for user in users:
        n = await notify_user(
            session,
            user_id=user.id,
            title=title,
            message=message,
            notification_type=notification_type,
            severity=severity,
            client_id=client_id,
        )
        notifications.append(n)
    return notifications


async def notify_client_users(
    session: AsyncSession,
    *,
    client_id: UUID,
    title: str,
    message: str,
    notification_type: str = "info",
    severity: str = "medium",
) -> list[Notification]:
    stmt = select(User).where(
        User.client_id == client_id,
        User.role == UserRole.CLIENT,
        User.is_active == True,
    )
    users = (await session.execute(stmt)).scalars().all()

    notifications = []
    for user in users:
        n = await notify_user(
            session,
            user_id=user.id,
            title=title,
            message=message,
            notification_type=notification_type,
            severity=severity,
            client_id=client_id,
        )
        notifications.append(n)
    return notifications
