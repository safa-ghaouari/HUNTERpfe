"""Notification API routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.db.database import get_db_session
from backend.models.notification import Notification
from backend.models.user import User

router = APIRouter(prefix="/notifications", tags=["notifications"])


@router.get("")
async def list_notifications(
    limit: int = 50,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    stmt = (
        select(Notification)
        .where(Notification.user_id == current_user.id)
        .order_by(Notification.created_at.desc())
        .limit(limit)
    )
    notifications = (await session.execute(stmt)).scalars().all()
    return [_notif_to_dict(n) for n in notifications]


@router.get("/unread-count")
async def unread_count(
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    count = (await session.execute(
        select(func.count()).select_from(Notification).where(
            Notification.user_id == current_user.id,
            Notification.is_read == False,
        )
    )).scalar_one()
    return {"unread_count": count}


@router.post("/{notification_id}/read")
async def mark_read(
    notification_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    notification = await session.get(Notification, notification_id)
    if not notification or notification.user_id != current_user.id:
        return {"ok": False}
    notification.is_read = True
    await session.commit()
    return {"ok": True}


@router.post("/read-all")
async def mark_all_read(
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    stmt = select(Notification).where(
        Notification.user_id == current_user.id, Notification.is_read == False
    )
    notifications = (await session.execute(stmt)).scalars().all()
    for n in notifications:
        n.is_read = True
    await session.commit()
    return {"marked_read": len(notifications)}


def _notif_to_dict(n: Notification) -> dict:
    return {
        "id": str(n.id),
        "title": n.title,
        "message": n.message,
        "type": n.type,
        "severity": n.severity,
        "is_read": n.is_read,
        "client_id": str(n.client_id) if n.client_id else None,
        "created_at": n.created_at.isoformat(),
    }
