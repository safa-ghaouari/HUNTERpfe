"""Client-scoped asset inventory endpoint."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.asset import Asset
from backend.models.enums import AssetCriticality, AssetType
from backend.models.user import User

router = APIRouter(tags=["assets"])


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: str | None = None
    hostname: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    asset_type: AssetType

    @field_validator("ip_address", mode="before")
    @classmethod
    def coerce_ip(cls, v: object) -> str | None:
        return str(v) if v is not None else None
    os: str | None = None
    owner: str | None = None
    criticality: AssetCriticality
    is_active: bool
    discovered_at: datetime | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    created_at: datetime


def _ensure_client_scope(user: User) -> UUID:
    if user.client_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated client user is not linked to a client scope.",
        )
    return user.client_id


@router.get("/admin/assets", response_model=list[AssetResponse], status_code=status.HTTP_200_OK)
async def list_admin_assets(
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
    client_id: UUID | None = Query(default=None),
    asset_type: AssetType | None = Query(default=None),
    criticality: AssetCriticality | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    limit: int = Query(default=50, le=200),
    offset: int = 0,
) -> list[AssetResponse]:
    """Return assets across all clients — admin only."""
    stmt = select(Asset)
    if client_id is not None:
        stmt = stmt.where(Asset.client_id == client_id)
    if asset_type is not None:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if criticality is not None:
        stmt = stmt.where(Asset.criticality == criticality)
    if is_active is not None:
        stmt = stmt.where(Asset.is_active == is_active)
    stmt = stmt.order_by(Asset.created_at.desc()).limit(limit).offset(offset)
    result = (await session.execute(stmt)).scalars().all()
    return [AssetResponse.model_validate(a) for a in result]


@router.get("/admin/assets/{asset_id}", response_model=AssetResponse, status_code=status.HTTP_200_OK)
async def get_admin_asset(
    asset_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AssetResponse:
    """Return a single asset by ID — admin only."""
    asset = await session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return AssetResponse.model_validate(asset)


@router.get("/client/assets", response_model=list[AssetResponse], status_code=status.HTTP_200_OK)
async def list_client_assets(
    current_user: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
    asset_type: AssetType | None = Query(default=None),
    criticality: AssetCriticality | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
) -> list[AssetResponse]:
    """Return active assets belonging to the authenticated client."""
    scoped_client_id = _ensure_client_scope(current_user)
    stmt = (
        select(Asset)
        .where(Asset.client_id == scoped_client_id, Asset.is_active == True)  # noqa: E712
    )
    if asset_type is not None:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if criticality is not None:
        stmt = stmt.where(Asset.criticality == criticality)
    stmt = stmt.order_by(Asset.created_at.desc()).limit(limit).offset(offset)
    result = (await session.execute(stmt)).scalars().all()
    return [AssetResponse.model_validate(a) for a in result]
