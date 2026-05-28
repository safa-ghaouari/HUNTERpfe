from uuid import UUID
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.integrations.vault_client import write_secret
from backend.models.client import Client
from backend.models.enums import SourceType
from backend.models.source import Source
from backend.models.source_data import SourceData
from backend.models.user import User
from backend.schemas.source import SourceCreateRequest, SourceResponse, SourceUpdateRequest
from backend.schemas.source_data import SourceDataListResponse, SourceDataResponse
from backend.services.audit.service import audit_admin_action
from backend.services.sources.collection import DEFAULT_ABUSE_CH_DATASET_URL

router = APIRouter(prefix="/admin/sources", tags=["sources"])


async def _get_source_or_404(source_id: UUID, session: AsyncSession) -> Source:
    statement = select(Source).where(Source.id == source_id)
    source = (await session.execute(statement)).scalar_one_or_none()
    if source is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Source not found.",
        )
    return source


def _normalize_source_url(source_type: SourceType, url: str | None) -> str | None:
    if source_type != SourceType.ABUSE_CH:
        return url
    return (url or DEFAULT_ABUSE_CH_DATASET_URL).strip()


async def _ensure_client_exists(client_id: UUID, session: AsyncSession) -> None:
    statement = select(Client.id).where(Client.id == client_id, Client.is_active.is_(True))
    existing_client_id = (await session.execute(statement)).scalar_one_or_none()
    if existing_client_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found or inactive.",
        )


async def _get_source_data_or_404(item_id: UUID, session: AsyncSession) -> SourceData:
    statement = select(SourceData).where(SourceData.id == item_id)
    item = (await session.execute(statement)).scalar_one_or_none()
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Source data item not found.",
        )
    return item


@router.get("", response_model=list[SourceResponse], status_code=status.HTTP_200_OK)
async def list_sources(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[SourceResponse]:
    statement = select(Source).order_by(Source.created_at.desc())
    sources = (await session.execute(statement)).scalars().all()
    return [SourceResponse.model_validate(source) for source in sources]


@router.post("", response_model=SourceResponse, status_code=status.HTTP_201_CREATED)
async def create_source(
    payload: SourceCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SourceResponse:
    if payload.type == SourceType.ABUSE_CH and not payload.api_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Abuse.ch URLhaus sources require an Auth-Key.",
        )
    if payload.type == SourceType.SECUREWORKS and payload.client_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Secureworks sources must be scoped to a client.",
        )
    if payload.client_id is not None:
        await _ensure_client_exists(payload.client_id, session)

    source_id = uuid4()
    api_key_vault_path = None
    if payload.api_key:
        api_key_vault_path = f"secret/sources/{source_id}"

    source = Source(
        id=source_id,
        name=payload.name,
        type=payload.type,
        url=_normalize_source_url(payload.type, payload.url),
        client_id=payload.client_id,
        polling_interval_minutes=payload.polling_interval_minutes,
        is_active=payload.is_active,
        api_key_vault_path=api_key_vault_path,
    )
    session.add(source)

    if payload.api_key and source.api_key_vault_path:
        try:
            await session.flush()
            write_secret(source.api_key_vault_path, {"api_key": payload.api_key})
        except Exception as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to persist the source API key to Vault.",
            ) from exc

    await audit_admin_action(
        session,
        action="source_created",
        actor=current_user,
        client_id=source.client_id,
        resource_type="source",
        resource_id=source.id,
        request=request,
        details={
            "name": source.name,
            "type": source.type.value,
            "client_id": str(source.client_id) if source.client_id else None,
            "api_key_vault_path": source.api_key_vault_path,
            "secret_write_requested": bool(payload.api_key),
        },
    )
    await session.commit()
    await session.refresh(source)
    return SourceResponse.model_validate(source)


@router.get("/data", response_model=SourceDataListResponse, status_code=status.HTTP_200_OK)
async def list_source_data(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
    source_id: UUID | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> SourceDataListResponse:
    filters = []
    if source_id is not None:
        filters.append(SourceData.source_id == source_id)
    if search is not None and search.strip():
        needle = f"%{search.strip()}%"
        filters.append(
            (SourceData.title.ilike(needle))
            | (SourceData.link.ilike(needle))
            | (SourceData.description.ilike(needle))
        )

    statement = select(SourceData)
    count_statement = select(func.count()).select_from(SourceData)
    if filters:
        for cond in filters:
            statement = statement.where(cond)
            count_statement = count_statement.where(cond)

    statement = statement.order_by(SourceData.fetched_at.desc(), SourceData.created_at.desc())
    statement = statement.offset(offset).limit(limit)

    items = (await session.execute(statement)).scalars().all()
    total = (await session.execute(count_statement)).scalar_one()
    return SourceDataListResponse(
        items=[SourceDataResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{source_id}", response_model=SourceResponse, status_code=status.HTTP_200_OK)
async def get_source(
    source_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SourceResponse:
    source = await _get_source_or_404(source_id, session)
    return SourceResponse.model_validate(source)


@router.delete("/data/{item_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_source_data_item(
    item_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    item = await _get_source_data_or_404(item_id, session)
    await audit_admin_action(
        session,
        action="source_data_item_deleted",
        actor=current_user,
        client_id=None,
        resource_type="source_data",
        resource_id=item.id,
        request=request,
        details={
            "source_id": str(item.source_id),
            "title": item.title,
            "link": item.link,
        },
    )
    await session.delete(item)
    await session.commit()


@router.delete("/{source_id}/data", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def clear_source_data(
    source_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    source = await _get_source_or_404(source_id, session)
    count_statement = select(func.count()).select_from(SourceData).where(SourceData.source_id == source_id)
    count = (await session.execute(count_statement)).scalar_one()
    await session.execute(delete(SourceData).where(SourceData.source_id == source_id))
    await audit_admin_action(
        session,
        action="source_data_cleared",
        actor=current_user,
        client_id=source.client_id,
        resource_type="source",
        resource_id=source.id,
        request=request,
        details={
            "name": source.name,
            "deleted_rows": int(count),
        },
    )
    await session.commit()


@router.delete("/{source_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_source(
    source_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    source = await _get_source_or_404(source_id, session)
    await audit_admin_action(
        session,
        action="source_deleted",
        actor=current_user,
        client_id=source.client_id,
        resource_type="source",
        resource_id=source.id,
        request=request,
        details={"name": source.name, "type": source.type.value},
    )
    await session.delete(source)
    await session.commit()


@router.patch("/{source_id}", response_model=SourceResponse, status_code=status.HTTP_200_OK)
async def update_source(
    source_id: UUID,
    payload: SourceUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SourceResponse:
    source = await _get_source_or_404(source_id, session)
    updates = payload.model_dump(exclude_unset=True)
    api_key = updates.pop("api_key", None)
    if "client_id" in updates and updates["client_id"] is not None:
        await _ensure_client_exists(updates["client_id"], session)

    for field_name, field_value in updates.items():
        if field_name == "url":
            field_value = _normalize_source_url(source.type, field_value)
        setattr(source, field_name, field_value)

    if source.type == SourceType.SECUREWORKS and source.client_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Secureworks sources must be scoped to a client.",
        )
    if source.type == SourceType.ABUSE_CH and source.url is None:
        source.url = DEFAULT_ABUSE_CH_DATASET_URL

    if api_key:
        vault_path = source.api_key_vault_path or f"secret/sources/{source.id}"
        try:
            write_secret(vault_path, {"api_key": api_key})
        except Exception as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to update the source API key in Vault.",
            ) from exc
        source.api_key_vault_path = vault_path

    await audit_admin_action(
        session,
        action="source_updated",
        actor=current_user,
        client_id=source.client_id,
        resource_type="source",
        resource_id=source.id,
        request=request,
        details={
            "fields": sorted(payload.model_dump(exclude_unset=True).keys()),
            "api_key_vault_path": source.api_key_vault_path,
            "secret_write_requested": bool(api_key),
        },
    )
    await session.commit()
    await session.refresh(source)
    return SourceResponse.model_validate(source)
