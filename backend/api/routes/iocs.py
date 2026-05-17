from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.integrations.enrichment_client import enrich_ioc
from backend.models.alert import Alert
from backend.models.associations import alert_iocs
from backend.models.enums import IocType, Severity, TlpLevel
from backend.models.ioc import IoC
from backend.models.user import User

router = APIRouter(tags=["iocs"])


def _ensure_client_scope(user: User) -> UUID:
    if user.client_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated client user is not linked to a client scope.",
        )
    return user.client_id


class IoCResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    type: IocType
    value: str
    value_normalized: str
    severity: Severity
    confidence: int
    tlp: TlpLevel
    source_type: str
    description: str | None = None
    is_active: bool
    enrichment: dict | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    hunting_job_id: UUID | None = None


class IoCEnrichResponse(BaseModel):
    ioc_id: UUID
    enrichment: dict


async def _get_ioc_or_404(ioc_id: UUID, session: AsyncSession) -> IoC:
    ioc = (await session.execute(select(IoC).where(IoC.id == ioc_id))).scalar_one_or_none()
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IoC not found.")
    return ioc


@router.get("/admin/iocs", response_model=list[IoCResponse], status_code=status.HTTP_200_OK)
async def list_iocs(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
    ioc_type: IocType | None = Query(default=None, alias="type"),
    severity: Severity | None = None,
    is_active: bool | None = None,
    source_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    hunting_job_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, le=500),
    offset: int = 0,
) -> list[IoCResponse]:
    stmt = select(IoC)
    if ioc_type is not None:
        stmt = stmt.where(IoC.type == ioc_type)
    if severity is not None:
        stmt = stmt.where(IoC.severity == severity)
    if is_active is not None:
        stmt = stmt.where(IoC.is_active == is_active)
    if source_type is not None:
        stmt = stmt.where(IoC.source_type == source_type)
    if hunting_job_id is not None:
        # Use the m2m hunt_ioc_links table so we see every IoC this hunt touched,
        # not just the ones it was the first to insert. Fall back to the legacy
        # iocs.hunting_job_id column too, in case the link table is empty for
        # a very old hunt that ran before the backfill.
        from sqlalchemy import or_, text
        stmt = stmt.where(
            or_(
                IoC.hunting_job_id == hunting_job_id,
                IoC.id.in_(
                    select(text("ioc_id")).select_from(text("hunt_ioc_links"))
                    .where(text("hunting_job_id = :hjid")).params(hjid=hunting_job_id)
                ),
            )
        )
    if search is not None and search.strip():
        stmt = stmt.where(IoC.value_normalized.ilike(f"%{search.strip()}%"))
    stmt = stmt.order_by(IoC.created_at.desc()).limit(limit).offset(offset)
    result = (await session.execute(stmt)).scalars().all()
    return [IoCResponse.model_validate(ioc) for ioc in result]


@router.get("/admin/iocs/{ioc_id}", response_model=IoCResponse, status_code=status.HTTP_200_OK)
async def get_ioc(
    ioc_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> IoCResponse:
    ioc = await _get_ioc_or_404(ioc_id, session)
    return IoCResponse.model_validate(ioc)


@router.post(
    "/admin/iocs/{ioc_id}/enrich",
    response_model=IoCEnrichResponse,
    status_code=status.HTTP_200_OK,
)
async def enrich_ioc_endpoint(
    ioc_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> IoCEnrichResponse:
    ioc = await _get_ioc_or_404(ioc_id, session)
    enrichment = enrich_ioc(ioc.type, ioc.value_normalized)
    ioc.enrichment = enrichment
    flag_modified(ioc, "enrichment")
    await session.commit()
    return IoCEnrichResponse(ioc_id=ioc_id, enrichment=enrichment)


@router.get("/client/iocs", response_model=list[IoCResponse], status_code=status.HTTP_200_OK)
async def list_client_iocs(
    current_user: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
    ioc_type: IocType | None = Query(default=None, alias="type"),
    severity: Severity | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
) -> list[IoCResponse]:
    """Return IoCs that triggered alerts in the authenticated client's environment."""
    scoped_client_id = _ensure_client_scope(current_user)

    id_subq = (
        select(IoC.id)
        .join(alert_iocs, alert_iocs.c.ioc_id == IoC.id)
        .join(Alert, Alert.id == alert_iocs.c.alert_id)
        .where(Alert.client_id == scoped_client_id)
        .distinct()
    )
    stmt = select(IoC).where(IoC.id.in_(id_subq))
    if ioc_type is not None:
        stmt = stmt.where(IoC.type == ioc_type)
    if severity is not None:
        stmt = stmt.where(IoC.severity == severity)
    stmt = stmt.order_by(IoC.created_at.desc()).limit(limit).offset(offset)
    result = (await session.execute(stmt)).scalars().all()
    return [IoCResponse.model_validate(ioc) for ioc in result]
