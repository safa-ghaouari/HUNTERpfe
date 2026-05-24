from datetime import datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.integrations.enrichment_client import enrich_ioc
from backend.models.alert import Alert
from backend.models.associations import alert_iocs
from backend.models.correlation import CorrelationFinding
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
    client_alert_count: int = 0
    client_correlation_count: int = 0
    client_max_risk_score: int | None = None
    client_last_matched_at: datetime | None = None
    client_match_type: str | None = None


class IoCEnrichResponse(BaseModel):
    ioc_id: UUID
    enrichment: dict


async def _get_ioc_or_404(ioc_id: UUID, session: AsyncSession) -> IoC:
    ioc = (await session.execute(select(IoC).where(IoC.id == ioc_id))).scalar_one_or_none()
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IoC not found.")
    return ioc


def _match_type_to_ioc_type(match_type: str | None) -> IocType:
    value = str(match_type or "").lower()
    if value in {"ip", "ipv4", "ipv6", "ip_address"}:
        return IocType.IP
    if value in {"domain", "hostname", "url_host"}:
        return IocType.DOMAIN
    if value == "url":
        return IocType.URL
    if value in {"md5", "sha1", "sha256"}:
        return IocType(value)
    if value == "email":
        return IocType.EMAIL
    if value == "cve":
        return IocType.CVE
    return IocType.OTHER


def _severity_from_value(value: str | Severity | None) -> Severity:
    text = str(value or "").lower()
    return Severity._value2member_map_.get(text, Severity.MEDIUM)


def _latest_datetime(*values: datetime | None) -> datetime | None:
    present = [value for value in values if value is not None]
    return max(present) if present else None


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
    """Return IoCs relevant to the authenticated client's environment.

    Older pipeline paths only linked IoCs through alert_iocs. The current
    correlation engine can also publish client-visible CorrelationFinding rows
    without creating an Alert, so include both paths.
    """
    scoped_client_id = _ensure_client_scope(current_user)

    alert_ioc_ids = (
        select(alert_iocs.c.ioc_id)
        .select_from(alert_iocs)
        .join(Alert, Alert.id == alert_iocs.c.alert_id)
        .where(Alert.client_id == scoped_client_id)
        .distinct()
    )
    finding_ioc_ids = (
        select(CorrelationFinding.ioc_id)
        .where(
            CorrelationFinding.client_id == scoped_client_id,
            CorrelationFinding.ioc_id.is_not(None),
        )
        .distinct()
    )
    stmt = select(IoC).where(
        or_(
            IoC.id.in_(alert_ioc_ids),
            IoC.id.in_(finding_ioc_ids),
        )
    )
    if ioc_type is not None:
        stmt = stmt.where(IoC.type == ioc_type)
    if severity is not None:
        stmt = stmt.where(IoC.severity == severity)
    stmt = stmt.order_by(IoC.created_at.desc())
    ioc_rows = (await session.execute(stmt)).scalars().all()
    ioc_ids = [ioc.id for ioc in ioc_rows]

    alert_counts = {}
    finding_stats = {}
    if ioc_ids:
        alert_counts = {
            row.ioc_id: row.alert_count
            for row in (await session.execute(
                select(
                    alert_iocs.c.ioc_id.label("ioc_id"),
                    func.count(func.distinct(Alert.id)).label("alert_count"),
                )
                .join(Alert, Alert.id == alert_iocs.c.alert_id)
                .where(Alert.client_id == scoped_client_id, alert_iocs.c.ioc_id.in_(ioc_ids))
                .group_by(alert_iocs.c.ioc_id)
            )).all()
        }
        finding_stats = {
            row.ioc_id: row
            for row in (await session.execute(
                select(
                    CorrelationFinding.ioc_id.label("ioc_id"),
                    func.count(CorrelationFinding.id).label("correlation_count"),
                    func.max(CorrelationFinding.risk_score).label("max_risk_score"),
                    func.max(
                        func.coalesce(CorrelationFinding.last_seen, CorrelationFinding.created_at)
                    ).label("last_matched_at"),
                )
                .where(
                    CorrelationFinding.client_id == scoped_client_id,
                    CorrelationFinding.ioc_id.in_(ioc_ids),
                )
                .group_by(CorrelationFinding.ioc_id)
            )).all()
        }

    unlinked_stmt = (
        select(CorrelationFinding)
        .where(
            CorrelationFinding.client_id == scoped_client_id,
            CorrelationFinding.ioc_id.is_(None),
        )
        .order_by(CorrelationFinding.risk_score.desc(), CorrelationFinding.created_at.desc())
    )
    if severity is not None:
        unlinked_stmt = unlinked_stmt.where(CorrelationFinding.severity == severity.value)
    unlinked_findings = (await session.execute(unlinked_stmt)).scalars().all()

    synthetic_by_key: dict[tuple[str, str], IoCResponse] = {}
    for finding in unlinked_findings:
        synthetic_type = _match_type_to_ioc_type(finding.match_type)
        if ioc_type is not None and synthetic_type != ioc_type:
            continue

        key = (finding.match_type or "other", finding.matched_value)
        seen_at = _latest_datetime(finding.last_seen, finding.created_at) or datetime.utcnow()
        first_seen = finding.first_seen or finding.created_at or seen_at
        existing = synthetic_by_key.get(key)
        if existing is None:
            synthetic_by_key[key] = IoCResponse(
                id=uuid5(NAMESPACE_URL, f"client-threat-signal:{scoped_client_id}:{key[0]}:{key[1]}"),
                type=synthetic_type,
                value=finding.matched_value,
                value_normalized=finding.matched_value,
                severity=_severity_from_value(finding.severity),
                confidence=finding.confidence,
                tlp=TlpLevel.AMBER,
                source_type=finding.source_external or "correlation",
                description=finding.explanation,
                is_active=True,
                enrichment=finding.score_breakdown,
                first_seen_at=first_seen,
                last_seen_at=seen_at,
                created_at=finding.created_at or seen_at,
                client_correlation_count=1,
                client_max_risk_score=finding.risk_score,
                client_last_matched_at=seen_at,
                client_match_type=finding.match_type,
            )
            continue

        existing.client_correlation_count += 1
        existing.client_max_risk_score = max(
            existing.client_max_risk_score or 0,
            finding.risk_score or 0,
        )
        existing.client_last_matched_at = _latest_datetime(existing.client_last_matched_at, seen_at)
        existing.last_seen_at = existing.client_last_matched_at or existing.last_seen_at
        existing.first_seen_at = min(existing.first_seen_at, first_seen)
        existing.confidence = max(existing.confidence, finding.confidence)
        if (finding.risk_score or 0) >= (existing.client_max_risk_score or 0):
            existing.severity = _severity_from_value(finding.severity)
            existing.description = finding.explanation or existing.description
            existing.enrichment = finding.score_breakdown or existing.enrichment
            existing.source_type = finding.source_external or existing.source_type

    response: list[IoCResponse] = []
    for ioc in ioc_rows:
        item = IoCResponse.model_validate(ioc)
        stats = finding_stats.get(ioc.id)
        item.client_alert_count = int(alert_counts.get(ioc.id, 0) or 0)
        item.client_correlation_count = int(getattr(stats, "correlation_count", 0) or 0)
        item.client_max_risk_score = getattr(stats, "max_risk_score", None)
        item.client_last_matched_at = getattr(stats, "last_matched_at", None)
        response.append(item)

    response.extend(synthetic_by_key.values())
    response.sort(
        key=lambda item: (
            item.client_last_matched_at or item.last_seen_at or item.created_at,
            item.client_max_risk_score or 0,
        ),
        reverse=True,
    )
    return response[offset : offset + limit]
