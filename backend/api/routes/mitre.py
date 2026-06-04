"""MITRE ATT&CK mapping API routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.alert import Alert
from backend.models.correlation import CorrelationFinding
from backend.models.mitre import AlertMitreMapping, CorrelationMitreMapping, MitreTechnique
from backend.models.user import User
from backend.schemas.mitre import (
    AlertMitreMappingCreate,
    AlertMitreMappingRead,
    AutoMitreMappingResult,
    CorrelationMitreMappingCreate,
    CorrelationMitreMappingRead,
    MitreTechniqueCreate,
    MitreTechniqueRead,
)
from backend.services.mitre.mapping import (
    auto_map_alert,
    auto_map_correlation_finding,
    ensure_default_mitre_techniques,
    normalize_technique_id,
    upsert_alert_mitre_mapping,
    upsert_correlation_mitre_mapping,
)

router = APIRouter(tags=["mitre"])


async def _get_alert_or_404(session: AsyncSession, alert_id: UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


async def _get_correlation_or_404(session: AsyncSession, correlation_id: UUID) -> CorrelationFinding:
    finding = await session.get(CorrelationFinding, correlation_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Correlation finding not found")
    return finding


async def _get_technique_or_404(session: AsyncSession, technique_id: str) -> MitreTechnique:
    technique_id = normalize_technique_id(technique_id)
    technique = (
        await session.execute(select(MitreTechnique).where(MitreTechnique.technique_id == technique_id))
    ).scalar_one_or_none()
    if technique is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MITRE technique not found")
    return technique


def _alert_mapping_to_read(mapping: AlertMitreMapping) -> AlertMitreMappingRead:
    return AlertMitreMappingRead(
        id=mapping.id,
        alert_id=mapping.alert_id,
        technique_id=mapping.technique_id,
        confidence=mapping.confidence,
        source=mapping.source,
        evidence=mapping.evidence,
        created_at=mapping.created_at,
        technique=MitreTechniqueRead.model_validate(mapping.technique) if mapping.technique else None,
    )


def _correlation_mapping_to_read(mapping: CorrelationMitreMapping) -> CorrelationMitreMappingRead:
    return CorrelationMitreMappingRead(
        id=mapping.id,
        hunt_id=mapping.hunt_id,
        correlation_finding_id=mapping.correlation_finding_id,
        technique_id=mapping.technique_id,
        confidence=mapping.confidence,
        source=mapping.source,
        evidence=mapping.evidence,
        created_at=mapping.created_at,
        technique=MitreTechniqueRead.model_validate(mapping.technique) if mapping.technique else None,
    )


@router.get(
    "/admin/mitre/techniques",
    response_model=list[MitreTechniqueRead],
    status_code=status.HTTP_200_OK,
)
async def list_mitre_techniques(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[MitreTechniqueRead]:
    created = await ensure_default_mitre_techniques(session)
    if created:
        await session.commit()
    statement = select(MitreTechnique).order_by(MitreTechnique.technique_id.asc())
    techniques = (await session.execute(statement)).scalars().all()
    return [MitreTechniqueRead.model_validate(technique) for technique in techniques]


@router.post(
    "/admin/mitre/techniques",
    response_model=MitreTechniqueRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_mitre_technique(
    payload: MitreTechniqueCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> MitreTechniqueRead:
    technique_id = normalize_technique_id(payload.technique_id)
    existing = (
        await session.execute(select(MitreTechnique).where(MitreTechnique.technique_id == technique_id))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="MITRE technique already exists")
    technique = MitreTechnique(**payload.model_dump() | {"technique_id": technique_id})
    session.add(technique)
    await session.commit()
    await session.refresh(technique)
    return MitreTechniqueRead.model_validate(technique)


@router.get(
    "/admin/alerts/{alert_id}/mitre",
    response_model=list[AlertMitreMappingRead],
    status_code=status.HTTP_200_OK,
)
async def list_alert_mitre_mappings(
    alert_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[AlertMitreMappingRead]:
    await _get_alert_or_404(session, alert_id)
    mappings = (
        await session.execute(
            select(AlertMitreMapping)
            .where(AlertMitreMapping.alert_id == alert_id)
            .order_by(AlertMitreMapping.created_at.desc())
        )
    ).scalars().all()
    return [_alert_mapping_to_read(mapping) for mapping in mappings]


@router.post(
    "/admin/alerts/{alert_id}/mitre",
    response_model=AlertMitreMappingRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_alert_mitre_mapping(
    alert_id: UUID,
    payload: AlertMitreMappingCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AlertMitreMappingRead:
    alert = await _get_alert_or_404(session, alert_id)
    try:
        mapping, _ = await upsert_alert_mitre_mapping(
            session,
            alert=alert,
            technique_id=payload.technique_id,
            confidence=payload.confidence,
            source=payload.source,
            evidence=payload.evidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    await session.commit()
    await session.refresh(mapping)
    return _alert_mapping_to_read(mapping)


@router.post(
    "/admin/alerts/{alert_id}/mitre/auto-map",
    response_model=AutoMitreMappingResult,
    status_code=status.HTTP_200_OK,
)
async def auto_map_alert_mitre(
    alert_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AutoMitreMappingResult:
    alert = await _get_alert_or_404(session, alert_id)
    mappings, created, existing = await auto_map_alert(session, alert)
    await session.commit()
    for mapping in mappings:
        await session.refresh(mapping)
    return AutoMitreMappingResult(
        status="ok",
        mappings_created=created,
        mappings_existing=existing,
        mappings=[_alert_mapping_to_read(mapping) for mapping in mappings],
    )


@router.get(
    "/admin/correlations/{correlation_id}/mitre",
    response_model=list[CorrelationMitreMappingRead],
    status_code=status.HTTP_200_OK,
)
async def list_correlation_mitre_mappings(
    correlation_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[CorrelationMitreMappingRead]:
    await _get_correlation_or_404(session, correlation_id)
    mappings = (
        await session.execute(
            select(CorrelationMitreMapping)
            .where(CorrelationMitreMapping.correlation_finding_id == correlation_id)
            .order_by(CorrelationMitreMapping.created_at.desc())
        )
    ).scalars().all()
    return [_correlation_mapping_to_read(mapping) for mapping in mappings]


@router.post(
    "/admin/correlations/{correlation_id}/mitre",
    response_model=CorrelationMitreMappingRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_correlation_mitre_mapping(
    correlation_id: UUID,
    payload: CorrelationMitreMappingCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> CorrelationMitreMappingRead:
    finding = await _get_correlation_or_404(session, correlation_id)
    try:
        mapping, _ = await upsert_correlation_mitre_mapping(
            session,
            finding=finding,
            technique_id=payload.technique_id,
            confidence=payload.confidence,
            source=payload.source,
            evidence=payload.evidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    await session.commit()
    await session.refresh(mapping)
    return _correlation_mapping_to_read(mapping)


@router.post(
    "/admin/correlations/{correlation_id}/mitre/auto-map",
    response_model=AutoMitreMappingResult,
    status_code=status.HTTP_200_OK,
)
async def auto_map_correlation_mitre(
    correlation_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> AutoMitreMappingResult:
    finding = await _get_correlation_or_404(session, correlation_id)
    mappings, created, existing = await auto_map_correlation_finding(session, finding)
    await session.commit()
    for mapping in mappings:
        await session.refresh(mapping)
    return AutoMitreMappingResult(
        status="ok",
        mappings_created=created,
        mappings_existing=existing,
        mappings=[_correlation_mapping_to_read(mapping) for mapping in mappings],
    )


@router.post(
    "/admin/mitre/sync",
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_mitre_sync(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
) -> dict:
    """Queue an immediate MITRE ATT&CK sync from the official STIX feed."""
    from backend.tasks.mitre_sync_tasks import sync_mitre_attack_task
    task = sync_mitre_attack_task.delay()
    return {"status": "queued", "task_id": task.id}


@router.get(
    "/admin/mitre/stats",
    status_code=status.HTTP_200_OK,
)
async def mitre_stats(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    """Return technique count and last-updated timestamp."""
    from sqlalchemy import func
    result = await session.execute(
        select(func.count(MitreTechnique.id), func.max(MitreTechnique.updated_at))
    )
    count, last_updated = result.one()
    return {"technique_count": count or 0, "last_updated": last_updated}
