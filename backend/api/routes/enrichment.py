"""Enrichment provider and observable enrichment routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.alert import Alert
from backend.models.client import Client
from backend.models.correlation import CorrelationFinding
from backend.models.enrichment import EnrichmentProvider, EnrichmentResult
from backend.models.user import User
from backend.schemas.enrichment import (
    AlertEnrichmentRead,
    CorrelationEnrichmentRead,
    EnrichmentProviderCreate,
    EnrichmentProviderRead,
    EnrichmentProviderUpdate,
    EnrichmentResultRead,
    EnrichmentRunRequest,
    EnrichmentRunResult,
    LinkedEnrichmentRunRequest,
)
from backend.services.enrichment_service import (
    EnrichmentServiceError,
    ensure_default_enrichment_providers,
    ensure_identity_correlation_enrichment,
    get_alert_observable,
    get_correlation_observable,
    run_enrichment,
    validate_observable,
    write_provider_api_key,
)
from backend.services.mitre.mapping import sanitize_evidence

router = APIRouter(tags=["enrichment"])


async def _get_client_or_404(session: AsyncSession, client_id: UUID) -> Client:
    client = await session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found")
    return client


async def _get_provider_or_404(session: AsyncSession, provider_id: UUID) -> EnrichmentProvider:
    provider = await session.get(EnrichmentProvider, provider_id)
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Enrichment provider not found")
    return provider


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


def _service_error_to_http(exc: EnrichmentServiceError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


def _result_to_read(result: EnrichmentResult) -> EnrichmentResultRead:
    return EnrichmentResultRead(
        id=result.id,
        client_id=result.client_id,
        alert_id=result.alert_id,
        correlation_finding_id=result.correlation_finding_id,
        provider_id=result.provider_id,
        observable_type=result.observable_type,
        observable_value=result.observable_value,
        provider=result.provider,
        status=result.status,
        score=result.score,
        malicious=result.malicious,
        confidence=result.confidence,
        summary=result.summary,
        result=sanitize_evidence(result.result),
        raw_response=sanitize_evidence(result.raw_response),
        error_message=result.error_message,
        fingerprint=result.fingerprint,
        created_at=result.created_at,
    )


def _run_result(results: list[EnrichmentResult]) -> EnrichmentRunResult:
    return EnrichmentRunResult(
        status="completed",
        results=[_result_to_read(result) for result in results],
    )


@router.get(
    "/admin/enrichment/providers",
    response_model=list[EnrichmentProviderRead],
    status_code=status.HTTP_200_OK,
)
async def list_enrichment_providers(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[EnrichmentProviderRead]:
    created = await ensure_default_enrichment_providers(session)
    if created:
        await session.commit()
    providers = (
        await session.execute(select(EnrichmentProvider).order_by(EnrichmentProvider.name.asc()))
    ).scalars().all()
    return [EnrichmentProviderRead.model_validate(provider) for provider in providers]


@router.post(
    "/admin/enrichment/providers",
    response_model=EnrichmentProviderRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_enrichment_provider(
    payload: EnrichmentProviderCreate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentProviderRead:
    existing = (
        await session.execute(select(EnrichmentProvider).where(EnrichmentProvider.name == payload.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Enrichment provider already exists")
    try:
        await write_provider_api_key(payload.vault_path, payload.api_key)
    except EnrichmentServiceError as exc:
        raise _service_error_to_http(exc) from exc

    provider = EnrichmentProvider(**payload.model_dump(exclude={"api_key"}))
    session.add(provider)
    await session.commit()
    await session.refresh(provider)
    return EnrichmentProviderRead.model_validate(provider)


@router.patch(
    "/admin/enrichment/providers/{provider_id}",
    response_model=EnrichmentProviderRead,
    status_code=status.HTTP_200_OK,
)
async def update_enrichment_provider(
    provider_id: UUID,
    payload: EnrichmentProviderUpdate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentProviderRead:
    provider = await _get_provider_or_404(session, provider_id)
    updates = payload.model_dump(exclude_unset=True, exclude={"api_key"})
    vault_path = updates.get("vault_path", provider.vault_path)
    try:
        await write_provider_api_key(vault_path, payload.api_key)
    except EnrichmentServiceError as exc:
        raise _service_error_to_http(exc) from exc

    if "name" in updates and updates["name"] != provider.name:
        existing = (
            await session.execute(select(EnrichmentProvider).where(EnrichmentProvider.name == updates["name"]))
        ).scalar_one_or_none()
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Enrichment provider already exists")

    for field, value in updates.items():
        setattr(provider, field, value)
    await session.commit()
    await session.refresh(provider)
    return EnrichmentProviderRead.model_validate(provider)


@router.post(
    "/admin/enrichment/run",
    response_model=EnrichmentRunResult,
    status_code=status.HTTP_200_OK,
)
async def run_generic_enrichment(
    payload: EnrichmentRunRequest,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentRunResult:
    if payload.client_id is not None:
        await _get_client_or_404(session, payload.client_id)
    try:
        results = await run_enrichment(
            session,
            observable_type=payload.observable_type,
            observable_value=payload.observable_value,
            providers=payload.providers,
            client_id=payload.client_id,
            force_refresh=payload.force_refresh,
        )
    except EnrichmentServiceError as exc:
        raise _service_error_to_http(exc) from exc
    await session.commit()
    for result in results:
        await session.refresh(result)
    return _run_result(results)


@router.get(
    "/admin/enrichment/results",
    response_model=list[EnrichmentResultRead],
    status_code=status.HTTP_200_OK,
)
async def list_enrichment_results(
    client_id: UUID | None = None,
    alert_id: UUID | None = None,
    correlation_finding_id: UUID | None = None,
    observable_type: str | None = None,
    provider: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[EnrichmentResultRead]:
    statement = select(EnrichmentResult)
    if client_id is not None:
        statement = statement.where(EnrichmentResult.client_id == client_id)
    if alert_id is not None:
        statement = statement.where(EnrichmentResult.alert_id == alert_id)
    if correlation_finding_id is not None:
        statement = statement.where(EnrichmentResult.correlation_finding_id == correlation_finding_id)
    if observable_type is not None:
        statement = statement.where(EnrichmentResult.observable_type == observable_type)
    if provider is not None:
        statement = statement.where(EnrichmentResult.provider == provider)
    if status_filter is not None:
        statement = statement.where(EnrichmentResult.status == status_filter)
    statement = statement.order_by(EnrichmentResult.created_at.desc()).limit(limit).offset(offset)
    results = (await session.execute(statement)).scalars().all()
    return [_result_to_read(result) for result in results]


@router.get(
    "/admin/enrichment/results/{result_id}",
    response_model=EnrichmentResultRead,
    status_code=status.HTTP_200_OK,
)
async def get_enrichment_result(
    result_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentResultRead:
    result = await session.get(EnrichmentResult, result_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Enrichment result not found")
    return _result_to_read(result)


@router.get(
    "/admin/alerts/{alert_id}/enrichment",
    response_model=list[AlertEnrichmentRead],
    status_code=status.HTTP_200_OK,
)
async def list_alert_enrichment(
    alert_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[AlertEnrichmentRead]:
    await _get_alert_or_404(session, alert_id)
    results = (
        await session.execute(
            select(EnrichmentResult)
            .where(EnrichmentResult.alert_id == alert_id)
            .order_by(EnrichmentResult.created_at.desc())
        )
    ).scalars().all()
    return [AlertEnrichmentRead(**_result_to_read(result).model_dump()) for result in results]


@router.post(
    "/admin/alerts/{alert_id}/enrichment/run",
    response_model=EnrichmentRunResult,
    status_code=status.HTTP_200_OK,
)
async def run_alert_enrichment(
    alert_id: UUID,
    payload: LinkedEnrichmentRunRequest,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentRunResult:
    alert = await _get_alert_or_404(session, alert_id)
    try:
        observable = (
            validate_observable(payload.observable_type, payload.observable_value)
            if payload.observable_type and payload.observable_value
            else await get_alert_observable(alert)
        )
    except EnrichmentServiceError as exc:
        raise _service_error_to_http(exc) from exc
    if observable is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Alert has no enrichable observable")
    results = await run_enrichment(
        session,
        observable_type=observable[0],
        observable_value=observable[1],
        providers=payload.providers,
        client_id=alert.client_id,
        alert_id=alert.id,
        force_refresh=payload.force_refresh,
    )
    await session.commit()
    for result in results:
        await session.refresh(result)
    return _run_result(results)


@router.get(
    "/admin/correlations/{correlation_id}/enrichment",
    response_model=list[CorrelationEnrichmentRead],
    status_code=status.HTTP_200_OK,
)
async def list_correlation_enrichment(
    correlation_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[CorrelationEnrichmentRead]:
    await _get_correlation_or_404(session, correlation_id)
    results = (
        await session.execute(
            select(EnrichmentResult)
            .where(EnrichmentResult.correlation_finding_id == correlation_id)
            .order_by(EnrichmentResult.created_at.desc())
        )
    ).scalars().all()
    return [CorrelationEnrichmentRead(**_result_to_read(result).model_dump()) for result in results]


@router.post(
    "/admin/correlations/{correlation_id}/enrichment/run",
    response_model=EnrichmentRunResult,
    status_code=status.HTTP_200_OK,
)
async def run_correlation_enrichment(
    correlation_id: UUID,
    payload: LinkedEnrichmentRunRequest,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> EnrichmentRunResult:
    finding = await _get_correlation_or_404(session, correlation_id)
    try:
        if finding.match_type == "identity_compromise" and not payload.observable_type:
            results = await ensure_identity_correlation_enrichment(session, finding)
        else:
            observable = (
                validate_observable(payload.observable_type, payload.observable_value)
                if payload.observable_type and payload.observable_value
                else get_correlation_observable(finding)
            )
            results = await run_enrichment(
                session,
                observable_type=observable[0],
                observable_value=observable[1],
                providers=payload.providers,
                client_id=finding.client_id,
                correlation_finding_id=finding.id,
                force_refresh=payload.force_refresh,
            )
    except EnrichmentServiceError as exc:
        raise _service_error_to_http(exc) from exc
    await session.commit()
    for result in results:
        await session.refresh(result)
    return _run_result(results)
