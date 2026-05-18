"""Sigma rule storage and safe execution routes."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.sigma import SigmaExecution, SigmaMatch, SigmaRule
from backend.models.user import User
from backend.schemas.sigma import (
    SigmaExecutionCreate,
    SigmaExecutionRead,
    SigmaMatchRead,
    SigmaRuleImport,
    SigmaRuleRead,
    SigmaRuleUpdate,
    SigmaRunResult,
)
from backend.services.sigma.service import (
    SigmaServiceError,
    execute_sigma_rule,
    import_sigma_rule,
    validate_sigma_run_scope,
)

router = APIRouter(tags=["sigma"])


async def _get_sigma_rule_or_404(session: AsyncSession, rule_id: str) -> SigmaRule:
    rule: SigmaRule | None = None
    try:
        rule = await session.get(SigmaRule, UUID(rule_id))
    except ValueError:
        rule = None
    if rule is None:
        rule = (
            await session.execute(select(SigmaRule).where(SigmaRule.rule_id == rule_id))
        ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sigma rule not found")
    return rule


async def _get_execution_or_404(session: AsyncSession, execution_id: UUID) -> SigmaExecution:
    execution = await session.get(SigmaExecution, execution_id)
    if execution is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sigma execution not found")
    return execution


def _execution_to_read(execution: SigmaExecution) -> SigmaExecutionRead:
    return SigmaExecutionRead.model_validate(execution)


@router.post(
    "/admin/sigma/rules/import",
    response_model=SigmaRuleRead,
    status_code=status.HTTP_201_CREATED,
)
async def import_sigma_rule_route(
    payload: SigmaRuleImport,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRuleRead:
    try:
        rule, _created = await import_sigma_rule(
            session,
            yaml_text=payload.yaml_text,
            rule=payload.rule,
            enabled=payload.enabled,
        )
    except SigmaServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    await session.commit()
    await session.refresh(rule)
    return SigmaRuleRead.model_validate(rule)


@router.get(
    "/admin/sigma/rules",
    response_model=list[SigmaRuleRead],
    status_code=status.HTTP_200_OK,
)
async def list_sigma_rules(
    enabled: bool | None = None,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[SigmaRuleRead]:
    statement = select(SigmaRule).order_by(SigmaRule.created_at.desc())
    if enabled is not None:
        statement = statement.where(SigmaRule.enabled == enabled)
    rules = (await session.execute(statement)).scalars().all()
    return [SigmaRuleRead.model_validate(rule) for rule in rules]


@router.get(
    "/admin/sigma/rules/{rule_id}",
    response_model=SigmaRuleRead,
    status_code=status.HTTP_200_OK,
)
async def get_sigma_rule(
    rule_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRuleRead:
    rule = await _get_sigma_rule_or_404(session, rule_id)
    return SigmaRuleRead.model_validate(rule)


@router.patch(
    "/admin/sigma/rules/{rule_id}",
    response_model=SigmaRuleRead,
    status_code=status.HTTP_200_OK,
)
async def update_sigma_rule(
    rule_id: str,
    payload: SigmaRuleUpdate,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRuleRead:
    rule = await _get_sigma_rule_or_404(session, rule_id)
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(rule, field, value)
    await session.commit()
    await session.refresh(rule)
    return SigmaRuleRead.model_validate(rule)


@router.post(
    "/admin/sigma/rules/{rule_id}/enable",
    response_model=SigmaRuleRead,
    status_code=status.HTTP_200_OK,
)
async def enable_sigma_rule(
    rule_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRuleRead:
    rule = await _get_sigma_rule_or_404(session, rule_id)
    rule.enabled = True
    await session.commit()
    await session.refresh(rule)
    return SigmaRuleRead.model_validate(rule)


@router.post(
    "/admin/sigma/rules/{rule_id}/disable",
    response_model=SigmaRuleRead,
    status_code=status.HTTP_200_OK,
)
async def disable_sigma_rule(
    rule_id: str,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRuleRead:
    rule = await _get_sigma_rule_or_404(session, rule_id)
    rule.enabled = False
    await session.commit()
    await session.refresh(rule)
    return SigmaRuleRead.model_validate(rule)


@router.post(
    "/admin/sigma/rules/{rule_id}/run",
    response_model=SigmaRunResult,
    status_code=status.HTTP_200_OK,
)
async def run_sigma_rule(
    rule_id: str,
    payload: SigmaExecutionCreate,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaRunResult:
    rule = await _get_sigma_rule_or_404(session, rule_id)
    try:
        await validate_sigma_run_scope(
            session,
            client_id=payload.client_id,
            hunt_id=payload.hunt_id,
            connector_id=payload.connector_id,
        )
        execution, matches, message = await execute_sigma_rule(
            session,
            sigma_rule=rule,
            client_id=payload.client_id,
            hunt_id=payload.hunt_id,
            connector_id=payload.connector_id,
            backend=payload.backend,
            max_matches=payload.max_matches,
            created_by=current_user.id,
        )
    except SigmaServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    await session.commit()
    await session.refresh(execution)
    for match in matches:
        await session.refresh(match)
    return SigmaRunResult(
        status=execution.status,
        message=message,
        execution=_execution_to_read(execution),
        matches=[SigmaMatchRead.model_validate(match) for match in matches],
    )


@router.get(
    "/admin/sigma/executions",
    response_model=list[SigmaExecutionRead],
    status_code=status.HTTP_200_OK,
)
async def list_sigma_executions(
    client_id: UUID | None = None,
    rule_id: UUID | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[SigmaExecutionRead]:
    statement = select(SigmaExecution)
    if client_id is not None:
        statement = statement.where(SigmaExecution.client_id == client_id)
    if rule_id is not None:
        statement = statement.where(SigmaExecution.rule_id == rule_id)
    if status_filter:
        statement = statement.where(SigmaExecution.status == status_filter)
    statement = statement.order_by(SigmaExecution.started_at.desc()).limit(limit).offset(offset)
    executions = (await session.execute(statement)).scalars().all()
    return [SigmaExecutionRead.model_validate(execution) for execution in executions]


@router.get(
    "/admin/sigma/executions/{execution_id}",
    response_model=SigmaExecutionRead,
    status_code=status.HTTP_200_OK,
)
async def get_sigma_execution(
    execution_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> SigmaExecutionRead:
    execution = await _get_execution_or_404(session, execution_id)
    return SigmaExecutionRead.model_validate(execution)


@router.get(
    "/admin/sigma/results",
    response_model=list[SigmaMatchRead],
    status_code=status.HTTP_200_OK,
)
async def list_sigma_results(
    client_id: UUID | None = None,
    execution_id: UUID | None = None,
    rule_id: UUID | None = None,
    severity: str | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> list[SigmaMatchRead]:
    statement = select(SigmaMatch)
    if client_id is not None:
        statement = statement.where(SigmaMatch.client_id == client_id)
    if execution_id is not None:
        statement = statement.where(SigmaMatch.execution_id == execution_id)
    if rule_id is not None:
        statement = statement.where(SigmaMatch.rule_id == rule_id)
    if severity is not None:
        statement = statement.where(SigmaMatch.severity == severity)
    statement = statement.order_by(SigmaMatch.created_at.desc()).limit(limit).offset(offset)
    matches = (await session.execute(statement)).scalars().all()
    return [SigmaMatchRead.model_validate(match) for match in matches]
