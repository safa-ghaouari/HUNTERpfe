"""Universal client data ingestion routes."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.user import User
from backend.schemas.ingestion import UniversalIngestRequest, UniversalIngestResponse
from backend.services.ingestion.normalized import IngestionError, ingest_records, parse_records

router = APIRouter(prefix="/admin/clients/{client_id}/ingest", tags=["ingestion"])


DataType = Literal["logs", "alerts", "assets", "vulnerabilities"]


async def _ingest(
    client_id: UUID,
    data_type: DataType,
    payload: UniversalIngestRequest,
    _: User,
    session: AsyncSession,
) -> UniversalIngestResponse:
    payload_records = payload.records_for(data_type)
    try:
        records = parse_records(
            payload_records=payload_records,
            raw_text=payload.raw_text,
            input_format=payload.format,
        )
        if not records:
            raise IngestionError("No records supplied for ingestion")
        result = await ingest_records(
            session,
            client_id=client_id,
            connector_id=payload.connector_id,
            data_type=data_type,
            records=records,
        )
    except IngestionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to ingest normalized client data",
        ) from exc
    return UniversalIngestResponse.model_validate(result)


@router.post("/logs", response_model=UniversalIngestResponse, status_code=status.HTTP_200_OK)
async def ingest_logs(
    client_id: UUID,
    payload: UniversalIngestRequest,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> UniversalIngestResponse:
    return await _ingest(client_id, "logs", payload, current_user, session)


@router.post("/alerts", response_model=UniversalIngestResponse, status_code=status.HTTP_200_OK)
async def ingest_alerts(
    client_id: UUID,
    payload: UniversalIngestRequest,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> UniversalIngestResponse:
    return await _ingest(client_id, "alerts", payload, current_user, session)


@router.post("/assets", response_model=UniversalIngestResponse, status_code=status.HTTP_200_OK)
async def ingest_assets(
    client_id: UUID,
    payload: UniversalIngestRequest,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> UniversalIngestResponse:
    return await _ingest(client_id, "assets", payload, current_user, session)


@router.post("/vulnerabilities", response_model=UniversalIngestResponse, status_code=status.HTTP_200_OK)
async def ingest_vulnerabilities(
    client_id: UUID,
    payload: UniversalIngestRequest,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> UniversalIngestResponse:
    return await _ingest(client_id, "vulnerabilities", payload, current_user, session)
