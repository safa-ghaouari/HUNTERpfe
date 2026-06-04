from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.api.security import ensure_client_scope, ensure_report_belongs_to_client
from backend.config import settings
from backend.db.database import get_db_session
from backend.models.enums import ReportStatus, ReportType
from backend.models.report import Report
from backend.models.user import User
from backend.schemas.report import (
    ReportAdminRead,
    ReportArchiveRequest,
    ReportClientRead,
    ReportGenerateRequest,
    ReportPublishRequest,
    ReportReviewUpdate,
)
from backend.services.audit.service import audit_admin_action, audit_client_action
from backend.services.reports.review import (
    ReportWorkflowError,
    archive_report,
    generate_report_metadata,
    publish_report,
    review_report,
)
from backend.storage.minio_client import get_file_bytes

router = APIRouter(tags=["reports"])


async def _get_report_or_404(report_id: UUID, session: AsyncSession) -> Report:
    statement = select(Report).where(Report.id == report_id)
    report = (await session.execute(statement)).scalar_one_or_none()
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found.",
        )
    return report


def _stream_report(report: Report) -> Response:
    if report.status != ReportStatus.READY or not report.minio_object_key:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Report file is not ready for download.",
        )
    try:
        pdf_bytes = get_file_bytes(bucket=settings.minio_bucket, name=report.minio_object_key)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Report file storage is unavailable.",
        ) from exc
    filename = report.minio_object_key.rsplit("/", 1)[-1]
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _workflow_error_to_http(exc: ReportWorkflowError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


@router.get("/admin/reports", response_model=list[ReportAdminRead], status_code=status.HTTP_200_OK)
async def list_admin_reports(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
    client_id: UUID | None = None,
    status_filter: ReportStatus | None = Query(default=None, alias="status"),
    review_status: str | None = None,
    published_to_client: bool | None = None,
    report_type: ReportType | None = Query(default=None, alias="type"),
) -> list[ReportAdminRead]:
    statement = select(Report)

    if client_id is not None:
        statement = statement.where(Report.client_id == client_id)
    if status_filter is not None:
        statement = statement.where(Report.status == status_filter)
    if review_status is not None:
        statement = statement.where(Report.review_status == review_status)
    if published_to_client is not None:
        statement = statement.where(Report.published_to_client == published_to_client)
    if report_type is not None:
        statement = statement.where(Report.report_type == report_type)

    statement = statement.order_by(Report.created_at.desc())
    reports = (await session.execute(statement)).scalars().all()
    return [ReportAdminRead.model_validate(report) for report in reports]


@router.get("/admin/reports/{report_id}", response_model=ReportAdminRead, status_code=status.HTTP_200_OK)
async def get_admin_report(
    report_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportAdminRead:
    report = await _get_report_or_404(report_id, session)
    return ReportAdminRead.model_validate(report)


@router.post("/admin/reports/{report_id}/generate", response_model=ReportAdminRead, status_code=status.HTTP_200_OK)
async def generate_admin_report(
    report_id: UUID,
    payload: ReportGenerateRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportAdminRead:
    report = await _get_report_or_404(report_id, session)
    try:
        await generate_report_metadata(
            session,
            report,
            title=payload.title,
            rebuild_sections=payload.rebuild_sections,
        )
        await audit_admin_action(
            session,
            action="report_generated",
            actor=current_user,
            client_id=report.client_id,
            resource_type="report",
            resource_id=report.id,
            request=request,
            details={"regenerate_pdf": payload.regenerate_pdf},
        )
        await session.commit()
        await session.refresh(report)

        if payload.regenerate_pdf:
            if report.hunting_job_id is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Report has no hunt context for PDF regeneration.",
                )
            from backend.tasks.report_gen import generate_report_pdf

            try:
                await generate_report_pdf(report.id, report.hunting_job_id)
            except Exception as exc:
                report.status = ReportStatus.FAILED
                await session.commit()
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Report PDF generation or storage failed.",
                ) from exc
            await session.refresh(report)
    except ReportWorkflowError as exc:
        raise _workflow_error_to_http(exc) from exc
    return ReportAdminRead.model_validate(report)


@router.patch("/admin/reports/{report_id}/review", response_model=ReportAdminRead, status_code=status.HTTP_200_OK)
async def review_admin_report(
    report_id: UUID,
    payload: ReportReviewUpdate,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportAdminRead:
    report = await _get_report_or_404(report_id, session)
    try:
        await review_report(
            session,
            report,
            analyst_id=current_user.id,
            review_status=payload.review_status,
            review_notes=payload.review_notes,
            executive_summary=payload.executive_summary,
            technical_summary=payload.technical_summary,
            recommendations=payload.recommendations,
            risk_summary=payload.risk_summary,
            report_sections=[section.model_dump() for section in payload.report_sections]
            if payload.report_sections is not None
            else None,
        )
    except ReportWorkflowError as exc:
        raise _workflow_error_to_http(exc) from exc
    await audit_admin_action(
        session,
        action="report_reviewed",
        actor=current_user,
        client_id=report.client_id,
        resource_type="report",
        resource_id=report.id,
        request=request,
        details={"review_status": report.review_status},
    )
    await session.commit()
    await session.refresh(report)
    return ReportAdminRead.model_validate(report)


@router.post("/admin/reports/{report_id}/publish", response_model=ReportAdminRead, status_code=status.HTTP_200_OK)
async def publish_admin_report(
    report_id: UUID,
    payload: ReportPublishRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportAdminRead:
    report = await _get_report_or_404(report_id, session)
    try:
        await publish_report(
            session,
            report,
            analyst_id=current_user.id,
            publish_notes=payload.publish_notes,
        )
    except ReportWorkflowError as exc:
        raise _workflow_error_to_http(exc) from exc
    await audit_admin_action(
        session,
        action="report_published",
        actor=current_user,
        client_id=report.client_id,
        resource_type="report",
        resource_id=report.id,
        request=request,
    )
    # Notify the client's users AND the SOC team that the report was published.
    # Best-effort: never let a notification failure break publishing.
    try:
        from backend.services.notifications.service import notify_all_soc, notify_client_users

        if report.client_id is not None:
            await notify_client_users(
                session,
                client_id=report.client_id,
                title="Your threat hunt report is ready",
                message=f"The report \"{report.title}\" has been published and is available to download.",
                notification_type="report",
                severity="medium",
            )
        await notify_all_soc(
            session,
            title="Report published",
            message=f"\"{report.title}\" was published to the client.",
            notification_type="report",
            severity="medium",
            client_id=report.client_id,
        )
    except Exception:
        pass
    await session.commit()
    await session.refresh(report)
    return ReportAdminRead.model_validate(report)


@router.post("/admin/reports/{report_id}/archive", response_model=ReportAdminRead, status_code=status.HTTP_200_OK)
async def archive_admin_report(
    report_id: UUID,
    payload: ReportArchiveRequest,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportAdminRead:
    report = await _get_report_or_404(report_id, session)
    await archive_report(session, report, analyst_id=current_user.id, reason=payload.reason)
    await audit_admin_action(
        session,
        action="report_archived",
        actor=current_user,
        client_id=report.client_id,
        resource_type="report",
        resource_id=report.id,
        request=request,
    )
    await session.commit()
    await session.refresh(report)
    return ReportAdminRead.model_validate(report)


@router.get(
    "/admin/reports/{report_id}/download",
    status_code=status.HTTP_200_OK,
)
async def get_admin_report_download(
    report_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    report = await _get_report_or_404(report_id, session)
    response = _stream_report(report)
    await audit_admin_action(
        session,
        action="report_downloaded",
        actor=current_user,
        client_id=report.client_id,
        resource_type="report",
        resource_id=report.id,
        request=request,
        details={"scope": "admin"},
    )
    await session.commit()
    return response


@router.get("/client/reports", response_model=list[ReportClientRead], status_code=status.HTTP_200_OK)
async def list_client_reports(
    current_user: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
    status_filter: ReportStatus | None = Query(default=None, alias="status"),
    report_type: ReportType | None = Query(default=None, alias="type"),
) -> list[ReportClientRead]:
    scoped_client_id = ensure_client_scope(current_user)
    statement = select(Report).where(
        Report.client_id == scoped_client_id,
        Report.published_to_client.is_(True),
        Report.review_status != "archived",
    )

    if status_filter is not None:
        statement = statement.where(Report.status == status_filter)
    if report_type is not None:
        statement = statement.where(Report.report_type == report_type)

    statement = statement.order_by(Report.created_at.desc())
    reports = (await session.execute(statement)).scalars().all()
    return [ReportClientRead.model_validate(report) for report in reports]


@router.get("/client/reports/{report_id}", response_model=ReportClientRead, status_code=status.HTTP_200_OK)
async def get_client_report(
    report_id: UUID,
    current_user: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
) -> ReportClientRead:
    scoped_client_id = ensure_client_scope(current_user)
    report = await ensure_report_belongs_to_client(
        session,
        report_id,
        scoped_client_id,
        require_published=True,
    )
    return ReportClientRead.model_validate(report)


@router.get(
    "/client/reports/{report_id}/download",
    status_code=status.HTTP_200_OK,
)
async def get_client_report_download(
    report_id: UUID,
    request: Request,
    current_user: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    scoped_client_id = ensure_client_scope(current_user)
    report = await ensure_report_belongs_to_client(
        session,
        report_id,
        scoped_client_id,
        require_published=True,
    )
    response = _stream_report(report)
    await audit_client_action(
        session,
        action="report_downloaded",
        actor=current_user,
        resource_type="report",
        resource_id=report.id,
        request=request,
        details={"scope": "client"},
    )
    await session.commit()
    return response
