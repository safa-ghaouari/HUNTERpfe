"""SOC report review and publishing workflow."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.enums import ReportStatus
from backend.models.report import Report
from backend.services.mitre.mapping import sanitize_evidence
from backend.services.reports.builder import populate_report_content

REPORT_REVIEW_STATUSES = {"draft", "generated", "reviewed_by_soc", "published_to_client", "archived"}


class ReportWorkflowError(ValueError):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


async def generate_report_metadata(
    session: AsyncSession,
    report: Report,
    *,
    title: str | None = None,
    rebuild_sections: bool = True,
) -> Report:
    if title:
        report.title = title
    if rebuild_sections:
        await populate_report_content(session, report)
    if report.review_status in {None, "draft"}:
        report.review_status = "generated"
    return report


async def review_report(
    session: AsyncSession,
    report: Report,
    *,
    analyst_id: UUID,
    review_status: str = "reviewed_by_soc",
    review_notes: str | None = None,
    executive_summary: str | None = None,
    technical_summary: str | None = None,
    recommendations: list[dict[str, Any]] | None = None,
    risk_summary: dict[str, Any] | None = None,
    report_sections: list[dict[str, Any]] | None = None,
) -> Report:
    if review_status not in REPORT_REVIEW_STATUSES:
        raise ReportWorkflowError("Invalid report review status.", status_code=422)
    if review_status == "published_to_client":
        raise ReportWorkflowError("Use the publish route to publish reports to clients.", status_code=422)
    if report.review_status == "archived" and review_status != "archived":
        raise ReportWorkflowError("Archived reports cannot be moved back into review.", status_code=422)

    if not report.report_sections:
        await populate_report_content(session, report)

    report.review_status = review_status
    report.reviewed_by = analyst_id
    report.reviewed_at = datetime.now(timezone.utc)
    if review_notes is not None:
        report.review_notes = review_notes
    if executive_summary is not None:
        report.executive_summary = executive_summary
    if technical_summary is not None:
        report.technical_summary = technical_summary
    if recommendations is not None:
        report.recommendations = sanitize_evidence(recommendations)
    if risk_summary is not None:
        report.risk_summary = sanitize_evidence(risk_summary)
    if report_sections is not None:
        report.report_sections = sanitize_evidence(report_sections)
    report.report_version = int(report.report_version or 1) + 1
    return report


async def publish_report(
    session: AsyncSession,
    report: Report,
    *,
    analyst_id: UUID,
    publish_notes: str | None = None,
) -> Report:
    if report.review_status == "archived":
        raise ReportWorkflowError("Archived reports cannot be published.", status_code=422)
    if report.status != ReportStatus.READY or not report.minio_object_key:
        raise ReportWorkflowError("Report file is not ready for publishing.", status_code=409)
    if not report.report_sections:
        await populate_report_content(session, report)

    report.review_status = "published_to_client"
    report.published_to_client = True
    report.published_at = datetime.now(timezone.utc)
    report.published_by = analyst_id
    if publish_notes:
        report.review_notes = publish_notes
    return report


async def archive_report(
    session: AsyncSession,
    report: Report,
    *,
    analyst_id: UUID,
    reason: str | None = None,
) -> Report:
    report.review_status = "archived"
    report.published_to_client = False
    report.reviewed_by = analyst_id
    report.reviewed_at = datetime.now(timezone.utc)
    if reason:
        report.review_notes = reason
    return report
