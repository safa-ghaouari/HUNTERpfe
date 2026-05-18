from __future__ import annotations

import asyncio
from datetime import date
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from backend.api.routes.reports import router as reports_router
from backend.models.client import Client
from backend.models.correlation import CorrelationFinding
from backend.models.enums import ReportStatus, ReportType
from backend.models.report import Report
from backend.schemas.report import ReportAdminRead, ReportClientRead
from backend.services.reports.builder import build_report_content
from backend.services.reports.review import archive_report, publish_report, review_report


def _report(*, published: bool = False, status: ReportStatus = ReportStatus.READY) -> Report:
    client_id = uuid4()
    report = Report(
        id=uuid4(),
        client_id=client_id,
        generated_by=uuid4(),
        report_type=ReportType.THREAT_HUNT,
        title="Quarterly Threat Hunt",
        period_start=date(2026, 5, 1),
        period_end=date(2026, 5, 7),
        status=status,
        minio_object_key="reports/client/report.pdf" if status == ReportStatus.READY else None,
        review_status="generated",
        published_to_client=published,
        report_version=1,
    )
    report.client = Client(id=client_id, name="Client A", api_key_vault_path="secret/client-a")
    report.report_sections = [{"key": "executive_summary", "title": "Executive Summary", "items": []}]
    return report


def test_generated_report_is_not_published_by_default():
    report = _report(published=False)
    assert report.review_status == "generated"
    assert report.published_to_client is False


def test_review_updates_status_and_review_timestamp():
    report = _report()

    async def _run():
        await review_report(
            AsyncMock(),
            report,
            analyst_id=uuid4(),
            review_status="reviewed_by_soc",
            review_notes="Ready for client delivery.",
        )

    asyncio.run(_run())

    assert report.review_status == "reviewed_by_soc"
    assert report.reviewed_at is not None
    assert report.review_notes == "Ready for client delivery."


def test_publish_sets_client_visibility_and_timestamp():
    report = _report()

    async def _run():
        await publish_report(AsyncMock(), report, analyst_id=uuid4())

    asyncio.run(_run())

    assert report.review_status == "published_to_client"
    assert report.published_to_client is True
    assert report.published_at is not None


def test_archive_removes_client_visibility():
    report = _report(published=True)

    async def _run():
        await archive_report(AsyncMock(), report, analyst_id=uuid4(), reason="Superseded")

    asyncio.run(_run())

    assert report.review_status == "archived"
    assert report.published_to_client is False
    assert report.review_notes == "Superseded"


def test_admin_schema_includes_review_fields():
    assert "review_notes" in ReportAdminRead.model_fields
    assert "published_to_client" in ReportAdminRead.model_fields


def test_client_schema_excludes_internal_fields():
    assert "review_notes" not in ReportClientRead.model_fields
    assert "reviewed_by" not in ReportClientRead.model_fields
    assert "minio_object_key" not in ReportClientRead.model_fields


def test_report_builder_includes_correlation_risk_section():
    report = _report()
    finding = CorrelationFinding(
        id=uuid4(),
        client_id=report.client_id,
        match_type="ip",
        matched_value="185.220.101.10",
        source_internal="normalized:dns",
        confidence=80,
        risk_score=87,
        severity="high",
        frequency=4,
        recommendation="Investigate endpoint and block the IP.",
        evidence={"risk_score_reasons": ["IoC matched DNS logs"]},
    )

    async def _run():
        with (
            patch("backend.services.reports.builder._load_iocs", new=AsyncMock(return_value=[])),
            patch("backend.services.reports.builder._load_alerts", new=AsyncMock(return_value=[])),
            patch("backend.services.reports.builder._load_correlations", new=AsyncMock(return_value=[finding])),
            patch("backend.services.reports.builder._load_impacted_assets", new=AsyncMock(return_value=[])),
            patch("backend.services.reports.builder._load_vulnerabilities", new=AsyncMock(return_value=[])),
            patch("backend.services.reports.builder._load_sigma_matches", new=AsyncMock(return_value=[])),
            patch("backend.services.reports.builder._load_direct_enrichments", new=AsyncMock(return_value=[])),
        ):
            return await build_report_content(AsyncMock(), report)

    content = asyncio.run(_run())
    risk_section = next(section for section in content["report_sections"] if section["key"] == "risk_score_breakdown")

    assert content["risk_summary"]["max_risk_score"] == 87
    assert risk_section["items"][0]["scoring_reasons"] == ["IoC matched DNS logs"]


def test_report_routes_import_expected_paths():
    paths = {route.path for route in reports_router.routes}

    assert "/admin/reports/{report_id}/generate" in paths
    assert "/admin/reports/{report_id}/review" in paths
    assert "/admin/reports/{report_id}/publish" in paths
    assert "/admin/reports/{report_id}/archive" in paths
    assert "/client/reports/{report_id}/download" in paths
