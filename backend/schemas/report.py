from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.models.enums import ReportStatus, ReportType
from backend.services.secrets import sanitize_secret_data

ReportReviewStatus = Literal["draft", "generated", "reviewed_by_soc", "published_to_client", "archived"]


class ReportSectionRead(BaseModel):
    key: str
    title: str
    summary: str | None = None
    items: list[dict[str, Any]] | None = None


class ReportGenerateRequest(BaseModel):
    rebuild_sections: bool = True
    regenerate_pdf: bool = False
    title: str | None = Field(default=None, max_length=500)


class ReportReviewUpdate(BaseModel):
    review_status: ReportReviewStatus = "reviewed_by_soc"
    review_notes: str | None = None
    executive_summary: str | None = None
    technical_summary: str | None = None
    recommendations: list[dict[str, Any]] | None = None
    risk_summary: dict[str, Any] | None = None
    report_sections: list[ReportSectionRead] | None = None


class ReportPublishRequest(BaseModel):
    publish_notes: str | None = None


class ReportArchiveRequest(BaseModel):
    reason: str | None = None


class ReportAdminRead(BaseModel):
    id: UUID
    client_id: UUID
    hunting_job_id: UUID | None = None
    generated_by: UUID
    report_type: ReportType
    title: str
    period_start: date | None = None
    period_end: date | None = None
    status: ReportStatus
    minio_object_key: str | None = None
    file_size_bytes: int | None = None
    review_status: str = "draft"
    reviewed_by: UUID | None = None
    reviewed_at: datetime | None = None
    review_notes: str | None = None
    published_to_client: bool = False
    published_at: datetime | None = None
    published_by: UUID | None = None
    report_version: int = 1
    executive_summary: str | None = None
    technical_summary: str | None = None
    recommendations: list[dict[str, Any]] | None = None
    risk_summary: dict[str, Any] | None = None
    report_sections: list[dict[str, Any]] | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("recommendations", "risk_summary", "report_sections", mode="before")
    @classmethod
    def sanitize_structured_sections(cls, value):
        return sanitize_secret_data(value)


class ReportClientRead(BaseModel):
    id: UUID
    client_id: UUID
    hunting_job_id: UUID | None = None
    report_type: ReportType
    title: str
    period_start: date | None = None
    period_end: date | None = None
    status: ReportStatus
    file_size_bytes: int | None = None
    review_status: str = "published_to_client"
    published_at: datetime | None = None
    report_version: int = 1
    executive_summary: str | None = None
    technical_summary: str | None = None
    recommendations: list[dict[str, Any]] | None = None
    risk_summary: dict[str, Any] | None = None
    report_sections: list[dict[str, Any]] | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("recommendations", "risk_summary", "report_sections", mode="before")
    @classmethod
    def sanitize_client_sections(cls, value):
        return sanitize_secret_data(value)


class ReportResponse(ReportAdminRead):
    """Backward-compatible admin-shaped response schema."""


class ReportDownloadResponse(BaseModel):
    download_url: str
