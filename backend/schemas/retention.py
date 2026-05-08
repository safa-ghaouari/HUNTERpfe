"""Schemas for safe data retention policy and execution."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RetentionPolicyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    retention_enabled: bool
    raw_log_retention_days: int
    normalized_event_retention_days: int
    connector_run_retention_days: int
    connector_health_retention_days: int
    audit_log_retention_days: int
    report_retention_days: int
    enrichment_retention_days: int
    sigma_execution_retention_days: int
    health_check_retention_days: int
    vpn_health_retention_days: int
    report_file_auto_delete_enabled: bool


class RetentionRunRequest(BaseModel):
    dry_run: bool = True
    confirm: str | None = Field(default=None, description="Required as APPLY_RETENTION when dry_run=false.")


class RetentionRunSummary(BaseModel):
    status: str
    retention_enabled: bool
    dry_run: bool
    policy: dict[str, Any]
    generated_at: str
    items: dict[str, dict[str, Any]]
    totals: dict[str, int] | None = None
    message: str | None = None
