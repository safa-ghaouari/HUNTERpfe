from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.models.enums import JobStatus, JobType


class HuntingJobCreateRequest(BaseModel):
    type: JobType = JobType.FULL_HUNT
    client_id: UUID | None = None
    source_id: UUID | None = None
    hypothesis_id: UUID | None = None
    hypothesis_ids: list[UUID] | None = Field(
        default=None,
        description="Multiple hypothesis IDs — produces ONE merged hunt covering all patterns. "
                    "If provided alongside hypothesis_id, it takes precedence.",
    )
    theme: str | None = Field(default=None, min_length=1, max_length=255)
    period_days: int | None = Field(default=None, ge=1, le=365)
    seed_text: str | None = Field(default=None, min_length=1, max_length=20000)
    platform: str | None = Field(
        default=None,
        max_length=64,
        description="Which client integration to pull from (e.g. 'wazuh', 'secureworks'). "
                    "Must match a configured ClientIntegration.platform for the chosen client.",
    )
    extract_targets: list[str] | None = Field(
        default=None,
        description="Optional IOC families to extract during the hunt. Mirrored into params for the runner.",
    )
    params: dict[str, Any] = Field(default_factory=dict)


class HuntingJobResponse(BaseModel):
    id: UUID
    celery_task_id: str | None = None
    type: JobType
    status: JobStatus
    client_id: UUID | None = None
    source_id: UUID | None = None
    hypothesis_id: UUID | None = None
    initiated_by: UUID
    params: dict[str, Any]
    result_summary: dict[str, Any] | None = None
    error_message: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class HuntSelectedConnectorRead(BaseModel):
    connector_id: UUID
    name: str
    template_name: str
    vendor: str | None = None
    category: str | None = None
    connection_mode: str
    status: str
    required_profiles: list[str] = Field(default_factory=list)
    external: bool
    credential_status: str
    explicitly_selected: bool = False


class HuntExecutionPlanRead(BaseModel):
    hunt_id: UUID
    client_id: UUID | None = None
    job_type: str
    required_profiles: list[str] = Field(default_factory=list)
    required_services: list[str] = Field(default_factory=list)
    optional_profiles: list[str] = Field(default_factory=list)
    external_connectors: list[str] = Field(default_factory=list)
    local_tools: list[str] = Field(default_factory=list)
    can_run_with_core_only: bool
    estimated_weight: str
    warnings: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    selected_connectors: list[HuntSelectedConnectorRead] = Field(default_factory=list)
    profile_weights: dict[str, str] = Field(default_factory=dict)


class HuntPreflightRead(BaseModel):
    hunt_id: UUID
    status: str
    can_run: bool
    blocking: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    required_profiles: list[str] = Field(default_factory=list)
    optional_missing: list[str] = Field(default_factory=list)
    execution_plan: HuntExecutionPlanRead
    components: dict[str, Any] = Field(default_factory=dict)
