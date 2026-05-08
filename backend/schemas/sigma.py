from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SigmaRuleImport(BaseModel):
    yaml_text: str | None = Field(default=None, description="Single Sigma rule as YAML text.")
    rule: dict[str, Any] | None = Field(default=None, description="Single parsed Sigma rule object.")
    enabled: bool = True

    @model_validator(mode="after")
    def require_rule_source(self) -> "SigmaRuleImport":
        if not self.yaml_text and self.rule is None:
            raise ValueError("Either yaml_text or rule must be provided.")
        return self


class SigmaRuleUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = None
    status: str | None = Field(default=None, max_length=64)
    author: str | None = Field(default=None, max_length=255)
    enabled: bool | None = None
    level: str | None = Field(default=None, max_length=64)


class SigmaRuleRead(BaseModel):
    id: UUID
    rule_id: str
    title: str
    description: str | None
    status: str | None
    author: str | None
    logsource: dict[str, Any] | None
    detection: dict[str, Any]
    level: str | None
    tags: list[str]
    mitre_techniques: list[str]
    raw_rule: dict[str, Any]
    enabled: bool
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SigmaExecutionCreate(BaseModel):
    client_id: UUID
    hunt_id: UUID | None = None
    connector_id: UUID | None = None
    backend: str = Field(default="elasticsearch", max_length=64)
    max_matches: int = Field(default=50, ge=0, le=500)


class SigmaExecutionRead(BaseModel):
    id: UUID
    rule_id: UUID
    client_id: UUID
    hunt_id: UUID | None
    connector_id: UUID | None
    status: str
    backend: str | None
    query: str | None
    started_at: datetime
    finished_at: datetime | None
    error_message: str | None
    matches_count: int
    created_by: UUID | None

    model_config = ConfigDict(from_attributes=True)


class SigmaMatchRead(BaseModel):
    id: UUID
    execution_id: UUID
    rule_id: UUID
    client_id: UUID
    event_id: UUID | None
    asset_id: UUID | None
    matched_at: datetime | None
    severity: str | None
    evidence: dict[str, Any] | None
    raw_match: dict[str, Any] | None
    fingerprint: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SigmaRunResult(BaseModel):
    status: str
    message: str
    execution: SigmaExecutionRead
    matches: list[SigmaMatchRead] = Field(default_factory=list)
