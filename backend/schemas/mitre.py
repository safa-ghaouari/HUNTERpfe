from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _normalize_technique_id(value: str) -> str:
    value = value.strip().upper().replace("ATTACK.", "")
    return value.replace("/", ".").replace("-", ".")


class MitreTechniqueCreate(BaseModel):
    technique_id: str = Field(min_length=5, max_length=32)
    name: str = Field(min_length=1, max_length=255)
    tactic: str = Field(min_length=1, max_length=128)
    description: str | None = None
    url: str | None = None

    @field_validator("technique_id")
    @classmethod
    def normalize_technique_id(cls, value: str) -> str:
        return _normalize_technique_id(value)


class MitreTechniqueRead(MitreTechniqueCreate):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertMitreMappingCreate(BaseModel):
    technique_id: str = Field(min_length=5, max_length=32)
    confidence: int = Field(default=60, ge=0, le=100)
    source: str = Field(default="analyst", min_length=1, max_length=64)
    evidence: dict[str, Any] | None = None

    @field_validator("technique_id")
    @classmethod
    def normalize_technique_id(cls, value: str) -> str:
        return _normalize_technique_id(value)


class AlertMitreMappingRead(BaseModel):
    id: UUID
    alert_id: UUID
    technique_id: str
    confidence: int
    source: str
    evidence: dict[str, Any] | None = None
    created_at: datetime
    technique: MitreTechniqueRead | None = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationMitreMappingCreate(BaseModel):
    technique_id: str = Field(min_length=5, max_length=32)
    confidence: int = Field(default=60, ge=0, le=100)
    source: str = Field(default="analyst", min_length=1, max_length=64)
    evidence: dict[str, Any] | None = None

    @field_validator("technique_id")
    @classmethod
    def normalize_technique_id(cls, value: str) -> str:
        return _normalize_technique_id(value)


class CorrelationMitreMappingRead(BaseModel):
    id: UUID
    hunt_id: UUID | None = None
    correlation_finding_id: UUID | None = None
    technique_id: str
    confidence: int
    source: str
    evidence: dict[str, Any] | None = None
    created_at: datetime
    technique: MitreTechniqueRead | None = None

    model_config = ConfigDict(from_attributes=True)


class MitreMappingClientRead(BaseModel):
    """Client-safe MITRE mapping view. Does not expose raw internal evidence."""

    technique_id: str
    name: str
    tactic: str
    confidence: int


class AutoMitreMappingResult(BaseModel):
    status: str
    mappings_created: int
    mappings_existing: int
    mappings: list[AlertMitreMappingRead | CorrelationMitreMappingRead]
