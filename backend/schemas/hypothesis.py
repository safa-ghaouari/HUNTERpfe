from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class MitreTechniqueItem(BaseModel):
    id: str
    name: str
    tactic: str


class HypothesisCreate(BaseModel):
    attack_name: str = Field(min_length=2, max_length=255)
    description: str = Field(min_length=10)
    mitre_technique_id: str = Field(min_length=2, max_length=32)
    mitre_tactic: str = Field(min_length=2, max_length=64)
    observable_type: str | None = None
    attack_category: str = Field(default="other", min_length=2, max_length=64)
    observable_types: list[str] = Field(default_factory=list)
    search_keywords: list[str] = Field(min_length=1)
    severity_hint: str = Field(default="high")
    client_id: uuid.UUID | None = None

    @field_validator("search_keywords")
    @classmethod
    def require_search_keywords(cls, value: list[str]) -> list[str]:
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        if not cleaned:
            raise ValueError("At least one search keyword is required.")
        return cleaned


class HypothesisResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    attack_name: str
    description: str
    mitre_technique_id: str
    mitre_tactic: str
    observable_type: str | None
    attack_category: str
    observable_types: list[str]
    search_keywords: list[str]
    severity_hint: str
    client_id: uuid.UUID | None
    is_builtin: bool
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
