from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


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
    search_keywords: list[str] = Field(default_factory=list)
    severity_hint: str = Field(default="high")
    client_id: uuid.UUID | None = None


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
