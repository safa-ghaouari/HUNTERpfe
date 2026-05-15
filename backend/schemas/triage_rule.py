from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class TriageRuleCreate(BaseModel):
    name: str = Field(..., max_length=200)
    description: Optional[str] = None
    is_active: bool = True
    priority: int = Field(default=100, ge=1, le=999)

    # Conditions
    severity_min: Optional[str] = None
    title_keywords: Optional[list[str]] = None
    mitre_technique_id: Optional[str] = None
    connector_type: Optional[str] = None

    # Action
    hunt_type: str = "full_hunt"
    hypothesis_id: Optional[str] = None
    period_days: int = Field(default=7, ge=1, le=365)
    cooldown_minutes: int = Field(default=60, ge=0)


class TriageRuleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    description: Optional[str] = None
    is_active: Optional[bool] = None
    priority: Optional[int] = Field(default=None, ge=1, le=999)

    severity_min: Optional[str] = None
    title_keywords: Optional[list[str]] = None
    mitre_technique_id: Optional[str] = None
    connector_type: Optional[str] = None

    hunt_type: Optional[str] = None
    hypothesis_id: Optional[str] = None
    period_days: Optional[int] = Field(default=None, ge=1, le=365)
    cooldown_minutes: Optional[int] = Field(default=None, ge=0)


class TriageRuleResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    is_active: bool
    priority: int

    severity_min: Optional[str]
    title_keywords: Optional[list[str]]
    mitre_technique_id: Optional[str]
    connector_type: Optional[str]

    hunt_type: str
    hypothesis_id: Optional[str]
    period_days: int
    cooldown_minutes: int

    trigger_count: int
    last_triggered_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}
