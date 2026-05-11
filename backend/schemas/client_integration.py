"""Pydantic schemas for client integrations."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.services.secrets import sanitize_secret_data


class IntegrationUpsertRequest(BaseModel):
    config: dict[str, Any] = Field(default_factory=dict, description="Non-secret config fields.")
    secrets: dict[str, str] = Field(
        default_factory=dict,
        description="Secret fields (API keys, passwords). Written to Vault only, never stored or returned.",
    )
    is_enabled: bool = True


class IntegrationRead(BaseModel):
    id: UUID
    client_id: UUID
    platform: str
    is_enabled: bool
    config: dict[str, Any] | None = None
    status: str
    last_tested_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @classmethod
    def from_orm_safe(cls, obj: object) -> "IntegrationRead":
        data = cls.model_validate(obj)
        if data.config:
            data.config = sanitize_secret_data(data.config) or {}
        return data


class IntegrationCatalogEntry(BaseModel):
    platform: str
    display_name: str
    category: str
    description: str
    config_fields: list[dict[str, Any]]
    secret_fields: list[dict[str, Any]]


class IntegrationWithCatalog(BaseModel):
    platform: str
    display_name: str
    category: str
    description: str
    config_fields: list[dict[str, Any]]
    secret_fields: list[dict[str, Any]]
    configured: bool = False
    integration: IntegrationRead | None = None


class IntegrationTestResult(BaseModel):
    platform: str
    status: str
    message: str
    tested_at: datetime | None = None
