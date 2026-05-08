from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator

from backend.services.secrets import sanitize_secret_data


class AuditLogRead(BaseModel):
    id: UUID
    actor_user_id: UUID | None = None
    actor_role: str | None = None
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    client_id: UUID | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    details: dict[str, Any] | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("details", mode="before")
    @classmethod
    def sanitize_details(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return sanitize_secret_data(value)
