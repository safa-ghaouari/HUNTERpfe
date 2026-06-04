from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.services.secrets import sanitize_secret_data


class EnrichmentProviderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    provider_type: str = Field(min_length=1, max_length=64)
    description: str | None = None
    enabled: bool = True
    requires_api_key: bool = True
    vault_path: str | None = Field(default=None, max_length=512)
    base_url: str | None = None
    api_key: str | None = Field(
        default=None,
        description="Optional provider API key written to Vault only; never stored or returned.",
    )


class EnrichmentProviderUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    provider_type: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = None
    enabled: bool | None = None
    requires_api_key: bool | None = None
    vault_path: str | None = Field(default=None, max_length=512)
    base_url: str | None = None
    api_key: str | None = Field(
        default=None,
        description="Optional provider API key written to Vault only; never stored or returned.",
    )


class EnrichmentProviderRead(BaseModel):
    id: UUID
    name: str
    provider_type: str
    description: str | None
    enabled: bool
    requires_api_key: bool
    vault_path: str | None
    # True when an API key has been stored for this provider (i.e. a Vault path
    # is set). Derived so the UI can show "Configured" vs "Not configured".
    api_key_configured: bool = False
    base_url: str | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def _set_api_key_configured(self) -> "EnrichmentProviderRead":
        self.api_key_configured = bool(self.vault_path and self.vault_path.strip())
        return self


class EnrichmentRunRequest(BaseModel):
    observable_type: str = Field(min_length=1, max_length=32)
    observable_value: str = Field(min_length=1)
    providers: list[str] | None = None
    client_id: UUID | None = None
    force_refresh: bool = False


class LinkedEnrichmentRunRequest(BaseModel):
    observable_type: str | None = Field(default=None, max_length=32)
    observable_value: str | None = None
    providers: list[str] | None = None
    force_refresh: bool = False

    @model_validator(mode="after")
    def both_observable_fields_or_neither(self) -> "LinkedEnrichmentRunRequest":
        if (self.observable_type is None) != (self.observable_value is None):
            raise ValueError("observable_type and observable_value must be provided together.")
        return self


class EnrichmentResultRead(BaseModel):
    id: UUID
    client_id: UUID | None
    alert_id: UUID | None
    correlation_finding_id: UUID | None
    provider_id: UUID | None
    observable_type: str
    observable_value: str
    provider: str
    status: str
    score: int | None
    malicious: bool | None
    confidence: int | None
    summary: str | None
    result: dict[str, Any] | None
    raw_response: dict[str, Any] | None
    error_message: str | None
    fingerprint: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("result", "raw_response", mode="before")
    @classmethod
    def sanitize_provider_payloads(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return sanitize_secret_data(value)


class EnrichmentRunResult(BaseModel):
    status: str
    results: list[EnrichmentResultRead]


class AlertEnrichmentRead(EnrichmentResultRead):
    pass


class CorrelationEnrichmentRead(EnrichmentResultRead):
    pass
