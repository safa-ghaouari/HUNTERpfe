from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.services.secrets import sanitize_error_message, sanitize_headers_config, sanitize_secret_data

# Re-export for convenience
__all__ = [
    "ConnectorTemplateCreate", "ConnectorTemplateRead",
    "TemplateEndpointCreate", "TemplateEndpointRead",
    "TemplateMappingCreate", "TemplateMappingRead",
    "ClientEnvironmentCreate", "ClientEnvironmentUpdate", "ClientEnvironmentRead",
    "ClientConnectorCreate", "ClientConnectorUpdate", "ClientConnectorRead",
    "ConnectorAuthProfileCreate", "ConnectorAuthProfileUpdate", "ConnectorAuthProfileRead",
    "ConnectorEndpointCreate", "ConnectorEndpointUpdate", "ConnectorEndpointRead",
    "ConnectorFieldMappingCreate", "ConnectorFieldMappingUpdate", "ConnectorFieldMappingRead",
    "ConnectorHealthRead",
    "ConnectorRunRequest", "ConnectorRunResponse", "ConnectorRunRead",
    "ConnectorScheduleUpdate", "ConnectorScheduleEnableRequest", "ConnectorScheduleRead",
    "AccessCheckResponse",
]


VALID_ENVIRONMENT_TYPES = {"cloud", "on_premise", "hybrid"}
VALID_ACCESS_METHODS = {"public_api", "wireguard", "manual"}
VALID_ACCESS_STATUSES = {"unknown", "configured", "connected", "failed"}
HUNTER_TARGET_FIELDS = {
    "hostname", "ip_address", "source_ip", "destination_ip",
    "source_port", "destination_port", "severity", "message",
    "event_time", "cve", "asset_ip", "action",
}


class ConnectorTemplateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    vendor: str | None = Field(default=None, max_length=255)
    category: str = Field(min_length=1, max_length=128)
    description: str | None = None
    auth_type: str | None = Field(default=None, max_length=64)
    default_base_url: str | None = None
    supported_auth_types: list[str] = Field(default_factory=list)
    supported_data_types: list[str] = Field(default_factory=list)
    is_builtin: bool = False


class ConnectorTemplateRead(ConnectorTemplateCreate):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ── Template-level endpoints / mappings ────────────────────────────────────────

class TemplateEndpointCreate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    method: str = Field(default="GET", min_length=1, max_length=16)
    path: str = Field(min_length=1)
    data_type: str = Field(min_length=1, max_length=64)
    query_params: dict[str, Any] | None = None
    body_template: dict[str, Any] | None = None
    response_data_path: str | None = None
    pagination_type: str | None = Field(default=None, max_length=64)

    @field_validator("path")
    @classmethod
    def path_starts_with_slash(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError("Endpoint path must start with '/'")
        return v

    @field_validator("method")
    @classmethod
    def method_uppercase(cls, v: str) -> str:
        v = v.upper()
        if v not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Method must be GET, POST, PUT, PATCH, or DELETE")
        return v


class TemplateEndpointRead(TemplateEndpointCreate):
    id: UUID
    template_id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TemplateMappingCreate(BaseModel):
    source_field: str = Field(min_length=1)
    target_field: str = Field(min_length=1, max_length=255)
    transformation: str | None = Field(default=None, max_length=255)

    @field_validator("target_field")
    @classmethod
    def target_must_be_hunter_field(cls, v: str) -> str:
        if v not in HUNTER_TARGET_FIELDS:
            raise ValueError(
                f"target_field must be one of: {', '.join(sorted(HUNTER_TARGET_FIELDS))}"
            )
        return v


class TemplateMappingRead(TemplateMappingCreate):
    id: UUID
    template_id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ── Client Environment ─────────────────────────────────────────────────────────

class ClientEnvironmentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    # cloud | on_premise
    environment_type: str = Field(min_length=1, max_length=128)
    # public_api | wireguard | manual
    access_method: str = Field(default="public_api", max_length=64)
    technology_name: str | None = Field(default=None, max_length=255)
    description: str | None = None
    network_scope: str | None = None
    timezone: str | None = Field(default=None, max_length=64)
    # WireGuard / VPN metadata
    wireguard_interface: str | None = Field(default=None, max_length=128)
    network_range: str | None = Field(default=None, max_length=64)
    gateway_host: str | None = Field(default=None, max_length=255)
    access_notes: str | None = None
    is_active: bool = True

    @field_validator("environment_type")
    @classmethod
    def validate_env_type(cls, v: str) -> str:
        if v not in VALID_ENVIRONMENT_TYPES:
            raise ValueError(f"environment_type must be one of: {', '.join(sorted(VALID_ENVIRONMENT_TYPES))}")
        return v

    @field_validator("access_method")
    @classmethod
    def validate_access_method(cls, v: str) -> str:
        if v not in VALID_ACCESS_METHODS:
            raise ValueError(f"access_method must be one of: {', '.join(sorted(VALID_ACCESS_METHODS))}")
        return v


class ClientEnvironmentUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    environment_type: str | None = Field(default=None, min_length=1, max_length=128)
    access_method: str | None = Field(default=None, max_length=64)
    technology_name: str | None = Field(default=None, max_length=255)
    description: str | None = None
    network_scope: str | None = None
    timezone: str | None = Field(default=None, max_length=64)
    wireguard_interface: str | None = Field(default=None, max_length=128)
    network_range: str | None = Field(default=None, max_length=64)
    gateway_host: str | None = Field(default=None, max_length=255)
    access_notes: str | None = None
    is_active: bool | None = None

    @field_validator("environment_type")
    @classmethod
    def validate_env_type(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_ENVIRONMENT_TYPES:
            raise ValueError(f"environment_type must be one of: {', '.join(sorted(VALID_ENVIRONMENT_TYPES))}")
        return v

    @field_validator("access_method")
    @classmethod
    def validate_access_method(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_ACCESS_METHODS:
            raise ValueError(f"access_method must be one of: {', '.join(sorted(VALID_ACCESS_METHODS))}")
        return v


class ClientEnvironmentRead(ClientEnvironmentCreate):
    id: UUID
    client_id: UUID
    access_status: str
    last_access_check_status: str | None
    last_access_check_message: str | None
    last_access_check_at: datetime | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ClientConnectorCreate(BaseModel):
    connector_template_id: UUID
    name: str = Field(min_length=1, max_length=255)
    connection_mode: str = Field(min_length=1, max_length=64)
    base_url: str | None = None
    status: str = Field(default="pending", max_length=64)
    vault_path: str | None = Field(default=None, max_length=512)
    vpn_connection_id: UUID | None = None
    schedule_enabled: bool = False
    schedule_interval_minutes: int | None = Field(default=None, ge=1)


class ClientConnectorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    connection_mode: str | None = Field(default=None, min_length=1, max_length=64)
    base_url: str | None = None
    status: str | None = Field(default=None, max_length=64)
    vault_path: str | None = Field(default=None, max_length=512)
    vpn_connection_id: UUID | None = None
    schedule_enabled: bool | None = None
    schedule_interval_minutes: int | None = Field(default=None, ge=1)


class ClientConnectorRead(BaseModel):
    id: UUID
    environment_id: UUID
    connector_template_id: UUID
    name: str
    connection_mode: str
    base_url: str | None
    status: str
    vpn_connection_id: UUID | None
    last_tested_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None
    schedule_enabled: bool
    schedule_interval_minutes: int | None
    last_run_at: datetime | None
    next_run_at: datetime | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("last_error", mode="before")
    @classmethod
    def sanitize_last_error(cls, value: str | None) -> str | None:
        return sanitize_error_message(value) if value else None


class ConnectorScheduleUpdate(BaseModel):
    schedule_enabled: bool | None = None
    schedule_interval_minutes: int | None = Field(default=None, ge=1)


class ConnectorScheduleEnableRequest(BaseModel):
    schedule_interval_minutes: int = Field(ge=1)


class ConnectorScheduleRead(BaseModel):
    connector_id: UUID
    schedule_enabled: bool
    schedule_interval_minutes: int | None
    last_run_at: datetime | None
    next_run_at: datetime | None


class ConnectorAuthProfileCreate(BaseModel):
    auth_type: str = Field(min_length=1, max_length=64)
    vault_path: str | None = Field(default=None, max_length=512)
    token_url: str | None = None
    oauth_grant_type: str | None = Field(default=None, max_length=128)
    headers_config: dict[str, Any] | None = None
    secret_values: dict[str, str] | None = Field(
        default=None,
        description="Optional values written to Vault only; never stored or returned.",
    )


class ConnectorAuthProfileUpdate(BaseModel):
    auth_type: str | None = Field(default=None, min_length=1, max_length=64)
    vault_path: str | None = Field(default=None, max_length=512)
    token_url: str | None = None
    oauth_grant_type: str | None = Field(default=None, max_length=128)
    headers_config: dict[str, Any] | None = None
    secret_values: dict[str, str] | None = Field(
        default=None,
        description="Optional values written to Vault only; never stored or returned.",
    )


class ConnectorAuthProfileRead(BaseModel):
    id: UUID
    connector_id: UUID
    auth_type: str
    vault_path: str | None
    token_url: str | None
    oauth_grant_type: str | None
    headers_config: dict[str, Any] | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("headers_config", mode="before")
    @classmethod
    def sanitize_headers(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return sanitize_headers_config(value)


class ConnectorEndpointCreate(BaseModel):
    data_type: str = Field(min_length=1, max_length=64)
    method: str = Field(default="GET", min_length=1, max_length=16)
    path: str = Field(min_length=1)
    query_params: dict[str, Any] | None = None
    body_template: dict[str, Any] | None = None
    response_data_path: str | None = None
    pagination_type: str | None = Field(default=None, max_length=64)
    pagination_config: dict[str, Any] | None = None
    schedule_interval: int | None = Field(default=None, ge=1)
    enabled: bool = True


class ConnectorEndpointUpdate(BaseModel):
    data_type: str | None = Field(default=None, min_length=1, max_length=64)
    method: str | None = Field(default=None, min_length=1, max_length=16)
    path: str | None = Field(default=None, min_length=1)
    query_params: dict[str, Any] | None = None
    body_template: dict[str, Any] | None = None
    response_data_path: str | None = None
    pagination_type: str | None = Field(default=None, max_length=64)
    pagination_config: dict[str, Any] | None = None
    schedule_interval: int | None = Field(default=None, ge=1)
    enabled: bool | None = None


class ConnectorEndpointRead(ConnectorEndpointCreate):
    id: UUID
    connector_id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("query_params", "body_template", "pagination_config", mode="before")
    @classmethod
    def sanitize_endpoint_config(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return sanitize_secret_data(value) if value is not None else None


class ConnectorFieldMappingCreate(BaseModel):
    source_field: str = Field(min_length=1)
    target_field: str = Field(min_length=1, max_length=255)
    transform_rule: dict[str, Any] | None = None
    required: bool = False


class ConnectorFieldMappingUpdate(BaseModel):
    source_field: str | None = Field(default=None, min_length=1)
    target_field: str | None = Field(default=None, min_length=1, max_length=255)
    transform_rule: dict[str, Any] | None = None
    required: bool | None = None


class ConnectorFieldMappingRead(ConnectorFieldMappingCreate):
    id: UUID
    connector_id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ConnectorHealthRead(BaseModel):
    id: UUID
    connector_id: UUID
    status: str
    last_success_at: datetime | None
    last_failure_at: datetime | None
    last_error: str | None
    consecutive_failures: int
    average_latency_ms: int | None
    checked_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("last_error", mode="before")
    @classmethod
    def sanitize_health_error(cls, value: str | None) -> str | None:
        return sanitize_error_message(value) if value else None


class ConnectorRunRequest(BaseModel):
    data_types: list[str] | None = Field(default=None, max_length=20)
    start_time: datetime | None = None
    end_time: datetime | None = None


class ConnectorRunResponse(BaseModel):
    status: str
    connector_id: str
    connector_run_id: str
    records_collected: int
    records_normalized: int
    records_created: int = 0
    records_updated: int = 0
    records_skipped: int = 0
    records_failed: int
    error_message: str | None = None

    @field_validator("error_message", mode="before")
    @classmethod
    def sanitize_run_error(cls, value: str | None) -> str | None:
        return sanitize_error_message(value) if value else None


class ConnectorRunRead(BaseModel):
    id: UUID
    connector_id: UUID
    started_at: datetime
    finished_at: datetime | None
    status: str
    records_collected: int
    records_normalized: int
    records_failed: int
    error_message: str | None
    created_by: UUID | None

    model_config = ConfigDict(from_attributes=True)

    @field_validator("error_message", mode="before")
    @classmethod
    def sanitize_error(cls, value: str | None) -> str | None:
        return sanitize_error_message(value) if value else None


class AccessCheckResponse(BaseModel):
    success: bool
    status: str
    step: str
    message: str
    checked_at: str
