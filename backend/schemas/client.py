from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.models.enums import ConnectionType



class ClientCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str | None = None
    vpn_ip: str | None = Field(default=None, max_length=64)
    api_key: str = Field(min_length=1, max_length=1024)
    connection_type: ConnectionType | None = None
    openvas_url: str | None = Field(default=None, max_length=512)
    secureworks_url: str | None = Field(default=None, max_length=512)
    openvas_username: str | None = Field(default=None, max_length=255)
    openvas_password: str | None = Field(default=None, max_length=1024)
    secureworks_client_id: str | None = Field(default=None, max_length=255)
    secureworks_client_secret: str | None = Field(default=None, max_length=1024)


class ClientUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    vpn_ip: str | None = Field(default=None, max_length=64)
    connection_type: ConnectionType | None = None
    openvas_url: str | None = Field(default=None, max_length=512)
    secureworks_url: str | None = Field(default=None, max_length=512)
    openvas_username: str | None = Field(default=None, max_length=255)
    openvas_password: str | None = Field(default=None, max_length=1024)
    secureworks_client_id: str | None = Field(default=None, max_length=255)
    secureworks_client_secret: str | None = Field(default=None, max_length=1024)


class ClientResponse(BaseModel):
    id: UUID
    name: str
    description: str | None = None
    is_active: bool
    created_at: datetime
    api_key_vault_path: str | None = None

    model_config = ConfigDict(from_attributes=True)


# ── Onboarding wizard ──────────────────────────────────────────────────────────

class ConnectorOnboardConfig(BaseModel):
    connector_type: Literal[
        "wazuh",
        "fortinet_fortigate",
        "openvas_greenbone",
        "secureworks_taegis",
        "generic_rest_api",
    ]
    name: str = Field(min_length=1, max_length=255)
    base_url: str = Field(min_length=1, max_length=512)
    username: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, max_length=1024)
    api_key: str | None = Field(default=None, max_length=1024)
    client_id: str | None = Field(default=None, max_length=255)
    client_secret: str | None = Field(default=None, max_length=1024)
    token_url: str | None = Field(default=None, max_length=512)
    auth_type: str | None = Field(default=None, max_length=64)
    schedule_interval_minutes: int = Field(default=60, ge=5, le=10080)


class ClientOnboardRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str | None = None
    api_key: str = Field(min_length=1, max_length=1024)
    access_method: Literal["public_api", "wireguard", "manual"] = "public_api"
    infrastructure_type: Literal["cloud", "on_premise", "hybrid"] = "cloud"
    environment_name: str | None = None
    connectors: list[ConnectorOnboardConfig] = Field(default_factory=list)


class ClientOnboardResponse(BaseModel):
    client: ClientResponse
    environment_id: UUID | None = None
    connector_ids: list[UUID] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


# ── Provision (simplified JWT-only onboarding) ─────────────────────────────────

class ClientProvisionRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255, description="Display name shown in HUNTER")
    company_name: str = Field(min_length=1, max_length=255, description="Legal/company name")
    email: str = Field(min_length=3, max_length=320, description="Login email for the client user")
    password: str = Field(min_length=8, max_length=256, description="Initial login password")


class ClientProvisionResponse(BaseModel):
    client: ClientResponse
    user_id: UUID
    user_email: str
    login_url: str = Field(description="URL the client should use to log in")

    model_config = ConfigDict(from_attributes=True)
