"""Pydantic schemas for VPN and WireGuard management endpoints."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class WireGuardProvisionResponse(BaseModel):
    """Returned by POST /admin/vpn/{client_id}/provision."""

    client_id: UUID
    peer_ip: str
    public_key: str
    client_config: str
    config_written_to_disk: bool
    message: str

    model_config = ConfigDict(from_attributes=True)


class WireGuardStatusResponse(BaseModel):
    """Returned by GET /admin/vpn/{client_id}/status."""

    client_id: UUID
    provisioned: bool
    peer_ip: str | None
    public_key: str | None
    provisioned_at: datetime | None
    reachable: bool | None

    model_config = ConfigDict(from_attributes=True)


class WireGuardRevokeResponse(BaseModel):
    """Returned by DELETE /admin/vpn/{client_id}/peer."""

    client_id: UUID
    message: str

    model_config = ConfigDict(from_attributes=True)


class VPNConnectionCreate(BaseModel):
    environment_id: UUID
    connector_id: UUID | None = None
    vpn_type: str = Field(default="WireGuard", min_length=1, max_length=64)
    status: str = Field(default="pending", min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=255)
    server_public_ip: str | None = Field(default=None, max_length=255)
    server_port: int | None = Field(default=None, ge=1, le=65535)
    internal_network_range: str | None = None
    allowed_ips: str | None = None
    endpoint_host: str | None = Field(default=None, max_length=255)
    vault_path: str | None = Field(default=None, max_length=512)
    provision_wireguard_peer: bool = Field(
        default=False,
        description="Generate WireGuard keys and store private material in Vault without returning it.",
    )


class VPNConnectionUpdate(BaseModel):
    connector_id: UUID | None = None
    vpn_type: str | None = Field(default=None, min_length=1, max_length=64)
    status: str | None = Field(default=None, min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=255)
    server_public_ip: str | None = Field(default=None, max_length=255)
    server_port: int | None = Field(default=None, ge=1, le=65535)
    internal_network_range: str | None = None
    allowed_ips: str | None = None
    endpoint_host: str | None = Field(default=None, max_length=255)
    vault_path: str | None = Field(default=None, max_length=512)


class VPNConnectionRead(BaseModel):
    id: UUID
    client_id: UUID
    environment_id: UUID
    connector_id: UUID | None
    vpn_type: str
    status: str
    name: str | None
    server_public_ip: str | None
    server_port: int | None
    internal_network_range: str | None
    allowed_ips: str | None
    endpoint_host: str | None
    vault_path: str | None
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class VPNPeerRead(BaseModel):
    id: UUID
    vpn_connection_id: UUID
    name: str | None
    peer_public_key: str | None
    peer_ip: str | None
    allowed_ips: str | None
    status: str
    vault_path: str | None
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class VPNHealthCheckRead(BaseModel):
    id: UUID
    vpn_connection_id: UUID
    status: str
    checked_at: datetime
    latency_ms: int | None
    error_message: str | None

    model_config = ConfigDict(from_attributes=True)


class VPNRevokeResponse(BaseModel):
    vpn_connection_id: UUID
    status: str
    revoked_at: datetime
    message: str
