"""Pydantic schemas for WireGuard VPN peer management endpoints."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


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
