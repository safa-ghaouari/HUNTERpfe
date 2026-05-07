"""VPN connection models for client environments and connector access.

These tables extend the legacy client-level WireGuard fields without removing
them. PostgreSQL stores public metadata and Vault paths only; private keys,
preshared keys, certificates, and generated client configs belong in Vault.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class VPNConnection(Base):
    __tablename__ = "vpn_connections"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    environment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_environments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    connector_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True, index=True)
    vpn_type: Mapped[str] = mapped_column(String(64), nullable=False, default="WireGuard", index=True)
    status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="pending", server_default="pending", index=True
    )
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    server_public_ip: Mapped[str | None] = mapped_column(String(255), nullable=True)
    server_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    internal_network_range: Mapped[str | None] = mapped_column(Text, nullable=True)
    allowed_ips: Mapped[str | None] = mapped_column(Text, nullable=True)
    endpoint_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vault_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    client: Mapped["Client"] = relationship("Client", back_populates="vpn_connections", lazy="joined")  # noqa: F821
    environment: Mapped["ClientEnvironment"] = relationship(  # noqa: F821
        "ClientEnvironment", back_populates="vpn_connections", lazy="joined"
    )
    peers: Mapped[list["VPNPeer"]] = relationship(
        "VPNPeer", back_populates="vpn_connection", lazy="noload"
    )
    health_checks: Mapped[list["VPNHealthCheck"]] = relationship(
        "VPNHealthCheck", back_populates="vpn_connection", lazy="noload"
    )


class VPNPeer(Base):
    __tablename__ = "vpn_peers"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vpn_connection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vpn_connections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    peer_public_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    peer_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    allowed_ips: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="pending", server_default="pending", index=True
    )
    vault_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    vpn_connection: Mapped[VPNConnection] = relationship(
        "VPNConnection", back_populates="peers", lazy="joined"
    )


class VPNHealthCheck(Base):
    __tablename__ = "vpn_health_checks"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vpn_connection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vpn_connections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    vpn_connection: Mapped[VPNConnection] = relationship(
        "VPNConnection", back_populates="health_checks", lazy="joined"
    )
