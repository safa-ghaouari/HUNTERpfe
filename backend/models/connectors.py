"""Generic connector and client-environment models.

These tables are additive and intentionally sit beside the older Source,
Secureworks, and OpenVAS tables. Later phases can migrate existing vendor
flows into this generic model without dropping current data.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class ConnectorTemplate(Base):
    __tablename__ = "connector_templates"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    default_base_url: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Primary auth type for this template (e.g. BASIC_AUTH, OAUTH2_CLIENT_CREDENTIALS)
    auth_type: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    supported_auth_types: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    supported_data_types: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    is_builtin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    connectors: Mapped[list["ClientConnector"]] = relationship(
        "ClientConnector", back_populates="template", lazy="noload"
    )
    template_endpoints: Mapped[list["ConnectorTemplateEndpoint"]] = relationship(
        "ConnectorTemplateEndpoint", back_populates="template", lazy="noload"
    )
    template_mappings: Mapped[list["ConnectorTemplateMapping"]] = relationship(
        "ConnectorTemplateMapping", back_populates="template", lazy="noload"
    )


class ConnectorTemplateEndpoint(Base):
    """Default endpoints defined at the template level (general tool behaviour)."""

    __tablename__ = "connector_template_endpoints"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    template_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("connector_templates.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    path: Mapped[str] = mapped_column(Text, nullable=False)
    data_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    query_params: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    body_template: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    response_data_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    pagination_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    template: Mapped[ConnectorTemplate] = relationship(
        "ConnectorTemplate", back_populates="template_endpoints", lazy="joined"
    )


class ConnectorTemplateMapping(Base):
    """Default field mappings defined at the template level."""

    __tablename__ = "connector_template_mappings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    template_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("connector_templates.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_field: Mapped[str] = mapped_column(Text, nullable=False)
    target_field: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    transformation: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    template: Mapped[ConnectorTemplate] = relationship(
        "ConnectorTemplate", back_populates="template_mappings", lazy="joined"
    )


class ClientEnvironment(Base):
    __tablename__ = "client_environments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)

    # Allowed values: cloud | on_premise
    environment_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    # Allowed values: public_api | wireguard | manual
    access_method: Mapped[str] = mapped_column(
        String(64), nullable=False, default="public_api", server_default="public_api", index=True
    )

    technology_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    network_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # WireGuard / VPN metadata (no private keys stored here)
    wireguard_interface: Mapped[str | None] = mapped_column(String(128), nullable=True)
    network_range: Mapped[str | None] = mapped_column(String(64), nullable=True)
    gateway_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    access_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Access status tracking
    # Allowed values: unknown | configured | connected | failed
    access_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="unknown", server_default="unknown", index=True
    )
    last_access_check_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_access_check_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_access_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    client: Mapped["Client"] = relationship("Client", back_populates="environments", lazy="joined")  # noqa: F821
    connectors: Mapped[list["ClientConnector"]] = relationship(
        "ClientConnector", back_populates="environment", lazy="noload"
    )
    vpn_connections: Mapped[list["VPNConnection"]] = relationship(  # noqa: F821
        "VPNConnection", back_populates="environment", lazy="noload"
    )


class ClientConnector(Base):
    __tablename__ = "client_connectors"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    environment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("client_environments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    connector_template_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("connector_templates.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    connection_mode: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    base_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(64), nullable=False, default="pending", index=True)
    vault_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    vpn_connection_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vpn_connections.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    schedule_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false"), index=True
    )
    schedule_interval_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    environment: Mapped[ClientEnvironment] = relationship(
        "ClientEnvironment", back_populates="connectors", lazy="joined"
    )
    template: Mapped[ConnectorTemplate] = relationship(
        "ConnectorTemplate", back_populates="connectors", lazy="joined"
    )
    auth_profiles: Mapped[list["ConnectorAuthProfile"]] = relationship(
        "ConnectorAuthProfile", back_populates="connector", lazy="noload"
    )
    endpoints: Mapped[list["ConnectorEndpoint"]] = relationship(
        "ConnectorEndpoint", back_populates="connector", lazy="noload"
    )
    field_mappings: Mapped[list["ConnectorFieldMapping"]] = relationship(
        "ConnectorFieldMapping", back_populates="connector", lazy="noload"
    )
    runs: Mapped[list["ConnectorRun"]] = relationship(
        "ConnectorRun", back_populates="connector", lazy="noload"
    )
    health_records: Mapped[list["ConnectorHealth"]] = relationship(
        "ConnectorHealth", back_populates="connector", lazy="noload"
    )
    vpn_connection: Mapped["VPNConnection | None"] = relationship(  # noqa: F821
        "VPNConnection", foreign_keys=[vpn_connection_id], lazy="joined"
    )


class ConnectorAuthProfile(Base):
    __tablename__ = "connector_auth_profiles"
    __table_args__ = (
        UniqueConstraint("connector_id", name="uq_connector_auth_profiles_connector_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    auth_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    vault_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    token_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    oauth_grant_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    headers_config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    connector: Mapped[ClientConnector] = relationship(
        "ClientConnector", back_populates="auth_profiles", lazy="joined"
    )


class ConnectorEndpoint(Base):
    __tablename__ = "connector_endpoints"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    data_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    path: Mapped[str] = mapped_column(Text, nullable=False)
    query_params: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    body_template: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    response_data_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    pagination_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pagination_config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    schedule_interval: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    connector: Mapped[ClientConnector] = relationship(
        "ClientConnector", back_populates="endpoints", lazy="joined"
    )


class ConnectorFieldMapping(Base):
    __tablename__ = "connector_field_mappings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_field: Mapped[str] = mapped_column(Text, nullable=False)
    target_field: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    transform_rule: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    required: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    connector: Mapped[ClientConnector] = relationship(
        "ClientConnector", back_populates="field_mappings", lazy="joined"
    )


class ConnectorRun(Base):
    __tablename__ = "connector_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(64), nullable=False, default="running", index=True)
    records_collected: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    records_normalized: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    records_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    connector: Mapped[ClientConnector] = relationship(
        "ClientConnector", back_populates="runs", lazy="joined"
    )


class ConnectorHealth(Base):
    __tablename__ = "connector_health"
    __table_args__ = (
        UniqueConstraint("connector_id", name="uq_connector_health_connector_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(64), nullable=False, default="pending", index=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_failure_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    average_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    connector: Mapped[ClientConnector] = relationship(
        "ClientConnector", back_populates="health_records", lazy="joined"
    )
