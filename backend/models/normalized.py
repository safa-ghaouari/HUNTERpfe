"""Universal normalized client-side data models.

These tables are vendor-neutral targets for connector output and manual/API
ingestion. Vendor-specific tables remain intact for backward compatibility.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class NormalizedEvent(Base):
    __tablename__ = "normalized_events"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_normalized_events_fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    environment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_environments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    connector_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    external_event_id: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(INET, nullable=True, index=True)
    domain: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_category: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    event_action: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    raw_event: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    asset: Mapped["Asset | None"] = relationship("Asset", lazy="joined")  # noqa: F821


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_vulnerabilities_fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    connector_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("client_connectors.id", ondelete="SET NULL"), nullable=True, index=True
    )
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    service: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    solution: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    raw_finding: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    asset: Mapped["Asset | None"] = relationship("Asset", lazy="joined")  # noqa: F821


class NormalizedObservable(Base):
    __tablename__ = "normalized_observables"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_normalized_observables_fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("normalized_events.id", ondelete="CASCADE"), nullable=True, index=True
    )
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True, index=True
    )
    observable_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    observable_value: Mapped[str] = mapped_column(Text, nullable=False)
    source_field: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    event: Mapped["NormalizedEvent | None"] = relationship("NormalizedEvent", lazy="joined")
    vulnerability: Mapped["Vulnerability | None"] = relationship("Vulnerability", lazy="joined")
