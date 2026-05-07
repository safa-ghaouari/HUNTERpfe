"""CorrelationFinding model — output of the correlation engine.

Each row records one match between an external IoC and client-side data.
Sources can be: Secureworks alerts, OpenVAS findings, InternalTelemetryEvents,
NormalizedEvents (universal normalized client logs), or Vulnerability records.

New fields added in migration 0012:
  hunt_id, event_ids, first_seen, last_seen, frequency, evidence, fingerprint
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class CorrelationFinding(Base):
    __tablename__ = "correlation_findings"
    __table_args__ = (
        UniqueConstraint(
            "client_id", "ioc_id", "match_type", "matched_value", "source_internal",
            name="uq_correlation_finding",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    # --- hunt context (added in migration 0012) ---
    hunt_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hunting_jobs.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    ioc_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    # --- legacy vendor references ---
    telemetry_event_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("internal_telemetry_events.id", ondelete="SET NULL"),
        nullable=True,
    )
    secureworks_alert_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("secureworks_alerts.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    secureworks_investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("secureworks_investigations.id", ondelete="SET NULL"),
        nullable=True,
    )
    openvas_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("openvas_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    match_type: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True,
        comment="ip | domain | url | hash | cve | email | mitre | multi_source",
    )
    matched_value: Mapped[str] = mapped_column(Text, nullable=False)
    source_external: Mapped[str | None] = mapped_column(
        String(128), nullable=True,
        comment="CTI source that supplied the IoC",
    )
    source_internal: Mapped[str] = mapped_column(
        String(256), nullable=False,
        comment=(
            "Canonical reference used for dedup: "
            "normalized:{match_type}:{asset_key} | "
            "secureworks_alert:{id} | openvas:{id} | telemetry:{id}"
        ),
    )
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="medium", index=True)
    score_breakdown: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)

    # --- enriched fields (added in migration 0012) ---
    event_ids: Mapped[list | None] = mapped_column(
        JSONB, nullable=True,
        comment="List of NormalizedEvent UUIDs that matched this finding",
    )
    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="Earliest event timestamp among matched events",
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="Most recent event timestamp among matched events",
    )
    frequency: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1,
        comment="How many events matched this IoC",
    )
    evidence: Mapped[dict | None] = mapped_column(
        JSONB, nullable=True,
        comment="Structured evidence JSON: IoC details, asset, score breakdown, reasons",
    )
    fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True,
        comment="sha256(client_id:matched_value:asset_id:match_type:date_bucket)",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
    )

    # --- relationships ---
    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    ioc: Mapped["IoC | None"] = relationship("IoC", lazy="joined")  # noqa: F821
    asset: Mapped["Asset | None"] = relationship("Asset", lazy="joined")  # noqa: F821
    secureworks_alert: Mapped["SecureworksAlert | None"] = relationship(  # noqa: F821
        "SecureworksAlert", lazy="joined"
    )
    hunt: Mapped["HuntingJob | None"] = relationship("HuntingJob", lazy="joined")  # noqa: F821
    mitre_mappings: Mapped[list["CorrelationMitreMapping"]] = relationship(  # noqa: F821
        "CorrelationMitreMapping", back_populates="correlation_finding", lazy="selectin"
    )
    enrichment_results: Mapped[list["EnrichmentResult"]] = relationship(  # noqa: F821
        "EnrichmentResult", back_populates="correlation_finding", lazy="selectin"
    )
