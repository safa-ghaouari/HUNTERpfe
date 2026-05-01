"""CorrelationFinding model — output of the correlation engine.

Each row records one match between an external IoC and client-side data
(Secureworks alert, Elasticsearch log, OpenVAS finding).
"""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, func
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
    ioc_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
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
    match_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True,
        comment="ip | domain | url | hash | cve | mitre | misp | opencti | cisa_kev | multi_source | repeated_asset | recent_activity")
    matched_value: Mapped[str] = mapped_column(Text, nullable=False)
    source_external: Mapped[str | None] = mapped_column(String(128), nullable=True,
        comment="CTI source that supplied the IoC")
    source_internal: Mapped[str] = mapped_column(String(256), nullable=False,
        comment="Client-side reference: secureworks_alert:<id> | es:<index>:<id> | openvas:<id>")
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="medium", index=True)
    score_breakdown: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    ioc: Mapped["IoC | None"] = relationship("IoC", lazy="joined")  # noqa: F821
    asset: Mapped["Asset | None"] = relationship("Asset", lazy="joined")  # noqa: F821
    secureworks_alert: Mapped["SecureworksAlert | None"] = relationship("SecureworksAlert", lazy="joined")  # noqa: F821
