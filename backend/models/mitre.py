"""MITRE ATT&CK technique and mapping models.

These tables complement the legacy Alert.mitre_technique_id column. The legacy
column remains as a primary/compatibility value for ATT&CK Navigator exports,
while these models support many-to-many alert and correlation mappings with
confidence, source, and evidence metadata.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    technique_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    alert_mappings: Mapped[list["AlertMitreMapping"]] = relationship(
        "AlertMitreMapping", back_populates="technique", lazy="noload"
    )
    correlation_mappings: Mapped[list["CorrelationMitreMapping"]] = relationship(
        "CorrelationMitreMapping", back_populates="technique", lazy="noload"
    )


class AlertMitreMapping(Base):
    __tablename__ = "alert_mitre_mappings"
    __table_args__ = (
        UniqueConstraint("alert_id", "technique_id", "source", name="uq_alert_mitre_mapping"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    technique_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("mitre_techniques.technique_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="analyst", index=True)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    alert: Mapped["Alert"] = relationship("Alert", back_populates="mitre_mappings", lazy="joined")  # noqa: F821
    technique: Mapped[MitreTechnique] = relationship(
        "MitreTechnique", back_populates="alert_mappings", lazy="joined"
    )


class CorrelationMitreMapping(Base):
    __tablename__ = "correlation_mitre_mappings"
    __table_args__ = (
        UniqueConstraint(
            "correlation_finding_id", "technique_id", "source",
            name="uq_correlation_mitre_mapping",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hunt_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hunting_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    correlation_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("correlation_findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    technique_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("mitre_techniques.technique_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="analyst", index=True)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    correlation_finding: Mapped["CorrelationFinding | None"] = relationship(  # noqa: F821
        "CorrelationFinding", back_populates="mitre_mappings", lazy="joined"
    )
    technique: Mapped[MitreTechnique] = relationship(
        "MitreTechnique", back_populates="correlation_mappings", lazy="joined"
    )
