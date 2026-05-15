"""HuntHypothesis — structured attack hypothesis for hypothesis-first hunting.

A SOC analyst defines what attack is suspected before starting a hunt:
  - attack_name:        "FTP Brute Force"
  - mitre_technique_id: "T1110"
  - observable_type:    "authentication_logs"
  - description:        "Search for repeated failed FTP login attempts..."

Built-in hypotheses (is_builtin=True) are seeded by hypothesis_library.py.
Analysts can also create custom ones scoped to a specific client.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class HuntHypothesis(Base):
    __tablename__ = "hunt_hypotheses"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    # ── Core fields (analyst-facing) ───────────────────────────────────────
    attack_name: Mapped[str] = mapped_column(
        String(255), nullable=False, unique=True,
        comment="Name of the suspected attack, e.g. 'FTP Brute Force'",
    )
    description: Mapped[str] = mapped_column(
        Text, nullable=False,
        comment="What to look for and why — used to guide the hunt pipeline",
    )
    mitre_technique_id: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="Primary ATT&CK technique ID, e.g. T1110",
    )
    mitre_tactic: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="ATT&CK tactic phase, e.g. Credential Access",
    )
    observable_type: Mapped[str | None] = mapped_column(
        Text, nullable=True,
        comment="Type of data/logs to search, e.g. authentication_logs, network_connections",
    )

    # ── Classification & guidance ──────────────────────────────────────────
    attack_category: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="High-level grouping: brute_force, persistence, lateral_movement, etc.",
    )
    observable_types: Mapped[list] = mapped_column(
        ARRAY(String(32)), nullable=False, default=list,
        comment="Multi-value observable list used by the built-in library display",
    )
    search_keywords: Mapped[list] = mapped_column(
        ARRAY(String(128)), nullable=False, default=list,
        comment="Keywords that guide Phase 1 collection filtering and NLP",
    )
    severity_hint: Mapped[str] = mapped_column(
        String(16), nullable=False, default="high",
        comment="Expected severity if the hypothesis is confirmed",
    )

    # ── Scope ─────────────────────────────────────────────────────────────
    client_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clients.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        comment="Client this hypothesis is scoped to — null means platform-wide",
    )

    # ── Metadata ───────────────────────────────────────────────────────────
    is_builtin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False,
        comment="True = system-provided template, cannot be deleted",
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        comment="Analyst who created this hypothesis — null for built-ins",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(), onupdate=func.now(),
    )

    # ── Relationships ──────────────────────────────────────────────────────
    client: Mapped["Client | None"] = relationship(  # noqa: F821
        "Client", foreign_keys=[client_id], lazy="joined"
    )
    hunting_jobs: Mapped[list["HuntingJob"]] = relationship(  # noqa: F821
        "HuntingJob", back_populates="hypothesis", lazy="noload"
    )
