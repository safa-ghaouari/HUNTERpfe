"""Alert triage rule — automatic hunt trigger on alert creation.

When a new alert is created (by the correlation engine), the auto-trigger
service evaluates all active rules in priority order and dispatches a
hypothesis-driven hunt if any rule matches.

Condition matching (all specified conditions must match):
  - severity_min: alert severity >= this value in the severity hierarchy
  - title_keywords: any keyword appears in the alert title (case-insensitive)
  - mitre_technique_id: alert maps to exactly this ATT&CK technique

Cooldown: the same (rule, client) pair won't fire again within cooldown_minutes.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class AlertTriageRule(Base):
    __tablename__ = "alert_triage_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )

    # ── Identity ──────────────────────────────────────────────────────────
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority: Mapped[int] = mapped_column(
        Integer, nullable=False, default=100,
        comment="Lower value = evaluated first",
    )

    # ── Conditions (all non-null conditions must match) ───────────────────
    severity_min: Mapped[str | None] = mapped_column(
        String(20), nullable=True,
        comment="Minimum severity: critical > high > medium > low > info",
    )
    title_keywords: Mapped[list | None] = mapped_column(
        JSONB, nullable=True,
        comment="Trigger if any keyword appears in alert.title (case-insensitive)",
    )
    mitre_technique_id: Mapped[str | None] = mapped_column(
        String(50), nullable=True,
        comment="Match a specific ATT&CK technique ID, e.g. T1110",
    )
    connector_type: Mapped[str | None] = mapped_column(
        String(50), nullable=True,
        comment="Match alerts from a specific connector category",
    )

    # ── Action ────────────────────────────────────────────────────────────
    hunt_type: Mapped[str] = mapped_column(
        String(30), nullable=False, default="full_hunt",
    )
    hypothesis_id: Mapped[str | None] = mapped_column(
        String(36), nullable=True,
        comment="Hypothesis to use for the triggered hunt (null = no hypothesis)",
    )
    period_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    cooldown_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=60,
        comment="Minimum minutes between firings for the same (rule, client) pair",
    )

    # ── Telemetry ─────────────────────────────────────────────────────────
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # ── Audit ─────────────────────────────────────────────────────────────
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(), onupdate=func.now(),
    )
