"""AlertFeedback — analyst feedback records tied to an alert.

Each time a SOC analyst submits a verdict, confidence rating, or note
on an alert, a new AlertFeedback row is appended (immutable log).
The most-recent feedback drives the alert's current verdict.
"""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum as SqlEnum, ForeignKey, Integer, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base
from backend.models.enums import AlertVerdict


class AlertFeedback(Base):
    __tablename__ = "alert_feedback"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    analyst_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        comment="SOC analyst who submitted this feedback",
    )
    verdict: Mapped[str] = mapped_column(
        SqlEnum(AlertVerdict, name="alert_verdict_enum"),
        nullable=False,
    )
    reason: Mapped[str | None] = mapped_column(
        Text, nullable=True,
        comment="Analyst's justification for the verdict",
    )
    confidence: Mapped[int | None] = mapped_column(
        Integer, nullable=True,
        comment="Analyst confidence 0-100",
    )
    notes: Mapped[str | None] = mapped_column(
        Text, nullable=True,
        comment="Additional SOC-internal notes",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # ── Relationships ──────────────────────────────────────────────────────
    alert: Mapped["Alert"] = relationship(  # noqa: F821
        "Alert", back_populates="feedback", lazy="joined"
    )
    analyst: Mapped["User"] = relationship(  # noqa: F821
        "User", foreign_keys=[analyst_id], lazy="joined"
    )
