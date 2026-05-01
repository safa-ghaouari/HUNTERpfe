"""RedirectionRecommendation model — defensive deception (approval-gated).

HUNTER creates recommendations only. No automatic execution.
SOC analyst must explicitly approve before any action is taken.
"""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class RedirectionRecommendation(Base):
    __tablename__ = "redirection_recommendations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    suspicious_source: Mapped[str | None] = mapped_column(Text, nullable=True,
        comment="IP / domain / URL that triggered this recommendation")
    target_asset: Mapped[str | None] = mapped_column(Text, nullable=True,
        comment="Asset that was targeted by the suspicious source")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_action: Mapped[str | None] = mapped_column(Text, nullable=True,
        comment="E.g. redirect to honeypot, block at firewall, isolate endpoint")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="proposed",
        comment="proposed | approved | rejected | executed | failed")
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_result: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
    approver: Mapped["User | None"] = relationship("User", lazy="joined")  # noqa: F821
    alert: Mapped["Alert | None"] = relationship("Alert", lazy="joined")  # noqa: F821
