"""ClientIntegration — per-client third-party tool configuration.

Stores non-secret config in a JSONB column.
Secrets (API keys, passwords) are written to Vault at vault_path.
One row per (client_id, platform) — enforced by unique constraint.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid
from sqlalchemy import ForeignKey

from backend.models.base import Base


class ClientIntegration(Base):
    __tablename__ = "client_integrations"
    __table_args__ = (
        UniqueConstraint("client_id", "platform", name="uq_client_integration_platform"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    platform: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="secureworks | openvas | wazuh | elastic | splunk | microsoft_sentinel | crowdstrike | sentinelone",
    )
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[dict | None] = mapped_column(
        JSONB, nullable=True,
        comment="Non-secret settings: URLs, regions, workspace IDs, etc.",
    )
    vault_path: Mapped[str | None] = mapped_column(
        Text, nullable=True,
        comment="Vault KV path where secrets for this integration are stored",
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unconfigured",
        comment="unconfigured | unknown | ok | error",
    )
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now(),
    )

    client: Mapped["Client"] = relationship("Client", lazy="joined")  # noqa: F821
