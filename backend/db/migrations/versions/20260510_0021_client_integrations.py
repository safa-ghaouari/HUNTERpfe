"""Add client_integrations table for self-service platform connections.

Each client can configure their own third-party tools (Secureworks, OpenVAS,
Wazuh, Elastic, Splunk, etc.). Non-secret config is stored in JSONB; secrets
go to Vault at secret/integrations/{client_id}/{platform}.

Revision ID: 20260510_0021
Revises: 20260510_0020
Create Date: 2026-05-10 01:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260510_0021"
down_revision = "20260510_0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "client_integrations" in inspector.get_table_names():
        return

    op.create_table(
        "client_integrations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "client_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("platform", sa.String(64), nullable=False),
        sa.Column("is_enabled", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("config", postgresql.JSONB, nullable=True),
        sa.Column("vault_path", sa.Text, nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="unconfigured"),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_index("ix_client_integrations_client_id", "client_integrations", ["client_id"])
    op.create_index("ix_client_integrations_platform", "client_integrations", ["platform"])
    op.create_unique_constraint(
        "uq_client_integration_platform",
        "client_integrations",
        ["client_id", "platform"],
    )


def downgrade() -> None:
    pass
