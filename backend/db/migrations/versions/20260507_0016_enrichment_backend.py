"""Add enrichment provider and result tables.

Revision ID: 20260507_0016
Revises: 20260507_0015
Create Date: 2026-05-07

This migration is additive only. Provider API keys are not stored in these
tables; only Vault paths and public metadata are stored.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260507_0016"
down_revision = "20260507_0015"
branch_labels = None
depends_on = None


def _table_exists(conn, table: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.tables"
            "  WHERE table_name = :table"
            ")"
        ),
        {"table": table},
    )
    return bool(result.scalar())


def _index_exists(conn, index_name: str) -> bool:
    result = conn.execute(
        sa.text("SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname = :index_name)"),
        {"index_name": index_name},
    )
    return bool(result.scalar())


def _create_index_if_missing(index_name: str, table: str, columns: list[str], *, unique: bool = False) -> None:
    if not _index_exists(op.get_bind(), index_name):
        op.create_index(index_name, table, columns, unique=unique)


def upgrade() -> None:
    conn = op.get_bind()

    if not _table_exists(conn, "enrichment_providers"):
        op.create_table(
            "enrichment_providers",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("provider_type", sa.String(length=64), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("requires_api_key", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("vault_path", sa.String(length=512), nullable=True),
            sa.Column("base_url", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("name", name="uq_enrichment_providers_name"),
        )
        _create_index_if_missing("ix_enrichment_providers_name", "enrichment_providers", ["name"], unique=True)
        _create_index_if_missing("ix_enrichment_providers_provider_type", "enrichment_providers", ["provider_type"])
        _create_index_if_missing("ix_enrichment_providers_enabled", "enrichment_providers", ["enabled"])
        _create_index_if_missing(
            "ix_enrichment_providers_requires_api_key",
            "enrichment_providers",
            ["requires_api_key"],
        )

    if not _table_exists(conn, "enrichment_results"):
        op.create_table(
            "enrichment_results",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=True),
            sa.Column("alert_id", sa.Uuid(), nullable=True),
            sa.Column("correlation_finding_id", sa.Uuid(), nullable=True),
            sa.Column("provider_id", sa.Uuid(), nullable=True),
            sa.Column("observable_type", sa.String(length=32), nullable=False),
            sa.Column("observable_value", sa.Text(), nullable=False),
            sa.Column("provider", sa.String(length=128), nullable=False),
            sa.Column("status", sa.String(length=64), nullable=False),
            sa.Column("score", sa.Integer(), nullable=True),
            sa.Column("malicious", sa.Boolean(), nullable=True),
            sa.Column("confidence", sa.Integer(), nullable=True),
            sa.Column("summary", sa.Text(), nullable=True),
            sa.Column("result", JSONB(), nullable=True),
            sa.Column("raw_response", JSONB(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["correlation_finding_id"], ["correlation_findings.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["provider_id"], ["enrichment_providers.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
        )
        _create_index_if_missing("ix_enrichment_results_client_id", "enrichment_results", ["client_id"])
        _create_index_if_missing("ix_enrichment_results_alert_id", "enrichment_results", ["alert_id"])
        _create_index_if_missing(
            "ix_enrichment_results_correlation_finding_id",
            "enrichment_results",
            ["correlation_finding_id"],
        )
        _create_index_if_missing("ix_enrichment_results_provider_id", "enrichment_results", ["provider_id"])
        _create_index_if_missing("ix_enrichment_results_observable_type", "enrichment_results", ["observable_type"])
        _create_index_if_missing("ix_enrichment_results_provider", "enrichment_results", ["provider"])
        _create_index_if_missing("ix_enrichment_results_status", "enrichment_results", ["status"])
        _create_index_if_missing("ix_enrichment_results_malicious", "enrichment_results", ["malicious"])


def downgrade() -> None:
    # Intentionally no-op. Enrichment results are detection context and should
    # not be dropped automatically in production.
    pass
