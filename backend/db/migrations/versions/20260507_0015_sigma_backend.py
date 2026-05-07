"""Add Sigma rule backend storage and execution result tables.

Revision ID: 20260507_0015
Revises: 20260507_0014
Create Date: 2026-05-07

This migration is additive only and preserves the legacy file-based Sigma
runner/task behavior.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260507_0015"
down_revision = "20260507_0014"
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
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname = :index_name)"
        ),
        {"index_name": index_name},
    )
    return bool(result.scalar())


def _create_index_if_missing(index_name: str, table: str, columns: list[str], *, unique: bool = False) -> None:
    if not _index_exists(op.get_bind(), index_name):
        op.create_index(index_name, table, columns, unique=unique)


def upgrade() -> None:
    conn = op.get_bind()

    if not _table_exists(conn, "sigma_rules"):
        op.create_table(
            "sigma_rules",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("rule_id", sa.String(length=255), nullable=False),
            sa.Column("title", sa.String(length=500), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("status", sa.String(length=64), nullable=True),
            sa.Column("author", sa.String(length=255), nullable=True),
            sa.Column("logsource", JSONB(), nullable=True),
            sa.Column("detection", JSONB(), nullable=False),
            sa.Column("level", sa.String(length=64), nullable=True),
            sa.Column("tags", JSONB(), nullable=False),
            sa.Column("mitre_techniques", JSONB(), nullable=False),
            sa.Column("raw_rule", JSONB(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("rule_id", name="uq_sigma_rules_rule_id"),
        )
        _create_index_if_missing("ix_sigma_rules_rule_id", "sigma_rules", ["rule_id"], unique=True)
        _create_index_if_missing("ix_sigma_rules_title", "sigma_rules", ["title"])
        _create_index_if_missing("ix_sigma_rules_status", "sigma_rules", ["status"])
        _create_index_if_missing("ix_sigma_rules_level", "sigma_rules", ["level"])
        _create_index_if_missing("ix_sigma_rules_enabled", "sigma_rules", ["enabled"])

    if not _table_exists(conn, "sigma_executions"):
        op.create_table(
            "sigma_executions",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("rule_id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("hunt_id", sa.Uuid(), nullable=True),
            sa.Column("connector_id", sa.Uuid(), nullable=True),
            sa.Column("status", sa.String(length=64), nullable=False),
            sa.Column("backend", sa.String(length=64), nullable=True),
            sa.Column("query", sa.Text(), nullable=True),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("matches_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("created_by", sa.Uuid(), nullable=True),
            sa.ForeignKeyConstraint(["rule_id"], ["sigma_rules.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["hunt_id"], ["hunting_jobs.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
        )
        _create_index_if_missing("ix_sigma_executions_rule_id", "sigma_executions", ["rule_id"])
        _create_index_if_missing("ix_sigma_executions_client_id", "sigma_executions", ["client_id"])
        _create_index_if_missing("ix_sigma_executions_hunt_id", "sigma_executions", ["hunt_id"])
        _create_index_if_missing("ix_sigma_executions_connector_id", "sigma_executions", ["connector_id"])
        _create_index_if_missing("ix_sigma_executions_status", "sigma_executions", ["status"])
        _create_index_if_missing("ix_sigma_executions_backend", "sigma_executions", ["backend"])

    if not _table_exists(conn, "sigma_matches"):
        op.create_table(
            "sigma_matches",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("execution_id", sa.Uuid(), nullable=False),
            sa.Column("rule_id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("event_id", sa.Uuid(), nullable=True),
            sa.Column("asset_id", sa.Uuid(), nullable=True),
            sa.Column("matched_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("severity", sa.String(length=64), nullable=True),
            sa.Column("evidence", JSONB(), nullable=True),
            sa.Column("raw_match", JSONB(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["execution_id"], ["sigma_executions.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["rule_id"], ["sigma_rules.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["event_id"], ["normalized_events.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("execution_id", "event_id", name="uq_sigma_match_execution_event"),
        )
        _create_index_if_missing("ix_sigma_matches_execution_id", "sigma_matches", ["execution_id"])
        _create_index_if_missing("ix_sigma_matches_rule_id", "sigma_matches", ["rule_id"])
        _create_index_if_missing("ix_sigma_matches_client_id", "sigma_matches", ["client_id"])
        _create_index_if_missing("ix_sigma_matches_event_id", "sigma_matches", ["event_id"])
        _create_index_if_missing("ix_sigma_matches_asset_id", "sigma_matches", ["asset_id"])
        _create_index_if_missing("ix_sigma_matches_matched_at", "sigma_matches", ["matched_at"])
        _create_index_if_missing("ix_sigma_matches_severity", "sigma_matches", ["severity"])


def downgrade() -> None:
    # Intentionally no-op. Sigma execution history and matches are detection
    # evidence and should not be dropped automatically in production.
    pass
