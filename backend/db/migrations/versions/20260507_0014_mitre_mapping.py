"""Add MITRE ATT&CK technique and mapping tables.

Revision ID: 20260507_0014
Revises: 20260507_0013
Create Date: 2026-05-07

This migration is additive only. It preserves the legacy alerts.mitre_technique_id
column used by ATT&CK Navigator exports.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260507_0014"
down_revision = "20260507_0013"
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
            "SELECT EXISTS("
            "  SELECT 1 FROM pg_indexes"
            "  WHERE indexname = :index_name"
            ")"
        ),
        {"index_name": index_name},
    )
    return bool(result.scalar())


def _create_index_if_missing(index_name: str, table: str, columns: list[str], *, unique: bool = False) -> None:
    conn = op.get_bind()
    if not _index_exists(conn, index_name):
        op.create_index(index_name, table, columns, unique=unique)


def upgrade() -> None:
    conn = op.get_bind()

    if not _table_exists(conn, "mitre_techniques"):
        op.create_table(
            "mitre_techniques",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("technique_id", sa.String(length=32), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("tactic", sa.String(length=128), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("url", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("technique_id", name="uq_mitre_techniques_technique_id"),
        )
        _create_index_if_missing("ix_mitre_techniques_technique_id", "mitre_techniques", ["technique_id"], unique=True)
        _create_index_if_missing("ix_mitre_techniques_tactic", "mitre_techniques", ["tactic"])

    if not _table_exists(conn, "alert_mitre_mappings"):
        op.create_table(
            "alert_mitre_mappings",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("alert_id", sa.Uuid(), nullable=False),
            sa.Column("technique_id", sa.String(length=32), nullable=False),
            sa.Column("confidence", sa.Integer(), nullable=False),
            sa.Column("source", sa.String(length=64), nullable=False),
            sa.Column("evidence", JSONB(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["technique_id"], ["mitre_techniques.technique_id"], ondelete="RESTRICT"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("alert_id", "technique_id", "source", name="uq_alert_mitre_mapping"),
        )
        _create_index_if_missing("ix_alert_mitre_mappings_alert_id", "alert_mitre_mappings", ["alert_id"])
        _create_index_if_missing("ix_alert_mitre_mappings_technique_id", "alert_mitre_mappings", ["technique_id"])
        _create_index_if_missing("ix_alert_mitre_mappings_source", "alert_mitre_mappings", ["source"])

    if not _table_exists(conn, "correlation_mitre_mappings"):
        op.create_table(
            "correlation_mitre_mappings",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("hunt_id", sa.Uuid(), nullable=True),
            sa.Column("correlation_finding_id", sa.Uuid(), nullable=True),
            sa.Column("technique_id", sa.String(length=32), nullable=False),
            sa.Column("confidence", sa.Integer(), nullable=False),
            sa.Column("source", sa.String(length=64), nullable=False),
            sa.Column("evidence", JSONB(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["hunt_id"], ["hunting_jobs.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["correlation_finding_id"], ["correlation_findings.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["technique_id"], ["mitre_techniques.technique_id"], ondelete="RESTRICT"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "correlation_finding_id", "technique_id", "source",
                name="uq_correlation_mitre_mapping",
            ),
        )
        _create_index_if_missing(
            "ix_correlation_mitre_mappings_hunt_id", "correlation_mitre_mappings", ["hunt_id"]
        )
        _create_index_if_missing(
            "ix_correlation_mitre_mappings_correlation_finding_id",
            "correlation_mitre_mappings",
            ["correlation_finding_id"],
        )
        _create_index_if_missing(
            "ix_correlation_mitre_mappings_technique_id",
            "correlation_mitre_mappings",
            ["technique_id"],
        )
        _create_index_if_missing(
            "ix_correlation_mitre_mappings_source", "correlation_mitre_mappings", ["source"]
        )


def downgrade() -> None:
    # Intentionally no-op. MITRE mappings are detection/audit context and should
    # not be dropped automatically in production.
    pass
