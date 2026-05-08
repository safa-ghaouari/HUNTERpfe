"""Add report review and publish lifecycle fields.

Revision ID: 20260507_0017
Revises: 20260507_0016
Create Date: 2026-05-07

This migration is additive only. Existing report status values remain intact;
new SOC review and client publish state is stored in separate columns.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260507_0017"
down_revision = "20260507_0016"
branch_labels = None
depends_on = None


def _column_exists(conn, table: str, column: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.columns"
            "  WHERE table_name = :table AND column_name = :column"
            ")"
        ),
        {"table": table, "column": column},
    )
    return bool(result.scalar())


def _index_exists(conn, index_name: str) -> bool:
    result = conn.execute(
        sa.text("SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname = :index_name)"),
        {"index_name": index_name},
    )
    return bool(result.scalar())


def _constraint_exists(conn, constraint_name: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.table_constraints"
            "  WHERE constraint_name = :constraint_name"
            ")"
        ),
        {"constraint_name": constraint_name},
    )
    return bool(result.scalar())


def _add_column_if_missing(table: str, column: sa.Column) -> None:
    conn = op.get_bind()
    if not _column_exists(conn, table, column.name):
        op.add_column(table, column)


def _create_index_if_missing(index_name: str, table: str, columns: list[str]) -> None:
    conn = op.get_bind()
    if not _index_exists(conn, index_name):
        op.create_index(index_name, table, columns)


def _create_fk_if_missing(
    constraint_name: str,
    source_table: str,
    referent_table: str,
    local_cols: list[str],
    remote_cols: list[str],
    *,
    ondelete: str = "SET NULL",
) -> None:
    conn = op.get_bind()
    if not _constraint_exists(conn, constraint_name):
        op.create_foreign_key(
            constraint_name,
            source_table,
            referent_table,
            local_cols,
            remote_cols,
            ondelete=ondelete,
        )


def upgrade() -> None:
    _add_column_if_missing(
        "reports",
        sa.Column("review_status", sa.String(length=32), nullable=False, server_default=sa.text("'draft'")),
    )
    _add_column_if_missing("reports", sa.Column("reviewed_by", sa.Uuid(), nullable=True))
    _add_column_if_missing("reports", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing("reports", sa.Column("review_notes", sa.Text(), nullable=True))
    _add_column_if_missing(
        "reports",
        sa.Column("published_to_client", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    _add_column_if_missing("reports", sa.Column("published_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing("reports", sa.Column("published_by", sa.Uuid(), nullable=True))
    _add_column_if_missing(
        "reports",
        sa.Column("report_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    _add_column_if_missing("reports", sa.Column("executive_summary", sa.Text(), nullable=True))
    _add_column_if_missing("reports", sa.Column("technical_summary", sa.Text(), nullable=True))
    _add_column_if_missing("reports", sa.Column("recommendations", JSONB(), nullable=True))
    _add_column_if_missing("reports", sa.Column("risk_summary", JSONB(), nullable=True))
    _add_column_if_missing("reports", sa.Column("report_sections", JSONB(), nullable=True))

    op.execute(
        sa.text(
            "UPDATE reports "
            "SET review_status = CASE WHEN status = 'ready' THEN 'generated' ELSE review_status END "
            "WHERE review_status = 'draft'"
        )
    )

    _create_index_if_missing("ix_reports_review_status", "reports", ["review_status"])
    _create_index_if_missing("ix_reports_published_to_client", "reports", ["published_to_client"])
    _create_index_if_missing("ix_reports_reviewed_by", "reports", ["reviewed_by"])
    _create_index_if_missing("ix_reports_published_by", "reports", ["published_by"])

    _create_fk_if_missing("fk_reports_reviewed_by_users", "reports", "users", ["reviewed_by"], ["id"])
    _create_fk_if_missing("fk_reports_published_by_users", "reports", "users", ["published_by"], ["id"])


def downgrade() -> None:
    # Intentionally no-op. Review and publication metadata is audit-relevant
    # client delivery context and should not be dropped automatically.
    pass
