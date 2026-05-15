"""Add missing columns to correlation_findings and reports (model-DB sync).

Columns defined in Python models but absent from the bootstrapped DB schema.
Migration 0012 and 0017 logic is replicated here with idempotent checks
because the DB was stamped at 0026 before those ALTER TABLEs ran.

Revision ID: 20260514_0027
Revises: 20260514_0026
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260514_0027"
down_revision = "20260514_0026"
branch_labels = None
depends_on = None


def _col_exists(conn, table: str, column: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.columns"
            "  WHERE table_name = :t AND column_name = :c"
            ")"
        ),
        {"t": table, "c": column},
    )
    return bool(result.scalar())


def _idx_exists(conn, index_name: str) -> bool:
    result = conn.execute(
        sa.text("SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname = :n)"),
        {"n": index_name},
    )
    return bool(result.scalar())


def _fk_exists(conn, constraint_name: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.table_constraints"
            "  WHERE constraint_name = :n"
            ")"
        ),
        {"n": constraint_name},
    )
    return bool(result.scalar())


def upgrade() -> None:
    conn = op.get_bind()

    # ------------------------------------------------------------------
    # correlation_findings — fields added by migration 0012
    # ------------------------------------------------------------------
    cf = "correlation_findings"

    if not _col_exists(conn, cf, "hunt_id"):
        op.add_column(cf, sa.Column("hunt_id", sa.Uuid(), nullable=True))
    if not _fk_exists(conn, "fk_correlation_findings_hunt_id_hunting_jobs"):
        op.create_foreign_key(
            "fk_correlation_findings_hunt_id_hunting_jobs",
            cf, "hunting_jobs", ["hunt_id"], ["id"], ondelete="SET NULL",
        )
    if not _idx_exists(conn, "ix_correlation_findings_hunt_id"):
        op.create_index("ix_correlation_findings_hunt_id", cf, ["hunt_id"])

    if not _col_exists(conn, cf, "event_ids"):
        op.add_column(cf, sa.Column("event_ids", JSONB(), nullable=True))

    if not _col_exists(conn, cf, "first_seen"):
        op.add_column(cf, sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True))

    if not _col_exists(conn, cf, "last_seen"):
        op.add_column(cf, sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))

    if not _col_exists(conn, cf, "frequency"):
        op.add_column(
            cf,
            sa.Column("frequency", sa.Integer(), nullable=False, server_default=sa.text("1")),
        )

    if not _col_exists(conn, cf, "evidence"):
        op.add_column(cf, sa.Column("evidence", JSONB(), nullable=True))

    if not _col_exists(conn, cf, "fingerprint"):
        op.add_column(cf, sa.Column("fingerprint", sa.String(64), nullable=True))
    if not _idx_exists(conn, "ix_correlation_findings_fingerprint"):
        op.create_index("ix_correlation_findings_fingerprint", cf, ["fingerprint"])

    # ------------------------------------------------------------------
    # reports — fields added by migration 0017
    # ------------------------------------------------------------------
    rp = "reports"

    if not _col_exists(conn, rp, "review_status"):
        op.add_column(
            rp,
            sa.Column(
                "review_status", sa.String(32), nullable=False,
                server_default=sa.text("'draft'"),
            ),
        )
    if not _idx_exists(conn, "ix_reports_review_status"):
        op.create_index("ix_reports_review_status", rp, ["review_status"])

    if not _col_exists(conn, rp, "reviewed_by"):
        op.add_column(rp, sa.Column("reviewed_by", sa.Uuid(), nullable=True))
    if not _fk_exists(conn, "fk_reports_reviewed_by_users"):
        op.create_foreign_key(
            "fk_reports_reviewed_by_users", rp, "users", ["reviewed_by"], ["id"],
            ondelete="SET NULL",
        )
    if not _idx_exists(conn, "ix_reports_reviewed_by"):
        op.create_index("ix_reports_reviewed_by", rp, ["reviewed_by"])

    if not _col_exists(conn, rp, "reviewed_at"):
        op.add_column(rp, sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))

    if not _col_exists(conn, rp, "review_notes"):
        op.add_column(rp, sa.Column("review_notes", sa.Text(), nullable=True))

    if not _col_exists(conn, rp, "published_to_client"):
        op.add_column(
            rp,
            sa.Column(
                "published_to_client", sa.Boolean(), nullable=False,
                server_default=sa.text("false"),
            ),
        )
    if not _idx_exists(conn, "ix_reports_published_to_client"):
        op.create_index("ix_reports_published_to_client", rp, ["published_to_client"])

    if not _col_exists(conn, rp, "published_at"):
        op.add_column(rp, sa.Column("published_at", sa.DateTime(timezone=True), nullable=True))

    if not _col_exists(conn, rp, "published_by"):
        op.add_column(rp, sa.Column("published_by", sa.Uuid(), nullable=True))
    if not _fk_exists(conn, "fk_reports_published_by_users"):
        op.create_foreign_key(
            "fk_reports_published_by_users", rp, "users", ["published_by"], ["id"],
            ondelete="SET NULL",
        )
    if not _idx_exists(conn, "ix_reports_published_by"):
        op.create_index("ix_reports_published_by", rp, ["published_by"])

    if not _col_exists(conn, rp, "report_version"):
        op.add_column(
            rp,
            sa.Column(
                "report_version", sa.Integer(), nullable=False, server_default=sa.text("1"),
            ),
        )

    if not _col_exists(conn, rp, "executive_summary"):
        op.add_column(rp, sa.Column("executive_summary", sa.Text(), nullable=True))

    if not _col_exists(conn, rp, "technical_summary"):
        op.add_column(rp, sa.Column("technical_summary", sa.Text(), nullable=True))

    if not _col_exists(conn, rp, "recommendations"):
        op.add_column(rp, sa.Column("recommendations", JSONB(), nullable=True))

    if not _col_exists(conn, rp, "risk_summary"):
        op.add_column(rp, sa.Column("risk_summary", JSONB(), nullable=True))

    if not _col_exists(conn, rp, "report_sections"):
        op.add_column(rp, sa.Column("report_sections", JSONB(), nullable=True))

    # Back-fill review_status for existing ready reports (enum values are uppercase)
    conn.execute(
        sa.text(
            "UPDATE reports "
            "SET review_status = 'generated' "
            "WHERE status = 'READY' AND review_status = 'draft'"
        )
    )


def downgrade() -> None:
    pass
