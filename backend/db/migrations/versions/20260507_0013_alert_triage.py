"""Alert triage: extend alert_status_enum, add triage fields, create alert_feedback.

Revision ID: 20260507_0013
Revises: 20260507_0012
Create Date: 2026-05-07

Changes:
  - Extend alert_status_enum with: suspicious, true_positive, escalated, closed
  - Create alert_verdict_enum: true_positive, false_positive, suspicious, undetermined
  - Add triage columns to alerts table
  - Create alert_feedback table
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ENUM, JSONB

revision = "20260507_0013"
down_revision = "20260507_0012"
branch_labels = None
depends_on = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _column_exists(conn, table: str, column: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.columns"
            "  WHERE table_name = :t AND column_name = :c"
            ")"
        ),
        {"t": table, "c": column},
    )
    return result.scalar()


def _table_exists(conn, table: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.tables"
            "  WHERE table_name = :t"
            ")"
        ),
        {"t": table},
    )
    return result.scalar()


def _enum_value_exists(conn, enum_name: str, value: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM pg_enum e"
            "  JOIN pg_type t ON t.oid = e.enumtypid"
            "  WHERE t.typname = :type AND e.enumlabel = :value"
            ")"
        ),
        {"type": enum_name, "value": value},
    )
    return result.scalar()


def _enum_type_exists(conn, enum_name: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM pg_type WHERE typname = :name)"
        ),
        {"name": enum_name},
    )
    return result.scalar()


# ---------------------------------------------------------------------------
# Upgrade
# ---------------------------------------------------------------------------


def upgrade() -> None:
    conn = op.get_bind()

    # 1. Extend alert_status_enum with new lifecycle values
    # ALTER TYPE ... ADD VALUE requires PostgreSQL 12+ inside a transaction.
    # UPPERCASE to match the AlertStatus model member names (.name)
    new_status_values = ["SUSPICIOUS", "TRUE_POSITIVE", "ESCALATED", "CLOSED"]
    for val in new_status_values:
        if not _enum_value_exists(conn, "alert_status_enum", val):
            op.execute(sa.text(f"ALTER TYPE alert_status_enum ADD VALUE '{val}'"))

    # 2. Create alert_verdict_enum if it doesn't exist
    if not _enum_type_exists(conn, "alert_verdict_enum"):
        op.execute(sa.text(
            "CREATE TYPE alert_verdict_enum AS ENUM ("
            "  'TRUE_POSITIVE', 'FALSE_POSITIVE', 'SUSPICIOUS', 'UNDETERMINED'"
            ")"
        ))

    # 3. Add triage columns to alerts table (all nullable for backward compat)
    triage_columns = [
        ("verdict",               "ALTER TABLE alerts ADD COLUMN verdict alert_verdict_enum"),
        ("confidence_score",      "ALTER TABLE alerts ADD COLUMN confidence_score INTEGER"),
        ("false_positive_reason", "ALTER TABLE alerts ADD COLUMN false_positive_reason TEXT"),
        ("analyst_note",          "ALTER TABLE alerts ADD COLUMN analyst_note TEXT"),
        ("recommended_action",    "ALTER TABLE alerts ADD COLUMN recommended_action TEXT"),
        ("assigned_to",           "ALTER TABLE alerts ADD COLUMN assigned_to UUID"),  # named FK added in migration 0026
        ("triage_started_at",     "ALTER TABLE alerts ADD COLUMN triage_started_at TIMESTAMPTZ"),
        ("triage_closed_at",      "ALTER TABLE alerts ADD COLUMN triage_closed_at TIMESTAMPTZ"),
        ("escalated_to_case_id",  "ALTER TABLE alerts ADD COLUMN escalated_to_case_id VARCHAR(255)"),
        ("evidence_summary",      "ALTER TABLE alerts ADD COLUMN evidence_summary JSONB"),
    ]
    for col_name, ddl in triage_columns:
        if not _column_exists(conn, "alerts", col_name):
            op.execute(sa.text(ddl))

    # Index on assigned_to for workload queries
    conn.execute(sa.text(
        "CREATE INDEX IF NOT EXISTS ix_alerts_assigned_to ON alerts(assigned_to)"
    ))

    # 4. Create alert_feedback table
    if not _table_exists(conn, "alert_feedback"):
        op.create_table(
            "alert_feedback",
            sa.Column("id", sa.UUID(), primary_key=True),
            sa.Column(
                "alert_id",
                sa.UUID(),
                sa.ForeignKey("alerts.id", ondelete="CASCADE"),
                nullable=False,
                index=True,
            ),
            sa.Column(
                "analyst_id",
                sa.UUID(),
                sa.ForeignKey("users.id", ondelete="SET NULL"),
                nullable=True,
                index=True,
            ),
            sa.Column(
                "verdict",
                # postgresql.ENUM (not sa.Enum) so create_type=False is honoured —
                # the type is created above; the table must not re-emit CREATE TYPE.
                ENUM(
                    "TRUE_POSITIVE", "FALSE_POSITIVE", "SUSPICIOUS", "UNDETERMINED",
                    name="alert_verdict_enum",
                    create_type=False,
                ),
                nullable=False,
            ),
            sa.Column("reason", sa.Text(), nullable=True),
            sa.Column("confidence", sa.Integer(), nullable=True),
            sa.Column("notes", sa.Text(), nullable=True),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("now()"),
            ),
        )


# ---------------------------------------------------------------------------
# Downgrade
# ---------------------------------------------------------------------------


def downgrade() -> None:
    conn = op.get_bind()

    # Drop alert_feedback table
    if _table_exists(conn, "alert_feedback"):
        op.drop_table("alert_feedback")

    # Drop triage columns from alerts
    triage_cols = [
        "verdict", "confidence_score", "false_positive_reason", "analyst_note",
        "recommended_action", "assigned_to", "triage_started_at", "triage_closed_at",
        "escalated_to_case_id", "evidence_summary",
    ]
    for col in triage_cols:
        if _column_exists(conn, "alerts", col):
            op.execute(sa.text(f"ALTER TABLE alerts DROP COLUMN {col}"))

    # Note: Cannot remove values from a PostgreSQL ENUM type without recreating it.
    # alert_verdict_enum is left in place to avoid breaking existing data.
