"""Add triage/workflow columns to alerts table (model-DB sync).

Revision ID: 20260514_0026
Revises: 20260514_0025

Idempotent: migration 0013 already adds these columns on a fresh database, so
every step is guarded. This migration still applies the named foreign key and
index on databases that received the columns without them.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ENUM, JSONB

revision = "20260514_0026"
down_revision = "20260514_0025"
branch_labels = None
depends_on = None


def _column_exists(conn, table: str, column: str) -> bool:
    return conn.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_name = :t AND column_name = :c)"
        ),
        {"t": table, "c": column},
    ).scalar()


def _constraint_exists(conn, name: str) -> bool:
    return conn.execute(
        sa.text("SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname = :n)"),
        {"n": name},
    ).scalar()


def upgrade() -> None:
    conn = op.get_bind()

    columns = [
        # create_type=False: alert_verdict_enum already exists (created in 0013).
        ("verdict",               ENUM(name="alert_verdict_enum", create_type=False)),
        ("confidence_score",      sa.Integer()),
        ("false_positive_reason", sa.Text()),
        ("analyst_note",          sa.Text()),
        ("recommended_action",    sa.Text()),
        ("assigned_to",           sa.Uuid(as_uuid=True)),
        ("triage_started_at",     sa.DateTime(timezone=True)),
        ("triage_closed_at",      sa.DateTime(timezone=True)),
        ("escalated_to_case_id",  sa.String(255)),
        ("evidence_summary",      JSONB()),
    ]
    for name, type_ in columns:
        if not _column_exists(conn, "alerts", name):
            op.add_column("alerts", sa.Column(name, type_, nullable=True))

    if not _constraint_exists(conn, "fk_alerts_assigned_to_users"):
        op.create_foreign_key(
            "fk_alerts_assigned_to_users",
            "alerts", "users",
            ["assigned_to"], ["id"],
            ondelete="SET NULL",
        )

    op.execute(sa.text(
        "CREATE INDEX IF NOT EXISTS ix_alerts_assigned_to ON alerts(assigned_to)"
    ))


def downgrade() -> None:
    conn = op.get_bind()
    op.execute(sa.text("DROP INDEX IF EXISTS ix_alerts_assigned_to"))
    if _constraint_exists(conn, "fk_alerts_assigned_to_users"):
        op.drop_constraint("fk_alerts_assigned_to_users", "alerts", type_="foreignkey")
    for col in ["evidence_summary", "escalated_to_case_id", "triage_closed_at",
                "triage_started_at", "assigned_to", "recommended_action",
                "analyst_note", "false_positive_reason", "confidence_score", "verdict"]:
        if _column_exists(conn, "alerts", col):
            op.drop_column("alerts", col)
