"""Create alert_triage_rules table + alert auto-hunt trigger columns.

Revision ID: 20260521_0036
Revises: 20260520_0035

The AlertTriageRule model and the alerts auto-hunt-trigger columns shipped
without a migration; existing databases were created via metadata.create_all().
Every step is guarded so this is safe to run against a database that already
has the table/columns.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260521_0036"
down_revision = "20260520_0035"
branch_labels = None
depends_on = None


def _table_exists(conn, table: str) -> bool:
    return conn.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM information_schema.tables "
            "WHERE table_name = :t)"
        ),
        {"t": table},
    ).scalar()


def _column_exists(conn, table: str, column: str) -> bool:
    return conn.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_name = :t AND column_name = :c)"
        ),
        {"t": table, "c": column},
    ).scalar()


def upgrade() -> None:
    conn = op.get_bind()

    if not _table_exists(conn, "alert_triage_rules"):
        op.create_table(
            "alert_triage_rules",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("is_active", sa.Boolean(), nullable=False),
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("severity_min", sa.String(20), nullable=True),
            sa.Column("title_keywords", JSONB(), nullable=True),
            sa.Column("mitre_technique_id", sa.String(50), nullable=True),
            sa.Column("connector_type", sa.String(50), nullable=True),
            sa.Column("hunt_type", sa.String(30), nullable=False),
            sa.Column("hypothesis_id", sa.String(36), nullable=True),
            sa.Column("period_days", sa.Integer(), nullable=False),
            sa.Column("cooldown_minutes", sa.Integer(), nullable=False),
            sa.Column("trigger_count", sa.Integer(), nullable=False),
            sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        )

    # Auto-hunt trigger tracking columns on alerts.
    alert_columns = [
        ("auto_hunt_evaluated", sa.Column("auto_hunt_evaluated", sa.Boolean(), nullable=False, server_default=sa.text("false"))),
        ("triggered_rule_id",   sa.Column("triggered_rule_id", sa.String(36), nullable=True)),
        ("triggered_hunt_id",   sa.Column("triggered_hunt_id", sa.String(36), nullable=True)),
    ]
    for name, column in alert_columns:
        if not _column_exists(conn, "alerts", name):
            op.add_column("alerts", column)


def downgrade() -> None:
    conn = op.get_bind()
    for col in ("triggered_hunt_id", "triggered_rule_id", "auto_hunt_evaluated"):
        if _column_exists(conn, "alerts", col):
            op.drop_column("alerts", col)
    if _table_exists(conn, "alert_triage_rules"):
        op.drop_table("alert_triage_rules")
