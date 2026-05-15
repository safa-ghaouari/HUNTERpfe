"""Add triage/workflow columns to alerts table (model-DB sync).

Revision ID: 20260514_0026
Revises: 20260514_0025
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260514_0026"
down_revision = "20260514_0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("verdict",               sa.Enum(name="alert_verdict_enum"), nullable=True))
    op.add_column("alerts", sa.Column("confidence_score",      sa.Integer(), nullable=True))
    op.add_column("alerts", sa.Column("false_positive_reason", sa.Text(), nullable=True))
    op.add_column("alerts", sa.Column("analyst_note",          sa.Text(), nullable=True))
    op.add_column("alerts", sa.Column("recommended_action",    sa.Text(), nullable=True))
    op.add_column("alerts", sa.Column("assigned_to",           sa.Uuid(as_uuid=True), nullable=True))
    op.add_column("alerts", sa.Column("triage_started_at",     sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("triage_closed_at",      sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("escalated_to_case_id",  sa.String(255), nullable=True))
    op.add_column("alerts", sa.Column("evidence_summary",      JSONB(), nullable=True))

    op.create_foreign_key(
        "fk_alerts_assigned_to_users",
        "alerts", "users",
        ["assigned_to"], ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_alerts_assigned_to", "alerts", ["assigned_to"])


def downgrade() -> None:
    op.drop_index("ix_alerts_assigned_to", table_name="alerts")
    op.drop_constraint("fk_alerts_assigned_to_users", "alerts", type_="foreignkey")
    for col in ["evidence_summary", "escalated_to_case_id", "triage_closed_at",
                "triage_started_at", "assigned_to", "recommended_action",
                "analyst_note", "false_positive_reason", "confidence_score", "verdict"]:
        op.drop_column("alerts", col)
