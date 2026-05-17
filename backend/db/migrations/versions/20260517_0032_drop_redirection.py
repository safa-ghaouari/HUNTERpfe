"""Drop defensive-redirection feature: table + indexes.

Revision ID: 20260517_0032
Revises: 20260517_0031
Create Date: 2026-05-17
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260517_0032"
down_revision = "20260517_0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "redirection_recommendations" in existing_tables:
        for index in inspector.get_indexes("redirection_recommendations"):
            op.drop_index(index["name"], table_name="redirection_recommendations")
        op.drop_table("redirection_recommendations")


def downgrade() -> None:
    """Recreate the redirection_recommendations table. Data is not restored."""
    op.create_table(
        "redirection_recommendations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "alert_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("alerts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "client_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("suspicious_source", sa.Text(), nullable=True),
        sa.Column("target_asset", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("recommended_action", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="proposed"),
        sa.Column(
            "approved_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execution_result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "ix_redirection_recommendations_alert_id",
        "redirection_recommendations",
        ["alert_id"],
    )
    op.create_index(
        "ix_redirection_recommendations_client_id",
        "redirection_recommendations",
        ["client_id"],
    )
