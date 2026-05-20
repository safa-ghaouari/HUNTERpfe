"""Add hunt_hypotheses table and hypothesis_id FK on hunting_jobs.

Revision ID: 20260514_0028
Revises: 20260514_0027
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

revision = "20260514_0028"
down_revision = "20260514_0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "hunt_hypotheses",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("attack_name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("attack_category", sa.String(64), nullable=False),
        sa.Column("mitre_technique_id", sa.String(32), nullable=False),
        sa.Column("mitre_tactic", sa.String(64), nullable=False),
        sa.Column("observable_types", ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("search_keywords", ARRAY(sa.String(128)), nullable=False, server_default="{}"),
        sa.Column("severity_hint", sa.String(16), nullable=False, server_default="high"),
        sa.Column("is_builtin", sa.Boolean, nullable=False, server_default="false"),
        sa.Column(
            "created_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        # Columns required by the HuntHypothesis model / live schema.
        sa.Column("observable_type", sa.Text(), nullable=True),
        sa.Column(
            "client_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        # Named to match the live unique constraint (originally on column "name").
        sa.UniqueConstraint("attack_name", name="hunt_hypotheses_name_key"),
    )

    op.add_column(
        "hunting_jobs",
        sa.Column(
            "hypothesis_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("hunt_hypotheses.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index(
        "ix_hunting_jobs_hypothesis_id",
        "hunting_jobs",
        ["hypothesis_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_hunting_jobs_hypothesis_id", table_name="hunting_jobs")
    op.drop_column("hunting_jobs", "hypothesis_id")
    op.drop_table("hunt_hypotheses")
