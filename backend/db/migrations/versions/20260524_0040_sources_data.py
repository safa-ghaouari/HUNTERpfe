"""add source_data table for seeded RSS item rows.

Revision ID: 20260524_0040
Revises: 20260523_0039
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "20260524_0040"
down_revision = "20260523_0039"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_data",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("link", sa.Text(), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("pub_date", sa.String(length=128), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "source_id",
            "link",
            "title",
            "pub_date",
            name="uq_source_data_source_item",
        ),
    )
    op.create_index("ix_source_data_source_id", "source_data", ["source_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_source_data_source_id", table_name="source_data")
    op.drop_table("source_data")
