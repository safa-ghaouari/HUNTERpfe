"""Drop unused iocs.opencti_id column.

Revision ID: 20260518_0033
Revises: 20260517_0032
Create Date: 2026-05-18
"""

import sqlalchemy as sa
from alembic import op

revision = "20260518_0033"
down_revision = "20260517_0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {col["name"] for col in inspector.get_columns("iocs")}
    if "opencti_id" in columns:
        op.drop_column("iocs", "opencti_id")


def downgrade() -> None:
    op.add_column("iocs", sa.Column("opencti_id", sa.String(length=255), nullable=True))
