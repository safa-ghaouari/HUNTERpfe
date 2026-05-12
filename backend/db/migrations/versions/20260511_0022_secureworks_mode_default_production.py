"""Change secureworks connector mode server_default from demo to production.

Revision ID: 20260511_0022
Revises: 20260510_0021
Create Date: 2026-05-11
"""

from alembic import op

revision = "20260511_0022"
down_revision = "20260510_0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "secureworks_configs",
        "mode",
        server_default="production",
    )
    # Flip existing rows that were created with the old default so they don't
    # silently serve demo data after the env var change.
    op.execute(
        "UPDATE secureworks_configs SET mode = 'production' WHERE mode = 'demo'"
    )


def downgrade() -> None:
    op.alter_column(
        "secureworks_configs",
        "mode",
        server_default="demo",
    )
