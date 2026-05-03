"""Add WireGuard VPN peer fields to clients table.

Revision ID: 20260503_0008
Revises: 20260501_0007
Create Date: 2026-05-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa

revision = "20260503_0008"
down_revision = "20260501_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("clients", sa.Column("wireguard_public_key", sa.Text(), nullable=True))
    op.add_column(
        "clients",
        sa.Column("wireguard_provisioned_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("clients", "wireguard_provisioned_at")
    op.drop_column("clients", "wireguard_public_key")
