"""Add NVD source type to source_type_enum.

Revision ID: 20260514_0024
Revises: 20260512_0023
Create Date: 2026-05-14

Changes:
  - Add 'nvd' value to source_type_enum (NVD CVE structured feed)
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260514_0024"
down_revision = "20260512_0023"
branch_labels = None
depends_on = None


def _enum_value_exists(conn, enum_name: str, value: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT 1 FROM pg_enum e "
            "JOIN pg_type t ON e.enumtypid = t.oid "
            "WHERE t.typname = :enum AND e.enumlabel = :val"
        ),
        {"enum": enum_name, "val": value},
    )
    return result.fetchone() is not None


def upgrade() -> None:
    conn = op.get_bind()
    # Enum values are stored as uppercase names (matching Python Enum.name convention)
    if not _enum_value_exists(conn, "source_type_enum", "NVD"):
        op.execute(sa.text("ALTER TYPE source_type_enum ADD VALUE 'NVD'"))


def downgrade() -> None:
    # PostgreSQL does not support removing ENUM values; this is intentionally a no-op.
    pass
