"""Backfill missing alert_status_enum values to match the AlertStatus model.

Revision ID: 20260521_0037
Revises: 20260521_0036

Databases created by metadata.create_all() (or stamped before 0013 ran) have
alert_status_enum with only OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE. The
AlertStatus model also defines SUSPICIOUS, TRUE_POSITIVE, ESCALATED, CLOSED; if
the app sets one of those, the DB rejects it. This adds the missing labels.

Non-destructive: only ALTER TYPE ... ADD VALUE, guarded so it is a no-op when
the value already exists. PostgreSQL keeps enum values once added, so the
downgrade is intentionally a no-op.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260521_0037"
down_revision = "20260521_0036"
branch_labels = None
depends_on = None

_MISSING_VALUES = ["SUSPICIOUS", "TRUE_POSITIVE", "ESCALATED", "CLOSED"]


def _enum_value_exists(conn, enum_name: str, value: str) -> bool:
    return conn.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM pg_enum e "
            "JOIN pg_type t ON t.oid = e.enumtypid "
            "WHERE t.typname = :type AND e.enumlabel = :value)"
        ),
        {"type": enum_name, "value": value},
    ).scalar()


def upgrade() -> None:
    conn = op.get_bind()
    for value in _MISSING_VALUES:
        if not _enum_value_exists(conn, "alert_status_enum", value):
            op.execute(sa.text(f"ALTER TYPE alert_status_enum ADD VALUE '{value}'"))


def downgrade() -> None:
    # PostgreSQL cannot drop a value from an enum type without recreating it;
    # the added labels are left in place.
    pass
