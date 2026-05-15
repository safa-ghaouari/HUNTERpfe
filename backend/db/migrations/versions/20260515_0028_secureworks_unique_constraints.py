"""Add unique constraints to Secureworks tables.

Prevents duplicate ingestion of the same alert/investigation/entity for a
given client. These constraints are prerequisites for the pg_insert
ON CONFLICT DO UPDATE upsert pattern in services/secureworks/service.py.

Pre-existing duplicate rows (keep-latest-by-updated_at) are removed before
the constraints are applied so the migration is safe on live data.

Revision ID: 20260515_0028
Revises: 20260514_0027
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260515_0028"
down_revision = "20260514_0027"
branch_labels = None
depends_on = None


def _constraint_exists(conn, name: str) -> bool:
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.table_constraints"
            "  WHERE constraint_name = :n AND constraint_type = 'UNIQUE'"
            ")"
        ),
        {"n": name},
    )
    return bool(result.scalar())


def _dedup(conn, table: str, col: str) -> None:
    """Remove duplicate rows, keeping the one with the latest updated_at."""
    conn.execute(
        sa.text(
            f"DELETE FROM {table} "  # noqa: S608 — table is a hardcoded literal
            f"WHERE id NOT IN ("
            f"  SELECT DISTINCT ON (client_id, {col}) id"
            f"  FROM {table}"
            f"  ORDER BY client_id, {col}, updated_at DESC"
            f")"
        )
    )


def upgrade() -> None:
    conn = op.get_bind()

    # secureworks_alerts — (client_id, secureworks_alert_id)
    _dedup(conn, "secureworks_alerts", "secureworks_alert_id")
    if not _constraint_exists(conn, "uq_secureworks_alerts_client_alert"):
        op.create_unique_constraint(
            "uq_secureworks_alerts_client_alert",
            "secureworks_alerts",
            ["client_id", "secureworks_alert_id"],
        )

    # secureworks_investigations — (client_id, secureworks_investigation_id)
    _dedup(conn, "secureworks_investigations", "secureworks_investigation_id")
    if not _constraint_exists(conn, "uq_secureworks_investigations_client_inv"):
        op.create_unique_constraint(
            "uq_secureworks_investigations_client_inv",
            "secureworks_investigations",
            ["client_id", "secureworks_investigation_id"],
        )

    # secureworks_entities — (client_id, secureworks_entity_id)
    _dedup(conn, "secureworks_entities", "secureworks_entity_id")
    if not _constraint_exists(conn, "uq_secureworks_entities_client_entity"):
        op.create_unique_constraint(
            "uq_secureworks_entities_client_entity",
            "secureworks_entities",
            ["client_id", "secureworks_entity_id"],
        )


def downgrade() -> None:
    op.drop_constraint("uq_secureworks_entities_client_entity", "secureworks_entities", type_="unique")
    op.drop_constraint("uq_secureworks_investigations_client_inv", "secureworks_investigations", type_="unique")
    op.drop_constraint("uq_secureworks_alerts_client_alert", "secureworks_alerts", type_="unique")
