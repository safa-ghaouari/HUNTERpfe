"""Backfill ConnectorEndpoint rows for existing Secureworks Taegis connectors.

Every Secureworks connector created before this migration only collected
"alerts" (the default_data_types() fallback). This migration inserts the
three canonical endpoint records — alerts, investigations, entities — for
all existing connectors so the ConnectorRunner drives data collection from
endpoint records rather than the hardcoded fallback.

The INSERT is idempotent: it uses ON CONFLICT DO NOTHING on (connector_id,
data_type) so re-running the migration is safe.

Revision ID: 20260515_0029
Revises: 20260515_0028
"""

from __future__ import annotations

import uuid

import sqlalchemy as sa
from alembic import op

revision = "20260515_0029"
down_revision = "20260515_0028"
branch_labels = None
depends_on = None

_SECUREWORKS_TEMPLATE_NAME = "Secureworks Taegis XDR"
_DATA_TYPES = ("alerts", "investigations", "entities")


def upgrade() -> None:
    conn = op.get_bind()

    # Ensure unique constraint exists so ON CONFLICT can reference it.
    # The constraint may not exist on fresh installs; we create it idempotently.
    result = conn.execute(
        sa.text(
            "SELECT EXISTS("
            "  SELECT 1 FROM information_schema.table_constraints"
            "  WHERE constraint_name = :n AND constraint_type = 'UNIQUE'"
            ")"
        ),
        {"n": "uq_connector_endpoints_connector_data_type"},
    )
    if not result.scalar():
        op.create_unique_constraint(
            "uq_connector_endpoints_connector_data_type",
            "connector_endpoints",
            ["connector_id", "data_type"],
        )

    # Collect IDs of all Secureworks connectors.
    rows = conn.execute(
        sa.text(
            "SELECT cc.id "
            "FROM client_connectors cc "
            "JOIN connector_templates ct ON ct.id = cc.connector_template_id "
            "WHERE ct.name = :name"
        ),
        {"name": _SECUREWORKS_TEMPLATE_NAME},
    ).fetchall()

    if not rows:
        return

    for (connector_id,) in rows:
        for data_type in _DATA_TYPES:
            conn.execute(
                sa.text(
                    "INSERT INTO connector_endpoints "
                    "  (id, connector_id, data_type, method, path, enabled, created_at, updated_at) "
                    "VALUES "
                    "  (:id, :connector_id, :data_type, 'POST', '/graphql', true, now(), now()) "
                    "ON CONFLICT (connector_id, data_type) DO NOTHING"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "connector_id": str(connector_id),
                    "data_type": data_type,
                },
            )


def downgrade() -> None:
    conn = op.get_bind()
    conn.execute(
        sa.text(
            "DELETE FROM connector_endpoints ce "
            "USING client_connectors cc "
            "JOIN connector_templates ct ON ct.id = cc.connector_template_id "
            "WHERE ce.connector_id = cc.id "
            "  AND ct.name = :name "
            "  AND ce.data_type IN ('alerts', 'investigations', 'entities') "
            "  AND ce.path = '/graphql'"
        ),
        {"name": _SECUREWORKS_TEMPLATE_NAME},
    )
