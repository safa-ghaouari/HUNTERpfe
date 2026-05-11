"""Add missing FK indexes for query performance.

Adds indexes that were omitted from earlier migrations:
  - correlation_findings.telemetry_event_id
  - correlation_findings.secureworks_investigation_id
  - correlation_findings.openvas_finding_id
  - alerts.validated_by

Revision ID: 20260510_0020
Revises: 20260508_0019
Create Date: 2026-05-10 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260510_0020"
down_revision = "20260508_0019"
branch_labels = None
depends_on = None


def _has_index(inspector: sa.Inspector, table_name: str, index_name: str) -> bool:
    return index_name in {idx["name"] for idx in inspector.get_indexes(table_name)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    indexes = [
        ("correlation_findings", "ix_correlation_findings_telemetry_event_id", ["telemetry_event_id"]),
        ("correlation_findings", "ix_correlation_findings_secureworks_investigation_id", ["secureworks_investigation_id"]),
        ("correlation_findings", "ix_correlation_findings_openvas_finding_id", ["openvas_finding_id"]),
        ("alerts", "ix_alerts_validated_by", ["validated_by"]),
    ]

    for table, index_name, columns in indexes:
        if table in inspector.get_table_names() and not _has_index(inspector, table, index_name):
            op.create_index(index_name, table, columns)


def downgrade() -> None:
    pass
