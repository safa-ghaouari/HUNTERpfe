"""Add non-unique dedup fingerprint indexes.

Revision ID: 20260508_0019
Revises: 20260507_0018
Create Date: 2026-05-08 00:19:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260508_0019"
down_revision = "20260507_0018"
branch_labels = None
depends_on = None


def _has_table(inspector: sa.Inspector, table_name: str) -> bool:
    return table_name in set(inspector.get_table_names())


def _has_column(inspector: sa.Inspector, table_name: str, column_name: str) -> bool:
    return column_name in {column["name"] for column in inspector.get_columns(table_name)}


def _has_index(inspector: sa.Inspector, table_name: str, index_name: str) -> bool:
    return index_name in {index["name"] for index in inspector.get_indexes(table_name)}


def _add_nullable_fingerprint(inspector: sa.Inspector, table_name: str, index_name: str) -> None:
    if not _has_table(inspector, table_name):
        return
    if not _has_column(inspector, table_name, "fingerprint"):
        op.add_column(table_name, sa.Column("fingerprint", sa.String(length=64), nullable=True))
        inspector = sa.inspect(op.get_bind())
    if not _has_index(inspector, table_name, index_name):
        op.create_index(index_name, table_name, ["fingerprint"])


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    _add_nullable_fingerprint(inspector, "alerts", "ix_alerts_fingerprint")
    inspector = sa.inspect(op.get_bind())
    _add_nullable_fingerprint(inspector, "enrichment_results", "ix_enrichment_results_fingerprint")
    inspector = sa.inspect(op.get_bind())
    _add_nullable_fingerprint(inspector, "sigma_matches", "ix_sigma_matches_fingerprint")

    for table_name, index_name, columns in (
        ("enrichment_results", "ix_enrichment_results_provider_observable", ["provider", "observable_type"]),
        ("sigma_matches", "ix_sigma_matches_rule_client_event", ["rule_id", "client_id", "event_id"]),
    ):
        inspector = sa.inspect(op.get_bind())
        if _has_table(inspector, table_name) and not _has_index(inspector, table_name, index_name):
            op.create_index(index_name, table_name, columns)


def downgrade() -> None:
    # Non-destructive downgrade: keep indexes/columns because they are safe,
    # nullable, and may be used by application-level dedup after deployment.
    pass
