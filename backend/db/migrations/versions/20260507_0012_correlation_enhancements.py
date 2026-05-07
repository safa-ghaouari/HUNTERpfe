"""Add enrichment fields to correlation_findings for centralized engine.

Revision ID: 20260507_0012
Revises: 20260506_0011
Create Date: 2026-05-07 00:00:00

Additive only — no existing columns are dropped or renamed.
New nullable columns: hunt_id, event_ids, first_seen, last_seen, frequency,
evidence, fingerprint.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260507_0012"
down_revision = "20260506_0011"
branch_labels = None
depends_on = None


def _column_exists(inspector: sa.Inspector, table_name: str, column_name: str) -> bool:
    return column_name in {col["name"] for col in inspector.get_columns(table_name)}


def _index_exists(inspector: sa.Inspector, table_name: str, index_name: str) -> bool:
    return index_name in {idx["name"] for idx in inspector.get_indexes(table_name)}


def _fk_exists(inspector: sa.Inspector, table_name: str, fk_name: str) -> bool:
    return fk_name in {fk.get("name") for fk in inspector.get_foreign_keys(table_name)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    table = "correlation_findings"

    # hunt_id — FK to hunting_jobs (nullable)
    if not _column_exists(inspector, table, "hunt_id"):
        op.add_column(table, sa.Column("hunt_id", sa.Uuid(), nullable=True))
        if not _fk_exists(inspector, table, "fk_correlation_findings_hunt_id_hunting_jobs"):
            op.create_foreign_key(
                "fk_correlation_findings_hunt_id_hunting_jobs",
                table,
                "hunting_jobs",
                ["hunt_id"],
                ["id"],
                ondelete="SET NULL",
            )
        if not _index_exists(inspector, table, "ix_correlation_findings_hunt_id"):
            op.create_index("ix_correlation_findings_hunt_id", table, ["hunt_id"])

    # event_ids — JSONB list of NormalizedEvent UUIDs
    if not _column_exists(inspector, table, "event_ids"):
        op.add_column(table, sa.Column("event_ids", postgresql.JSONB(), nullable=True))

    # first_seen — earliest event timestamp among matched events
    if not _column_exists(inspector, table, "first_seen"):
        op.add_column(
            table,
            sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        )

    # last_seen — most recent event timestamp
    if not _column_exists(inspector, table, "last_seen"):
        op.add_column(
            table,
            sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        )

    # frequency — count of matched events (default 1 for backward compat)
    if not _column_exists(inspector, table, "frequency"):
        op.add_column(
            table,
            sa.Column(
                "frequency",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("1"),
            ),
        )

    # evidence — structured JSONB evidence block
    if not _column_exists(inspector, table, "evidence"):
        op.add_column(table, sa.Column("evidence", postgresql.JSONB(), nullable=True))

    # fingerprint — sha256 hash for dedup
    if not _column_exists(inspector, table, "fingerprint"):
        op.add_column(
            table,
            sa.Column("fingerprint", sa.String(length=64), nullable=True),
        )
        if not _index_exists(inspector, table, "ix_correlation_findings_fingerprint"):
            op.create_index(
                "ix_correlation_findings_fingerprint", table, ["fingerprint"]
            )


def downgrade() -> None:
    # Non-destructive downgrade: columns are left in place.
    # Dropping them here would risk data loss on accidental rollback.
    pass
