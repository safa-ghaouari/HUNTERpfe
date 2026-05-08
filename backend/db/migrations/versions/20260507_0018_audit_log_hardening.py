"""Add actor/resource audit log fields.

Revision ID: 20260507_0018
Revises: 20260507_0017
Create Date: 2026-05-07 00:18:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260507_0018"
down_revision = "20260507_0017"
branch_labels = None
depends_on = None


def _has_column(inspector: sa.Inspector, table_name: str, column_name: str) -> bool:
    return column_name in {column["name"] for column in inspector.get_columns(table_name)}


def _has_index(inspector: sa.Inspector, table_name: str, index_name: str) -> bool:
    return index_name in {index["name"] for index in inspector.get_indexes(table_name)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "audit_logs" not in set(inspector.get_table_names()):
        return

    if not _has_column(inspector, "audit_logs", "actor_user_id"):
        op.add_column("audit_logs", sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True))
    if not _has_column(inspector, "audit_logs", "actor_role"):
        op.add_column("audit_logs", sa.Column("actor_role", sa.String(length=64), nullable=True))
    if not _has_column(inspector, "audit_logs", "resource_type"):
        op.add_column("audit_logs", sa.Column("resource_type", sa.String(length=64), nullable=True))
    if not _has_column(inspector, "audit_logs", "resource_id"):
        op.add_column("audit_logs", sa.Column("resource_id", sa.String(length=255), nullable=True))

    # Backfill compatibility columns from the legacy names. This is additive
    # and keeps old audit readers working while new readers use actor/resource.
    op.execute("UPDATE audit_logs SET actor_user_id = user_id WHERE actor_user_id IS NULL AND user_id IS NOT NULL")
    op.execute("UPDATE audit_logs SET resource_type = object_type WHERE resource_type IS NULL AND object_type IS NOT NULL")
    op.execute("UPDATE audit_logs SET resource_id = object_id WHERE resource_id IS NULL AND object_id IS NOT NULL")

    inspector = sa.inspect(bind)
    for index_name, columns in {
        "ix_audit_logs_actor_user_id": ["actor_user_id"],
        "ix_audit_logs_actor_role": ["actor_role"],
        "ix_audit_logs_resource_type": ["resource_type"],
        "ix_audit_logs_resource_id": ["resource_id"],
    }.items():
        if not _has_index(inspector, "audit_logs", index_name):
            op.create_index(index_name, "audit_logs", columns)

    existing_fks = {fk["name"] for fk in inspector.get_foreign_keys("audit_logs")}
    if "fk_audit_logs_actor_user_id_users" not in existing_fks:
        op.create_foreign_key(
            "fk_audit_logs_actor_user_id_users",
            "audit_logs",
            "users",
            ["actor_user_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    # Intentionally non-destructive. The added audit columns are safe to leave
    # in place and may contain compliance-relevant records.
    pass
