"""Add VPN connection models linked to client environments and connectors.

Revision ID: 20260506_0011
Revises: 20260506_0010
Create Date: 2026-05-06 00:00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "20260506_0011"
down_revision = "20260506_0010"
branch_labels = None
depends_on = None


def _table_exists(existing_tables: set[str], table_name: str) -> bool:
    return table_name in existing_tables


def _column_exists(inspector: sa.Inspector, table_name: str, column_name: str) -> bool:
    return column_name in {column["name"] for column in inspector.get_columns(table_name)}


def _index_exists(inspector: sa.Inspector, table_name: str, index_name: str) -> bool:
    return index_name in {index["name"] for index in inspector.get_indexes(table_name)}


def _fk_exists(inspector: sa.Inspector, table_name: str, fk_name: str) -> bool:
    return fk_name in {fk["name"] for fk in inspector.get_foreign_keys(table_name) if fk.get("name")}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if not _table_exists(existing_tables, "vpn_connections"):
        op.create_table(
            "vpn_connections",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("environment_id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=True),
            sa.Column("vpn_type", sa.String(length=64), nullable=False),
            sa.Column("status", sa.String(length=64), nullable=False, server_default="pending"),
            sa.Column("name", sa.String(length=255), nullable=True),
            sa.Column("server_public_ip", sa.String(length=255), nullable=True),
            sa.Column("server_port", sa.Integer(), nullable=True),
            sa.Column("internal_network_range", sa.Text(), nullable=True),
            sa.Column("allowed_ips", sa.Text(), nullable=True),
            sa.Column("endpoint_host", sa.String(length=255), nullable=True),
            sa.Column("vault_path", sa.String(length=512), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["environment_id"], ["client_environments.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        for index_name, columns in {
            "ix_vpn_connections_client_id": ["client_id"],
            "ix_vpn_connections_environment_id": ["environment_id"],
            "ix_vpn_connections_connector_id": ["connector_id"],
            "ix_vpn_connections_vpn_type": ["vpn_type"],
            "ix_vpn_connections_status": ["status"],
            "ix_vpn_connections_revoked_at": ["revoked_at"],
        }.items():
            op.create_index(index_name, "vpn_connections", columns)

    existing_tables = set(sa.inspect(bind).get_table_names())
    inspector = sa.inspect(bind)

    if _table_exists(existing_tables, "client_connectors"):
        if not _column_exists(inspector, "client_connectors", "vpn_connection_id"):
            op.add_column("client_connectors", sa.Column("vpn_connection_id", sa.Uuid(), nullable=True))
        inspector = sa.inspect(bind)
        if not _fk_exists(inspector, "client_connectors", "fk_client_connectors_vpn_connection_id"):
            op.create_foreign_key(
                "fk_client_connectors_vpn_connection_id",
                "client_connectors",
                "vpn_connections",
                ["vpn_connection_id"],
                ["id"],
                ondelete="SET NULL",
            )
        if not _index_exists(inspector, "client_connectors", "ix_client_connectors_vpn_connection_id"):
            op.create_index("ix_client_connectors_vpn_connection_id", "client_connectors", ["vpn_connection_id"])

    if not _table_exists(existing_tables, "vpn_peers"):
        op.create_table(
            "vpn_peers",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("vpn_connection_id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=True),
            sa.Column("peer_public_key", sa.Text(), nullable=True),
            sa.Column("peer_ip", sa.String(length=64), nullable=True),
            sa.Column("allowed_ips", sa.Text(), nullable=True),
            sa.Column("status", sa.String(length=64), nullable=False, server_default="pending"),
            sa.Column("vault_path", sa.String(length=512), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(["vpn_connection_id"], ["vpn_connections.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        for index_name, columns in {
            "ix_vpn_peers_vpn_connection_id": ["vpn_connection_id"],
            "ix_vpn_peers_peer_ip": ["peer_ip"],
            "ix_vpn_peers_status": ["status"],
            "ix_vpn_peers_revoked_at": ["revoked_at"],
        }.items():
            op.create_index(index_name, "vpn_peers", columns)

    if not _table_exists(existing_tables, "vpn_health_checks"):
        op.create_table(
            "vpn_health_checks",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("vpn_connection_id", sa.Uuid(), nullable=False),
            sa.Column("status", sa.String(length=64), nullable=False),
            sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("latency_ms", sa.Integer(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.ForeignKeyConstraint(["vpn_connection_id"], ["vpn_connections.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_vpn_health_checks_vpn_connection_id", "vpn_health_checks", ["vpn_connection_id"])
        op.create_index("ix_vpn_health_checks_status", "vpn_health_checks", ["status"])


def downgrade() -> None:
    # Intentionally no-op. This migration is additive and must not drop VPN
    # history or connector linkage in production.
    pass
