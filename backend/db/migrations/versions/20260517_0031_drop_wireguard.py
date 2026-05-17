"""Drop WireGuard support: tables, columns, and convert legacy rows.

Revision ID: 20260517_0031
Revises: 20260517_0030
Create Date: 2026-05-17
"""

import sqlalchemy as sa
from alembic import op

revision = "20260517_0031"
down_revision = "20260517_0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    existing_tables = set(inspector.get_table_names())

    # ── client_environments: convert wireguard rows to manual before drops ─────
    if "client_environments" in existing_tables:
        env_columns = {column["name"] for column in inspector.get_columns("client_environments")}
        if "access_method" in env_columns:
            op.execute(
                "UPDATE client_environments SET access_method = 'manual' "
                "WHERE access_method = 'wireguard'"
            )
        if "wireguard_interface" in env_columns:
            op.drop_column("client_environments", "wireguard_interface")

    # ── client_connectors: drop FK + column to vpn_connections ────────────────
    if "client_connectors" in existing_tables:
        conn_columns = {column["name"] for column in inspector.get_columns("client_connectors")}
        if "vpn_connection_id" in conn_columns:
            for fk in inspector.get_foreign_keys("client_connectors"):
                if fk.get("constrained_columns") == ["vpn_connection_id"]:
                    op.drop_constraint(fk["name"], "client_connectors", type_="foreignkey")
            for index in inspector.get_indexes("client_connectors"):
                if index.get("column_names") == ["vpn_connection_id"]:
                    op.drop_index(index["name"], table_name="client_connectors")
            # Connectors that pointed at VPN-only modes lose meaning; flag them.
            op.execute(
                "UPDATE client_connectors SET status = 'disabled', "
                "connection_mode = 'DIRECT_API' "
                "WHERE connection_mode IN ('API_VIA_VPN', 'VPN')"
            )
            op.drop_column("client_connectors", "vpn_connection_id")

    # ── Drop VPN tables (children first) ──────────────────────────────────────
    for table in ("vpn_health_checks", "vpn_peers", "vpn_connections"):
        if table in existing_tables:
            op.drop_table(table)

    # ── clients: drop WireGuard peer columns ──────────────────────────────────
    if "clients" in existing_tables:
        client_columns = {column["name"] for column in inspector.get_columns("clients")}
        if "wireguard_provisioned_at" in client_columns:
            op.drop_column("clients", "wireguard_provisioned_at")
        if "wireguard_public_key" in client_columns:
            op.drop_column("clients", "wireguard_public_key")
        if "vpn_ip" in client_columns:
            op.drop_column("clients", "vpn_ip")


def downgrade() -> None:
    """Recreate WireGuard scaffolding. Data is not restored."""
    # ── clients ───────────────────────────────────────────────────────────────
    op.add_column("clients", sa.Column("vpn_ip", sa.String(length=64), nullable=True))
    op.add_column("clients", sa.Column("wireguard_public_key", sa.Text(), nullable=True))
    op.add_column(
        "clients",
        sa.Column("wireguard_provisioned_at", sa.DateTime(timezone=True), nullable=True),
    )

    # ── client_environments ───────────────────────────────────────────────────
    op.add_column(
        "client_environments",
        sa.Column("wireguard_interface", sa.String(length=128), nullable=True),
    )

    # ── vpn_connections ───────────────────────────────────────────────────────
    op.create_table(
        "vpn_connections",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "client_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "environment_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("client_environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("connector_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("vpn_type", sa.String(length=64), nullable=False, server_default="WireGuard"),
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
    )
    op.create_index("ix_vpn_connections_client_id", "vpn_connections", ["client_id"])
    op.create_index("ix_vpn_connections_environment_id", "vpn_connections", ["environment_id"])
    op.create_index("ix_vpn_connections_connector_id", "vpn_connections", ["connector_id"])
    op.create_index("ix_vpn_connections_status", "vpn_connections", ["status"])
    op.create_index("ix_vpn_connections_vpn_type", "vpn_connections", ["vpn_type"])
    op.create_index("ix_vpn_connections_revoked_at", "vpn_connections", ["revoked_at"])

    # ── vpn_peers ─────────────────────────────────────────────────────────────
    op.create_table(
        "vpn_peers",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "vpn_connection_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("vpn_connections.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("peer_public_key", sa.Text(), nullable=True),
        sa.Column("peer_ip", sa.String(length=64), nullable=True),
        sa.Column("allowed_ips", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=64), nullable=False, server_default="pending"),
        sa.Column("vault_path", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_vpn_peers_vpn_connection_id", "vpn_peers", ["vpn_connection_id"])
    op.create_index("ix_vpn_peers_status", "vpn_peers", ["status"])
    op.create_index("ix_vpn_peers_peer_ip", "vpn_peers", ["peer_ip"])
    op.create_index("ix_vpn_peers_revoked_at", "vpn_peers", ["revoked_at"])

    # ── vpn_health_checks ─────────────────────────────────────────────────────
    op.create_table(
        "vpn_health_checks",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "vpn_connection_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("vpn_connections.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
    )
    op.create_index("ix_vpn_health_checks_vpn_connection_id", "vpn_health_checks", ["vpn_connection_id"])
    op.create_index("ix_vpn_health_checks_status", "vpn_health_checks", ["status"])

    # ── client_connectors.vpn_connection_id ───────────────────────────────────
    op.add_column(
        "client_connectors",
        sa.Column("vpn_connection_id", sa.Uuid(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_client_connectors_vpn_connection_id",
        "client_connectors",
        "vpn_connections",
        ["vpn_connection_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_client_connectors_vpn_connection_id",
        "client_connectors",
        ["vpn_connection_id"],
    )
