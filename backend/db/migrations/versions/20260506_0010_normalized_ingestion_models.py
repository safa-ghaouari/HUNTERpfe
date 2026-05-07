"""Add universal normalized ingestion models.

Revision ID: 20260506_0010
Revises: 20260506_0009
Create Date: 2026-05-06 00:00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260506_0010"
down_revision = "20260506_0009"
branch_labels = None
depends_on = None


def _table_exists(existing_tables: set[str], table_name: str) -> bool:
    return table_name in existing_tables


def _column_exists(inspector: sa.Inspector, table_name: str, column_name: str) -> bool:
    return column_name in {column["name"] for column in inspector.get_columns(table_name)}


def _add_index(index_name: str, table_name: str, columns: list[str], *, unique: bool = False) -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = {index["name"] for index in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=unique)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if _table_exists(existing_tables, "assets"):
        asset_columns = [
            ("asset_id", sa.Column("asset_id", sa.String(length=255), nullable=True)),
            ("mac_address", sa.Column("mac_address", sa.String(length=64), nullable=True)),
            ("owner", sa.Column("owner", sa.String(length=255), nullable=True)),
            ("first_seen", sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True)),
            ("last_seen", sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True)),
            ("source_connector_id", sa.Column("source_connector_id", sa.Uuid(), nullable=True)),
            ("fingerprint", sa.Column("fingerprint", sa.String(length=64), nullable=True)),
        ]
        for column_name, column in asset_columns:
            if not _column_exists(inspector, "assets", column_name):
                op.add_column("assets", column)

        if not _column_exists(inspector, "assets", "source_connector_id"):
            # Defensive branch for inspectors that do not see the just-added
            # column until a fresh transaction; no-op in normal Alembic runs.
            pass

        existing_fks = {
            fk["name"] for fk in inspector.get_foreign_keys("assets")
            if fk.get("name")
        }
        if "fk_assets_source_connector_id_client_connectors" not in existing_fks:
            op.create_foreign_key(
                "fk_assets_source_connector_id_client_connectors",
                "assets",
                "client_connectors",
                ["source_connector_id"],
                ["id"],
                ondelete="SET NULL",
            )

        _add_index("ix_assets_asset_id", "assets", ["asset_id"])
        _add_index("ix_assets_mac_address", "assets", ["mac_address"])
        _add_index("ix_assets_source_connector_id", "assets", ["source_connector_id"])
        _add_index("ix_assets_fingerprint", "assets", ["fingerprint"], unique=True)

    if not _table_exists(existing_tables, "normalized_events"):
        op.create_table(
            "normalized_events",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("event_id", sa.String(length=255), nullable=True),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("environment_id", sa.Uuid(), nullable=True),
            sa.Column("connector_id", sa.Uuid(), nullable=True),
            sa.Column("source_type", sa.String(length=64), nullable=False),
            sa.Column("external_event_id", sa.String(length=512), nullable=True),
            sa.Column("event_time", sa.DateTime(timezone=True), nullable=True),
            sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("hostname", sa.String(length=255), nullable=True),
            sa.Column("asset_id", sa.Uuid(), nullable=True),
            sa.Column("user_name", sa.String(length=255), nullable=True),
            sa.Column("source_ip", postgresql.INET(), nullable=True),
            sa.Column("destination_ip", postgresql.INET(), nullable=True),
            sa.Column("domain", sa.String(length=512), nullable=True),
            sa.Column("url", sa.Text(), nullable=True),
            sa.Column("file_hash", sa.String(length=128), nullable=True),
            sa.Column("process_name", sa.String(length=512), nullable=True),
            sa.Column("command_line", sa.Text(), nullable=True),
            sa.Column("event_category", sa.String(length=128), nullable=True),
            sa.Column("event_action", sa.String(length=128), nullable=True),
            sa.Column("severity", sa.String(length=32), nullable=True),
            sa.Column("raw_event", postgresql.JSONB(), nullable=True),
            sa.Column("fingerprint", sa.String(length=64), nullable=False),
            sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["environment_id"], ["client_environments.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("fingerprint", name="uq_normalized_events_fingerprint"),
        )
        for name, columns in {
            "ix_normalized_events_asset_id": ["asset_id"],
            "ix_normalized_events_client_id": ["client_id"],
            "ix_normalized_events_connector_id": ["connector_id"],
            "ix_normalized_events_destination_ip": ["destination_ip"],
            "ix_normalized_events_domain": ["domain"],
            "ix_normalized_events_environment_id": ["environment_id"],
            "ix_normalized_events_event_action": ["event_action"],
            "ix_normalized_events_event_category": ["event_category"],
            "ix_normalized_events_event_id": ["event_id"],
            "ix_normalized_events_event_time": ["event_time"],
            "ix_normalized_events_external_event_id": ["external_event_id"],
            "ix_normalized_events_file_hash": ["file_hash"],
            "ix_normalized_events_fingerprint": ["fingerprint"],
            "ix_normalized_events_hostname": ["hostname"],
            "ix_normalized_events_severity": ["severity"],
            "ix_normalized_events_source_ip": ["source_ip"],
            "ix_normalized_events_source_type": ["source_type"],
            "ix_normalized_events_user_name": ["user_name"],
        }.items():
            op.create_index(name, "normalized_events", columns)

    if not _table_exists(existing_tables, "vulnerabilities"):
        op.create_table(
            "vulnerabilities",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("vulnerability_id", sa.String(length=255), nullable=True),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("asset_id", sa.Uuid(), nullable=True),
            sa.Column("connector_id", sa.Uuid(), nullable=True),
            sa.Column("cve_id", sa.String(length=32), nullable=True),
            sa.Column("cvss_score", sa.Float(), nullable=True),
            sa.Column("severity", sa.String(length=32), nullable=True),
            sa.Column("service", sa.String(length=255), nullable=True),
            sa.Column("port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(length=32), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("solution", sa.Text(), nullable=True),
            sa.Column("detected_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("raw_finding", postgresql.JSONB(), nullable=True),
            sa.Column("fingerprint", sa.String(length=64), nullable=False),
            sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("fingerprint", name="uq_vulnerabilities_fingerprint"),
        )
        for name, columns in {
            "ix_vulnerabilities_asset_id": ["asset_id"],
            "ix_vulnerabilities_client_id": ["client_id"],
            "ix_vulnerabilities_connector_id": ["connector_id"],
            "ix_vulnerabilities_cve_id": ["cve_id"],
            "ix_vulnerabilities_detected_at": ["detected_at"],
            "ix_vulnerabilities_fingerprint": ["fingerprint"],
            "ix_vulnerabilities_severity": ["severity"],
            "ix_vulnerabilities_vulnerability_id": ["vulnerability_id"],
        }.items():
            op.create_index(name, "vulnerabilities", columns)

    if not _table_exists(existing_tables, "normalized_observables"):
        op.create_table(
            "normalized_observables",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("event_id", sa.Uuid(), nullable=True),
            sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
            sa.Column("observable_type", sa.String(length=32), nullable=False),
            sa.Column("observable_value", sa.Text(), nullable=False),
            sa.Column("source_field", sa.String(length=255), nullable=True),
            sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("fingerprint", sa.String(length=64), nullable=False),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["event_id"], ["normalized_events.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("fingerprint", name="uq_normalized_observables_fingerprint"),
        )
        for name, columns in {
            "ix_normalized_observables_client_id": ["client_id"],
            "ix_normalized_observables_event_id": ["event_id"],
            "ix_normalized_observables_fingerprint": ["fingerprint"],
            "ix_normalized_observables_observable_type": ["observable_type"],
            "ix_normalized_observables_vulnerability_id": ["vulnerability_id"],
        }.items():
            op.create_index(name, "normalized_observables", columns)


def downgrade() -> None:
    # Intentionally no-op. This migration is additive and should not include
    # destructive drops in a production MSSP/SOC deployment.
    pass
