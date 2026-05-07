"""Add generic client environment and connector models.

Revision ID: 20260506_0009
Revises: 20260503_0008
Create Date: 2026-05-06 00:00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260506_0009"
down_revision = "20260503_0008"
branch_labels = None
depends_on = None


def _table_exists(existing_tables: set[str], table_name: str) -> bool:
    return table_name in existing_tables


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if _table_exists(existing_tables, "secureworks_configs"):
        existing_columns = {column["name"] for column in inspector.get_columns("secureworks_configs")}
        if "mode" in existing_columns:
            op.alter_column(
                "secureworks_configs",
                "mode",
                existing_type=sa.String(length=32),
                existing_nullable=False,
                server_default="production",
            )

    if not _table_exists(existing_tables, "connector_templates"):
        op.create_table(
            "connector_templates",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("vendor", sa.String(length=255), nullable=True),
            sa.Column("category", sa.String(length=128), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("default_base_url", sa.Text(), nullable=True),
            sa.Column("supported_auth_types", postgresql.JSONB(), nullable=False),
            sa.Column("supported_data_types", postgresql.JSONB(), nullable=False),
            sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("name", name="uq_connector_templates_name"),
        )
        op.create_index("ix_connector_templates_name", "connector_templates", ["name"], unique=True)
        op.create_index("ix_connector_templates_vendor", "connector_templates", ["vendor"])
        op.create_index("ix_connector_templates_category", "connector_templates", ["category"])
        op.create_index("ix_connector_templates_is_builtin", "connector_templates", ["is_builtin"])

    if not _table_exists(existing_tables, "client_environments"):
        op.create_table(
            "client_environments",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("client_id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("environment_type", sa.String(length=128), nullable=False),
            sa.Column("technology_name", sa.String(length=255), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("network_scope", sa.Text(), nullable=True),
            sa.Column("timezone", sa.String(length=64), nullable=True),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_client_environments_client_id", "client_environments", ["client_id"])
        op.create_index("ix_client_environments_environment_type", "client_environments", ["environment_type"])
        op.create_index("ix_client_environments_technology_name", "client_environments", ["technology_name"])
        op.create_index("ix_client_environments_is_active", "client_environments", ["is_active"])

    if not _table_exists(existing_tables, "client_connectors"):
        op.create_table(
            "client_connectors",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("environment_id", sa.Uuid(), nullable=False),
            sa.Column("connector_template_id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("connection_mode", sa.String(length=64), nullable=False),
            sa.Column("base_url", sa.Text(), nullable=True),
            sa.Column("status", sa.String(length=64), nullable=False, server_default="pending"),
            sa.Column("vault_path", sa.String(length=512), nullable=True),
            sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("schedule_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("schedule_interval_minutes", sa.Integer(), nullable=True),
            sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["environment_id"], ["client_environments.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["connector_template_id"], ["connector_templates.id"], ondelete="RESTRICT"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_client_connectors_environment_id", "client_connectors", ["environment_id"])
        op.create_index("ix_client_connectors_connector_template_id", "client_connectors", ["connector_template_id"])
        op.create_index("ix_client_connectors_connection_mode", "client_connectors", ["connection_mode"])
        op.create_index("ix_client_connectors_status", "client_connectors", ["status"])
        op.create_index("ix_client_connectors_schedule_enabled", "client_connectors", ["schedule_enabled"])
        op.create_index("ix_client_connectors_next_run_at", "client_connectors", ["next_run_at"])

    if not _table_exists(existing_tables, "connector_auth_profiles"):
        op.create_table(
            "connector_auth_profiles",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=False),
            sa.Column("auth_type", sa.String(length=64), nullable=False),
            sa.Column("vault_path", sa.String(length=512), nullable=True),
            sa.Column("token_url", sa.Text(), nullable=True),
            sa.Column("oauth_grant_type", sa.String(length=128), nullable=True),
            sa.Column("headers_config", postgresql.JSONB(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("connector_id", name="uq_connector_auth_profiles_connector_id"),
        )
        op.create_index("ix_connector_auth_profiles_connector_id", "connector_auth_profiles", ["connector_id"])
        op.create_index("ix_connector_auth_profiles_auth_type", "connector_auth_profiles", ["auth_type"])

    if not _table_exists(existing_tables, "connector_endpoints"):
        op.create_table(
            "connector_endpoints",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=False),
            sa.Column("data_type", sa.String(length=64), nullable=False),
            sa.Column("method", sa.String(length=16), nullable=False, server_default="GET"),
            sa.Column("path", sa.Text(), nullable=False),
            sa.Column("query_params", postgresql.JSONB(), nullable=True),
            sa.Column("body_template", postgresql.JSONB(), nullable=True),
            sa.Column("response_data_path", sa.Text(), nullable=True),
            sa.Column("pagination_type", sa.String(length=64), nullable=True),
            sa.Column("pagination_config", postgresql.JSONB(), nullable=True),
            sa.Column("schedule_interval", sa.Integer(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_connector_endpoints_connector_id", "connector_endpoints", ["connector_id"])
        op.create_index("ix_connector_endpoints_data_type", "connector_endpoints", ["data_type"])
        op.create_index("ix_connector_endpoints_enabled", "connector_endpoints", ["enabled"])

    if not _table_exists(existing_tables, "connector_field_mappings"):
        op.create_table(
            "connector_field_mappings",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=False),
            sa.Column("source_field", sa.Text(), nullable=False),
            sa.Column("target_field", sa.String(length=255), nullable=False),
            sa.Column("transform_rule", postgresql.JSONB(), nullable=True),
            sa.Column("required", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_connector_field_mappings_connector_id", "connector_field_mappings", ["connector_id"])
        op.create_index("ix_connector_field_mappings_target_field", "connector_field_mappings", ["target_field"])

    if not _table_exists(existing_tables, "connector_runs"):
        op.create_table(
            "connector_runs",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("status", sa.String(length=64), nullable=False, server_default="running"),
            sa.Column("records_collected", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("records_normalized", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("records_failed", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("created_by", sa.Uuid(), nullable=True),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_connector_runs_connector_id", "connector_runs", ["connector_id"])
        op.create_index("ix_connector_runs_status", "connector_runs", ["status"])

    if not _table_exists(existing_tables, "connector_health"):
        op.create_table(
            "connector_health",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("connector_id", sa.Uuid(), nullable=False),
            sa.Column("status", sa.String(length=64), nullable=False, server_default="pending"),
            sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_failure_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("average_latency_ms", sa.Integer(), nullable=True),
            sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.ForeignKeyConstraint(["connector_id"], ["client_connectors.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("connector_id", name="uq_connector_health_connector_id"),
        )
        op.create_index("ix_connector_health_connector_id", "connector_health", ["connector_id"])
        op.create_index("ix_connector_health_status", "connector_health", ["status"])


def downgrade() -> None:
    # Intentionally no-op. This migration is additive and should not include
    # destructive table or column drops in a production MSSP/SOC deployment.
    pass
