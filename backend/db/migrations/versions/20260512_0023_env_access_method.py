"""Add access_method, WireGuard fields, and access check status to client_environments.
Add auth_type to connector_templates.
Add connector_template_endpoints and connector_template_mappings tables.
Add description to clients.

Revision ID: 20260512_0023
Revises: 20260511_0022
Create Date: 2026-05-12
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260512_0023"
down_revision = "20260511_0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── clients: add description ───────────────────────────────────────────────
    op.add_column("clients", sa.Column("description", sa.Text(), nullable=True))

    # ── connector_templates: add auth_type ─────────────────────────────────────
    op.add_column(
        "connector_templates",
        sa.Column("auth_type", sa.String(64), nullable=True),
    )
    op.create_index("ix_connector_templates_auth_type", "connector_templates", ["auth_type"])

    # ── client_environments: access method + WireGuard + check status ──────────
    op.add_column(
        "client_environments",
        sa.Column("access_method", sa.String(64), nullable=False, server_default="public_api"),
    )
    op.add_column(
        "client_environments",
        sa.Column("wireguard_interface", sa.String(128), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("network_range", sa.String(64), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("gateway_host", sa.String(255), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("access_notes", sa.Text(), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("access_status", sa.String(64), nullable=False, server_default="unknown"),
    )
    op.add_column(
        "client_environments",
        sa.Column("last_access_check_status", sa.String(64), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("last_access_check_message", sa.Text(), nullable=True),
    )
    op.add_column(
        "client_environments",
        sa.Column("last_access_check_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_client_environments_access_method", "client_environments", ["access_method"])
    op.create_index("ix_client_environments_access_status", "client_environments", ["access_status"])

    # ── connector_template_endpoints ───────────────────────────────────────────
    op.create_table(
        "connector_template_endpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "template_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("connector_templates.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(255), nullable=True),
        sa.Column("method", sa.String(16), nullable=False, server_default="GET"),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("data_type", sa.String(64), nullable=False),
        sa.Column("query_params", postgresql.JSONB(), nullable=True),
        sa.Column("body_template", postgresql.JSONB(), nullable=True),
        sa.Column("response_data_path", sa.Text(), nullable=True),
        sa.Column("pagination_type", sa.String(64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_connector_template_endpoints_template_id", "connector_template_endpoints", ["template_id"])
    op.create_index("ix_connector_template_endpoints_data_type", "connector_template_endpoints", ["data_type"])

    # ── connector_template_mappings ────────────────────────────────────────────
    op.create_table(
        "connector_template_mappings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "template_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("connector_templates.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_field", sa.Text(), nullable=False),
        sa.Column("target_field", sa.String(255), nullable=False),
        sa.Column("transformation", sa.String(255), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_connector_template_mappings_template_id", "connector_template_mappings", ["template_id"])
    op.create_index("ix_connector_template_mappings_target_field", "connector_template_mappings", ["target_field"])


def downgrade() -> None:
    op.drop_table("connector_template_mappings")
    op.drop_table("connector_template_endpoints")
    op.drop_index("ix_client_environments_access_status", table_name="client_environments")
    op.drop_index("ix_client_environments_access_method", table_name="client_environments")
    op.drop_column("client_environments", "last_access_check_at")
    op.drop_column("client_environments", "last_access_check_message")
    op.drop_column("client_environments", "last_access_check_status")
    op.drop_column("client_environments", "access_status")
    op.drop_column("client_environments", "access_notes")
    op.drop_column("client_environments", "gateway_host")
    op.drop_column("client_environments", "network_range")
    op.drop_column("client_environments", "wireguard_interface")
    op.drop_column("client_environments", "access_method")
    op.drop_index("ix_connector_templates_auth_type", table_name="connector_templates")
    op.drop_column("connector_templates", "auth_type")
    op.drop_column("clients", "description")
