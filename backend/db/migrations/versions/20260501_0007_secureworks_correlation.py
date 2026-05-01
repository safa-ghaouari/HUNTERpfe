"""Add Secureworks, OpenVAS, correlation, audit, notification, scheduling, redirection tables.

Revision ID: 20260501_0007
Revises: 20260424_0006
Create Date: 2026-05-01 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260501_0007"
down_revision = "20260424_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ------------------------------------------------------------------ #
    # secureworks_configs                                                  #
    # ------------------------------------------------------------------ #
    op.create_table(
        "secureworks_configs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("mode", sa.String(32), nullable=False, server_default="demo"),
        sa.Column("region", sa.String(16), nullable=False, server_default="US1"),
        sa.Column("api_base_url", sa.Text(), nullable=True),
        sa.Column("secureworks_client_id", sa.Text(), nullable=True),
        sa.Column("secureworks_client_secret", sa.Text(), nullable=True),
        sa.Column("tenant_id", sa.Text(), nullable=True),
        sa.Column("verify_ssl", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("timeout", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("status", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id"),
    )
    op.create_index("ix_secureworks_configs_client_id", "secureworks_configs", ["client_id"])

    # ------------------------------------------------------------------ #
    # secureworks_alerts                                                   #
    # ------------------------------------------------------------------ #
    op.create_table(
        "secureworks_alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("secureworks_alert_id", sa.String(512), nullable=False),
        sa.Column("title", sa.Text(), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity_original", sa.String(64), nullable=True),
        sa.Column("severity_normalized", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("status", sa.String(64), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw_data", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_secureworks_alerts_client_id", "secureworks_alerts", ["client_id"])
    op.create_index("ix_secureworks_alerts_secureworks_alert_id", "secureworks_alerts", ["secureworks_alert_id"])
    op.create_index("ix_secureworks_alerts_event_time", "secureworks_alerts", ["event_time"])

    # ------------------------------------------------------------------ #
    # secureworks_investigations                                           #
    # ------------------------------------------------------------------ #
    op.create_table(
        "secureworks_investigations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("secureworks_investigation_id", sa.String(512), nullable=False),
        sa.Column("short_id", sa.String(128), nullable=True),
        sa.Column("title", sa.Text(), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("key_findings", sa.Text(), nullable=True),
        sa.Column("status", sa.String(64), nullable=True),
        sa.Column("severity_original", sa.String(64), nullable=True),
        sa.Column("severity_normalized", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("created_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw_data", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_secureworks_investigations_client_id", "secureworks_investigations", ["client_id"])
    op.create_index("ix_secureworks_investigations_secureworks_investigation_id", "secureworks_investigations", ["secureworks_investigation_id"])
    op.create_index("ix_secureworks_investigations_created_time", "secureworks_investigations", ["created_time"])

    # ------------------------------------------------------------------ #
    # secureworks_entities                                                 #
    # ------------------------------------------------------------------ #
    op.create_table(
        "secureworks_entities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("secureworks_entity_id", sa.String(512), nullable=False),
        sa.Column("entity_type", sa.String(64), nullable=True),
        sa.Column("value", sa.Text(), nullable=True),
        sa.Column("hostname", sa.String(512), nullable=True),
        sa.Column("username", sa.String(512), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("mac_address", sa.String(64), nullable=True),
        sa.Column("raw_data", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_secureworks_entities_client_id", "secureworks_entities", ["client_id"])
    op.create_index("ix_secureworks_entities_secureworks_entity_id", "secureworks_entities", ["secureworks_entity_id"])
    op.create_index("ix_secureworks_entities_hostname", "secureworks_entities", ["hostname"])
    op.create_index("ix_secureworks_entities_ip_address", "secureworks_entities", ["ip_address"])

    # ------------------------------------------------------------------ #
    # internal_telemetry_events                                           #
    # ------------------------------------------------------------------ #
    op.create_table(
        "internal_telemetry_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(64), nullable=False),
        sa.Column("source_ref_id", sa.String(512), nullable=True),
        sa.Column("event_type", sa.String(128), nullable=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("hostname", sa.String(512), nullable=True),
        sa.Column("username", sa.String(512), nullable=True),
        sa.Column("src_ip", sa.String(64), nullable=True),
        sa.Column("dst_ip", sa.String(64), nullable=True),
        sa.Column("domain", sa.String(512), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("file_hash", sa.String(256), nullable=True),
        sa.Column("hash_type", sa.String(16), nullable=True),
        sa.Column("process_name", sa.String(512), nullable=True),
        sa.Column("command_line", sa.Text(), nullable=True),
        sa.Column("cve_id", sa.String(32), nullable=True),
        sa.Column("mitre_technique", sa.String(32), nullable=True),
        sa.Column("severity", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("raw_data", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_internal_telemetry_events_client_id", "internal_telemetry_events", ["client_id"])
    op.create_index("ix_internal_telemetry_events_source", "internal_telemetry_events", ["source"])
    op.create_index("ix_internal_telemetry_events_timestamp", "internal_telemetry_events", ["timestamp"])
    op.create_index("ix_internal_telemetry_events_hostname", "internal_telemetry_events", ["hostname"])
    op.create_index("ix_internal_telemetry_events_src_ip", "internal_telemetry_events", ["src_ip"])
    op.create_index("ix_internal_telemetry_events_dst_ip", "internal_telemetry_events", ["dst_ip"])
    op.create_index("ix_internal_telemetry_events_domain", "internal_telemetry_events", ["domain"])
    op.create_index("ix_internal_telemetry_events_file_hash", "internal_telemetry_events", ["file_hash"])
    op.create_index("ix_internal_telemetry_events_cve_id", "internal_telemetry_events", ["cve_id"])

    # ------------------------------------------------------------------ #
    # openvas_findings                                                     #
    # ------------------------------------------------------------------ #
    op.create_table(
        "openvas_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("host", sa.String(256), nullable=True),
        sa.Column("port", sa.String(64), nullable=True),
        sa.Column("service", sa.String(128), nullable=True),
        sa.Column("cve_id", sa.String(32), nullable=True),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("solution", sa.Text(), nullable=True),
        sa.Column("raw_data", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_openvas_findings_client_id", "openvas_findings", ["client_id"])
    op.create_index("ix_openvas_findings_host", "openvas_findings", ["host"])
    op.create_index("ix_openvas_findings_cve_id", "openvas_findings", ["cve_id"])

    # ------------------------------------------------------------------ #
    # correlation_findings                                                 #
    # ------------------------------------------------------------------ #
    op.create_table(
        "correlation_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("ioc_id", sa.Uuid(), nullable=True),
        sa.Column("telemetry_event_id", sa.Uuid(), nullable=True),
        sa.Column("secureworks_alert_id", sa.Uuid(), nullable=True),
        sa.Column("secureworks_investigation_id", sa.Uuid(), nullable=True),
        sa.Column("openvas_finding_id", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("match_type", sa.String(64), nullable=False),
        sa.Column("matched_value", sa.Text(), nullable=False),
        sa.Column("source_external", sa.String(128), nullable=True),
        sa.Column("source_internal", sa.String(256), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("severity", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("score_breakdown", JSONB, nullable=True),
        sa.Column("explanation", sa.Text(), nullable=True),
        sa.Column("recommendation", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["ioc_id"], ["iocs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["telemetry_event_id"], ["internal_telemetry_events.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["secureworks_alert_id"], ["secureworks_alerts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["secureworks_investigation_id"], ["secureworks_investigations.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["openvas_finding_id"], ["openvas_findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "ioc_id", "match_type", "matched_value", "source_internal", name="uq_correlation_finding"),
    )
    op.create_index("ix_correlation_findings_client_id", "correlation_findings", ["client_id"])
    op.create_index("ix_correlation_findings_ioc_id", "correlation_findings", ["ioc_id"])
    op.create_index("ix_correlation_findings_risk_score", "correlation_findings", ["risk_score"])
    op.create_index("ix_correlation_findings_severity", "correlation_findings", ["severity"])
    op.create_index("ix_correlation_findings_secureworks_alert_id", "correlation_findings", ["secureworks_alert_id"])
    op.create_index("ix_correlation_findings_asset_id", "correlation_findings", ["asset_id"])
    op.create_index("ix_correlation_findings_match_type", "correlation_findings", ["match_type"])

    # ------------------------------------------------------------------ #
    # audit_logs                                                          #
    # ------------------------------------------------------------------ #
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("client_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("object_type", sa.String(64), nullable=True),
        sa.Column("object_id", sa.String(255), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("details", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_user_id", "audit_logs", ["user_id"])
    op.create_index("ix_audit_logs_client_id", "audit_logs", ["client_id"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    # ------------------------------------------------------------------ #
    # notifications                                                       #
    # ------------------------------------------------------------------ #
    op.create_table(
        "notifications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("type", sa.String(64), nullable=False, server_default="info"),
        sa.Column("severity", sa.String(32), nullable=False, server_default="low"),
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_notifications_user_id", "notifications", ["user_id"])
    op.create_index("ix_notifications_client_id", "notifications", ["client_id"])
    op.create_index("ix_notifications_created_at", "notifications", ["created_at"])

    # ------------------------------------------------------------------ #
    # hunt_schedules                                                      #
    # ------------------------------------------------------------------ #
    op.create_table(
        "hunt_schedules",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("frequency", sa.String(32), nullable=False, server_default="manual"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("sources", JSONB, nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_hunt_schedules_client_id", "hunt_schedules", ["client_id"])
    op.create_index("ix_hunt_schedules_next_run_at", "hunt_schedules", ["next_run_at"])

    # ------------------------------------------------------------------ #
    # redirection_recommendations                                         #
    # ------------------------------------------------------------------ #
    op.create_table(
        "redirection_recommendations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), nullable=True),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("suspicious_source", sa.Text(), nullable=True),
        sa.Column("target_asset", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("recommended_action", sa.Text(), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="proposed"),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execution_result", JSONB, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_redirection_recommendations_alert_id", "redirection_recommendations", ["alert_id"])
    op.create_index("ix_redirection_recommendations_client_id", "redirection_recommendations", ["client_id"])


def downgrade() -> None:
    op.drop_table("redirection_recommendations")
    op.drop_table("hunt_schedules")
    op.drop_table("notifications")
    op.drop_table("audit_logs")
    op.drop_table("correlation_findings")
    op.drop_table("openvas_findings")
    op.drop_table("internal_telemetry_events")
    op.drop_table("secureworks_entities")
    op.drop_table("secureworks_investigations")
    op.drop_table("secureworks_alerts")
    op.drop_table("secureworks_configs")
