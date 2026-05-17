"""hunt_ioc_links: many-to-many between hunting_jobs and iocs.

Replaces the single iocs.hunting_job_id column for "which hunts touched
this IoC" — because IoCs are globally deduplicated, a single FK only
records the FIRST hunt that ever inserted the IoC; every later hunt that
re-extracts the same IoC was previously invisible.

Revision ID: 20260517_0030
Revises: 20260515_0029
"""

from alembic import op
import sqlalchemy as sa


revision = "20260517_0030"
down_revision = ("20260515_0029", "20260514_0028")
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "hunt_ioc_links",
        sa.Column("hunting_job_id", sa.dialects.postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ioc_id", sa.dialects.postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_extracted_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["hunting_job_id"], ["hunting_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["ioc_id"], ["iocs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("hunting_job_id", "ioc_id"),
    )
    op.create_index("ix_hunt_ioc_links_hunting_job_id", "hunt_ioc_links", ["hunting_job_id"])
    op.create_index("ix_hunt_ioc_links_ioc_id", "hunt_ioc_links", ["ioc_id"])

    # Backfill from the legacy single-FK column so historical hunts show data.
    op.execute(
        """
        INSERT INTO hunt_ioc_links (hunting_job_id, ioc_id, first_extracted_at)
        SELECT hunting_job_id, id, COALESCE(first_seen_at, NOW())
        FROM iocs
        WHERE hunting_job_id IS NOT NULL
        ON CONFLICT DO NOTHING
        """
    )


def downgrade() -> None:
    op.drop_index("ix_hunt_ioc_links_ioc_id", table_name="hunt_ioc_links")
    op.drop_index("ix_hunt_ioc_links_hunting_job_id", table_name="hunt_ioc_links")
    op.drop_table("hunt_ioc_links")
