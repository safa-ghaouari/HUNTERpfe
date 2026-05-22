"""articles + article_hunt_links: durable knowledge base for collected articles.

Additive only. Creates:
  * ``articles`` — global, content-deduplicated article store
    (UNIQUE on content_sha256).
  * ``article_hunt_links`` — M2M between articles and hunting jobs that
    collected/reused them (UNIQUE on article_id + hunting_job_id), mirroring
    the existing ``hunt_ioc_links`` pattern.

No existing table/column is altered or dropped; nothing is backfilled (older
hunts simply have no stored article text — the data did not exist before).

Revision ID: 20260522_0038
Revises: 20260521_0037
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "20260522_0038"
down_revision = "20260521_0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "articles",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("lang", sa.String(length=8), nullable=True, server_default="en"),
        sa.Column("source_name", sa.String(length=255), nullable=False),
        sa.Column("source_type", sa.String(length=100), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("content_sha256", name="uq_articles_content_sha256"),
    )
    op.create_index("ix_articles_source_id", "articles", ["source_id"])
    op.create_index("ix_articles_url", "articles", ["url"])

    op.create_table(
        "article_hunt_links",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("article_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hunting_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "relationship_type",
            sa.String(length=16),
            nullable=False,
            server_default="collected",
        ),
        sa.ForeignKeyConstraint(["article_id"], ["articles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["hunting_job_id"], ["hunting_jobs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "article_id", "hunting_job_id", name="uq_article_hunt_links_article_job"
        ),
    )
    # hunting_job_id alone is the re-run lookup key; article_id is already
    # covered by the leftmost column of the unique constraint above.
    op.create_index(
        "ix_article_hunt_links_hunting_job_id",
        "article_hunt_links",
        ["hunting_job_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_article_hunt_links_hunting_job_id", table_name="article_hunt_links"
    )
    op.drop_table("article_hunt_links")
    op.drop_index("ix_articles_url", table_name="articles")
    op.drop_index("ix_articles_source_id", table_name="articles")
    op.drop_table("articles")
