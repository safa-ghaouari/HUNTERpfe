"""article_chunks + pgvector: vector-RAG chunk store.

Additive only. Enables the ``vector`` extension and creates ``article_chunks``
(one embedded slice per article). The ``embedding`` column is added via raw SQL
(``vector(384)``) so this migration module imports cleanly even before the
``pgvector`` Python package is installed.

No existing table/column is altered or dropped. ``downgrade`` drops the new
table but intentionally leaves the ``vector`` extension in place (dropping a
shared extension is not safely reversible).

Revision ID: 20260523_0039
Revises: 20260522_0038
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "20260523_0039"
down_revision = "20260522_0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.create_table(
        "article_chunks",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("article_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hunting_job_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("chunk_text", sa.Text(), nullable=False),
        sa.Column("ioc_values", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("cve_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["article_id"], ["articles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["hunting_job_id"], ["hunting_jobs.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "article_id", "chunk_index", name="uq_article_chunks_article_idx"
        ),
    )

    # 384-dim embedding column (sentence-transformers/all-MiniLM-L6-v2).
    op.execute("ALTER TABLE article_chunks ADD COLUMN embedding vector(384)")

    # hunting_job_id is the only standalone lookup column; article_id is already
    # covered by the leftmost column of uq_article_chunks_article_idx.
    op.create_index(
        "ix_article_chunks_hunting_job_id", "article_chunks", ["hunting_job_id"]
    )

    # NOTE: an approximate-NN index (ivfflat / hnsw) is intentionally NOT created
    # here — exact cosine search is correct and fast at the expected corpus size,
    # and ANN indexes need version/parameter tuning. Add one later as P2.


def downgrade() -> None:
    op.drop_index(
        "ix_article_chunks_hunting_job_id", table_name="article_chunks"
    )
    op.drop_table("article_chunks")
    # `vector` extension left intentionally in place.
