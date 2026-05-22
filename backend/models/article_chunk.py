"""ArticleChunk model — vector-RAG chunk store (PostgreSQL + pgvector).

Each row is one ~1000-char slice of an article body plus its 384-dimension
embedding (sentence-transformers/all-MiniLM-L6-v2). pgvector powers cosine
similarity retrieval that feeds the Ollama summary.

Scope guarantee: this is *summarization input only*. Correlation, risk scoring,
impacted-asset logic and the Elasticsearch client-log path are all unaffected.

The pgvector import is GUARDED so ``import backend.models`` still succeeds in
environments where the ``pgvector`` package is not installed yet. In that case
``embedding`` maps to a placeholder type; the real ``vector(384)`` column is
created by the Alembic migration and is only ever read/written through the
vector store, which itself degrades gracefully when pgvector/embeddings are
unavailable.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from backend.models.base import Base

#: Embedding dimensionality for sentence-transformers/all-MiniLM-L6-v2.
EMBEDDING_DIM = 384

try:  # pragma: no cover - exercised only where pgvector is installed
    from pgvector.sqlalchemy import Vector

    _EMBEDDING_COLUMN_TYPE = Vector(EMBEDDING_DIM)
    PGVECTOR_AVAILABLE = True
except Exception:  # pragma: no cover - pgvector not installed yet
    # Placeholder so the ORM still maps before pgvector is installed. The DB
    # column is created as a real vector(384) by the migration; nothing queries
    # embeddings unless pgvector + the embedding model are both available.
    _EMBEDDING_COLUMN_TYPE = Text()
    PGVECTOR_AVAILABLE = False


class ArticleChunk(Base):
    __tablename__ = "article_chunks"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    article_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("articles.id", ondelete="CASCADE"),
        nullable=False,
        # article_id is the leftmost column of uq_article_chunks_article_idx,
        # so no standalone index is needed.
    )
    hunting_job_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("hunting_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        comment="Hunt that first indexed this chunk — provenance/debug, NOT the retrieval key",
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    chunk_text: Mapped[str] = mapped_column(Text, nullable=False)
    # Real type is vector(384) (see module docstring + migration).
    embedding = mapped_column(_EMBEDDING_COLUMN_TYPE, nullable=True)
    ioc_values: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    cve_ids: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "article_id", "chunk_index", name="uq_article_chunks_article_idx"
        ),
    )
