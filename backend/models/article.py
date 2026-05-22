"""Article knowledge-base models — Couche 1/3 (durable collected intelligence).

Two tables work together:

  * ``articles`` — the **global** knowledge base. One row per *unique* article,
    keyed by ``content_sha256``. There is deliberately **no** ``hunting_job_id``
    column here: articles are content-deduplicated, so the same article is
    collected by many hunts. A single first-hunt FK would orphan the article
    from every later hunt that re-collects it (and break NLP/RAG re-runs).

  * ``article_hunt_links`` — the many-to-many between articles and the hunting
    jobs that collected (or later reused) them. ``UNIQUE(article_id,
    hunting_job_id)`` makes re-running a hunt idempotent. This mirrors the
    existing ``hunt_ioc_links`` pattern used for globally-deduplicated IoCs.

NLP/RAG re-runs MUST load article content by joining through
``article_hunt_links`` on ``hunting_job_id`` — never by a column on ``articles``.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from backend.models.base import Base


class Article(Base):
    """A single collected intelligence article stored once, globally."""

    __tablename__ = "articles"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    # Canonical/first source that produced this article (denormalized name/type
    # below for display + indexing without a join). Null for manual seed_text.
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        comment="Canonical source that produced this article (null for manual input)",
    )

    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(
        Text, nullable=True,
        comment="Article/feed link — indexed for lookup but NOT the dedup key",
    )
    content: Mapped[str] = mapped_column(
        Text, nullable=False,
        comment="Full scraped article body — the durable text RAG retrieves from",
    )
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="Publication date from the feed when available",
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="When this article first entered the knowledge base",
    )
    content_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment=(
            "sha256 of content after strip + whitespace-collapse (NOT lowercased, "
            "to preserve case-sensitive indicators). Dedup key for the whole KB."
        ),
    )
    lang: Mapped[str | None] = mapped_column(
        String(8), nullable=True, server_default=text("'en'")
    )
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_type: Mapped[str] = mapped_column(String(100), nullable=False)

    __table_args__ = (
        UniqueConstraint("content_sha256", name="uq_articles_content_sha256"),
        Index("ix_articles_url", "url"),
    )


class ArticleHuntLink(Base):
    """M2M: which hunting jobs collected / reused a given article."""

    __tablename__ = "article_hunt_links"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    article_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("articles.id", ondelete="CASCADE"),
        nullable=False,
        # No standalone index: the UNIQUE(article_id, hunting_job_id) constraint
        # already indexes article_id as its leftmost column.
    )
    hunting_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("hunting_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,  # the re-run query filters by hunting_job_id alone
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("sources.id", ondelete="SET NULL"),
        nullable=True,
        comment="Which source delivered the article to THIS hunt (may vary per run)",
    )
    seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    relationship_type: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'collected'"),
        comment="'collected' = fetched during this hunt; 'reused' = surfaced via retrieval",
    )

    __table_args__ = (
        UniqueConstraint(
            "article_id", "hunting_job_id", name="uq_article_hunt_links_article_job"
        ),
    )
