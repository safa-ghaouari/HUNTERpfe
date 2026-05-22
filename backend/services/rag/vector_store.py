"""pgvector-backed vector store for RAG retrieval.

Two operations:
  * index_article_chunks(...) — chunk + embed + upsert article bodies into
    article_chunks (idempotent: skips articles that already have chunks).
  * search_similar_chunks(...) — cosine-similarity retrieval over the global
    chunk corpus (optionally scoped to one hunt).

All embedding (CPU work) runs off the event loop via asyncio.to_thread; all
DB I/O uses the provided AsyncSession. Everything is best-effort and degrades to
a no-op (returns [] / 0) when pgvector or the embedding model is unavailable, so
the caller falls back to the keyword/in-memory RAG path.

The query vector is passed as a text literal cast with ``CAST(:qvec AS vector)``
so we do not depend on registering a pgvector type with asyncpg.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.article import Article, ArticleHuntLink
from backend.models.article_chunk import PGVECTOR_AVAILABLE
from backend.services.rag import embedding_service
from backend.services.rag.chunking import build_chunks

logger = logging.getLogger("hunter.rag.vector_store")


def _vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.8f}" for x in vec) + "]"


def _enabled() -> bool:
    return PGVECTOR_AVAILABLE and embedding_service.is_available()


async def index_article_chunks(
    session: AsyncSession,
    *,
    article_ids: list | None = None,
    hunting_job_id=None,
) -> int:
    """Chunk, embed and upsert article bodies into article_chunks.

    Pass either ``article_ids`` or ``hunting_job_id`` (articles linked to that
    hunt via article_hunt_links). Articles that already have chunks are skipped
    ("index missing chunks if needed"). Returns the number of articles indexed.
    """
    if not _enabled():
        return 0

    if article_ids:
        rows = (
            await session.execute(select(Article).where(Article.id.in_(article_ids)))
        ).scalars().all()
    elif hunting_job_id is not None:
        rows = (
            await session.execute(
                select(Article)
                .join(ArticleHuntLink, ArticleHuntLink.article_id == Article.id)
                .where(ArticleHuntLink.hunting_job_id == hunting_job_id)
            )
        ).scalars().all()
    else:
        return 0

    indexed = 0
    for article in rows:
        already = (
            await session.execute(
                text("SELECT 1 FROM article_chunks WHERE article_id = :aid LIMIT 1"),
                {"aid": str(article.id)},
            )
        ).first()
        if already:
            continue

        chunks = build_chunks(article.id, article.content, article.source_type)
        if not chunks:
            continue

        embeddings = await asyncio.to_thread(
            embedding_service.embed_texts, [c["chunk_text"] for c in chunks]
        )
        if not embeddings or len(embeddings) != len(chunks):
            continue

        insert_sql = text(
            "INSERT INTO article_chunks "
            "(id, article_id, hunting_job_id, chunk_index, chunk_text, "
            " ioc_values, cve_ids, embedding, created_at) "
            "VALUES (:id, :aid, :hjid, :idx, :ctext, "
            " CAST(:ioc AS jsonb), CAST(:cve AS jsonb), CAST(:emb AS vector), now()) "
            "ON CONFLICT (article_id, chunk_index) DO UPDATE SET "
            " chunk_text = EXCLUDED.chunk_text, embedding = EXCLUDED.embedding, "
            " ioc_values = EXCLUDED.ioc_values, cve_ids = EXCLUDED.cve_ids"
        )
        for chunk, emb in zip(chunks, embeddings):
            await session.execute(
                insert_sql,
                {
                    "id": str(uuid.uuid4()),
                    "aid": str(article.id),
                    "hjid": str(hunting_job_id) if hunting_job_id is not None else None,
                    "idx": chunk["chunk_index"],
                    "ctext": chunk["chunk_text"],
                    "ioc": json.dumps(chunk["ioc_values"]),
                    "cve": json.dumps(chunk["cve_ids"]),
                    "emb": _vector_literal(emb),
                },
            )
        indexed += 1

    if indexed:
        await session.commit()
    return indexed


async def search_similar_chunks(
    session: AsyncSession,
    query: str,
    *,
    top_k: int = 8,
    hunting_job_id=None,
) -> list[dict]:
    """Return the top_k chunks most similar to *query* by cosine similarity.

    Searches the whole corpus by default (so a hunt benefits from articles
    collected by earlier hunts); pass ``hunting_job_id`` to scope to one hunt.
    Returns dicts with chunk_text, article_id, chunk_index, title, url,
    source_name, score. Returns [] when vector RAG is unavailable.
    """
    if not _enabled() or not (query or "").strip():
        return []

    qvec = await asyncio.to_thread(embedding_service.embed_text, query)
    if not qvec:
        return []

    params: dict = {"qvec": _vector_literal(qvec), "k": int(top_k)}
    job_filter = ""
    if hunting_job_id is not None:
        job_filter = "AND ac.hunting_job_id = :hjid"
        params["hjid"] = str(hunting_job_id)

    sql = text(
        f"""
        SELECT ac.article_id, ac.chunk_index, ac.chunk_text,
               a.title, a.url, a.source_name,
               1 - (ac.embedding <=> CAST(:qvec AS vector)) AS score
        FROM article_chunks ac
        JOIN articles a ON a.id = ac.article_id
        WHERE ac.embedding IS NOT NULL {job_filter}
        ORDER BY ac.embedding <=> CAST(:qvec AS vector)
        LIMIT :k
        """
    )
    try:
        rows = (await session.execute(sql, params)).all()
    except Exception as exc:  # pragma: no cover - DB/runtime failure
        logger.warning("Vector search failed; falling back: %s", exc)
        return []

    return [
        {
            "article_id": str(r.article_id),
            "chunk_index": r.chunk_index,
            "chunk_text": r.chunk_text,
            "title": r.title,
            "url": r.url,
            "source_name": r.source_name,
            "score": float(r.score) if r.score is not None else None,
        }
        for r in rows
    ]
