"""Tests for vector RAG: chunking, embeddings, pgvector store, and fallback.

Layered so the suite is useful everywhere:
  * chunking + fallback tests are pure and always run;
  * embedding/pgvector tests skip cleanly when those optional deps are absent.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from backend.services.rag import embedding_service
from backend.services.rag.chunking import build_chunks, chunk_text


# ---------------------------------------------------------------------------
# 1. Chunking (pure — always runs)
# ---------------------------------------------------------------------------
class TestChunking:
    def test_short_text_single_chunk(self):
        assert chunk_text("a short article") == ["a short article"]

    def test_empty_text(self):
        assert chunk_text("") == []

    def test_long_text_multiple_chunks_within_size(self):
        text = ("Lorem ipsum dolor sit amet. " * 200).strip()  # ~5600 chars
        chunks = chunk_text(text, size=1000, overlap=150)
        assert len(chunks) > 1
        assert all(len(c) <= 1000 for c in chunks)

    def test_overlap_shares_content(self):
        text = "".join(f"word{i} " for i in range(600))  # > one chunk
        chunks = chunk_text(text, size=1000, overlap=150)
        assert len(chunks) >= 2
        # Tail of chunk 0 should reappear at the head of chunk 1 (overlap).
        tail = chunks[0][-50:]
        assert any(tok and tok in chunks[1] for tok in tail.split())

    def test_build_chunks_contiguous_indices_and_indicators(self):
        body = (
            "LockBit ransomware exploited CVE-2024-1234 from 8.8.8.8. "
            * 80
        )
        chunks = build_chunks(uuid.uuid4(), body, source_type="rss")
        assert [c["chunk_index"] for c in chunks] == list(range(len(chunks)))
        # Indicators are extracted from chunk text (reusing extract_iocs).
        assert any("CVE-2024-1234" in c["cve_ids"] for c in chunks)
        assert any("8.8.8.8" in c["ioc_values"] for c in chunks)


# ---------------------------------------------------------------------------
# 2. Embedding dimension (skips without sentence-transformers)
# ---------------------------------------------------------------------------
class TestEmbedding:
    def test_embedding_dimension_is_384(self):
        pytest.importorskip("sentence_transformers")
        if not embedding_service.is_available():
            pytest.skip("sentence-transformers not available")
        vec = embedding_service.embed_text("ransomware lockbit command and control")
        assert len(vec) == embedding_service.EMBEDDING_DIM == 384

    def test_embed_texts_batch(self):
        pytest.importorskip("sentence_transformers")
        if not embedding_service.is_available():
            pytest.skip("sentence-transformers not available")
        out = embedding_service.embed_texts(["phishing email", "malware dropper"])
        assert len(out) == 2 and all(len(v) == 384 for v in out)

    def test_unavailable_returns_empty(self):
        # When deps are missing, embed_* returns [] (so callers fall back).
        if embedding_service.is_available():
            pytest.skip("sentence-transformers IS available; nothing to assert here")
        assert embedding_service.embed_text("anything") == []
        assert embedding_service.embed_texts(["a", "b"]) == []


# ---------------------------------------------------------------------------
# 3 + 4. pgvector store: unique constraint + similarity search
#        (skips without pgvector / embeddings / extension)
# ---------------------------------------------------------------------------
async def _make_article(session, content: str):
    from backend.models.article import Article
    from backend.services.deduplication import article_content_fingerprint

    art = Article(
        id=uuid.uuid4(),
        title="t",
        url="http://x",
        content=content,
        content_sha256=article_content_fingerprint(content + str(uuid.uuid4())),
        source_name="rss",
        source_type="rss",
        collected_at=datetime.now(timezone.utc),
    )
    session.add(art)
    await session.flush()
    return art


@pytest.mark.asyncio
class TestVectorStore:
    async def test_unique_article_chunk_index(self, db_session):
        pytest.importorskip("pgvector")
        from sqlalchemy import text

        art = await _make_article(db_session, "some body text")
        ins = text(
            "INSERT INTO article_chunks (id, article_id, chunk_index, chunk_text) "
            "VALUES (:id, :aid, 0, 'first')"
        )
        await db_session.execute(ins, {"id": str(uuid.uuid4()), "aid": str(art.id)})
        with pytest.raises(Exception):
            await db_session.execute(
                ins, {"id": str(uuid.uuid4()), "aid": str(art.id)}
            )

    async def test_search_returns_similar_chunks(self, db_session):
        pytest.importorskip("pgvector")
        if not embedding_service.is_available():
            pytest.skip("sentence-transformers not available")
        from backend.services.rag import vector_store

        a1 = await _make_article(
            db_session,
            "LockBit ransomware encrypts files and demands ransom payment. " * 30,
        )
        a2 = await _make_article(
            db_session,
            "A gardening guide about growing tomatoes and watering schedules. " * 30,
        )
        await vector_store.index_article_chunks(db_session, article_ids=[a1.id, a2.id])
        results = await vector_store.search_similar_chunks(
            db_session, "ransomware extortion", top_k=3
        )
        if not results:
            pytest.skip("no chunks indexed (embedding/extension unavailable)")
        # The ransomware article should rank above the gardening one.
        assert "ransom" in results[0]["chunk_text"].lower()


# ---------------------------------------------------------------------------
# 5. Fallback works when vector search yields nothing
# ---------------------------------------------------------------------------
class TestRagFallback:
    def _stats(self):
        return {"total": 1, "by_type": {"ip": 1}}

    def test_in_memory_fallback_when_no_chunks(self):
        from backend.services.nlp import llm_rag

        with patch.object(llm_rag, "_ollama_available", return_value=False):
            out = llm_rag.generate_hunt_summary(
                theme="ransomware",
                entries=[{"source_name": "rss", "title": "T", "content": "LockBit hit"}],
                ioc_stats=self._stats(),
                ner_entities=[],
                classification={"label": "ransomware", "confidence": 0.9},
                retrieved_chunks=None,
            )
        assert out["source"] == "fallback"
        assert out["retrieval"] == "in_memory"
        assert out["chunks_used"] == []
        assert out["summary"]

    def test_pgvector_retrieval_marked_with_provenance(self):
        from backend.services.nlp import llm_rag

        chunks = [
            {
                "article_id": "a1",
                "chunk_index": 0,
                "chunk_text": "LockBit ransomware extortion",
                "title": "Report",
                "url": "http://x",
                "source_name": "rss",
                "score": 0.91,
            }
        ]
        with patch.object(llm_rag, "_ollama_available", return_value=False):
            out = llm_rag.generate_hunt_summary(
                theme="ransomware",
                entries=[],
                ioc_stats=self._stats(),
                ner_entities=[],
                classification={"label": "ransomware", "confidence": 0.9},
                retrieved_chunks=chunks,
            )
        assert out["retrieval"] == "pgvector"
        assert out["chunks_used"][0]["article_id"] == "a1"
        assert out["chunks_used"][0]["score"] == 0.91

    @pytest.mark.asyncio
    async def test_vector_search_noop_when_disabled(self):
        # With pgvector/embeddings unavailable, search returns [] without a DB.
        from backend.services.rag import vector_store

        if vector_store._enabled():
            pytest.skip("vector RAG IS enabled in this environment")
        assert await vector_store.search_similar_chunks(None, "query") == []


# ---------------------------------------------------------------------------
# 6. Retrieval diagnostic — admin-facing "why this retrieval mode" (pure)
# ---------------------------------------------------------------------------
class TestRagDiagnostic:
    def test_pgvector_hit_reports_vector_mode(self):
        from backend.tasks.nlp_pipeline import build_rag_diagnostic

        diag = build_rag_diagnostic(
            pgvector_available=True,
            embeddings_available=True,
            chunks_indexed=3,
            chunks_retrieved=8,
            mode="pgvector",
            scoped_to_hunt=True,
        )
        assert diag["mode"] == "pgvector"
        assert diag["scope"] == "hunt"
        assert "pgvector" in diag["reason"]
        assert diag["error"] is None

    def test_pgvector_missing_explains_fallback(self):
        from backend.tasks.nlp_pipeline import build_rag_diagnostic

        diag = build_rag_diagnostic(
            pgvector_available=False,
            embeddings_available=True,
            chunks_indexed=0,
            chunks_retrieved=0,
            mode="in_memory",
            scoped_to_hunt=True,
        )
        assert diag["mode"] == "in_memory"
        assert "pgvector unavailable" in diag["reason"]

    def test_embeddings_missing_explains_fallback(self):
        from backend.tasks.nlp_pipeline import build_rag_diagnostic

        diag = build_rag_diagnostic(
            pgvector_available=True,
            embeddings_available=False,
            chunks_indexed=0,
            chunks_retrieved=0,
            mode="in_memory",
            scoped_to_hunt=True,
        )
        assert "embedding model unavailable" in diag["reason"]

    def test_error_is_surfaced(self):
        from backend.tasks.nlp_pipeline import build_rag_diagnostic

        diag = build_rag_diagnostic(
            pgvector_available=True,
            embeddings_available=True,
            chunks_indexed=2,
            chunks_retrieved=0,
            mode="in_memory",
            scoped_to_hunt=True,
            error="connection reset",
        )
        assert diag["error"] == "connection reset"
        assert "connection reset" in diag["reason"]

    def test_no_content_reports_none_mode(self):
        from backend.tasks.nlp_pipeline import build_rag_diagnostic

        diag = build_rag_diagnostic(
            pgvector_available=True,
            embeddings_available=True,
            chunks_indexed=0,
            chunks_retrieved=0,
            mode="none",
            scoped_to_hunt=True,
        )
        # chunks_retrieved == 0 takes precedence and explains the empty corpus.
        assert diag["mode"] == "none"
        assert diag["reason"]
