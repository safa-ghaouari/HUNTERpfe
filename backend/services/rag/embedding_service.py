"""Embedding service for vector RAG.

Wraps sentence-transformers/all-MiniLM-L6-v2 (384-dim) as a lazy singleton.
Mirrors the lazy-load + threading.Lock pattern used by services/nlp/classifier.py.

Everything degrades gracefully: ``is_available()`` is False when the
``sentence-transformers`` package is not installed, and callers (the vector
store) then skip embedding/indexing so the platform keeps working and the RAG
summary falls back to the keyword/in-memory path. The LLM never decides matches
or risk — these embeddings only power summarization retrieval.
"""

from __future__ import annotations

import logging
import threading

logger = logging.getLogger("hunter.rag.embedding")

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
EMBEDDING_DIM = 384

_model = None
_model_lock = threading.Lock()
_unavailable = False  # set True after a confirmed import/load failure


def is_available() -> bool:
    """Return True if sentence-transformers can be imported."""
    if _unavailable:
        return False
    try:
        import sentence_transformers  # noqa: F401
        return True
    except Exception:
        return False


def _get_model():
    """Lazily load and cache the SentenceTransformer model (thread-safe)."""
    global _model, _unavailable
    if _model is None:
        with _model_lock:
            if _model is None:
                from sentence_transformers import SentenceTransformer

                logger.info("Loading embedding model %s", MODEL_NAME)
                _model = SentenceTransformer(MODEL_NAME)
    return _model


def embed_texts(texts: list[str]) -> list[list[float]]:
    """Embed a list of texts → list of 384-float L2-normalised vectors.

    Returns [] if the model is unavailable, so callers can fall back.
    """
    cleaned = [t for t in (texts or []) if t and t.strip()]
    if not cleaned or not is_available():
        return []
    try:
        model = _get_model()
        vectors = model.encode(
            cleaned, normalize_embeddings=True, convert_to_numpy=True
        )
        return [v.tolist() for v in vectors]
    except Exception as exc:  # pragma: no cover - model/runtime failure
        global _unavailable
        _unavailable = True
        logger.warning("Embedding failed; disabling vector RAG: %s", exc)
        return []


def embed_text(text: str) -> list[float]:
    """Embed a single string → 384-float vector (or [] if unavailable)."""
    out = embed_texts([text])
    return out[0] if out else []
