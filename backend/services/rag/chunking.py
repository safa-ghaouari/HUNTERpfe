"""Article chunking for vector RAG.

Splits an article body into ~1000-char overlapping passages on natural
boundaries, and derives per-chunk indicators by reusing the existing
``extract_iocs`` regex pipeline (no new IoC logic). Pure / dependency-free
(no torch, no DB) so it is cheap to unit-test.
"""

from __future__ import annotations

from backend.models.enums import IocType
from backend.services.ioc_extraction import extract_iocs

CHUNK_SIZE = 1000
CHUNK_OVERLAP = 150


def chunk_text(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Split *text* into overlapping chunks, preferring sentence/word breaks.

    Each chunk is at most ``size`` characters; consecutive chunks share roughly
    ``overlap`` characters so a sentence spanning a boundary is not lost.
    """
    text = (text or "").strip()
    if not text:
        return []
    if len(text) <= size:
        return [text]

    chunks: list[str] = []
    n = len(text)
    start = 0
    while start < n:
        end = min(start + size, n)
        # Prefer to cut on a sentence/newline/space boundary in the back half
        # of the window so chunks don't slice through the middle of a word.
        if end < n:
            window = text[start:end]
            cut = max(window.rfind(". "), window.rfind("\n"), window.rfind(" "))
            if cut > size // 2:
                end = start + cut + 1
        piece = text[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= n:
            break
        start = max(end - overlap, start + 1)
    return chunks


def extract_chunk_indicators(text: str, source_type: str = "rss") -> tuple[list[str], list[str]]:
    """Return (ioc_values, cve_ids) found in a chunk, reusing extract_iocs."""
    try:
        iocs = extract_iocs(text=text, source_type=source_type, description_prefix="chunk")
    except Exception:
        return [], []
    ioc_values = sorted({i["value_normalized"] for i in iocs})
    cve_ids = sorted({i["value_normalized"] for i in iocs if i["type"] == IocType.CVE})
    return ioc_values, cve_ids


def build_chunks(article_id, content: str, source_type: str = "rss") -> list[dict]:
    """Build chunk dicts ready for indexing.

    Each dict: {article_id, chunk_index, chunk_text, ioc_values, cve_ids}.
    """
    out: list[dict] = []
    for idx, piece in enumerate(chunk_text(content)):
        ioc_values, cve_ids = extract_chunk_indicators(piece, source_type)
        out.append(
            {
                "article_id": article_id,
                "chunk_index": idx,
                "chunk_text": piece,
                "ioc_values": ioc_values,
                "cve_ids": cve_ids,
            }
        )
    return out
