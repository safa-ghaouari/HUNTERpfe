"""Phase 3 — NLP pipeline Celery task.

Standalone task that can be dispatched independently to (re-)run the full
NLP pipeline on any existing HuntingJob:

    from backend.tasks.nlp_pipeline import run_nlp_pipeline_task
    run_nlp_pipeline_task.delay(str(job_id))

The task:
  1. Loads the job + its associated IoCs from PostgreSQL
  2. Loads the collected article text from the `articles` table via the
     `article_hunt_links` M2M (plus seed_text if present). It does NOT read
     result_summary["preview_items"] — that is UI-only metadata with no body.
  3. Runs: NER → SecBERT classification → sklearn clustering → RAG summary
  4. Writes results back to result_summary["nlp"] and updates the Threat
     description if a linked Threat exists

This module also exports run_nlp_for_job() — an async helper called inline
from hunting_runner.py so the NLP results are embedded in the same job
execution without a second Celery round-trip.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from sqlalchemy.orm.attributes import flag_modified

from backend.db.database import AsyncSessionLocal
from backend.models.enums import ThreatType
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.services.nlp.llm_rag import generate_hunt_summary
from backend.services.nlp.classifier import classify_threat
from backend.services.nlp.clustering import cluster_iocs
from backend.services.nlp.ner import extract_cyber_entities
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

# ---------------------------------------------------------------------------
# SecBERT label → ThreatType mapping
# ---------------------------------------------------------------------------

_CLASSIFICATION_TO_THREAT_TYPE: dict[str, ThreatType] = {
    "ransomware":    ThreatType.MALWARE,
    "malware":       ThreatType.MALWARE,
    "apt":           ThreatType.ACTOR,
    "botnet":        ThreatType.MALWARE,
    "phishing":      ThreatType.CAMPAIGN,
    "vulnerability": ThreatType.TECHNIQUE,
    "supply_chain":  ThreatType.CAMPAIGN,
    "web_attack":    ThreatType.TECHNIQUE,
    "data_breach":   ThreatType.CAMPAIGN,
    "other":         ThreatType.CAMPAIGN,
}


# ---------------------------------------------------------------------------
# Core NLP orchestration (pure, no DB access)
# ---------------------------------------------------------------------------

def run_nlp_pipeline(
    *,
    theme: str,
    entries: list[dict],
    iocs: list[IoC],
    retrieved_chunks: list[dict] | None = None,
) -> dict:
    """Run the full Phase 3 NLP pipeline and return a result dict.

    This function is pure (no I/O) — all DB work is done by the caller.
    ``retrieved_chunks`` (pgvector hits, fetched by the async caller) are passed
    straight to the RAG summary; when absent the summary falls back to keyword
    selection over ``entries``.
    """
    # --- Aggregate entry text for NER + classification ---
    full_text = "\n\n".join(
        f"{e.get('title', '')} {e.get('content', '')}" for e in entries
    )

    # 1. spaCy NER
    ner_entities: list[dict] = []
    try:
        ner_entities = extract_cyber_entities(full_text)
    except Exception as exc:
        ner_entities = [{"error": str(exc)}]

    # 2. SecBERT classification
    classification: dict = {}
    try:
        classification = classify_threat(full_text[:4000])
    except Exception as exc:
        classification = {"label": "other", "confidence": 0.0, "error": str(exc)}

    # 3. Sklearn clustering
    ioc_dicts = [
        {
            "type": ioc.type.value,
            "value_normalized": ioc.value_normalized,
            "description": ioc.description or "",
        }
        for ioc in iocs
    ]
    clustering: dict = {}
    try:
        clustering = cluster_iocs(ioc_dicts)
    except Exception as exc:
        clustering = {"error": str(exc)}

    # 4. IoC statistics (for RAG context + report)
    type_counter: Counter[str] = Counter(ioc.type.value for ioc in iocs)
    ioc_stats = {
        "total": len(iocs),
        "by_type": dict(type_counter),
    }

    # 5. LangChain + Ollama RAG summary
    rag_result: dict = {}
    try:
        rag_result = generate_hunt_summary(
            theme=theme,
            entries=entries,
            ioc_stats=ioc_stats,
            ner_entities=[e for e in ner_entities if "error" not in e],
            classification=classification,
            retrieved_chunks=retrieved_chunks,
        )
    except Exception as exc:
        rag_result = {"summary": "", "source": "error", "error": str(exc)}

    return {
        "ner_entities": ner_entities,
        "classification": classification,
        "clustering": clustering,
        "ioc_stats": ioc_stats,
        "rag": rag_result,
        "threat_type": _CLASSIFICATION_TO_THREAT_TYPE.get(
            classification.get("label", "other"), ThreatType.CAMPAIGN
        ).value,
    }


# ---------------------------------------------------------------------------
# Async DB helper — called inline from hunting_runner
# ---------------------------------------------------------------------------

async def run_nlp_for_job(
    session,
    *,
    job: HuntingJob,
    entries: list[dict],
    iocs: list[IoC],
    theme: str,
) -> dict:
    """Run the NLP pipeline and persist results onto *job*.

    Updates:
      - job.result_summary["nlp"]
      - The first linked Threat's type + description (if present)
    """
    # Vector RAG: index this hunt's stored articles (idempotent — skips
    # already-chunked articles) then retrieve the most similar chunks from the
    # whole corpus. Best-effort: a failure (or pgvector/embeddings unavailable)
    # leaves retrieved_chunks empty so the RAG summary falls back to the
    # in-memory keyword path. This never touches correlation or risk scoring.
    retrieved_chunks: list[dict] = []
    try:
        from backend.services.rag import vector_store

        await vector_store.index_article_chunks(session, hunting_job_id=job.id)
        retrieved_chunks = await vector_store.search_similar_chunks(
            session, theme, top_k=8
        )
    except Exception:
        retrieved_chunks = []

    nlp_result = await asyncio.to_thread(
        run_nlp_pipeline,
        theme=theme,
        entries=entries,
        iocs=iocs,
        retrieved_chunks=retrieved_chunks,
    )

    # Persist NLP block onto the job's result_summary
    summary = dict(job.result_summary or {})
    summary["nlp"] = nlp_result
    job.result_summary = summary
    flag_modified(job, "result_summary")

    # Update the linked Threat if available
    from backend.models.threat import Threat

    stmt = (
        select(Threat)
        .where(Threat.hunting_job_id == job.id)
        .limit(1)
    )
    threat = (await session.execute(stmt)).scalar_one_or_none()
    if threat is not None:
        # Update threat type based on SecBERT classification
        new_type_value = nlp_result.get("threat_type", ThreatType.CAMPAIGN.value)
        try:
            threat.type = ThreatType(new_type_value)
        except ValueError:
            pass

        # NOTE: We deliberately do NOT overwrite threat.description with the RAG
        # summary anymore. The RAG summary is already surfaced on the report
        # cover via report.executive_summary; copying it onto threat.description
        # caused the same long block of text to appear twice in the PDF
        # (Executive Summary on page 2 + Identified Threats on page 4).
        # The short auto-generated description from hunting_runner stays.

    await session.flush()
    return nlp_result


# ---------------------------------------------------------------------------
# Standalone Celery task — re-run NLP on an existing job
# ---------------------------------------------------------------------------

@celery_app.task(name="backend.tasks.run_nlp_pipeline", bind=True)
def run_nlp_pipeline_task(self, job_id: str) -> dict:
    """Re-run the NLP pipeline for an existing HuntingJob."""

    async def _execute() -> dict:
        async with AsyncSessionLocal() as session:
            stmt = (
                select(HuntingJob)
                .options(selectinload(HuntingJob.iocs))
                .where(HuntingJob.id == UUID(job_id))
            )
            job = (await session.execute(stmt)).scalar_one_or_none()
            if job is None:
                return {"error": f"Job {job_id} not found"}

            iocs: list[IoC] = list(job.iocs)
            theme = str(job.params.get("theme") or "threat activity")

            # Load the real article text this hunt collected, via the
            # article_hunt_links M2M. We deliberately do NOT rebuild entries
            # from result_summary["preview_items"] (UI-only metadata, no body),
            # which is why re-runs previously summarised empty content.
            from backend.models.article import Article, ArticleHuntLink

            # Exclude any stored seed_text article: the manual hunt input is
            # re-injected below from job.params["seed_text"], so loading it here
            # too would duplicate the same text in the NLP corpus.
            article_rows = (await session.execute(
                select(Article)
                .join(ArticleHuntLink, ArticleHuntLink.article_id == Article.id)
                .where(
                    ArticleHuntLink.hunting_job_id == UUID(job_id),
                    Article.source_name != "seed_text",
                )
                .order_by(Article.collected_at)
            )).scalars().all()
            entries: list[dict] = [
                {
                    "source_name": a.source_name,
                    "title": a.title,
                    "content": a.content,
                    "link": a.url,
                }
                for a in article_rows
            ]

            seed_text = str(job.params.get("seed_text") or "")
            if seed_text:
                entries.insert(0, {
                    "source_name": "seed_text",
                    "title": "Manual hunt input",
                    "content": seed_text,
                })

            result = await run_nlp_for_job(
                session,
                job=job,
                entries=entries,
                iocs=iocs,
                theme=theme,
            )
            await session.commit()
            return result

    result = run_async(_execute())
    result["celery_task_id"] = self.request.id
    return result
