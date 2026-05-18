"""Sigma rule correlation matcher — safe stub.

Full Sigma execution requires:
  - sigma-cli / pySigma installed
  - Elasticsearch connectivity
  - Compiled Sigma rules

This stub integrates with the existing sigma_runner service when available
and returns a clean unavailable result when dependencies are missing.
This prevents Phase 8 from depending on Phase 12 (Sigma backend).
"""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings

from . import MatchResult

logger = logging.getLogger(__name__)


async def match_sigma_vs_logs(
    session: AsyncSession,
    *,
    client_id: UUID,
) -> list[MatchResult]:
    """Run compiled Sigma rules against client logs.

    Returns an empty list if sigma-cli or Elasticsearch is unavailable.
    Does not raise — callers treat an empty result as "no Sigma detections".
    """
    if not settings.sigma_enabled:
        logger.debug("Sigma scanning disabled (SIGMA_ENABLED=false)")
        return []

    db_matches = await _load_stored_sigma_matches(session, client_id=client_id)
    if db_matches:
        return db_matches

    try:
        from backend.services.sigma.runner import run_sigma_rules_for_client

        hits = await _run_sigma(run_sigma_rules_for_client, client_id)
        return _hits_to_match_results(hits)

    except ImportError:
        logger.debug("sigma_runner not available — skipping Sigma correlation")
        return []
    except Exception as exc:
        logger.warning("Sigma correlation failed for client %s: %s", client_id, exc)
        return []


async def _load_stored_sigma_matches(session: AsyncSession, *, client_id: UUID) -> list[MatchResult]:
    """Return MatchResult rows from Phase 12 SigmaMatch storage if available."""
    try:
        from backend.models.sigma import SigmaMatch

        statement = (
            select(SigmaMatch)
            .where(SigmaMatch.client_id == client_id)
            .order_by(SigmaMatch.created_at.desc())
            .limit(500)
        )
        matches = list((await session.execute(statement)).scalars().all())
    except Exception as exc:
        logger.debug("Stored Sigma matches unavailable — falling back to legacy runner: %s", exc)
        return []

    results: list[MatchResult] = []
    for match in matches:
        rule = match.rule
        results.append(
            MatchResult(
                matched_value=rule.rule_id if rule else str(match.rule_id),
                match_type="sigma",
                source_internal=f"sigma_match:{match.id}",
                asset_id=match.asset_id,
                asset_criticality=None,
                event_ids=[str(match.event_id)] if match.event_id else [],
                first_seen=match.matched_at,
                last_seen=match.matched_at,
                frequency=1,
                is_recent=True,
                extra={
                    "sigma_match_id": str(match.id),
                    "execution_id": str(match.execution_id),
                    "rule_title": rule.title if rule else None,
                    "severity": match.severity,
                    "mitre_techniques": rule.mitre_techniques if rule else [],
                    "evidence": match.evidence,
                },
            )
        )
    return results


async def _run_sigma(runner_fn, client_id: UUID) -> list[dict]:
    """Call the Sigma runner in a thread-safe way (it may use sync ES client)."""
    import asyncio

    try:
        return await asyncio.to_thread(runner_fn, client_id)
    except Exception as exc:
        logger.warning("Sigma runner raised: %s", exc)
        return []


def _hits_to_match_results(hits: list[dict]) -> list[MatchResult]:
    """Convert sigma_runner hit dicts to MatchResult instances.

    Each hit has: rule_id, title, severity, mitre_id, hit (ES document).
    We create one MatchResult per hit with match_type="sigma".
    """
    results: list[MatchResult] = []
    for h in hits:
        hit_doc = h.get("hit", {})
        src = hit_doc.get("_source", {})
        results.append(
            MatchResult(
                matched_value=h.get("rule_id", "unknown_rule"),
                match_type="sigma",
                source_internal=f"sigma:{h.get('rule_id', 'unknown')}",
                asset_id=None,
                asset_criticality=None,
                event_ids=[hit_doc.get("_id", "")],
                first_seen=None,
                last_seen=None,
                frequency=1,
                is_recent=True,
                extra={
                    "rule_title": h.get("title"),
                    "severity": h.get("severity"),
                    "mitre_id": h.get("mitre_id"),
                    "es_index": hit_doc.get("_index"),
                    "hostname": src.get("hostname"),
                },
            )
        )
    return results
