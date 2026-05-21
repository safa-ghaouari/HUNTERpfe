"""Deduplication helpers for the correlation engine.

Fingerprint formula:
    sha256(client_id:matched_value:asset_id:match_type:dedup_bucket)

For unscoped client-wide correlation, dedup_bucket = YYYY-MM-DD (UTC). This
means the same IoC matching the same asset on the same day is a duplicate
finding. Hunt-scoped correlation passes a hunt-specific dedup bucket so each
hunt can retain its own findings while still deduplicating re-runs of the same
hunt.

For database-level dedup, CorrelationFinding also has a UniqueConstraint on
(client_id, ioc_id, match_type, matched_value, source_internal).
Application-level fingerprint dedup is supplementary and faster for the
NormalizedEvent path where source_internal is a stable canonical key.
"""

from __future__ import annotations

import logging
from datetime import date, datetime
from uuid import UUID

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.correlation import CorrelationFinding
from backend.services.deduplication import correlation_fingerprint

logger = logging.getLogger(__name__)


def compute_fingerprint(
    *,
    client_id: UUID,
    matched_value: str,
    asset_id: UUID | None,
    match_type: str,
    date_bucket: str | None = None,
    dedup_bucket: str | None = None,
) -> str:
    """Return a 64-char hex fingerprint (first 64 chars of sha256)."""
    if dedup_bucket is None:
        dedup_bucket = date_bucket or date.today().isoformat()
    return correlation_fingerprint(
        client_id=client_id,
        matched_value=matched_value,
        asset_id=asset_id,
        match_type=match_type,
        bucket=dedup_bucket,
    )[:64]


async def find_existing_by_unique_constraint(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc_id: UUID | None,
    match_type: str,
    matched_value: str,
    source_internal: str,
) -> CorrelationFinding | None:
    """Look up an existing finding using the DB UniqueConstraint fields."""
    stmt = select(CorrelationFinding).where(
        and_(
            CorrelationFinding.client_id == client_id,
            CorrelationFinding.ioc_id == ioc_id,
            CorrelationFinding.match_type == match_type,
            CorrelationFinding.matched_value == matched_value,
            CorrelationFinding.source_internal == source_internal,
        )
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def find_existing_by_fingerprint(
    session: AsyncSession,
    *,
    fingerprint: str,
) -> CorrelationFinding | None:
    """Look up an existing finding by daily fingerprint."""
    stmt = select(CorrelationFinding).where(
        CorrelationFinding.fingerprint == fingerprint
    )
    return (await session.execute(stmt)).scalar_one_or_none()


def update_existing_finding(
    existing: CorrelationFinding,
    *,
    frequency: int,
    first_seen: datetime | None,
    last_seen: datetime | None,
    risk_score: int,
    severity: str,
    score_breakdown: dict,
    explanation: str,
    evidence: dict,
    hunt_id: UUID | None = None,
) -> None:
    """Refresh a stale finding with the latest run's data in-place."""
    existing.frequency = max(existing.frequency, frequency)
    if first_seen and (existing.first_seen is None or first_seen < existing.first_seen):
        existing.first_seen = first_seen
    if last_seen and (existing.last_seen is None or last_seen > existing.last_seen):
        existing.last_seen = last_seen
    existing.risk_score = risk_score
    existing.severity = severity
    existing.score_breakdown = score_breakdown
    existing.explanation = explanation
    existing.evidence = evidence
    if hunt_id and not existing.hunt_id:
        existing.hunt_id = hunt_id
