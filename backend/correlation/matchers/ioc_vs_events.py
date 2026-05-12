"""Match IoCs against NormalizedEvent records.

Queries the universal normalized event table (Phase 4) for IP, domain,
URL, hash, and email IoC matches. Groups results by asset so that each
(IoC, asset) pair produces one MatchResult with aggregated frequency and
timestamp range.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import cast, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import Asset
from backend.models.ioc import IoC
from backend.models.normalized import NormalizedEvent

from . import MatchResult

logger = logging.getLogger(__name__)

_HASH_TYPES = {"md5", "sha1", "sha256"}


def _is_recent(dt: datetime | None) -> bool:
    if not dt:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - dt < timedelta(hours=24)


async def _asset_criticality(session: AsyncSession, asset_id: UUID) -> str | None:
    result = await session.get(Asset, asset_id)
    return result.criticality.value if result else None


def _build_source_internal(match_type: str, asset_id: UUID | None, hostname: str | None) -> str:
    """Stable canonical key used as source_internal for dedup."""
    asset_key = str(asset_id) if asset_id else (hostname or "unknown")
    return f"normalized:{match_type}:{asset_key}"


async def match_ioc_vs_events(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc: IoC,
    limit: int = 200,
) -> list[MatchResult]:
    """Return MatchResults for this IoC against NormalizedEvent rows.

    One MatchResult is produced per distinct asset so callers can create
    one CorrelationFinding per (IoC, asset) pair.
    """
    value = ioc.value_normalized.strip().lower()
    ioc_type = ioc.type.value

    stmt = _build_query(client_id, ioc_type, value, limit)
    if stmt is None:
        return []

    try:
        rows: list[NormalizedEvent] = list((await session.execute(stmt)).scalars().all())
    except Exception as exc:
        logger.warning("NormalizedEvent query failed for IoC %s: %s", ioc.id, exc)
        return []

    if not rows:
        return await _fallback_es_query(client_id=client_id, ioc=ioc, limit=limit)

    # Group by (asset_id or hostname) to produce one MatchResult per asset
    groups: dict[str, list[NormalizedEvent]] = {}
    for ev in rows:
        key = str(ev.asset_id) if ev.asset_id else (ev.hostname or ev.source_ip or ev.destination_ip or "unknown")
        groups.setdefault(key, []).append(ev)

    results: list[MatchResult] = []
    canonical_type = "hash" if ioc_type in _HASH_TYPES else ioc_type

    for asset_key, events in groups.items():
        first_ev = events[0]
        asset_id = first_ev.asset_id

        criticality = None
        if asset_id:
            criticality = await _asset_criticality(session, asset_id)

        timestamps = [e.event_time for e in events if e.event_time]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None

        results.append(
            MatchResult(
                matched_value=value,
                match_type=canonical_type,
                source_internal=_build_source_internal(canonical_type, asset_id, first_ev.hostname),
                asset_id=asset_id,
                asset_criticality=criticality,
                event_ids=[str(e.id) for e in events],
                first_seen=first_seen,
                last_seen=last_seen,
                frequency=len(events),
                is_recent=_is_recent(last_seen),
                extra={
                    "hostname": first_ev.hostname,
                    "connector_id": str(first_ev.connector_id) if first_ev.connector_id else None,
                    "environment_id": str(first_ev.environment_id) if first_ev.environment_id else None,
                    "source_type": first_ev.source_type,
                },
            )
        )

    return results


async def _fallback_es_query(
    *,
    client_id: UUID,
    ioc: IoC,
    limit: int,
) -> list[MatchResult]:
    """Query Elasticsearch when NormalizedEvent has no rows for this client.

    Logstash-ingested logs land only in ES, never in NormalizedEvent. This
    fallback ensures the new correlation engine can still match against them.
    """
    try:
        from backend.integrations.elasticsearch_client import search_client_logs_by_ioc
    except Exception:
        return []

    value = ioc.value_normalized.strip().lower()
    ioc_type = ioc.type
    canonical_type = "hash" if ioc.type.value in _HASH_TYPES else ioc.type.value

    try:
        hits: list[dict] = await asyncio.to_thread(
            search_client_logs_by_ioc,
            client_id,
            ioc_type=ioc_type,
            value=value,
            limit=limit,
        )
    except Exception as exc:
        logger.warning("ES fallback query failed for IoC %s: %s", ioc.id, exc)
        return []

    if not hits:
        return []

    timestamps: list[datetime] = []
    for hit in hits:
        raw_ts = hit.get("_source", {}).get("@timestamp")
        if raw_ts:
            try:
                ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                timestamps.append(ts)
            except ValueError:
                pass

    first_seen = min(timestamps) if timestamps else None
    last_seen = max(timestamps) if timestamps else None

    return [
        MatchResult(
            matched_value=value,
            match_type=canonical_type,
            source_internal=f"es:{canonical_type}:{client_id}",
            asset_id=None,
            asset_criticality=None,
            event_ids=[hit.get("_id", "") for hit in hits],
            first_seen=first_seen,
            last_seen=last_seen,
            frequency=len(hits),
            is_recent=_is_recent(last_seen),
            extra={
                "source": "elasticsearch",
                "index": hits[0].get("_index", "") if hits else "",
            },
        )
    ]


def _build_query(client_id: UUID, ioc_type: str, value: str, limit: int):
    """Build the appropriate SQLAlchemy SELECT for the IoC type."""
    base = select(NormalizedEvent).where(NormalizedEvent.client_id == client_id)

    if ioc_type == "ip":
        try:
            ip_cast = cast(value, INET)
        except Exception:
            return None
        return base.where(
            or_(
                NormalizedEvent.source_ip == ip_cast,
                NormalizedEvent.destination_ip == ip_cast,
            )
        ).limit(limit)

    if ioc_type == "domain":
        return base.where(NormalizedEvent.domain == value).limit(limit)

    if ioc_type == "url":
        # Partial match — URL IoCs may not include query string
        safe_value = value.replace("%", r"\%").replace("_", r"\_")
        return base.where(
            NormalizedEvent.url.ilike(f"%{safe_value}%", escape="\\")
        ).limit(limit)

    if ioc_type in _HASH_TYPES:
        return base.where(NormalizedEvent.file_hash == value).limit(limit)

    if ioc_type == "email":
        return base.where(NormalizedEvent.user_name == value).limit(limit)

    return None
