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
from urllib.parse import urlparse

from sqlalchemy import cast, func, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import Asset
from backend.models.ioc import IoC
from backend.models.normalized import NormalizedEvent, NormalizedObservable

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
    skip_normalized: bool = False,
) -> list[MatchResult]:
    """Return MatchResults for this IoC against NormalizedEvent rows.

    One MatchResult is produced per distinct asset so callers can create
    one CorrelationFinding per (IoC, asset) pair.
    """
    value = ioc.value_normalized.strip().lower()
    ioc_type = ioc.type.value

    if skip_normalized:
        return await _fallback_es_query(client_id=client_id, ioc=ioc, limit=limit)

    observable_rows = await _query_normalized_observables(
        session,
        client_id=client_id,
        ioc_type=ioc_type,
        value=value,
        limit=limit,
        ioc_id=ioc.id,
    )
    if observable_rows:
        observable_results = await _results_from_observables(
            session,
            ioc_type=ioc_type,
            value=value,
            rows=observable_rows,
        )
        if observable_results:
            return observable_results

    stmt = _build_query(client_id, ioc_type, value, limit)
    if stmt is None:
        return await _fallback_es_query(client_id=client_id, ioc=ioc, limit=limit)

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


async def _query_normalized_observables(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc_type: str,
    value: str,
    limit: int,
    ioc_id: UUID,
) -> list[NormalizedObservable]:
    stmt = _build_observable_query(client_id, ioc_type, value, limit)
    if stmt is None:
        return []
    try:
        return list((await session.execute(stmt)).scalars().all())
    except Exception as exc:
        logger.warning("NormalizedObservable query failed for IoC %s: %s", ioc_id, exc)
        return []


async def _results_from_observables(
    session: AsyncSession,
    *,
    ioc_type: str,
    value: str,
    rows: list[NormalizedObservable],
) -> list[MatchResult]:
    canonical_type = "hash" if ioc_type in _HASH_TYPES else ioc_type
    groups: dict[str, list[NormalizedObservable]] = {}

    for observable in rows:
        observable_type = str(getattr(observable, "observable_type", "") or "").strip().lower()
        observable_value = str(getattr(observable, "observable_value", "") or "").strip()
        if not _observable_matches_ioc(observable_type, observable_value, ioc_type, value):
            continue
        event = getattr(observable, "event", None)
        asset_id = getattr(event, "asset_id", None) if event is not None else None
        event_id = getattr(event, "id", None) if event is not None else getattr(observable, "event_id", None)
        hostname = getattr(event, "hostname", None) if event is not None else None
        group_key = str(asset_id or event_id or getattr(observable, "id", "unknown"))
        if hostname and not asset_id:
            group_key = hostname
        groups.setdefault(group_key, []).append(observable)

    results: list[MatchResult] = []
    for group_key, observables in groups.items():
        first = observables[0]
        first_event = getattr(first, "event", None)
        asset_id = getattr(first_event, "asset_id", None) if first_event is not None else None
        hostname = getattr(first_event, "hostname", None) if first_event is not None else None

        criticality = None
        if asset_id:
            criticality = await _asset_criticality(session, asset_id)

        timestamps: list[datetime] = []
        event_ids: list[str] = []
        source_types: set[str] = set()
        source_fields: set[str] = set()
        for observable in observables:
            event = getattr(observable, "event", None)
            event_id = getattr(event, "id", None) if event is not None else getattr(observable, "event_id", None)
            if event_id:
                event_ids.append(str(event_id))
            event_time = getattr(event, "event_time", None) if event is not None else None
            first_seen = getattr(observable, "first_seen", None)
            if event_time:
                timestamps.append(event_time)
            elif first_seen:
                timestamps.append(first_seen)
            source_type = getattr(event, "source_type", None) if event is not None else None
            if source_type:
                source_types.add(str(source_type))
            source_field = getattr(observable, "source_field", None)
            if source_field:
                source_fields.add(str(source_field))

        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None
        source_internal = f"normalized_observable:{canonical_type}:{group_key}"
        results.append(
            MatchResult(
                matched_value=value,
                match_type=canonical_type,
                source_internal=source_internal,
                asset_id=asset_id,
                asset_criticality=criticality,
                event_ids=list(dict.fromkeys(event_ids)),
                first_seen=first_seen,
                last_seen=last_seen,
                frequency=len(observables),
                is_recent=_is_recent(last_seen),
                extra={
                    "hostname": hostname,
                    "source_type": ",".join(sorted(source_types)) if source_types else None,
                    "source_fields": sorted(source_fields)[:10],
                    "observable_match": True,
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


def _build_observable_query(client_id: UUID, ioc_type: str, value: str, limit: int):
    base = select(NormalizedObservable).where(NormalizedObservable.client_id == client_id)
    lowered_value = value.lower()
    observable_value_lower = func.lower(NormalizedObservable.observable_value)
    observable_type_lower = func.lower(NormalizedObservable.observable_type)

    if ioc_type == "ip":
        return base.where(
            observable_type_lower.in_(["ip", "ipv4", "ipv6", "ip_address"]),
            observable_value_lower == lowered_value,
        ).limit(limit)

    if ioc_type == "domain":
        safe_value = lowered_value.replace("%", r"\%").replace("_", r"\_")
        return base.where(
            or_(
                observable_type_lower.in_(["domain", "hostname", "url_host"])
                & (
                    (observable_value_lower == lowered_value)
                    | observable_value_lower.like(f"%.{safe_value}", escape="\\")
                ),
                (observable_type_lower == "url")
                & observable_value_lower.like(f"%{safe_value}%", escape="\\"),
            )
        ).limit(limit)

    if ioc_type == "url":
        host = _url_host(value)
        safe_value = lowered_value.replace("%", r"\%").replace("_", r"\_")
        conditions = [
            (observable_type_lower == "url")
            & observable_value_lower.like(f"%{safe_value}%", escape="\\")
        ]
        if host:
            safe_host = host.replace("%", r"\%").replace("_", r"\_")
            conditions.append(
                observable_type_lower.in_(["domain", "hostname", "url_host"])
                & (
                    (observable_value_lower == host)
                    | observable_value_lower.like(f"%.{safe_host}", escape="\\")
                    | observable_value_lower.like(
                        f"%{_domain_like_suffix(host)}",
                        escape="\\",
                    )
                )
            )
        return base.where(or_(*conditions)).limit(limit)

    if ioc_type in _HASH_TYPES:
        return base.where(
            observable_type_lower.in_(["hash", "md5", "sha1", "sha256"]),
            observable_value_lower == lowered_value,
        ).limit(limit)

    if ioc_type == "email":
        return base.where(
            observable_type_lower == "email",
            observable_value_lower == lowered_value,
        ).limit(limit)

    if ioc_type == "cve":
        return base.where(
            observable_type_lower == "cve",
            func.upper(NormalizedObservable.observable_value) == value.upper(),
        ).limit(limit)

    return None


def _url_host(value: str | None) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    parsed = urlparse(text if "://" in text else f"http://{text}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host or None


def _normalize_url(value: str | None) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    parsed = urlparse(text if "://" in text else f"http://{text}")
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    if not host:
        return text.lower().rstrip("/")
    return f"{scheme}://{host}{path}{query}"


def _domain_matches(candidate: str | None, value: str) -> bool:
    normalized = str(candidate or "").strip().lower().rstrip(".")
    target = value.strip().lower().rstrip(".")
    return bool(
        normalized
        and (
            normalized == target
            or normalized.endswith(f".{target}")
            or target.endswith(f".{normalized}")
        )
    )


def _domain_like_suffix(host: str) -> str:
    parts = host.strip().lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return host.replace("%", r"\%").replace("_", r"\_")
    return ".".join(parts[-2:]).replace("%", r"\%").replace("_", r"\_")


def _observable_matches_ioc(
    observable_type: str,
    observable_value: str,
    ioc_type: str,
    value: str,
) -> bool:
    observable_type = observable_type.strip().lower()
    observable_value = observable_value.strip()
    lowered = observable_value.lower()

    if ioc_type == "ip":
        return observable_type in {"ip", "ipv4", "ipv6", "ip_address"} and lowered == value

    if ioc_type == "domain":
        if observable_type in {"domain", "hostname", "url_host"}:
            return _domain_matches(observable_value, value)
        if observable_type == "url":
            return _domain_matches(_url_host(observable_value), value)
        return False

    if ioc_type == "url":
        target_url = _normalize_url(value)
        if observable_type == "url":
            return _normalize_url(observable_value) == target_url
        if observable_type in {"domain", "hostname", "url_host"}:
            return _domain_matches(observable_value, _url_host(value) or value)
        return False

    if ioc_type in _HASH_TYPES:
        return observable_type in {"hash", "md5", "sha1", "sha256"} and lowered == value

    if ioc_type == "email":
        return observable_type == "email" and lowered == value

    if ioc_type == "cve":
        return observable_type == "cve" and observable_value.upper() == value.upper()

    return False
