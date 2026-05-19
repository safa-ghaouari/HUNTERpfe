"""Stored-data context retrieval for the HUNTER Assistant.

Pulls a compact, analyst-ready snapshot from the HUNTER database to
ground the Groq + Llama 3.3 70B SOC chat. Reads only what HUNTER has
already collected — no live calls to Secureworks Taegis, Wazuh,
OpenVAS, CrowdStrike, Elasticsearch, or any connector. The chat
endpoint stays fast and avoids amplifying upstream rate limits.

The retriever extracts cheap heuristic hints from the analyst message
(client_id mention, IoC values, CVE IDs, alert/hunt UUIDs) and merges
them with operator-supplied filters before issuing scoped SELECTs
against existing tables.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.normalized import Vulnerability
from backend.models.openvas import OpenVASFinding
from backend.models.secureworks import (
    InternalTelemetryEvent,
    SecureworksAlert,
    SecureworksEntity,
    SecureworksInvestigation,
)

logger = logging.getLogger("hunter.assistant.context")

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")

_DEFAULT_PER_SECTION = 5
_MAX_SUMMARY_CHARS = 6000


@dataclass(frozen=True)
class ContextFilters:
    """Operator-supplied scoping hints from the chat request body."""

    client_id: UUID | None = None
    severity: str | None = None
    time_range_hours: int | None = None

    @classmethod
    def from_payload(cls, payload: dict | None) -> "ContextFilters":
        if not payload:
            return cls()
        client_id_raw = payload.get("client_id")
        client_id = _safe_uuid(client_id_raw) if client_id_raw else None
        severity = payload.get("severity")
        if isinstance(severity, str):
            severity = severity.strip().lower() or None
        else:
            severity = None
        time_range = payload.get("time_range")
        hours = _coerce_hours(time_range)
        return cls(client_id=client_id, severity=severity, time_range_hours=hours)


@dataclass
class ExtractedHints:
    ioc_values: list[str]
    cve_ids: list[str]
    uuids: list[UUID]


def extract_message_hints(message: str) -> ExtractedHints:
    """Pull simple security-relevant tokens out of the analyst message."""
    if not message:
        return ExtractedHints([], [], [])

    cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(message)})
    raw_uuids = {m.group(0) for m in _UUID_RE.finditer(message)}
    uuids = [u for u in (_safe_uuid(v) for v in raw_uuids) if u is not None]

    ips = {m.group(0) for m in _IP_RE.finditer(message)}
    domains = {
        m.group(0).lower()
        for m in _DOMAIN_RE.finditer(message)
        # Avoid double-counting IPs as "domains"
        if not _IP_RE.fullmatch(m.group(0))
    }
    hashes = {m.group(0).lower() for m in _HASH_RE.finditer(message)}
    ioc_values = sorted(ips | domains | hashes)
    return ExtractedHints(ioc_values=ioc_values, cve_ids=cves, uuids=uuids)


async def build_context_block(
    session: AsyncSession,
    *,
    message: str,
    filters: ContextFilters,
    per_section_limit: int = _DEFAULT_PER_SECTION,
) -> str:
    """Assemble a compact text block summarising stored HUNTER data.

    The block is appended to the system prompt as authoritative
    grounding. Returns an empty string when nothing relevant is found,
    in which case the assistant is instructed to ask for more input.
    """
    hints = extract_message_hints(message)
    since = _resolve_since(filters.time_range_hours)
    sections: list[str] = []

    sections.append(
        _format_section(
            "Recent HUNTER alerts",
            await _recent_alerts(session, filters, hints, since, per_section_limit),
        )
    )
    sections.append(
        _format_section(
            "Matching IoCs in HUNTER",
            await _matching_iocs(session, hints, per_section_limit),
        )
    )
    sections.append(
        _format_section(
            "Vulnerabilities (normalized)",
            await _recent_vulnerabilities(session, filters, hints, per_section_limit),
        )
    )
    sections.append(
        _format_section(
            "OpenVAS findings",
            await _recent_openvas(session, filters, hints, per_section_limit),
        )
    )
    sections.append(
        _format_section(
            "Secureworks alerts",
            await _recent_secureworks_alerts(
                session, filters, hints, since, per_section_limit
            ),
        )
    )
    sections.append(
        _format_section(
            "Secureworks investigations",
            await _recent_secureworks_investigations(
                session, filters, since, per_section_limit
            ),
        )
    )
    sections.append(
        _format_section(
            "Secureworks entities of interest",
            await _matching_secureworks_entities(
                session, filters, hints, per_section_limit
            ),
        )
    )
    sections.append(
        _format_section(
            "Internal telemetry (Wazuh/CrowdStrike/Secureworks normalized)",
            await _recent_internal_telemetry(
                session, filters, hints, since, per_section_limit
            ),
        )
    )
    sections.append(
        _format_section(
            "Recent hunt jobs",
            await _recent_hunts(session, filters, since, per_section_limit),
        )
    )

    body = "\n\n".join(s for s in sections if s)
    if len(body) > _MAX_SUMMARY_CHARS:
        body = body[:_MAX_SUMMARY_CHARS] + "\n…(context truncated for length)"
    return body


# ---------------------------------------------------------------------------
# Section queries — each returns a list[str] of one-line bullets.
# ---------------------------------------------------------------------------

async def _recent_alerts(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    since: datetime | None,
    limit: int,
) -> list[str]:
    stmt = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
    if filters.client_id is not None:
        stmt = stmt.where(Alert.client_id == filters.client_id)
    if hints.uuids:
        stmt = select(Alert).where(Alert.id.in_(hints.uuids)).limit(limit)
    elif since is not None:
        stmt = stmt.where(Alert.created_at >= since)
    if filters.severity:
        stmt = stmt.where(Alert.severity == filters.severity)
    rows = (await session.execute(stmt)).scalars().all()
    bullets: list[str] = []
    for a in rows:
        bullets.append(
            f"- alert {a.id} [{getattr(a.severity, 'value', a.severity)}/"
            f"{getattr(a.status, 'value', a.status)}] "
            f"client={a.client_id} mitre={a.mitre_technique_id or '-'} "
            f"{(a.title or '').strip()[:140]}"
        )
    return bullets


async def _matching_iocs(
    session: AsyncSession,
    hints: ExtractedHints,
    limit: int,
) -> list[str]:
    if not hints.ioc_values:
        return []
    stmt = (
        select(IoC)
        .where(IoC.value_normalized.in_(hints.ioc_values))
        .order_by(IoC.severity.desc(), IoC.confidence.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- ioc {i.value_normalized} type={getattr(i.type, 'value', i.type)} "
        f"severity={getattr(i.severity, 'value', i.severity)} "
        f"conf={i.confidence} src={i.source_type}"
        for i in rows
    ]


async def _recent_vulnerabilities(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    limit: int,
) -> list[str]:
    stmt = select(Vulnerability).order_by(
        Vulnerability.detected_at.desc().nulls_last()
    ).limit(limit)
    if filters.client_id is not None:
        stmt = stmt.where(Vulnerability.client_id == filters.client_id)
    if hints.cve_ids:
        stmt = (
            select(Vulnerability)
            .where(Vulnerability.cve_id.in_(hints.cve_ids))
            .limit(limit)
        )
    elif filters.severity:
        stmt = stmt.where(Vulnerability.severity == filters.severity)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- vuln {v.cve_id or v.vulnerability_id or v.id} "
        f"cvss={v.cvss_score} severity={v.severity} "
        f"client={v.client_id} service={v.service or '-'}"
        for v in rows
    ]


async def _recent_openvas(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    limit: int,
) -> list[str]:
    stmt = (
        select(OpenVASFinding).order_by(OpenVASFinding.created_at.desc()).limit(limit)
    )
    if filters.client_id is not None:
        stmt = stmt.where(OpenVASFinding.client_id == filters.client_id)
    if hints.cve_ids:
        stmt = (
            select(OpenVASFinding)
            .where(OpenVASFinding.cve_id.in_(hints.cve_ids))
            .limit(limit)
        )
    if filters.severity:
        stmt = stmt.where(OpenVASFinding.severity == filters.severity)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- openvas host={f.host or '-'} port={f.port or '-'} "
        f"cve={f.cve_id or '-'} cvss={f.cvss} severity={f.severity}"
        for f in rows
    ]


async def _recent_secureworks_alerts(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    since: datetime | None,
    limit: int,
) -> list[str]:
    stmt = (
        select(SecureworksAlert)
        .order_by(SecureworksAlert.event_time.desc().nulls_last())
        .limit(limit)
    )
    if filters.client_id is not None:
        stmt = stmt.where(SecureworksAlert.client_id == filters.client_id)
    if since is not None:
        stmt = stmt.where(SecureworksAlert.event_time >= since)
    if filters.severity:
        stmt = stmt.where(SecureworksAlert.severity_normalized == filters.severity)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- sw_alert {a.secureworks_alert_id} sev={a.severity_normalized} "
        f"status={a.status or '-'} client={a.client_id} "
        f"{(a.title or '').strip()[:140]}"
        for a in rows
    ]


async def _recent_secureworks_investigations(
    session: AsyncSession,
    filters: ContextFilters,
    since: datetime | None,
    limit: int,
) -> list[str]:
    stmt = (
        select(SecureworksInvestigation)
        .order_by(SecureworksInvestigation.created_time.desc().nulls_last())
        .limit(limit)
    )
    if filters.client_id is not None:
        stmt = stmt.where(SecureworksInvestigation.client_id == filters.client_id)
    if since is not None:
        stmt = stmt.where(SecureworksInvestigation.created_time >= since)
    if filters.severity:
        stmt = stmt.where(
            SecureworksInvestigation.severity_normalized == filters.severity
        )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- sw_invest {i.short_id or i.secureworks_investigation_id} "
        f"status={i.status or '-'} sev={i.severity_normalized} "
        f"{(i.title or '').strip()[:140]}"
        for i in rows
    ]


async def _matching_secureworks_entities(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    limit: int,
) -> list[str]:
    if not hints.ioc_values:
        return []
    stmt = (
        select(SecureworksEntity)
        .where(
            (SecureworksEntity.hostname.in_(hints.ioc_values))
            | (SecureworksEntity.username.in_(hints.ioc_values))
            | (SecureworksEntity.ip_address.in_(hints.ioc_values))
            | (SecureworksEntity.value.in_(hints.ioc_values))
        )
        .limit(limit)
    )
    if filters.client_id is not None:
        stmt = stmt.where(SecureworksEntity.client_id == filters.client_id)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- sw_entity type={e.entity_type or '-'} "
        f"host={e.hostname or '-'} user={e.username or '-'} "
        f"ip={e.ip_address or '-'} value={(e.value or '')[:80]}"
        for e in rows
    ]


async def _recent_internal_telemetry(
    session: AsyncSession,
    filters: ContextFilters,
    hints: ExtractedHints,
    since: datetime | None,
    limit: int,
) -> list[str]:
    stmt = (
        select(InternalTelemetryEvent)
        .order_by(InternalTelemetryEvent.timestamp.desc().nulls_last())
        .limit(limit)
    )
    if filters.client_id is not None:
        stmt = stmt.where(InternalTelemetryEvent.client_id == filters.client_id)
    if since is not None:
        stmt = stmt.where(InternalTelemetryEvent.timestamp >= since)
    if filters.severity:
        stmt = stmt.where(InternalTelemetryEvent.severity == filters.severity)
    if hints.cve_ids:
        stmt = stmt.where(InternalTelemetryEvent.cve_id.in_(hints.cve_ids))
    if hints.ioc_values:
        ioc_set = list(hints.ioc_values)
        stmt = stmt.where(
            (InternalTelemetryEvent.hostname.in_(ioc_set))
            | (InternalTelemetryEvent.src_ip.in_(ioc_set))
            | (InternalTelemetryEvent.dst_ip.in_(ioc_set))
            | (InternalTelemetryEvent.domain.in_(ioc_set))
            | (InternalTelemetryEvent.file_hash.in_(ioc_set))
        )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        f"- telem source={e.source} type={e.event_type or '-'} "
        f"host={e.hostname or '-'} src={e.src_ip or '-'} dst={e.dst_ip or '-'} "
        f"hash={e.file_hash or '-'} sev={e.severity}"
        for e in rows
    ]


async def _recent_hunts(
    session: AsyncSession,
    filters: ContextFilters,
    since: datetime | None,
    limit: int,
) -> list[str]:
    stmt = select(HuntingJob).order_by(HuntingJob.id.desc()).limit(limit)
    if filters.client_id is not None and hasattr(HuntingJob, "client_id"):
        stmt = stmt.where(HuntingJob.client_id == filters.client_id)
    if since is not None and hasattr(HuntingJob, "created_at"):
        stmt = stmt.where(HuntingJob.created_at >= since)
    rows = (await session.execute(stmt)).scalars().all()
    bullets: list[str] = []
    for h in rows:
        status = getattr(h.status, "value", getattr(h, "status", "-"))
        htype = getattr(h.type, "value", getattr(h, "type", "-"))
        bullets.append(f"- hunt {h.id} type={htype} status={status}")
    return bullets


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _format_section(title: str, bullets: Sequence[str]) -> str:
    if not bullets:
        return ""
    return f"{title}:\n" + "\n".join(bullets)


def _safe_uuid(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        return None
    try:
        return UUID(value)
    except (ValueError, AttributeError):
        return None


def _coerce_hours(value: object) -> int | None:
    """Accept either an int (hours) or a token like '24h' / '7d' / '30m'."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value) if value > 0 else None
    if not isinstance(value, str):
        return None
    raw = value.strip().lower()
    if not raw:
        return None
    if raw.isdigit():
        return int(raw) or None
    unit = raw[-1]
    try:
        amount = int(raw[:-1])
    except ValueError:
        return None
    if amount <= 0:
        return None
    if unit == "h":
        return amount
    if unit == "d":
        return amount * 24
    if unit == "m":
        return max(amount // 60, 1)
    return None


def _resolve_since(hours: int | None) -> datetime | None:
    if hours is None or hours <= 0:
        return None
    return datetime.now(tz=timezone.utc) - timedelta(hours=hours)
