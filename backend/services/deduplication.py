"""Centralized deduplication and fingerprint helpers.

The helpers here are deterministic and side-effect free unless explicitly
called from an upsert path. They intentionally do not add database-level unique
constraints; existing data may contain duplicates, so Phase 20 hardening uses
application-level dedup first.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime, timezone
from typing import Any
from uuid import UUID


def stable_hash(*parts: Any) -> str:
    payload = "|".join(_part(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _part(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.replace(tzinfo=timezone.utc).isoformat()
    return str(value).strip()


def article_content_fingerprint(content: str) -> str:
    """sha256 of article body for knowledge-base dedup.

    Normalisation is strip + internal-whitespace-collapse ONLY — deliberately
    NOT lowercased, so case-sensitive indicators (hashes, base64, file paths)
    embedded in the text are preserved and two genuinely different articles do
    not collide. This is the dedup key for the ``articles`` table.
    """
    normalized = re.sub(r"\s+", " ", (content or "").strip())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def date_bucket(value: datetime | date | str | None = None) -> str:
    if value is None:
        return datetime.now(timezone.utc).date().isoformat()
    if isinstance(value, datetime):
        effective = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return effective.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip()
    return text[:10] if len(text) >= 10 else text


def normalize_observable_value(observable_type: str | None, value: Any) -> str:
    text = str(value or "").strip()
    text = _refang(text)
    kind = str(observable_type or "").strip().lower()
    if kind in {"domain", "hostname", "hash", "md5", "sha1", "sha256", "email", "user", "username"}:
        return text.lower()
    if kind == "url":
        return text.strip()
    if kind == "cve":
        return text.upper()
    return text.lower() if kind in {"ip", "ipv4", "ipv6"} else text


def _refang(value: str) -> str:
    return (
        value.replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
        .replace("hxxp://", "http://")
        .replace("hxxps://", "https://")
    )


def ioc_fingerprint(ioc_type: str, value: Any, source: Any) -> str:
    return stable_hash("ioc", str(ioc_type).lower(), normalize_observable_value(ioc_type, value), str(source or "").lower())


def normalized_event_fingerprint(
    *,
    client_id: UUID,
    connector_id: UUID | None,
    external_event_id: Any = None,
    event_time: Any = None,
    hostname: Any = None,
    source_ip: Any = None,
    destination_ip: Any = None,
    domain: Any = None,
    url: Any = None,
    file_hash: Any = None,
) -> str:
    if external_event_id and connector_id:
        return stable_hash("event", client_id, connector_id, external_event_id)
    return stable_hash(
        "event",
        client_id,
        connector_id,
        event_time,
        str(hostname or "").lower(),
        source_ip,
        destination_ip,
        normalize_observable_value("domain", domain),
        normalize_observable_value("url", url),
        normalize_observable_value("hash", file_hash),
    )


def asset_fingerprint(*, client_id: UUID, hostname: Any = None, ip_address: Any = None, asset_type: Any = None) -> str:
    host_or_ip = str(hostname or ip_address or "").strip().lower()
    return stable_hash("asset", client_id, host_or_ip, str(asset_type or "").lower())


def vulnerability_fingerprint(
    *,
    client_id: UUID,
    asset_id: UUID | None,
    cve_id: Any = None,
    port: Any = None,
    service: Any = None,
    connector_id: UUID | None = None,
) -> str:
    return stable_hash(
        "vulnerability",
        client_id,
        asset_id,
        normalize_observable_value("cve", cve_id),
        port,
        str(service or "").lower(),
        connector_id,
    )


def correlation_fingerprint(
    *,
    client_id: UUID,
    matched_value: Any,
    asset_id: UUID | None,
    match_type: str,
    bucket: str | None = None,
) -> str:
    return stable_hash(
        "correlation",
        client_id,
        normalize_observable_value(match_type, matched_value),
        asset_id,
        str(match_type or "").lower(),
        bucket or date_bucket(),
    )


def alert_fingerprint(
    *,
    client_id: UUID,
    correlation_finding_id: UUID | None = None,
    matched_value: Any = None,
    severity: Any = None,
    bucket: str | None = None,
) -> str:
    return stable_hash(
        "alert",
        client_id,
        correlation_finding_id or normalize_observable_value("generic", matched_value),
        str(severity or "").lower(),
        bucket or date_bucket(),
    )


def enrichment_fingerprint(*, provider: Any, observable_type: str, observable_value: Any, bucket: str | None = None) -> str:
    return stable_hash(
        "enrichment",
        str(provider or "").lower(),
        str(observable_type or "").lower(),
        normalize_observable_value(observable_type, observable_value),
        bucket or date_bucket(),
    )


def sigma_match_fingerprint(
    *,
    client_id: UUID,
    rule_id: UUID | str,
    event_id: UUID | str | None = None,
    asset_id: UUID | None = None,
    matched_at: datetime | None = None,
) -> str:
    return stable_hash("sigma", client_id, rule_id, event_id, asset_id, date_bucket(matched_at))


def normalize_cve_candidates(text: str) -> list[str]:
    return [match.upper() for match in re.findall(r"CVE-\d{4}-\d{4,}", text or "", flags=re.IGNORECASE)]
