"""Universal normalization helpers used by connectors and ingestion routes."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from backend.models.enums import AssetCriticality, AssetType
from backend.services.deduplication import (
    asset_fingerprint,
    normalized_event_fingerprint,
    vulnerability_fingerprint,
)
from backend.services.ioc_extraction import extract_iocs


def fingerprint_for(*parts: Any) -> str:
    payload = "|".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_datetime(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def normalize_ip(value: Any) -> str | None:
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_severity(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    mapping = {
        "0": "info",
        "1": "low",
        "2": "medium",
        "3": "high",
        "4": "critical",
        "informational": "info",
        "warn": "medium",
        "warning": "medium",
        "severe": "high",
    }
    return mapping.get(text, text if text in {"info", "low", "medium", "high", "critical"} else "medium")


def pick(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def normalize_event(
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    environment_id: UUID | None,
    connector_id: UUID | None,
    source_type: str,
) -> dict[str, Any]:
    raw_event = mapped.get("raw_event") if isinstance(mapped.get("raw_event"), dict) else dict(mapped)
    event_time = parse_datetime(pick(mapped, "event_time", "timestamp", "@timestamp", "created_at", "createdAt"))
    external_event_id = pick(mapped, "external_event_id", "event_id", "id", "_id")
    event_id = str(pick(mapped, "event_id", "external_event_id", "id", "_id") or "") or None
    source_ip = normalize_ip(pick(mapped, "source_ip", "src_ip", "srcip", "client_ip", "ip_address"))
    destination_ip = normalize_ip(pick(mapped, "destination_ip", "dst_ip", "dstip", "dest_ip"))
    hostname = pick(mapped, "hostname", "host", "host_name", "asset_hostname", "computer_name")
    domain = pick(mapped, "domain", "dns_query", "query", "fqdn")
    url = pick(mapped, "url", "uri", "request_url")
    file_hash = pick(mapped, "file_hash", "hash", "sha256", "sha1", "md5")
    severity = normalize_severity(pick(mapped, "severity", "priority", "risk"))
    fingerprint = normalized_event_fingerprint(
        client_id=client_id,
        connector_id=connector_id,
        external_event_id=external_event_id,
        event_time=event_time,
        hostname=hostname,
        source_ip=source_ip,
        destination_ip=destination_ip,
        domain=domain,
        url=url,
        file_hash=file_hash,
    )
    return {
        "event_id": event_id,
        "client_id": client_id,
        "environment_id": environment_id,
        "connector_id": connector_id,
        "source_type": source_type,
        "external_event_id": str(external_event_id) if external_event_id is not None else None,
        "event_time": event_time,
        "hostname": str(hostname) if hostname is not None else None,
        "user_name": pick(mapped, "user_name", "username", "user", "email"),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "domain": str(domain).lower() if domain else None,
        "url": str(url) if url else None,
        "file_hash": str(file_hash).lower() if file_hash else None,
        "process_name": pick(mapped, "process_name", "process", "image"),
        "command_line": pick(mapped, "command_line", "cmdline", "process_command_line"),
        "event_category": pick(mapped, "event_category", "category", "event_type"),
        "event_action": pick(mapped, "event_action", "action"),
        "severity": severity,
        "raw_event": raw_event,
        "fingerprint": fingerprint,
    }


def _asset_type(value: Any) -> AssetType:
    text = str(value or "").strip().lower()
    return AssetType._value2member_map_.get(text, AssetType.OTHER)


def _criticality(value: Any) -> AssetCriticality:
    text = str(value or "").strip().lower()
    return AssetCriticality._value2member_map_.get(text, AssetCriticality.MEDIUM)


def normalize_asset(
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    connector_id: UUID | None,
) -> dict[str, Any]:
    hostname = pick(mapped, "hostname", "host", "name", "asset_name")
    ip_address = normalize_ip(pick(mapped, "ip_address", "ip", "address"))
    asset_id = pick(mapped, "asset_id", "external_asset_id", "id")
    fingerprint = asset_fingerprint(client_id=client_id, hostname=hostname, ip_address=ip_address, asset_type=_asset_type(pick(mapped, "asset_type", "type")).value)
    first_seen = parse_datetime(pick(mapped, "first_seen", "discovered_at", "created_at"))
    last_seen = parse_datetime(pick(mapped, "last_seen", "updated_at", "seen_at"))
    return {
        "asset_id": str(asset_id) if asset_id is not None else None,
        "client_id": client_id,
        "hostname": str(hostname) if hostname else None,
        "ip_address": ip_address,
        "mac_address": pick(mapped, "mac_address", "mac"),
        "os": pick(mapped, "os", "operating_system"),
        "asset_type": _asset_type(pick(mapped, "asset_type", "type")),
        "criticality": _criticality(pick(mapped, "criticality")),
        "owner": pick(mapped, "owner", "business_owner"),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "source_connector_id": connector_id,
        "fingerprint": fingerprint,
    }


def normalize_vulnerability(
    mapped: dict[str, Any],
    *,
    client_id: UUID,
    connector_id: UUID | None,
    asset_id: UUID | None = None,
) -> dict[str, Any]:
    raw_finding = mapped.get("raw_event") if isinstance(mapped.get("raw_event"), dict) else dict(mapped)
    cve_id = pick(mapped, "cve_id", "cve")
    if cve_id:
        cve_id = str(cve_id).upper()
    vulnerability_id = pick(mapped, "vulnerability_id", "finding_id", "id")
    try:
        port = int(pick(mapped, "port") or 0) or None
    except (TypeError, ValueError):
        port = None
    cvss = pick(mapped, "cvss_score", "cvss")
    try:
        cvss_score = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss_score = None
    severity = normalize_severity(pick(mapped, "severity")) or (
        "critical" if cvss_score and cvss_score >= 9 else
        "high" if cvss_score and cvss_score >= 7 else
        "medium" if cvss_score and cvss_score >= 4 else
        "low"
    )
    fingerprint = vulnerability_fingerprint(
        client_id=client_id,
        asset_id=asset_id,
        cve_id=cve_id or vulnerability_id,
        port=port,
        service=pick(mapped, "service", "service_name"),
        connector_id=connector_id,
    )
    return {
        "vulnerability_id": str(vulnerability_id) if vulnerability_id is not None else None,
        "client_id": client_id,
        "asset_id": asset_id,
        "connector_id": connector_id,
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "severity": severity,
        "service": pick(mapped, "service", "service_name"),
        "port": port,
        "protocol": pick(mapped, "protocol"),
        "description": pick(mapped, "description", "summary", "title"),
        "solution": pick(mapped, "solution", "remediation"),
        "detected_at": parse_datetime(pick(mapped, "detected_at", "timestamp", "created_at")),
        "raw_finding": raw_finding,
        "fingerprint": fingerprint,
    }


def extract_observables(record: dict[str, Any]) -> list[dict[str, str]]:
    """Extract observables from explicit normalized fields plus raw text."""
    candidates: list[tuple[str, Any, str]] = [
        ("ip", record.get("source_ip"), "source_ip"),
        ("ip", record.get("destination_ip"), "destination_ip"),
        ("domain", record.get("domain"), "domain"),
        ("url", record.get("url"), "url"),
        ("hash", record.get("file_hash"), "file_hash"),
        ("cve", record.get("cve_id"), "cve_id"),
        ("email", record.get("user_name") if "@" in str(record.get("user_name") or "") else None, "user_name"),
    ]
    raw = record.get("raw_event") or record.get("raw_finding") or {}
    raw_text = json.dumps(raw, default=str) if isinstance(raw, dict) else str(raw)
    extracted = extract_iocs(raw_text, source_type="client_ingest", description_prefix="normalized ingest")
    for item in extracted:
        candidates.append((str(item["type"].value), item["value_normalized"], "raw"))

    seen: set[tuple[str, str]] = set()
    results: list[dict[str, str]] = []
    for observable_type, value, source_field in candidates:
        if value in (None, ""):
            continue
        normalized_value = str(value).strip()
        key = (observable_type, normalized_value.lower())
        if key in seen:
            continue
        seen.add(key)
        results.append({
            "observable_type": observable_type,
            "observable_value": normalized_value,
            "source_field": source_field,
        })
    return results
