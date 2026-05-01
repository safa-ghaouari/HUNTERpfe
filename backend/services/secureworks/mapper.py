"""Mapper: Secureworks raw objects → HUNTER normalized fields.

Never crashes if optional fields are missing — uses .get() throughout.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# Severity normalization table
_SEVERITY_MAP: dict[str, str] = {
    "info": "low",
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "moderate": "medium",
    "high": "high",
    "critical": "critical",
    "severe": "critical",
}

# Regex patterns for observable extraction fallback
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s\"\'>]+")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def normalize_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    return _SEVERITY_MAP.get(raw.lower().strip(), "medium")


def extract_observables_from_text(text: str) -> dict[str, list[str]]:
    """Extract IoC values from free text using regex fallback."""
    result: dict[str, list[str]] = {
        "ips": [], "domains": [], "urls": [], "emails": [],
        "md5s": [], "sha1s": [], "sha256s": [], "cves": [], "mitre_techniques": [],
    }
    if not text:
        return result
    result["urls"] = list(set(_URL_RE.findall(text)))
    result["emails"] = list(set(_EMAIL_RE.findall(text)))
    result["cves"] = list(set(_CVE_RE.findall(text)))
    result["mitre_techniques"] = list(set(_MITRE_RE.findall(text)))
    result["sha256s"] = list(set(_SHA256_RE.findall(text)))
    result["sha1s"] = list(set(_SHA1_RE.findall(text)))
    result["md5s"] = list(set(_MD5_RE.findall(text)))
    # Extract IPs and domains from remaining text (not already in URLs)
    remaining = _URL_RE.sub("", text)
    result["ips"] = list(set(_IPV4_RE.findall(remaining)))
    potential_domains = _DOMAIN_RE.findall(remaining)
    # Filter out IPs mistaken as domains
    result["domains"] = [d for d in set(potential_domains) if not _IPV4_RE.match(d)]
    return result


def _safe_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def map_alert(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw Secureworks alert dict to HUNTER normalized fields."""
    severity_obj = raw.get("severity") or {}
    severity_val = severity_obj.get("value") if isinstance(severity_obj, dict) else severity_obj
    status_obj = raw.get("status") or {}
    status_val = status_obj.get("value") if isinstance(status_obj, dict) else status_obj
    confidence_obj = raw.get("confidence") or {}
    confidence_val = confidence_obj.get("value") if isinstance(confidence_obj, dict) else confidence_obj

    # Extract observables from events/entities
    hostname = None
    username = None
    src_ip = None
    dst_ip = None
    domain = None
    url = None
    file_hash = None
    hash_type = None
    process_name = None
    command_line = None
    cves: list[str] = []
    mitre_techniques: list[str] = []
    ips: list[str] = []
    domains: list[str] = []

    for event in (raw.get("events") or []):
        for entity in (event.get("entities") or []):
            etype = entity.get("__typename", "")
            if etype == "AlertEntityEndpoint" or "hostname" in entity:
                hostname = hostname or entity.get("hostname")
                username = username or entity.get("username")
                ip_list = entity.get("ipAddresses") or []
                if ip_list and not src_ip:
                    src_ip = ip_list[0] if isinstance(ip_list, list) else ip_list
            if etype == "AlertEntityUser":
                username = username or entity.get("username")
            if etype == "AlertEntityDomain":
                domain = domain or entity.get("name")
            if etype == "AlertEntityProcess":
                process_name = process_name or entity.get("name")
                command_line = command_line or entity.get("commandLine")
            if etype == "AlertEntityFile":
                if not file_hash:
                    if entity.get("sha256"):
                        file_hash = entity["sha256"]
                        hash_type = "sha256"
                    elif entity.get("sha1"):
                        file_hash = entity["sha1"]
                        hash_type = "sha1"
                    elif entity.get("md5"):
                        file_hash = entity["md5"]
                        hash_type = "md5"
            if etype == "AlertEntityUrl":
                url = url or entity.get("url")
            if etype == "AlertEntityNetworkTraffic":
                src_ip = src_ip or entity.get("sourceIp")
                dst_ip = dst_ip or entity.get("destinationIp")

    # Fallback: extract from description text
    description_text = (raw.get("description") or "") + " " + (raw.get("headline") or "")
    if description_text.strip():
        extracted = extract_observables_from_text(description_text)
        cves = extracted["cves"]
        mitre_techniques = extracted["mitre_techniques"]
        if not src_ip and extracted["ips"]:
            src_ip = extracted["ips"][0]
        if not domain and extracted["domains"]:
            domain = extracted["domains"][0]
        if not url and extracted["urls"]:
            url = extracted["urls"][0]

    return {
        "secureworks_alert_id": str(raw.get("id", "")),
        "title": raw.get("headline") or raw.get("title") or "",
        "description": raw.get("description") or "",
        "severity_original": str(severity_val) if severity_val else None,
        "severity_normalized": normalize_severity(str(severity_val) if severity_val else None),
        "status": str(status_val) if status_val else None,
        "confidence": int(confidence_val) if confidence_val is not None else None,
        "event_time": _safe_dt(raw.get("createdAt")),
        "raw_data": raw,
        # telemetry fields
        "hostname": hostname,
        "username": username,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "domain": domain,
        "url": url,
        "file_hash": file_hash,
        "hash_type": hash_type,
        "process_name": process_name,
        "command_line": command_line,
        "cves": cves,
        "mitre_techniques": mitre_techniques,
    }


def map_investigation(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw Secureworks investigation dict to HUNTER normalized fields."""
    description_text = (raw.get("description") or "") + " " + (raw.get("keyFindings") or "")
    extracted = extract_observables_from_text(description_text)

    return {
        "secureworks_investigation_id": str(raw.get("id", "")),
        "short_id": raw.get("shortId"),
        "title": raw.get("title") or "",
        "description": raw.get("description"),
        "key_findings": raw.get("keyFindings"),
        "status": raw.get("status"),
        "severity_original": raw.get("severity"),
        "severity_normalized": normalize_severity(raw.get("severity")),
        "created_time": _safe_dt(raw.get("createdAt")),
        "updated_time": _safe_dt(raw.get("updatedAt")),
        "raw_data": raw,
        "cves": extracted["cves"],
        "mitre_techniques": extracted["mitre_techniques"],
    }


def map_entity(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw Secureworks entity dict to HUNTER normalized fields."""
    ip_list = raw.get("ipAddresses") or []
    ip_address = ip_list[0] if isinstance(ip_list, list) and ip_list else (
        ip_list if isinstance(ip_list, str) else None
    )
    return {
        "secureworks_entity_id": str(raw.get("id", "")),
        "entity_type": raw.get("type") or raw.get("__typename"),
        "value": raw.get("value") or raw.get("name"),
        "hostname": raw.get("hostname"),
        "username": raw.get("username") or raw.get("emailAddress"),
        "ip_address": ip_address,
        "mac_address": raw.get("macAddress"),
        "raw_data": raw,
    }
