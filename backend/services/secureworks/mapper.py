"""Mapper: Secureworks raw objects → HUNTER normalized fields.

Never crashes if optional fields are missing — uses .get() throughout.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from backend.services.deduplication import normalize_observable_value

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
_USER_LOGIN_RE = re.compile(r"\buser\s+login\s*\(([^)\r\n]{2,128})\)", re.IGNORECASE)
_FOR_USER_RE = re.compile(r"\b(?:for|from)\s+user\s+([^\s,;:()]{2,128})", re.IGNORECASE)
_COMMAND_EXAMPLE_RE = re.compile(r"(?m)^\s*>\s*(?!https?://)(.{3,240})\s*$", re.IGNORECASE)
_SERVICE_NAME_RE = re.compile(r"(?im)^\s*>?\s*(?:service name|display name):\s*(.{2,160})\s*$")
_EXECUTABLE_RE = re.compile(
    r"\b(?:[A-Za-z]:\\[^\s\"'<>|]{2,240}|[A-Za-z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|jar|msi|scr))\b",
    re.IGNORECASE,
)
_USER_STOPWORDS = frozenset({"login", "logon", "tenant", "unknown", "user"})
_NON_TLD_EXTENSIONS = frozenset({
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "scr", "pif",
    "zip", "rar", "7z", "tar", "gz", "bz2",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "bmp", "svg", "ico",
    "txt", "csv", "log", "xml", "json", "yaml", "yml", "ini", "cfg",
    "php", "asp", "aspx", "jsp", "html", "htm",
    "py", "rb", "sh", "pl", "c", "cpp", "h",
    "tmp", "bak", "old", "orig",
})
_COMMON_PUBLIC_TLDS = frozenset({
    "ac", "ae", "ai", "app", "ar", "at", "au", "be", "biz", "br", "ca", "cc",
    "ch", "cl", "cloud", "cn", "co", "com", "de", "dev", "dk", "dz", "edu",
    "eg", "es", "eu", "fi", "fr", "gov", "hk", "id", "ie", "il", "in", "info",
    "int", "io", "ir", "it", "jp", "kr", "live", "ma", "me", "mil", "mx",
    "my", "name", "net", "ng", "nl", "no", "online", "org", "pe", "pk", "pl",
    "pro", "pt", "ro", "ru", "sa", "se", "sg", "shop", "site", "store", "tech",
    "th", "tn", "top", "tr", "tv", "tw", "ua", "uk", "us", "vn", "xyz", "za",
})

_IP_FIELD_NAMES = {
    "ip",
    "ipaddress",
    "ipaddresses",
    "sourceip",
    "destinationip",
    "srcip",
    "dstip",
    "ip_address",
    "source_ip",
    "destination_ip",
}
_DOMAIN_FIELD_NAMES = {"domain", "fqdn", "dnsquery", "dns_query"}
_URL_FIELD_NAMES = {"url", "uri", "requesturl", "request_url"}
_HOST_FIELD_NAMES = {"hostname", "host", "computername", "computer_name", "endpointname"}
_USER_FIELD_NAMES = {"username", "user", "userid", "user_id", "accountname", "account_name"}
_EMAIL_FIELD_NAMES = {"email", "emailaddress", "email_address"}
_PROCESS_FIELD_NAMES = {"process", "processname", "process_name", "image", "commandline", "command_line"}
_HASH_FIELD_NAMES = {"hash", "filehash", "file_hash", "md5", "sha1", "sha256"}
_CVE_FIELD_NAMES = {"cve", "cveid", "cve_id"}
_MITRE_FIELD_NAMES = {
    "mitre",
    "mitretechnique",
    "mitretechniques",
    "mitre_technique",
    "mitre_techniques",
    "techniqueid",
    "techniqueids",
    "technique_id",
    "technique_ids",
    "attacktechniqueid",
    "attacktechniqueids",
    "attack_technique_id",
    "attack_technique_ids",
}


def normalize_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    return _SEVERITY_MAP.get(raw.lower().strip(), "medium")


def _is_probable_domain(value: Any) -> bool:
    cleaned = str(value or "").strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return False
    if "/" in cleaned or "\\" in cleaned or "@" in cleaned:
        return False
    tld = cleaned.rsplit(".", 1)[-1]
    if tld in _NON_TLD_EXTENSIONS:
        return False
    return tld in _COMMON_PUBLIC_TLDS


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
    result["domains"] = [
        d for d in set(potential_domains)
        if not _IPV4_RE.match(d) and _is_probable_domain(d)
    ]
    return result


def _field_key(path: str) -> str:
    leaf = path.rsplit(".", 1)[-1]
    leaf = re.sub(r"\[\d+\]$", "", leaf)
    return leaf.replace("-", "_").lower()


def _as_values(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        values: list[str] = []
        for item in value:
            values.extend(_as_values(item))
        return values
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return [text] if text else []
    return []


def _url_host(value: str) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    parsed = urlparse(text if "://" in text else f"http://{text}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host or None


def _walk_leaf_values(value: Any, path: str = "raw") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        rows: list[tuple[str, Any]] = []
        for key, child in value.items():
            rows.extend(_walk_leaf_values(child, f"{path}.{key}"))
        return rows
    if isinstance(value, list):
        rows = []
        for index, child in enumerate(value):
            rows.extend(_walk_leaf_values(child, f"{path}[{index}]"))
        return rows
    return [(path, value)]


def _append_observable(
    observables: list[dict[str, str]],
    observable_type: str,
    value: Any,
    source_field: str,
) -> None:
    for raw_value in _as_values(value):
        if observable_type == "domain" and not _is_probable_domain(raw_value):
            continue
        normalized = normalize_observable_value(observable_type, raw_value)
        if not normalized:
            continue
        observables.append(
            {
                "observable_type": observable_type,
                "observable_value": normalized,
                "source_field": source_field,
            }
        )
        if observable_type == "url":
            host = _url_host(normalized)
            if host:
                observables.append(
                    {
                        "observable_type": "domain",
                        "observable_value": host,
                        "source_field": f"{source_field}.host",
                    }
                )


def _append_text_observables(
    observables: list[dict[str, str]],
    text: str,
    source_field: str,
) -> None:
    extracted = extract_observables_from_text(text)
    for ip in extracted["ips"]:
        _append_observable(observables, "ip", ip, source_field)
    for domain in extracted["domains"]:
        _append_observable(observables, "domain", domain, source_field)
    for url in extracted["urls"]:
        _append_observable(observables, "url", url, source_field)
    for email in extracted["emails"]:
        _append_observable(observables, "email", email, source_field)
    for value in [*extracted["md5s"], *extracted["sha1s"], *extracted["sha256s"]]:
        _append_observable(observables, "hash", value, source_field)
    for cve in extracted["cves"]:
        _append_observable(observables, "cve", cve, source_field)
    for technique in extracted["mitre_techniques"]:
        _append_observable(observables, "mitre", technique, source_field)
    _append_secureworks_text_hints(observables, text, source_field)


def _clean_hint(value: str) -> str:
    return str(value or "").strip().strip(".,;:()[]{}\"'")


def _append_secureworks_text_hints(
    observables: list[dict[str, str]],
    text: str,
    source_field: str,
) -> None:
    """Capture high-signal Secureworks phrases that are not standard IoCs."""
    if not text:
        return

    for pattern in (_USER_LOGIN_RE, _FOR_USER_RE):
        for match in pattern.findall(text):
            user = _clean_hint(match)
            if not user or user.lower() in _USER_STOPWORDS:
                continue
            _append_observable(observables, "user", user, f"{source_field}.user_hint")

    for pattern in (_COMMAND_EXAMPLE_RE, _SERVICE_NAME_RE, _EXECUTABLE_RE):
        for match in pattern.findall(text):
            process_hint = _clean_hint(match)
            if process_hint:
                _append_observable(
                    observables,
                    "process",
                    process_hint,
                    f"{source_field}.process_hint",
                )


def _append_field_observable(
    observables: list[dict[str, str]],
    path: str,
    value: Any,
) -> None:
    key = _field_key(path)
    if key in _IP_FIELD_NAMES:
        _append_observable(observables, "ip", value, path)
    elif key in _DOMAIN_FIELD_NAMES:
        _append_observable(observables, "domain", value, path)
    elif key in _URL_FIELD_NAMES:
        _append_observable(observables, "url", value, path)
    elif key in _HOST_FIELD_NAMES:
        _append_observable(observables, "hostname", value, path)
    elif key in _USER_FIELD_NAMES:
        _append_observable(observables, "user", value, path)
    elif key in _EMAIL_FIELD_NAMES:
        _append_observable(observables, "email", value, path)
    elif key in _PROCESS_FIELD_NAMES:
        _append_observable(observables, "process", value, path)
    elif key in _HASH_FIELD_NAMES:
        _append_observable(observables, "hash", value, path)
    elif key in _CVE_FIELD_NAMES:
        _append_observable(observables, "cve", value, path)
    elif key in _MITRE_FIELD_NAMES:
        _append_observable(observables, "mitre", value, path)


def _dedupe_observables(observables: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    result: list[dict[str, str]] = []
    for observable in observables:
        observable_type = observable["observable_type"].strip().lower()
        value = normalize_observable_value(observable_type, observable["observable_value"])
        if not value:
            continue
        key = (observable_type, value)
        if key in seen:
            continue
        seen.add(key)
        result.append(
            {
                "observable_type": observable_type,
                "observable_value": value,
                "source_field": observable.get("source_field") or "raw",
            }
        )
    return result


def extract_secureworks_observables(
    raw: dict[str, Any],
    *,
    mapped: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Extract all useful observables from Secureworks records.

    Secureworks alert/entity/investigation payloads can carry many values in
    nested entity objects. The legacy mapper keeps one value per field for
    backward compatibility; this helper returns the complete observable set for
    normalized correlation.
    """
    observables: list[dict[str, str]] = []

    if mapped:
        mapped_fields = {
            "hostname": "hostname",
            "username": "user",
            "src_ip": "ip",
            "dst_ip": "ip",
            "ip_address": "ip",
            "domain": "domain",
            "url": "url",
            "file_hash": "hash",
            "process_name": "process",
            "command_line": "process",
        }
        for field, observable_type in mapped_fields.items():
            if mapped.get(field):
                _append_observable(observables, observable_type, mapped[field], field)
        for cve in mapped.get("cves") or []:
            _append_observable(observables, "cve", cve, "cves")
        for technique in mapped.get("mitre_techniques") or []:
            _append_observable(observables, "mitre", technique, "mitre_techniques")

    for path, value in _walk_leaf_values(raw):
        _append_field_observable(observables, path, value)
        if isinstance(value, str):
            _append_text_observables(observables, value, path)

    return _dedupe_observables(observables)


def _first_observable(observables: list[dict[str, str]], observable_type: str) -> str | None:
    for observable in observables:
        if observable["observable_type"] == observable_type:
            return observable["observable_value"]
    return None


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

    mapped = {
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
    observables = extract_secureworks_observables(raw, mapped=mapped)
    mapped["src_ip"] = mapped["src_ip"] or _first_observable(observables, "ip")
    mapped["domain"] = mapped["domain"] or _first_observable(observables, "domain")
    mapped["url"] = mapped["url"] or _first_observable(observables, "url")
    mapped["file_hash"] = mapped["file_hash"] or _first_observable(observables, "hash")
    if not mapped["cves"]:
        mapped["cves"] = [
            observable["observable_value"]
            for observable in observables
            if observable["observable_type"] == "cve"
        ]
    if not mapped["mitre_techniques"]:
        mapped["mitre_techniques"] = [
            observable["observable_value"]
            for observable in observables
            if observable["observable_type"] == "mitre"
        ]
    mapped["observables"] = observables
    return mapped


def map_investigation(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw Secureworks investigation dict to HUNTER normalized fields."""
    description_text = (raw.get("description") or "") + " " + (raw.get("keyFindings") or "")
    extracted = extract_observables_from_text(description_text)

    mapped = {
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
    mapped["observables"] = extract_secureworks_observables(raw, mapped=mapped)
    return mapped


def map_entity(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw Secureworks entity dict to HUNTER normalized fields."""
    ip_list = raw.get("ipAddresses") or []
    ip_address = ip_list[0] if isinstance(ip_list, list) and ip_list else (
        ip_list if isinstance(ip_list, str) else None
    )
    mapped = {
        "secureworks_entity_id": str(raw.get("id", "")),
        "entity_type": raw.get("type") or raw.get("__typename"),
        "value": raw.get("value") or raw.get("name"),
        "hostname": raw.get("hostname"),
        "username": raw.get("username") or raw.get("emailAddress"),
        "ip_address": ip_address,
        "mac_address": raw.get("macAddress"),
        "raw_data": raw,
    }
    mapped["observables"] = extract_secureworks_observables(raw, mapped=mapped)
    return mapped
