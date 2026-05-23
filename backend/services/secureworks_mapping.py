from __future__ import annotations

import ipaddress
import re

# Field-name sets used to find hostname / ip / username anywhere in a
# Secureworks alert payload. Keys are normalised (lowercased, alphanumeric + _)
# so they tolerate camelCase, snake_case, or mixed forms from Taegis.
_HOST_FIELD_NAMES = {
    "hostname", "host", "host_name", "endpoint", "endpointname", "endpoint_name",
    "computername", "computer_name",
}
_IP_FIELD_NAMES = {
    "ipaddress", "ip_address", "ip", "sourceip", "source_ip", "src_ip", "srcip",
    "destinationip", "destination_ip", "dst_ip", "dstip",
}
_USER_FIELD_NAMES = {
    "username", "user_name", "user", "accountname", "account_name",
    "principalname", "principal_name", "emailaddress", "email_address",
    "userid", "user_id", "useremail", "user_email",
}


def _clean_string(value: object) -> str | None:
    if value is None:
        return None

    cleaned = str(value).strip()
    return cleaned or None


def _first_non_empty(values: list[object] | tuple[object, ...] | None) -> str | None:
    if not values:
        return None

    for value in values:
        cleaned = _clean_string(value)
        if cleaned:
            return cleaned

    return None


def _normalise_key(value: object) -> str:
    return re.sub(r"[^a-z0-9_]", "", str(value).strip().lower())


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _walk_for_first_match(
    node: object,
    target_keys: set[str],
    *,
    max_depth: int = 8,
) -> str | None:
    """Depth-first walk a nested dict/list structure; return the first non-empty
    scalar value whose (normalised) key is in target_keys.

    Used to extract hostname / ip / username from arbitrary nesting depth in a
    Secureworks alert payload (e.g. ``_raw.metadata.entities[].asset.hostname``).
    """
    if max_depth < 0 or node is None:
        return None
    if isinstance(node, dict):
        # Same-level keys checked first so authoritative shallow fields win.
        for key, value in node.items():
            if _normalise_key(key) in target_keys:
                if isinstance(value, (str, int, float)):
                    cleaned = _clean_string(value)
                    if cleaned:
                        return cleaned
                elif isinstance(value, list):
                    cleaned = _first_non_empty(
                        v for v in value if isinstance(v, (str, int, float))
                    )
                    if cleaned:
                        return cleaned
        for value in node.values():
            if isinstance(value, (dict, list)):
                nested = _walk_for_first_match(
                    value, target_keys, max_depth=max_depth - 1
                )
                if nested:
                    return nested
    elif isinstance(node, list):
        for item in node:
            nested = _walk_for_first_match(item, target_keys, max_depth=max_depth - 1)
            if nested:
                return nested
    return None


def extract_secureworks_endpoint(alert: dict) -> tuple[str | None, str | None]:
    """Return (hostname, ip_address) from a Secureworks alert payload.

    Layered fallback:
      1. Top-level ``entities[].hostname`` / ``ipAddresses`` (legacy path).
      2. Nested ``_raw.metadata.entities`` / ``_raw.metadata.events`` entities.
      3. Deep recursive search for hostname/ip-shaped keys anywhere in the alert.
    IPs that don't parse as valid IPv4/IPv6 are dropped so ES doesn't reject the
    log doc (its ip_address column is typed ``ip``).
    """
    # (1) Existing path — top-level entities.
    for entity in alert.get("entities") or []:
        hostname = _clean_string(entity.get("hostname"))
        ip_address = _first_non_empty(entity.get("ipAddresses"))
        if hostname or ip_address:
            return hostname, (ip_address if ip_address and _looks_like_ip(ip_address) else None)

    # (2) Authoritative deeper paths.
    raw = alert.get("_raw") if isinstance(alert.get("_raw"), dict) else {}
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    for container in (metadata.get("entities") or [], metadata.get("events") or []):
        for entity in container if isinstance(container, list) else []:
            if not isinstance(entity, dict):
                continue
            host = _clean_string(entity.get("hostname") or entity.get("host"))
            ips = entity.get("ipAddresses") or entity.get("ip_addresses") or []
            ip = _first_non_empty(ips) if ips else _clean_string(
                entity.get("ip_address") or entity.get("ip")
            )
            if host or ip:
                return host, (ip if ip and _looks_like_ip(ip) else None)

    # (3) Deep recursive fallback.
    hostname = _walk_for_first_match(alert, _HOST_FIELD_NAMES)
    raw_ip = _walk_for_first_match(alert, _IP_FIELD_NAMES)
    ip_address = raw_ip if raw_ip and _looks_like_ip(raw_ip) else None
    return hostname, ip_address


def extract_secureworks_username(alert: dict) -> str | None:
    """Find a username/principal in a Secureworks alert at any depth."""
    return _walk_for_first_match(alert, _USER_FIELD_NAMES)


def build_secureworks_message(alert: dict) -> str:
    headline = _clean_string(alert.get("headline")) or "Secureworks Taegis XDR alert"
    severity = _clean_string(alert.get("severity"))
    status = _clean_string(alert.get("status"))

    parts = [headline]

    metadata = [item for item in [severity and f"severity={severity}", status and f"status={status}"] if item]
    if metadata:
        parts.append(f"Alert metadata: {', '.join(metadata)}.")

    indicators: list[str] = []
    for indicator in alert.get("indicators") or []:
        indicator_type = _clean_string(indicator.get("type")) or "indicator"
        indicator_value = _clean_string(indicator.get("value"))
        if indicator_value:
            indicators.append(f"{indicator_type}:{indicator_value}")

    if indicators:
        parts.append(f"Indicators: {', '.join(indicators[:10])}.")

    return " ".join(parts).strip()


def build_secureworks_log_record(
    alert: dict,
    *,
    source_name: str = "secureworks",
    event_type: str = "alert",
) -> dict:
    hostname, ip_address = extract_secureworks_endpoint(alert)
    username = extract_secureworks_username(alert)
    return {
        "timestamp": alert.get("updatedAt") or alert.get("createdAt"),
        "message": build_secureworks_message(alert),
        "hostname": hostname,
        "ip_address": ip_address,
        "username": username,
        "source": source_name,
        "event_type": event_type,
        "external_id": _clean_string(alert.get("id")),
        "raw_event": alert,
    }


def build_secureworks_log_records(
    alerts: list[dict],
    *,
    limit: int,
    source_name: str = "secureworks",
    event_type: str = "alert",
) -> list[dict]:
    records: list[dict] = []

    for alert in alerts:
        record = build_secureworks_log_record(
            alert,
            source_name=source_name,
            event_type=event_type,
        )
        if not record["message"]:
            continue
        records.append(record)
        if len(records) >= limit:
            break

    return records
