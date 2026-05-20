"""Plain-text email templates for HUNTER notifications.

Kept in a separate module so the templates can evolve (HTML, branding,
localisation) without touching the SMTP transport in ``email_service``.

The helpers below access alert / client attributes defensively (``getattr``
with safe defaults). Missing or oddly named fields render as ``"N/A"`` so a
malformed object can never crash the notification path.
"""

from __future__ import annotations

import re
from typing import Any

from backend.config import settings

# ----------------------------------------------------------------------------
# Source detection
# ----------------------------------------------------------------------------
#
# Alert rows do not carry an explicit source tool — we infer it from the
# ``raw_log_ref`` prefix (Sigma scans), the Elasticsearch index name (Wazuh /
# Logstash pipelines), or strings inside ``description`` left there by the
# correlation engine. Falls back to ``"HUNTER"`` so the user still sees
# something meaningful instead of ``"N/A"``.

_SOURCE_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("wazuh", "Wazuh"),
    ("secureworks", "Secureworks"),
    ("taegis", "Secureworks Taegis"),
    ("openvas", "OpenVAS"),
    ("greenbone", "OpenVAS"),
    ("crowdstrike", "CrowdStrike"),
    ("sentinel", "Microsoft Sentinel"),
    ("splunk", "Splunk"),
    ("elastic", "Elastic SIEM"),
)


def _safe(value: Any) -> str:
    """Render a scalar as a string, falling back to ``"N/A"`` for empty/None."""
    if value is None:
        return "N/A"
    text = str(value).strip()
    return text or "N/A"


def _detect_source(alert: Any) -> str:
    explicit = getattr(alert, "source", None) or getattr(alert, "source_tool", None)
    if explicit:
        return str(explicit)

    raw_ref = (getattr(alert, "raw_log_ref", None) or "").lower()
    description = (getattr(alert, "description", None) or "").lower()
    haystack = f"{raw_ref}\n{description}"

    for needle, label in _SOURCE_KEYWORDS:
        if needle in haystack:
            return label

    if raw_ref.startswith("sigma:"):
        return "Sigma rule"
    if getattr(alert, "hunting_job_id", None) is not None:
        return "HUNTER correlation"
    return "HUNTER"


def _asset_label(alert: Any) -> str:
    asset = getattr(alert, "asset", None)
    if asset is None:
        return "N/A"
    for attr in ("hostname", "name", "ip_address"):
        value = getattr(asset, attr, None)
        if value:
            return str(value)
    return "N/A"


def _asset_ip(alert: Any) -> str:
    asset = getattr(alert, "asset", None)
    if asset is None:
        return "N/A"
    ip_value = getattr(asset, "ip_address", None)
    return _safe(ip_value)


def _matched_iocs(alert: Any) -> str:
    iocs = getattr(alert, "iocs", None) or []
    rendered: list[str] = []
    for ioc in iocs:
        value = (
            getattr(ioc, "value_normalized", None)
            or getattr(ioc, "value", None)
        )
        if not value:
            continue
        ioc_type = getattr(ioc, "type", None)
        type_label = getattr(ioc_type, "value", None) or ioc_type
        rendered.append(f"{type_label}:{value}" if type_label else str(value))
    if not rendered:
        return "N/A"
    if len(rendered) <= 3:
        return ", ".join(rendered)
    return ", ".join(rendered[:3]) + f" (+{len(rendered) - 3} more)"


def _severity_label(alert: Any) -> str:
    severity = getattr(alert, "severity", None)
    if severity is None:
        return "N/A"
    value = getattr(severity, "value", None) or severity
    return str(value).upper()


def _client_name(alert: Any, client: Any | None) -> str:
    if client is not None:
        name = getattr(client, "name", None)
        if name:
            return str(name)
    embedded = getattr(alert, "client", None)
    if embedded is not None:
        name = getattr(embedded, "name", None)
        if name:
            return str(name)
    return "N/A"


def _detection_time(alert: Any) -> str:
    detected_at = (
        getattr(alert, "detected_at", None)
        or getattr(alert, "created_at", None)
    )
    if detected_at is None:
        return "N/A"
    # ``datetime`` objects render via isoformat for readability; everything
    # else falls back to ``str``.
    iso = getattr(detected_at, "isoformat", None)
    return iso() if callable(iso) else _safe(detected_at)


def _description(alert: Any) -> str:
    description = getattr(alert, "description", None)
    text = _safe(description)
    if text == "N/A":
        return text
    # Strip the "Matched IoCs:" / "Log source:" headers the correlation
    # engine prepends, since we surface those fields explicitly already.
    cleaned = re.sub(
        r"^(Matched IoCs|Log source|Event type|Observed at)\s*:.*\n?",
        "",
        text,
        flags=re.MULTILINE,
    )
    return cleaned.strip() or text


def _alert_url(alert: Any) -> str | None:
    base = settings.hunter_public_url
    alert_id = getattr(alert, "id", None)
    if not base or alert_id is None:
        return None
    return f"{base.rstrip('/')}/alerts/{alert_id}"


# ----------------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------------

def build_alert_email(alert: Any, client: Any | None = None) -> tuple[str, str]:
    """Build the ``(subject, body)`` pair for a new-alert notification.

    The function is intentionally defensive: every field access goes through
    ``getattr`` with a default, so a partially populated or mock alert can
    never raise ``AttributeError`` from this code path.
    """

    severity = _severity_label(alert)
    title = _safe(getattr(alert, "title", None))
    client_name = _client_name(alert, client)
    source = _detect_source(alert)
    asset = _asset_label(alert)
    ip_address = _asset_ip(alert)
    matched_iocs = _matched_iocs(alert)
    mitre = _safe(getattr(alert, "mitre_technique_id", None))
    detection_time = _detection_time(alert)
    description = _description(alert)
    alert_url = _alert_url(alert)

    subject = f"[HUNTER] New {severity} Alert Detected"

    lines: list[str] = [
        "Hello,",
        "",
        "A new security alert has been created in HUNTER.",
        "",
        "Alert details:",
        f"Alert name: {title}",
        f"Severity: {severity}",
        f"Client: {client_name}",
        f"Source: {source}",
        f"Detected asset: {asset}",
        f"IP address: {ip_address}",
        f"Matched IoC: {matched_iocs}",
        f"MITRE technique: {mitre}",
        f"Detection time: {detection_time}",
        "",
        "Description:",
        description,
        "",
        "Recommended action:",
        "Please access the HUNTER platform, review the alert details, "
        "and start the investigation.",
    ]

    if alert_url:
        lines.extend(["", f"Alert link: {alert_url}"])

    lines.extend(["", "Regards,", "HUNTER Platform"])

    return subject, "\n".join(lines) + "\n"
