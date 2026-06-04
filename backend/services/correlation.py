import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import cast, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from backend.integrations.elasticsearch_client import (
    _IOC_FIELD_MAP,
    search_client_logs_by_iocs,
    search_client_logs_by_keywords,
)
from backend.integrations.enrichment_client import enrich_ioc
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment
from backend.models.enums import (
    AlertStatus,
    AssetCriticality,
    AssetType,
    Severity,
)
from backend.models.correlation import CorrelationFinding
from backend.models.ioc import IoC
from backend.models.threat import Threat
from backend.correlation.dedup import compute_fingerprint, find_existing_by_fingerprint
from backend.services.deduplication import alert_fingerprint
from backend.services.email_service import notify_alert_created
from backend.services.risk_scoring import build_alert_recommendation, score_correlation_evidence


def _parse_hit_time(value) -> datetime | None:
    """Parse an ES @timestamp (ISO string) into a datetime, or None."""
    if value is None or isinstance(value, datetime):
        return value
    text_value = str(value).strip()
    if not text_value:
        return None
    if text_value.endswith("Z"):
        text_value = text_value[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text_value)
    except ValueError:
        return None

_logger = logging.getLogger(__name__)

_CONNECTOR_STALE_AFTER = timedelta(hours=2)
_CONNECTOR_NEVER_SUCCEEDED_GRACE = timedelta(hours=1)
_CONNECTOR_ERROR_STATUSES = {"error", "failed"}

_SEVERITY_RANK = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}
_SEVERITY_BY_RANK = {rank: severity for severity, rank in _SEVERITY_RANK.items()}
_SEVERITY_HINT_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}
_CRITICALITY_BOOST = {
    AssetCriticality.LOW: 0,
    AssetCriticality.MEDIUM: 0,
    AssetCriticality.HIGH: 1,
    AssetCriticality.CRITICAL: 2,
}
_MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TECHNIQUE_FIELD_NAMES = {
    "attack_technique_ids",
    "attacktechniqueids",
    "attack_technique_id",
    "attacktechniqueid",
    "mitre_techniques",
    "mitretechniques",
    "mitre_technique",
    "mitretechnique",
    "technique_ids",
    "techniqueids",
    "technique_id",
    "techniqueid",
}
_WEAK_PATTERN_KEYWORDS = {
    "base64",
    "bypass",
    "encrypt",
    "exploit",
    "patch",
    "vulnerable",
    "vulnerability",
}
_STRONG_FALLBACK_KEYWORDS_BY_TECHNIQUE = {
    "T1190": (
        "cve-",
        "remote code execution",
        "rce",
        "public-facing",
        "public facing",
        "web server",
        "web application",
        "web app",
        "vpn",
        "firewall",
        "exchange",
        "apache",
        "nginx",
        "tomcat",
        "confluence",
        "citrix",
        "fortinet",
        "sonicwall",
        "ivanti",
        "proof of concept",
    ),
}
_USERNAME_FIELD_NAMES = {
    "account_name",
    "accountname",
    "email_address",
    "emailaddress",
    "principal_name",
    "principalname",
    "user",
    "user_id",
    "userid",
    "user_name",
    "username",
}


def _asset_label(hostname: str | None, ip_address: str | None, username: str | None = None) -> str:
    return hostname or ip_address or (f"user:{username}" if username else "unknown-asset")


def _clean_attribution_value(value: Any) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    return cleaned[:255]


def _first_value_for_keys(data: Any, field_names: set[str], *, max_depth: int = 6) -> str | None:
    if max_depth < 0:
        return None

    if isinstance(data, dict):
        for key, value in data.items():
            if _normalise_field_key(str(key)) not in field_names:
                continue
            if isinstance(value, (list, dict)):
                nested = _first_value_for_keys(value, field_names, max_depth=max_depth - 1)
                if nested:
                    return nested
            cleaned = _clean_attribution_value(value)
            if cleaned:
                return cleaned

        for value in data.values():
            nested = _first_value_for_keys(value, field_names, max_depth=max_depth - 1)
            if nested:
                return nested

    if isinstance(data, list):
        for item in data:
            nested = _first_value_for_keys(item, field_names, max_depth=max_depth - 1)
            if nested:
                return nested

    return None


def _hit_username(hit_source: dict) -> str | None:
    return _first_value_for_keys(hit_source, _USERNAME_FIELD_NAMES)


def _default_asset_criticality(asset_type: AssetType | None) -> AssetCriticality:
    if asset_type == AssetType.SERVER:
        return AssetCriticality.HIGH
    if asset_type == AssetType.NETWORK_DEVICE:
        return AssetCriticality.HIGH
    return AssetCriticality.MEDIUM


def _score_severity(base_severity: Severity, criticality: AssetCriticality) -> Severity:
    ranked = _SEVERITY_RANK[base_severity] + _CRITICALITY_BOOST[criticality]
    return _SEVERITY_BY_RANK[min(ranked, max(_SEVERITY_BY_RANK))]


def _normalise_field_key(value: str) -> str:
    return re.sub(r"[^a-z0-9_]", "", value.strip().lower())


def _extract_mitre_ids_from_technique_fields(value: Any, *, field_key: str | None = None) -> set[str]:
    techniques: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            normalised_key = _normalise_field_key(str(key))
            child_field_key = normalised_key if normalised_key in _TECHNIQUE_FIELD_NAMES else field_key
            techniques.update(_extract_mitre_ids_from_technique_fields(child, field_key=child_field_key))
        return techniques
    if isinstance(value, list):
        for item in value:
            techniques.update(_extract_mitre_ids_from_technique_fields(item, field_key=field_key))
        return techniques
    if field_key in _TECHNIQUE_FIELD_NAMES and isinstance(value, (str, int, float)):
        techniques.update(match.upper() for match in _MITRE_ID_RE.findall(str(value)))
    return techniques


def _hit_match_text(hit_source: dict) -> str:
    fields = [
        hit_source.get("message"),
        hit_source.get("title"),
        hit_source.get("description"),
        hit_source.get("headline"),
    ]
    raw_event = hit_source.get("raw_event")
    if isinstance(raw_event, dict):
        for key in ("headline", "title", "description", "message"):
            fields.append(raw_event.get(key))
        raw_inner = raw_event.get("_raw")
        if isinstance(raw_inner, dict):
            metadata = raw_inner.get("metadata")
            if isinstance(metadata, dict):
                fields.extend([metadata.get("title"), metadata.get("description")])
    return " ".join(str(field) for field in fields if field)


def _keyword_matches_text(keyword: str, text_lower: str) -> bool:
    cleaned = str(keyword or "").strip().lower()
    if not cleaned:
        return False
    if re.fullmatch(r"[a-z0-9_-]+", cleaned):
        return bool(re.search(rf"(?<![a-z0-9_-]){re.escape(cleaned)}(?![a-z0-9_-])", text_lower))
    return cleaned in text_lower


def _technique_matches(expected_technique: str, observed_techniques: set[str]) -> bool:
    return expected_technique in observed_techniques or any(
        observed.startswith(f"{expected_technique}.") or expected_technique.startswith(f"{observed}.")
        for observed in observed_techniques
    )


def _hit_matches_hypothesis(hit_source: dict, hypothesis: Any, keywords: list[str]) -> bool:
    """Validate a keyword candidate before creating a pattern alert.

    Secureworks MITRE technique IDs are higher quality than generic text terms.
    If technique IDs are present on the detection, require the selected
    hypothesis technique to be present. Text matching remains as a fallback for
    records without technique metadata.
    """
    expected_technique = str(getattr(hypothesis, "mitre_technique_id", "") or "").upper()
    observed_techniques = _extract_mitre_ids_from_technique_fields(hit_source)
    if observed_techniques and expected_technique:
        return _technique_matches(expected_technique, observed_techniques)

    text_lower = _hit_match_text(hit_source).lower()
    strong_keywords = _STRONG_FALLBACK_KEYWORDS_BY_TECHNIQUE.get(expected_technique)
    if strong_keywords is not None:
        return any(_keyword_matches_text(keyword, text_lower) for keyword in strong_keywords)

    useful_keywords = [
        keyword
        for keyword in keywords
        if str(keyword).strip().lower() not in _WEAK_PATTERN_KEYWORDS
    ]
    return any(_keyword_matches_text(keyword, text_lower) for keyword in useful_keywords)


async def _get_or_create_asset(
    session: AsyncSession,
    *,
    client_id: UUID,
    hostname: str | None,
    ip_address: str | None,
    asset_type_value: str | None,
    os_value: str | None,
    username: str | None = None,
) -> Asset | None:
    username = _clean_attribution_value(username)
    user_asset_id = f"user:{username}" if username and not hostname and not ip_address else None
    if not hostname and not ip_address and not user_asset_id:
        return None

    filters = []
    if hostname:
        filters.append(Asset.hostname == hostname)
    if ip_address:
        filters.append(Asset.ip_address == cast(ip_address, INET))
    if user_asset_id:
        filters.append(Asset.asset_id == user_asset_id)

    statement = select(Asset).where(Asset.client_id == client_id, or_(*filters))
    asset = (await session.execute(statement)).scalar_one_or_none()

    asset_type = AssetType(asset_type_value) if asset_type_value in AssetType._value2member_map_ else AssetType.OTHER

    if asset is None:
        asset = Asset(
            client_id=client_id,
            asset_id=user_asset_id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type=asset_type,
            os=os_value,
            owner=username,
            criticality=_default_asset_criticality(asset_type),
            discovered_at=datetime.now(timezone.utc),
        )
        session.add(asset)
        await session.flush()
        return asset

    if hostname and not asset.hostname:
        asset.hostname = hostname
    if ip_address and not asset.ip_address:
        asset.ip_address = ip_address
    if user_asset_id and not asset.asset_id:
        asset.asset_id = user_asset_id
    if os_value and not asset.os:
        asset.os = os_value
    if username and not asset.owner:
        asset.owner = username
    if asset.asset_type == AssetType.OTHER and asset_type != AssetType.OTHER:
        asset.asset_type = asset_type
    if asset.discovered_at is None:
        asset.discovered_at = datetime.now(timezone.utc)

    return asset


def _build_alert_description(hit_source: dict, matched_iocs: list[IoC]) -> str:
    message_excerpt = str(hit_source.get("message", "")).strip().replace("\n", " ")
    if len(message_excerpt) > 400:
        message_excerpt = f"{message_excerpt[:397]}..."

    matched_values = ", ".join(
        f"{ioc.type.value}:{ioc.value_normalized}" for ioc in matched_iocs
    )

    lines = [
        f"Matched IoCs: {matched_values}",
        f"Log source: {hit_source.get('source', 'unknown')}",
        f"Event type: {hit_source.get('event_type', 'generic')}",
        f"Observed at: {hit_source.get('@timestamp', 'unknown')}",
    ]
    username = _hit_username(hit_source)
    if username:
        lines.append(f"User: {username}")
    if message_excerpt:
        lines.append(f"Message: {message_excerpt}")
    return "\n".join(lines)


def _summarize_enrichment(ioc: IoC) -> str | None:
    enrichment = ioc.enrichment or {}
    providers: list[str] = []

    virustotal = enrichment.get("virustotal")
    if isinstance(virustotal, dict) and virustotal.get("found"):
        providers.append(
            "virustotal "
            f"malicious={virustotal.get('malicious', 0)} "
            f"suspicious={virustotal.get('suspicious', 0)}"
        )

    shodan = enrichment.get("shodan")
    if isinstance(shodan, dict) and shodan.get("found"):
        open_ports = shodan.get("open_ports", [])
        providers.append(f"shodan ports={len(open_ports)}")

    abuseipdb = enrichment.get("abuseipdb")
    if isinstance(abuseipdb, dict) and abuseipdb.get("found"):
        providers.append(
            "abuseipdb "
            f"score={abuseipdb.get('abuse_confidence_score', 0)} "
            f"reports={abuseipdb.get('total_reports', 0)}"
        )

    if not providers:
        return None

    return f"{ioc.type.value}:{ioc.value_normalized} -> {'; '.join(providers)}"


async def _enrich_matched_iocs(matched_iocs: list[IoC]) -> list[str]:
    summaries: list[str] = []

    for ioc in matched_iocs:
        if not ioc.enrichment:
            ioc.enrichment = await asyncio.to_thread(enrich_ioc, ioc.type, ioc.value_normalized)
            flag_modified(ioc, "enrichment")

        summary = _summarize_enrichment(ioc)
        if summary:
            summaries.append(summary)

    return summaries


async def _resolve_client_name(session: AsyncSession, client_id: UUID) -> str | None:
    statement = select(Client.name).where(Client.id == client_id)
    return (await session.execute(statement)).scalar_one_or_none()


async def correlate_iocs_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID,
    iocs: list[IoC],
    threat: Threat | None = None,
) -> list[Alert]:
    grouped_hits: dict[str, dict] = {}
    client_name = await _resolve_client_name(session, client_id)

    # Bulk-match ALL IoCs against the client logs in a single ES query (grouped
    # by observed-field). The previous per-IoC loop fired one ES round-trip per
    # IoC — with thousands of IoCs that held the DB transaction idle past
    # idle_in_transaction_session_timeout and crashed the hunt. One query per
    # field keeps Postgres untouched during the (now single) ES call.
    values_by_field: dict[str, set[str]] = {}
    iocs_by_field_value: dict[tuple[str, str], list[IoC]] = {}
    for ioc in iocs:
        field = _IOC_FIELD_MAP.get(ioc.type)
        if not field:
            continue
        value = ioc.value_normalized
        values_by_field.setdefault(field, set()).add(value)
        iocs_by_field_value.setdefault((field, value), []).append(ioc)

    if values_by_field:
        hits = await asyncio.to_thread(
            search_client_logs_by_iocs,
            client_id,
            values_by_field=values_by_field,
        )
        for hit in hits:
            hit_id = f"{hit.get('_index')}:{hit.get('_id')}"
            hit_source = hit.get("_source", {})
            matched: list[IoC] = []
            for field, wanted in values_by_field.items():
                doc_values = hit_source.get(field) or []
                if isinstance(doc_values, str):
                    doc_values = [doc_values]
                for doc_value in doc_values:
                    if doc_value in wanted:
                        matched.extend(iocs_by_field_value.get((field, doc_value), []))
            if not matched:
                continue
            bucket = grouped_hits.setdefault(hit_id, {"hit": hit, "iocs": []})
            bucket["iocs"].extend(matched)

    created_alerts: list[Alert] = []
    primary_technique = threat.mitre_techniques[0] if threat and threat.mitre_techniques else None

    for bucket in grouped_hits.values():
        hit = bucket["hit"]
        hit_source = hit.get("_source", {})
        matched_iocs = list({ioc.id: ioc for ioc in bucket["iocs"]}.values())
        hostname = hit_source.get("hostname")
        ip_address = hit_source.get("ip_address")
        username = _hit_username(hit_source)

        asset = await _get_or_create_asset(
            session,
            client_id=client_id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type_value=hit_source.get("asset_type"),
            os_value=hit_source.get("os"),
            username=username,
        )

        primary_ioc = max(matched_iocs, key=lambda candidate: _SEVERITY_RANK[candidate.severity])
        asset_criticality = asset.criticality if asset is not None else AssetCriticality.MEDIUM
        severity = _score_severity(primary_ioc.severity, asset_criticality)
        asset_name = _asset_label(hostname, ip_address, username)
        enrichment_lines = await _enrich_matched_iocs(matched_iocs)
        description = _build_alert_description(hit_source, matched_iocs)
        if enrichment_lines:
            description = f"{description}\nEnrichment:\n" + "\n".join(enrichment_lines)

        fingerprint = alert_fingerprint(
            client_id=client_id,
            matched_value=primary_ioc.value_normalized,
            severity=severity.value,
            bucket=datetime.now(timezone.utc).date().isoformat(),
        )
        existing_alert = (
            await session.execute(
                select(Alert).where(
                    Alert.client_id == client_id,
                    Alert.fingerprint == fingerprint,
                    Alert.status != AlertStatus.FALSE_POSITIVE,
                )
            )
        ).scalar_one_or_none()
        if existing_alert is not None:
            continue

        title = f"{primary_ioc.type.value.upper()} {primary_ioc.value_normalized} detected on {asset_name}"
        alert = Alert(
            client_id=client_id,
            hunting_job_id=hunting_job_id,
            asset_id=asset.id if asset is not None else None,
            threat_id=threat.id if threat is not None else None,
            severity=severity,
            status=AlertStatus.OPEN,
            title=title,
            description=description,
            raw_log_ref=f"{hit.get('_index')}:{hit.get('_id')}",
            mitre_technique_id=primary_technique,
            recommended_action=build_alert_recommendation(severity, title, primary_technique),
            fingerprint=fingerprint,
        )
        alert.iocs = matched_iocs
        session.add(alert)
        created_alerts.append(alert)

    if created_alerts:
        await session.flush()
        client_obj = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        for created_alert in created_alerts:
            await notify_alert_created(session, created_alert, client_obj)

    return created_alerts


def _severity_from_hint(hint: str | None) -> Severity:
    return _SEVERITY_HINT_MAP.get((hint or "").strip().lower(), Severity.MEDIUM)


async def run_hypothesis_hunts_for_client(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID,
    hypotheses: list,
    threat: Threat | None = None,
    period_days: int | None = None,
    per_pattern_limit: int = 50,
) -> tuple[list[Alert], list[str], dict[str, int]]:
    """Execute each hunt hypothesis against the client's ingested logs.

    For every hypothesis we run its `search_keywords` against the client's
    Elasticsearch logs (the events pulled from the client's platform during the
    hunt) and raise an alert for each matched event, tagged with the matching
    hypothesis' MITRE technique. This is the detection step that makes selecting
    attack patterns actually drive findings — previously the per-hypothesis
    queries were only rendered for display and never executed.

    Returns (created_alerts, notes, stats). `notes` carries a per-pattern match
    count so the hunt report shows what each pattern found (or that it was
    skipped for lacking keywords). `stats` separates raw matches from alerts
    created, so duplicate suppression is visible instead of looking like no
    detections happened.
    """
    notes: list[str] = []
    grouped_hits: dict[str, dict] = {}
    stats = {
        "patterns_evaluated": 0,
        "patterns_skipped": 0,
        "pattern_log_matches": 0,
        "pattern_unique_log_matches": 0,
        "pattern_duplicate_alerts_skipped": 0,
    }

    for hypothesis in hypotheses:
        stats["patterns_evaluated"] += 1
        keywords = [str(k).strip() for k in (hypothesis.search_keywords or []) if str(k).strip()]
        label = f"{hypothesis.attack_name} ({hypothesis.mitre_technique_id or 'no-technique'})"
        if not keywords:
            stats["patterns_skipped"] += 1
            notes.append(f"pattern '{label}' skipped: no search keywords to match")
            continue

        candidate_hits = await asyncio.to_thread(
            search_client_logs_by_keywords,
            client_id,
            keywords=keywords,
            period_days=period_days,
            limit=per_pattern_limit,
        )
        hits = [
            hit
            for hit in candidate_hits
            if _hit_matches_hypothesis(hit.get("_source", {}) or {}, hypothesis, keywords)
        ]
        stats["pattern_candidate_log_matches"] = (
            stats.get("pattern_candidate_log_matches", 0) + len(candidate_hits)
        )
        stats["pattern_log_matches"] += len(hits)
        if len(candidate_hits) == len(hits):
            notes.append(f"pattern '{label}' matched {len(hits)} client log event(s)")
        else:
            notes.append(
                f"pattern '{label}' matched {len(hits)} client log event(s) "
                f"after validating {len(candidate_hits)} keyword candidate(s)"
            )

        for hit in hits:
            hit_id = f"{hit.get('_index')}:{hit.get('_id')}"
            bucket = grouped_hits.setdefault(hit_id, {"hit": hit, "hypotheses": {}})
            key = hypothesis.mitre_technique_id or hypothesis.attack_name
            bucket["hypotheses"][key] = hypothesis

    created_alerts: list[Alert] = []
    seen_fingerprints: set[str] = set()
    # Step 4/5: accumulate per-(asset, MITRE technique) evidence so pattern
    # matches roll up into correlation findings (not just alerts).
    finding_groups: dict[tuple, dict] = {}
    stats["pattern_unique_log_matches"] = len(grouped_hits)

    for bucket in grouped_hits.values():
        hit = bucket["hit"]
        hit_source = hit.get("_source", {})
        matched_hyps = list(bucket["hypotheses"].values())

        hostname = hit_source.get("hostname")
        ip_address = hit_source.get("ip_address")
        username = _hit_username(hit_source)
        asset = await _get_or_create_asset(
            session,
            client_id=client_id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type_value=hit_source.get("asset_type"),
            os_value=hit_source.get("os"),
            username=username,
        )

        primary_hyp = max(
            matched_hyps,
            key=lambda h: _SEVERITY_RANK[_severity_from_hint(h.severity_hint)],
        )
        asset_criticality = asset.criticality if asset is not None else AssetCriticality.MEDIUM
        severity = _score_severity(_severity_from_hint(primary_hyp.severity_hint), asset_criticality)
        asset_name = _asset_label(hostname, ip_address, username)

        pattern_names = ", ".join(sorted({h.attack_name for h in matched_hyps}))
        techniques = sorted({h.mitre_technique_id for h in matched_hyps if h.mitre_technique_id})
        primary_technique = techniques[0] if techniques else None

        message_excerpt = str(hit_source.get("message", "")).strip().replace("\n", " ")
        if len(message_excerpt) > 400:
            message_excerpt = f"{message_excerpt[:397]}..."
        description_lines = [
            f"Matched hunt pattern(s): {pattern_names}",
            f"MITRE technique(s): {', '.join(techniques) if techniques else 'n/a'}",
            f"Log source: {hit_source.get('source', 'unknown')}",
            f"Event type: {hit_source.get('event_type', 'generic')}",
            f"Observed at: {hit_source.get('@timestamp', 'unknown')}",
        ]
        if username:
            description_lines.append(f"User: {username}")
        if message_excerpt:
            description_lines.append(f"Message: {message_excerpt}")
        description = "\n".join(description_lines)

        # Dedup per (client, pattern/technique, asset, severity, day) — NOT per
        # log document. Many Secureworks detection-description events match the
        # same pattern keywords; keying on the document id let each one spawn a
        # near-identical alert on the same (often unknown) asset. Keying on the
        # asset collapses those into one while keeping distinct assets separate.
        asset_key = str(asset.id) if asset is not None else asset_name

        # Accumulate finding evidence for EVERY matched event (even if its alert
        # dedupes below), grouped by (asset, MITRE technique).
        group_key = (asset_key, primary_technique or "unknown")
        group = finding_groups.setdefault(group_key, {
            "asset_id": asset.id if asset is not None else None,
            "asset_name": asset_name,
            "technique": primary_technique,
            "patterns": set(),
            "events": 0,
            "log_refs": [],
            "severity_rank": 0,
            "has_user": False,
            "critical_hyp": False,
            "first": None,
            "last": None,
        })
        group["events"] += 1
        group["patterns"].update(h.attack_name for h in matched_hyps)
        if len(group["log_refs"]) < 25:
            group["log_refs"].append(f"{hit.get('_index')}:{hit.get('_id')}")
        group["severity_rank"] = max(group["severity_rank"], _SEVERITY_RANK[severity])
        if username:
            group["has_user"] = True
        if any((h.severity_hint or "").strip().lower() == "critical" for h in matched_hyps):
            group["critical_hyp"] = True
        ts = _parse_hit_time(hit_source.get("@timestamp"))
        if ts is not None:
            group["first"] = ts if group["first"] is None else min(group["first"], ts)
            group["last"] = ts if group["last"] is None else max(group["last"], ts)

        fingerprint = alert_fingerprint(
            client_id=client_id,
            matched_value=f"pattern:{primary_technique or primary_hyp.attack_name}:{asset_key}",
            severity=severity.value,
            bucket=datetime.now(timezone.utc).date().isoformat(),
        )
        # In-run guard: sibling buckets in this same run now share a fingerprint,
        # and a DB SELECT may not see rows added-but-not-committed this run.
        if fingerprint in seen_fingerprints:
            stats["pattern_duplicate_alerts_skipped"] += 1
            continue
        existing_alert = (
            await session.execute(
                select(Alert).where(
                    Alert.client_id == client_id,
                    Alert.fingerprint == fingerprint,
                    Alert.status != AlertStatus.FALSE_POSITIVE,
                )
            )
        ).scalar_one_or_none()
        if existing_alert is not None:
            stats["pattern_duplicate_alerts_skipped"] += 1
            continue
        seen_fingerprints.add(fingerprint)

        title = f"{primary_hyp.attack_name} pattern matched on {asset_name}"
        alert = Alert(
            client_id=client_id,
            hunting_job_id=hunting_job_id,
            asset_id=asset.id if asset is not None else None,
            threat_id=threat.id if threat is not None else None,
            severity=severity,
            status=AlertStatus.OPEN,
            title=title,
            description=description,
            raw_log_ref=f"{hit.get('_index')}:{hit.get('_id')}",
            mitre_technique_id=primary_technique,
            recommended_action=build_alert_recommendation(severity, title, primary_technique),
            fingerprint=fingerprint,
        )
        session.add(alert)
        created_alerts.append(alert)

    if created_alerts:
        await session.flush()
        client_obj = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        for created_alert in created_alerts:
            await notify_alert_created(session, created_alert, client_obj)

    if stats["pattern_duplicate_alerts_skipped"]:
        notes.append(
            "pattern duplicate suppression skipped "
            f"{stats['pattern_duplicate_alerts_skipped']} existing alert(s)"
        )

    # --- Step 4/5: roll pattern matches up into correlation findings ---
    # One finding per (asset, MITRE technique) for this hunt, with the matched
    # events as evidence and a recorded time window. Deduped per hunt via
    # fingerprint so re-runs update rather than duplicate. Scoring here is basic;
    # the unified scoring scheme is a later step.
    pattern_findings_created = 0
    now = datetime.now(timezone.utc)
    for (asset_key, technique), g in finding_groups.items():
        events = g["events"]
        # Unified correlation scoring (same scheme as MITRE/IoC findings).
        evidence_flags = {"pattern_match"}
        if g["asset_id"] is not None:
            evidence_flags.add("same_asset")
        if technique != "unknown":
            evidence_flags.add("same_mitre")
        if g["has_user"]:
            evidence_flags.add("same_user")
        if g["critical_hyp"]:
            evidence_flags.add("critical_hypothesis")
        if g["last"] is not None and g["last"] >= now - timedelta(hours=24):
            evidence_flags.add("recent_activity")
        score, breakdown, finding_severity = score_correlation_evidence(
            evidence_flags, volume=events * 4
        )
        pattern_label = ", ".join(sorted(g["patterns"])) or "pattern"
        matched_value = technique if technique != "unknown" else pattern_label[:120]
        window_note = ""
        if g["first"] and g["last"]:
            window_note = f" between {g['first'].isoformat()} and {g['last'].isoformat()}"
        explanation = (
            f"{events} client log event(s) matched hunt pattern(s) [{pattern_label}] "
            f"on {g['asset_name']}"
            + (f" — MITRE {technique}" if technique != "unknown" else "")
            + f"{window_note}. Behavioral/pattern correlation against the client's "
            "ingested logs (no OSINT IoC overlap required)."
        )
        recommendation = (
            f"Investigate {g['asset_name']} for {pattern_label} activity; validate "
            "the matched events and scope related hosts/users."
        )
        evidence = {
            "match_type": "pattern_match",
            "patterns": sorted(g["patterns"]),
            "mitre_technique": technique if technique != "unknown" else None,
            "event_count": events,
            "log_refs": g["log_refs"],
            "window": {
                "first": g["first"].isoformat() if g["first"] else None,
                "last": g["last"].isoformat() if g["last"] else None,
            },
        }
        fingerprint = compute_fingerprint(
            client_id=client_id,
            matched_value=f"{technique}|{asset_key}",
            asset_id=g["asset_id"],
            match_type="pattern_match",
            dedup_bucket=f"hunt:{hunting_job_id}",
        )
        existing = await find_existing_by_fingerprint(session, fingerprint=fingerprint)
        if existing is not None:
            existing.severity = finding_severity
            existing.risk_score = score
            existing.confidence = 75
            existing.frequency = events
            existing.last_seen = g["last"] or now
            existing.explanation = explanation
            existing.recommendation = recommendation
            existing.evidence = evidence
            existing.score_breakdown = breakdown
            continue
        session.add(CorrelationFinding(
            client_id=client_id,
            hunt_id=hunting_job_id,
            asset_id=g["asset_id"],
            match_type="pattern_match",
            matched_value=matched_value,
            source_external="hunt_pattern",
            source_internal=f"pattern:{technique}:{asset_key}",
            confidence=75,
            risk_score=score,
            severity=finding_severity,
            score_breakdown=breakdown,
            explanation=explanation,
            recommendation=recommendation,
            evidence=evidence,
            fingerprint=fingerprint,
            first_seen=g["first"] or now,
            last_seen=g["last"] or now,
            frequency=events,
        ))
        pattern_findings_created += 1

    if pattern_findings_created:
        await session.flush()
        notes.append(
            f"pattern correlation: {pattern_findings_created} finding(s) created "
            "from pattern matches (grouped by asset + MITRE technique)"
        )
    stats["pattern_findings_created"] = pattern_findings_created

    return created_alerts, notes, stats


async def collect_connector_warnings(
    session: AsyncSession,
    client_id: UUID,
) -> list[dict]:
    """Return warnings for connectors that are erroring or stale for the given client.

    A connector triggers a warning when any of:
      - status is "error" or "failed"
      - last_success_at is older than 2 hours
      - last_success_at is None and the connector was created more than 1 hour ago
    """
    try:
        statement = (
            select(ClientConnector)
            .join(ClientEnvironment, ClientConnector.environment_id == ClientEnvironment.id)
            .where(ClientEnvironment.client_id == client_id)
        )
        connectors = list((await session.execute(statement)).scalars().all())
    except Exception as exc:
        _logger.warning("collect_connector_warnings query failed for client %s: %s", client_id, exc)
        return []

    now = datetime.now(timezone.utc)
    warnings: list[dict] = []

    for connector in connectors:
        status = (connector.status or "").lower()
        last_success = connector.last_success_at
        created_at = connector.created_at
        reason: str | None = None

        if status in _CONNECTOR_ERROR_STATUSES:
            reason = (
                "authentication failure"
                if connector.last_error and "auth" in connector.last_error.lower()
                else f"connector reporting status '{status}'"
            )
        elif last_success is not None and (now - last_success) > _CONNECTOR_STALE_AFTER:
            reason = "no successful collection in the last 2 hours"
        elif last_success is None and created_at is not None and (now - created_at) > _CONNECTOR_NEVER_SUCCEEDED_GRACE:
            reason = "connector has never completed a successful collection"

        if reason is None:
            continue

        warnings.append({
            "connector_id": str(connector.id),
            "connector_name": connector.name,
            "status": status or "unknown",
            "last_success_at": last_success.isoformat() if last_success is not None else None,
            "last_error": connector.last_error,
            "reason": reason,
        })

    return warnings
