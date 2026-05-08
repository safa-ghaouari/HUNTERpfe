"""Database-backed Sigma rule service with safe execution abstraction."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.integrations.elasticsearch_client import client_logs_index_name, get_elasticsearch_client
from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment
from backend.models.hunting_job import HuntingJob
from backend.models.sigma import SigmaExecution, SigmaMatch, SigmaRule
from backend.services.deduplication import sigma_match_fingerprint
from backend.models.user import User
from backend.services.mitre_mapping import ensure_default_mitre_techniques, normalize_technique_id, sanitize_evidence

logger = logging.getLogger(__name__)

_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


class SigmaServiceError(ValueError):
    """Validation or operational error that should become a clean API response."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_sigma_rule_input(*, yaml_text: str | None = None, rule: dict[str, Any] | None = None) -> dict[str, Any]:
    if rule is not None:
        parsed = rule
    elif yaml_text:
        try:
            import yaml
        except Exception as exc:
            raise SigmaServiceError("YAML parsing is unavailable because PyYAML is not installed.", status_code=503) from exc
        try:
            parsed = yaml.safe_load(yaml_text)
        except Exception as exc:
            raise SigmaServiceError(f"Invalid Sigma YAML: {exc}", status_code=400) from exc
    else:
        raise SigmaServiceError("Either yaml_text or rule must be provided.", status_code=400)

    if not isinstance(parsed, dict):
        raise SigmaServiceError("Sigma import must contain exactly one rule object.", status_code=400)
    return parsed


def validate_sigma_rule(raw_rule: dict[str, Any]) -> None:
    if not str(raw_rule.get("title") or "").strip():
        raise SigmaServiceError("Sigma rule title is required.", status_code=400)
    detection = raw_rule.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise SigmaServiceError("Sigma rule detection section is required.", status_code=400)
    if "condition" not in detection:
        raise SigmaServiceError("Sigma rule detection.condition is required.", status_code=400)


def extract_mitre_techniques(tags: list[Any] | None) -> list[str]:
    results: list[str] = []
    for tag in tags or []:
        match = _TECHNIQUE_RE.match(str(tag))
        if match:
            results.append(normalize_technique_id(match.group(1)))
    return sorted(set(results))


def normalize_sigma_rule(raw_rule: dict[str, Any]) -> dict[str, Any]:
    validate_sigma_rule(raw_rule)
    sanitized = sanitize_evidence(raw_rule)
    tags = [str(tag) for tag in sanitized.get("tags") or []]
    rule_id = str(sanitized.get("id") or "").strip()
    if not rule_id:
        rule_id = _stable_rule_id(sanitized)

    return {
        "rule_id": rule_id,
        "title": str(sanitized["title"]).strip(),
        "description": sanitized.get("description"),
        "status": sanitized.get("status"),
        "author": sanitized.get("author"),
        "logsource": sanitized.get("logsource") or {},
        "detection": sanitized["detection"],
        "level": sanitized.get("level"),
        "tags": tags,
        "mitre_techniques": extract_mitre_techniques(tags),
        "raw_rule": sanitized,
    }


async def import_sigma_rule(
    session: AsyncSession,
    *,
    yaml_text: str | None = None,
    rule: dict[str, Any] | None = None,
    enabled: bool = True,
) -> tuple[SigmaRule, bool]:
    normalized = normalize_sigma_rule(parse_sigma_rule_input(yaml_text=yaml_text, rule=rule))
    existing = (
        await session.execute(select(SigmaRule).where(SigmaRule.rule_id == normalized["rule_id"]))
    ).scalar_one_or_none()
    if existing is not None:
        for field, value in normalized.items():
            setattr(existing, field, value)
        existing.enabled = enabled
        await session.flush()
        return existing, False

    sigma_rule = SigmaRule(**normalized, enabled=enabled)
    session.add(sigma_rule)
    await session.flush()
    return sigma_rule, True


async def execute_sigma_rule(
    session: AsyncSession,
    *,
    sigma_rule: SigmaRule,
    client_id: UUID,
    hunt_id: UUID | None = None,
    connector_id: UUID | None = None,
    backend: str = "elasticsearch",
    max_matches: int = 50,
    created_by: UUID | None = None,
) -> tuple[SigmaExecution, list[SigmaMatch], str]:
    """Execute a Sigma rule when a backend is available.

    Returns (execution, matches, message). Unavailable backends are recorded as
    SigmaExecution.status="unavailable" with zero matches.
    """
    execution = SigmaExecution(
        rule_id=sigma_rule.id,
        client_id=client_id,
        hunt_id=hunt_id,
        connector_id=connector_id,
        status="running",
        backend=backend,
        created_by=created_by,
    )
    session.add(execution)
    await session.flush()

    if not sigma_rule.enabled:
        return await _finish_execution(
            session,
            execution,
            status="disabled",
            message="Sigma rule is disabled.",
        )

    if backend != "elasticsearch":
        return await _finish_execution(
            session,
            execution,
            status="unavailable",
            message=f"Sigma execution backend '{backend}' is not configured.",
        )

    if not settings.sigma_enabled or not settings.elasticsearch_enabled:
        return await _finish_execution(
            session,
            execution,
            status="unavailable",
            message="Sigma execution backend is not configured.",
        )

    query_result = convert_rule_to_query(sigma_rule)
    if query_result["status"] != "success":
        return await _finish_execution(
            session,
            execution,
            status=query_result["status"],
            message=query_result["message"],
        )

    query = query_result["query"]
    execution.query = query

    try:
        hits = await asyncio.to_thread(_search_elasticsearch, client_id, query, max_matches)
    except SigmaServiceError as exc:
        return await _finish_execution(
            session,
            execution,
            status=exc_status(exc),
            message=str(exc),
        )
    except Exception as exc:
        return await _finish_execution(
            session,
            execution,
            status="unavailable",
            message=f"Sigma execution backend is unavailable: {exc.__class__.__name__}",
        )

    matches: list[SigmaMatch] = []
    for hit in hits:
        fingerprint = sigma_match_fingerprint(
            client_id=client_id,
            rule_id=sigma_rule.id,
            event_id=hit.get("_id"),
            asset_id=None,
            matched_at=_parse_es_timestamp(hit),
        )
        existing = (
            await session.execute(select(SigmaMatch).where(SigmaMatch.fingerprint == fingerprint))
        ).scalar_one_or_none()
        if existing is not None:
            continue
        sigma_match = SigmaMatch(
            execution_id=execution.id,
            rule_id=sigma_rule.id,
            client_id=client_id,
            event_id=None,
            asset_id=None,
            matched_at=_parse_es_timestamp(hit),
            severity=sigma_rule.level,
            evidence={
                "rule_id": sigma_rule.rule_id,
                "title": sigma_rule.title,
                "mitre_techniques": sigma_rule.mitre_techniques,
                "backend": "elasticsearch",
                "es_index": hit.get("_index"),
                "es_doc_id": hit.get("_id"),
            },
            raw_match=sanitize_evidence(hit),
            fingerprint=fingerprint,
        )
        session.add(sigma_match)
        matches.append(sigma_match)

    execution.status = "success"
    execution.matches_count = len(matches)
    execution.finished_at = datetime.now(timezone.utc)
    await ensure_default_mitre_techniques(session)
    await session.flush()
    return execution, matches, "Sigma execution completed."


def convert_rule_to_query(sigma_rule: SigmaRule) -> dict[str, str | None]:
    """Convert a DB-backed Sigma rule to an Elasticsearch Lucene query."""
    try:
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.collection import SigmaCollection
    except Exception:
        return {
            "status": "unavailable",
            "query": None,
            "message": "Sigma conversion backend is not configured.",
        }

    conversion_rule = dict(sigma_rule.raw_rule or {})
    conversion_rule["id"] = _conversion_uuid(sigma_rule.rule_id)

    try:
        collection = SigmaCollection.from_dicts([conversion_rule])
        backend = LuceneBackend()
        queries: list[str] = []
        for rule in collection:
            queries.extend(backend.convert_rule(rule))
    except Exception as exc:
        return {
            "status": "failed",
            "query": None,
            "message": f"Sigma query conversion failed: {exc}",
        }

    if not queries:
        return {"status": "failed", "query": None, "message": "Sigma rule produced no backend query."}
    return {"status": "success", "query": " OR ".join(f"({query})" for query in queries), "message": "ok"}


async def validate_sigma_run_scope(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunt_id: UUID | None,
    connector_id: UUID | None,
) -> Client:
    client = await session.get(Client, client_id)
    if client is None or not client.is_active:
        raise SigmaServiceError("Client not found or inactive.", status_code=404)

    if hunt_id is not None:
        hunt = await session.get(HuntingJob, hunt_id)
        if hunt is None:
            raise SigmaServiceError("Hunt not found.", status_code=404)
        if hunt.client_id is not None and hunt.client_id != client_id:
            raise SigmaServiceError("Hunt does not belong to this client.", status_code=400)

    if connector_id is not None:
        connector = await session.get(ClientConnector, connector_id)
        if connector is None:
            raise SigmaServiceError("Connector not found.", status_code=404)
        environment = await session.get(ClientEnvironment, connector.environment_id)
        if environment is None or environment.client_id != client_id:
            raise SigmaServiceError("Connector does not belong to this client.", status_code=400)

    return client


async def _finish_execution(
    session: AsyncSession,
    execution: SigmaExecution,
    *,
    status: str,
    message: str,
) -> tuple[SigmaExecution, list[SigmaMatch], str]:
    execution.status = status
    execution.error_message = None if status in {"success", "disabled"} else message
    execution.finished_at = datetime.now(timezone.utc)
    execution.matches_count = 0
    await session.flush()
    return execution, [], message


def _search_elasticsearch(client_id: UUID, query: str, max_matches: int) -> list[dict]:
    es = get_elasticsearch_client()
    index_name = client_logs_index_name(client_id)
    try:
        if not es.indices.exists(index=index_name):
            raise SigmaServiceError("Client Elasticsearch index is not available.", status_code=503)
        response = es.search(
            index=index_name,
            query={"query_string": {"query": query, "default_field": "message"}},
            size=max_matches,
            sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        )
    except SigmaServiceError:
        raise
    except Exception as exc:
        raise SigmaServiceError(
            f"Sigma execution backend is unavailable: {exc.__class__.__name__}",
            status_code=503,
        ) from exc
    return list(response.get("hits", {}).get("hits", []))


def _parse_es_timestamp(hit: dict[str, Any]) -> datetime | None:
    value = (hit.get("_source") or {}).get("@timestamp")
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        normalized = str(value).replace("Z", "+00:00")
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def _stable_rule_id(raw_rule: dict[str, Any]) -> str:
    payload = json.dumps(raw_rule, sort_keys=True, default=str)
    return f"hunter-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:32]}"


def _conversion_uuid(rule_id: str) -> str:
    if _UUID_RE.match(rule_id):
        return rule_id
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"hunter:sigma:{rule_id}"))


def exc_status(exc: SigmaServiceError) -> str:
    return "unavailable" if exc.status_code in {503, 502} else "failed"


def sigma_run_result_message(status: str) -> str:
    if status == "success":
        return "Sigma execution completed."
    if status == "disabled":
        return "Sigma rule is disabled."
    if status == "unavailable":
        return "Sigma execution backend is not configured."
    return "Sigma execution failed."
