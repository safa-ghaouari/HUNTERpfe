"""Celery task: periodic Sigma rule scan across all active clients.

Schedule: every 15 minutes (configured in celery_app.py beat_schedule).

For each client:
  1. Run all compiled Sigma queries against hunter-client-logs-{client_id}
  2. For each hit, compute a dedup key: "sigma:{rule_id}:{es_index}:{es_doc_id}"
  3. Skip if an Alert with that raw_log_ref already exists (prevents duplicate alerts
     when the same document is hit across multiple scan cycles)
  4. Create an Asset record for the source host if one doesn't exist yet
  5. Create an Alert row (hunting_job_id=None — Sigma scans are autonomous, not
     triggered by a SOC analyst job)

Severity comes directly from the Sigma rule's `level` field.
MITRE technique ID comes from the first `attack.tXXXX` tag on the rule.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.database import AsyncSessionLocal
from backend.models.alert import Alert
from backend.models.asset import Asset
from backend.models.client import Client
from backend.models.enums import AlertStatus, AssetCriticality, AssetType
from backend.models.sigma import SigmaExecution, SigmaMatch
from backend.services.correlation import _get_or_create_asset
from backend.services.deduplication import alert_fingerprint, sigma_match_fingerprint
from backend.services.email_service import notify_alert_created
from backend.services.mitre.mapping import sanitize_evidence
from backend.services.risk_scoring import build_alert_recommendation
from backend.services.sigma.runner import (
    _SIGMA_RULES_DIR,
    _load_compiled_rules,
    run_sigma_rules_for_client,
)
from backend.services.sigma.service import _parse_es_timestamp, import_sigma_rule
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)


# ── helpers ────────────────────────────────────────────────────────────────────

def _raw_log_ref(rule_id: str, es_hit: dict) -> str:
    return f"sigma:{rule_id}:{es_hit.get('_index', '')}:{es_hit.get('_id', '')}"


async def _alert_exists(session: AsyncSession, client_id: UUID, ref: str) -> bool:
    row = await session.execute(
        select(Alert.id).where(
            Alert.client_id == client_id,
            Alert.raw_log_ref == ref,
        ).limit(1)
    )
    return row.scalar_one_or_none() is not None


def _asset_type_from_source(hit_source: dict) -> AssetType:
    raw = (hit_source.get("asset_type") or "").lower()
    try:
        return AssetType(raw)
    except ValueError:
        return AssetType.OTHER


# ── DB persistence of the Sigma run (audit trail + report evidence) ─────────────

async def _resolve_asset_for_hit(session: AsyncSession, client_id: UUID, es_hit: dict):
    """Best-effort asset resolution for a Sigma hit (idempotent, never raises)."""
    src = es_hit.get("_source", {}) or {}
    try:
        return await _get_or_create_asset(
            session,
            client_id=client_id,
            hostname=src.get("hostname"),
            ip_address=src.get("ip_address"),
            asset_type_value=src.get("asset_type"),
            os_value=src.get("os"),
        )
    except Exception:
        return None


async def _persist_sigma_run(
    session: AsyncSession,
    *,
    client_id: UUID,
    hunting_job_id: UUID | None,
    sigma_hits: list[dict],
) -> None:
    """Mirror a completed file-runner scan into the DB tables.

    The on-disk Sigma engine remains the source of truth for detection; this
    records the run as SigmaRule / SigmaExecution / SigmaMatch rows so the
    report's Sigma Evidence section and an auditable execution history are
    populated. Best-effort: callers wrap this so persistence never breaks the
    alert pipeline.
    """
    compiled = _load_compiled_rules()
    if not compiled:
        return

    # 1. Upsert the on-disk YAML rules into the DB and map Sigma YAML id -> row.
    #    Sigma YAML often has a `date:` field that PyYAML parses into a Python
    #    date — not JSON-serializable for the JSONB columns — so round-trip
    #    through json (default=str) to coerce dates/datetimes to strings first.
    import json

    import yaml as _yaml

    rule_map = {}
    for path in sorted(_SIGMA_RULES_DIR.glob("*.yml")):
        try:
            parsed = _yaml.safe_load(path.read_text(encoding="utf-8"))
            json_safe = json.loads(json.dumps(parsed, default=str))
            sigma_rule, _ = await import_sigma_rule(session, rule=json_safe)
            rule_map[sigma_rule.rule_id] = sigma_rule
            await session.flush()
        except Exception:
            logger.warning("Sigma rule import failed for %s", path.name, exc_info=True)

    # 2. Group this scan's hits by Sigma YAML rule id.
    hits_by_rule: dict[str, list[dict]] = {}
    for hit_entry in sigma_hits:
        hits_by_rule.setdefault(str(hit_entry["rule_id"]), []).append(hit_entry)

    now = datetime.now(timezone.utc)

    # Dedup policy — scope-aware and idempotent:
    #   - Always dedup within this single run (a rule can return the same event
    #     more than once).
    #   - Also dedup against prior matches *of the same scope*: a hunt run dedups
    #     against earlier matches for the SAME hunt, the periodic background scan
    #     dedups against the non-hunt pool. This keeps each distinct hunt's
    #     evidence (so the hunt-scoped report populates) while making re-runs
    #     idempotent and stopping the 15-minute cycle from re-storing forever.
    seen_fingerprints: set[str] = set()

    # 3. One execution per rule that ran; one match row per (deduped) hit.
    for entry in compiled:
        sigma_rule = rule_map.get(str(entry["rule_id"]))
        if sigma_rule is None:
            continue

        execution = SigmaExecution(
            rule_id=sigma_rule.id,
            client_id=client_id,
            hunt_id=hunting_job_id,
            status="success",
            backend="elasticsearch",
            query=entry.get("query"),
            started_at=now,
            finished_at=now,
            matches_count=0,
        )
        session.add(execution)
        await session.flush()

        found = 0       # distinct detections this run (what the rule matched)
        persisted = 0   # new SigmaMatch rows actually stored (after history dedup)
        for hit_entry in hits_by_rule.get(str(entry["rule_id"]), []):
            es_hit = hit_entry.get("hit", {}) or {}
            matched_at = _parse_es_timestamp(es_hit)
            asset = await _resolve_asset_for_hit(session, client_id, es_hit)
            asset_id = asset.id if asset else None

            fingerprint = sigma_match_fingerprint(
                client_id=client_id,
                rule_id=sigma_rule.id,
                event_id=es_hit.get("_id"),
                asset_id=asset_id,
                matched_at=matched_at,
            )
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)
            found += 1
            scope_filter = (
                SigmaExecution.hunt_id == hunting_job_id
                if hunting_job_id is not None
                else SigmaExecution.hunt_id.is_(None)
            )
            already = await session.execute(
                select(SigmaMatch.id)
                .join(SigmaExecution, SigmaExecution.id == SigmaMatch.execution_id)
                .where(SigmaMatch.fingerprint == fingerprint, scope_filter)
                .limit(1)
            )
            if already.scalar_one_or_none() is not None:
                continue

            session.add(
                SigmaMatch(
                    execution_id=execution.id,
                    rule_id=sigma_rule.id,
                    client_id=client_id,
                    event_id=None,
                    asset_id=asset_id,
                    matched_at=matched_at,
                    severity=sigma_rule.level
                    or getattr(entry.get("severity"), "value", None),
                    evidence={
                        "rule_id": sigma_rule.rule_id,
                        "title": sigma_rule.title,
                        "mitre_techniques": sigma_rule.mitre_techniques,
                        "backend": "elasticsearch",
                        "es_index": es_hit.get("_index"),
                        "es_doc_id": es_hit.get("_id"),
                    },
                    raw_match=sanitize_evidence(es_hit),
                    fingerprint=fingerprint,
                )
            )
            persisted += 1

        # Report detections FOUND this run (so the executions panel reflects real
        # activity), not just newly-stored rows — dedup still controls storage.
        execution.matches_count = found

    await session.flush()


# ── per-client scan ────────────────────────────────────────────────────────────

async def _scan_client(
    session: AsyncSession,
    client: Client,
    hunting_job_id: UUID | None = None,
) -> int:
    """Scan one client; returns number of new alerts created."""
    sigma_hits = await asyncio.to_thread(
        run_sigma_rules_for_client, client.id
    )
    if not sigma_hits:
        return 0

    # Record the run (rules/executions/matches) for the audit trail and the
    # report's Sigma Evidence section. Detection itself is unchanged — this is
    # purely additive and must never break alert creation.
    try:
        await _persist_sigma_run(
            session,
            client_id=client.id,
            hunting_job_id=hunting_job_id,
            sigma_hits=sigma_hits,
        )
    except Exception:
        logger.exception("Sigma run persistence failed for client %s", client.id)

    new_alerts = 0
    seen_fingerprints: set[str] = set()
    today = datetime.now(timezone.utc).date().isoformat()

    for hit_entry in sigma_hits:
        rule_id   = hit_entry["rule_id"]
        es_hit    = hit_entry["hit"]
        hit_src   = es_hit.get("_source", {})
        ref       = _raw_log_ref(rule_id, es_hit)

        if await _alert_exists(session, client.id, ref):
            continue

        hostname   = hit_src.get("hostname")
        ip_address = hit_src.get("ip_address")

        asset = await _get_or_create_asset(
            session,
            client_id=client.id,
            hostname=hostname,
            ip_address=ip_address,
            asset_type_value=hit_src.get("asset_type"),
            os_value=hit_src.get("os"),
        )

        message_excerpt = str(hit_src.get("message", "")).strip().replace("\n", " ")
        if len(message_excerpt) > 400:
            message_excerpt = f"{message_excerpt[:397]}..."

        asset_label = hostname or ip_address or "unknown-asset"

        # Dedup per (client, sigma rule, asset, severity, day) instead of per
        # log document, so one rule matching many events on the same asset
        # produces a single alert. _alert_exists above still blocks re-alerting
        # the exact same document across scan cycles.
        asset_key = str(asset.id) if asset else asset_label
        severity_value = getattr(hit_entry["severity"], "value", hit_entry["severity"])
        fingerprint = alert_fingerprint(
            client_id=client.id,
            matched_value=f"sigma:{rule_id}:{asset_key}",
            severity=severity_value,
            bucket=today,
        )
        if fingerprint in seen_fingerprints:
            continue
        existing_fp = await session.execute(
            select(Alert.id).where(
                Alert.client_id == client.id,
                Alert.fingerprint == fingerprint,
                Alert.status != AlertStatus.FALSE_POSITIVE,
            ).limit(1)
        )
        if existing_fp.scalar_one_or_none() is not None:
            continue
        seen_fingerprints.add(fingerprint)
        description_lines = [
            f"Sigma rule: {hit_entry['title']}",
            f"Log source: {hit_src.get('source', 'unknown')}",
            f"Event type: {hit_src.get('event_type', 'generic')}",
            f"Observed at: {hit_src.get('@timestamp', 'unknown')}",
        ]
        if message_excerpt:
            description_lines.append(f"Message: {message_excerpt}")

        title = f"[Sigma] {hit_entry['title']} on {asset_label}"
        alert = Alert(
            client_id=client.id,
            hunting_job_id=hunting_job_id,
            asset_id=asset.id if asset else None,
            threat_id=None,
            severity=hit_entry["severity"],
            status=AlertStatus.OPEN,
            title=title,
            description="\n".join(description_lines),
            raw_log_ref=ref,
            mitre_technique_id=hit_entry["mitre_id"],
            recommended_action=build_alert_recommendation(
                hit_entry["severity"],
                title,
                hit_entry["mitre_id"],
            ),
            fingerprint=fingerprint,
        )
        session.add(alert)
        new_alerts += 1
        await session.flush()
        await notify_alert_created(session, alert, client)

    if new_alerts:
        await session.flush()

    return new_alerts


# ── full scan across all clients ───────────────────────────────────────────────

async def _run_sigma_scan_all_clients() -> dict:
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Client).where(Client.is_active.is_(True)))
        clients = result.scalars().all()

        total_alerts = 0
        client_summary: list[dict] = []

        for client in clients:
            try:
                created = await _scan_client(session, client)
                total_alerts += created
                client_summary.append({"client_id": str(client.id), "new_alerts": created})
            except Exception:
                logger.exception("Sigma scan failed for client %s", client.id)
                client_summary.append({"client_id": str(client.id), "error": True})

        await session.commit()

    logger.info("Sigma scan complete — %d new alerts across %d clients.", total_alerts, len(clients))
    return {"total_alerts": total_alerts, "clients": client_summary}


# ── Per-client scan callable from hunting_runner ───────────────────────────────

async def run_sigma_scan_for_client(client_id: UUID, hunting_job_id: UUID | None = None) -> int:
    """Run Sigma scan for a single client and return the number of new alerts.

    Called from hunting_runner._run_full_hunt_job so Sigma alerts are linked
    to the active hunt job and appear in hunt-scoped report queries.
    """
    async with AsyncSessionLocal() as session:
        client = await session.get(Client, client_id)
        if client is None:
            logger.warning("Sigma scan skipped — client %s not found", client_id)
            return 0
        try:
            created = await _scan_client(session, client, hunting_job_id=hunting_job_id)
            await session.commit()
            return created
        except Exception:
            logger.exception("Sigma scan failed for client %s", client_id)
            return 0


# ── Celery task ────────────────────────────────────────────────────────────────

@celery_app.task(name="backend.tasks.run_sigma_scan", bind=False)
def run_sigma_scan() -> dict:
    return run_async(_run_sigma_scan_all_clients())
