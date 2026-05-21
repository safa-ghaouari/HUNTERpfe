import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.services.secureworks._legacy_client import pull_alerts_for_client
from backend.integrations.vault_client import VaultSecretError, read_secret
from backend.models.client import Client
from backend.models.client_integration import ClientIntegration
from backend.models.enums import SourceType
from backend.models.source import Source
from backend.schemas.log_ingestion import ClientLogCollectionRequest, ClientLogEntry
from backend.services.ingestion.log_pipeline import ingest_client_logs
from backend.services.secureworks_mapping import build_secureworks_log_records

_SUPPORTED_SOURCE_TYPES = {SourceType.SECUREWORKS, SourceType.MANUAL}
_SOURCE_AUTO_DISABLE_FAILURE_THRESHOLD = 5
_SOURCE_ERROR_MESSAGE_LIMIT = 1000


def _require_active_client(client: Client | None, client_id: UUID) -> Client:
    if client is None or not client.is_active:
        raise ValueError(f"Client '{client_id}' was not found or is inactive.")
    return client


def _read_source_payload(source: Source) -> str:
    if not source.url:
        raise ValueError(f"Source '{source.name}' does not define a URL.")

    parsed = urlparse(source.url)
    if parsed.scheme == "file":
        file_path = Path(parsed.path)
        if not file_path.exists():
            raise FileNotFoundError(f"Source file '{file_path}' does not exist.")
        return file_path.read_text(encoding="utf-8")

    if parsed.scheme in {"http", "https"}:
        request = Request(source.url, headers={"User-Agent": "HUNTER-Client-Collector/0.1"})
        with urlopen(request, timeout=20) as response:  # noqa: S310
            return response.read().decode("utf-8")

    raise ValueError(
        f"Source '{source.name}' uses unsupported URL scheme '{parsed.scheme or 'missing'}'."
    )


def _parse_log_entries(payload_text: str, limit: int) -> list[ClientLogEntry]:
    payload = json.loads(payload_text)
    if isinstance(payload, dict):
        log_items = payload.get("logs", [])
    elif isinstance(payload, list):
        log_items = payload
    else:
        raise ValueError("Collected payload must be a JSON object with a 'logs' field or a JSON array.")

    if not isinstance(log_items, list):
        raise ValueError("Collected payload 'logs' field must be a JSON array.")

    return [ClientLogEntry.model_validate(item) for item in log_items[:limit]]


def _truncate_source_error(message: str) -> str:
    message = message.strip()
    if len(message) <= _SOURCE_ERROR_MESSAGE_LIMIT:
        return message
    return f"{message[:_SOURCE_ERROR_MESSAGE_LIMIT - 3]}..."


def _record_source_success(source: Source, completed_at: datetime) -> None:
    source.last_attempted_at = completed_at
    source.last_polled_at = completed_at
    source.last_failed_at = None
    source.consecutive_failures = 0
    source.last_error_message = None


def _record_source_failure(source: Source, *, error: Exception, failed_at: datetime) -> str:
    source.last_attempted_at = failed_at
    source.last_failed_at = failed_at
    source.consecutive_failures = (source.consecutive_failures or 0) + 1

    error_message = _truncate_source_error(str(error) or error.__class__.__name__)
    source.last_error_message = error_message

    if source.consecutive_failures >= _SOURCE_AUTO_DISABLE_FAILURE_THRESHOLD:
        source.is_active = False
        source.last_error_message = (
            f"Auto-disabled after {source.consecutive_failures} consecutive collection failures. "
            f"Last error: {error_message}"
        )
        return (
            f"source '{source.name}' auto-disabled after "
            f"{source.consecutive_failures} consecutive failures: {error_message}"
        )

    return (
        f"source '{source.name}' failed "
        f"({source.consecutive_failures} consecutive failure(s)): {error_message}"
    )


async def _resolve_integration(
    session: AsyncSession,
    client_id: UUID,
    platform: str,
) -> tuple[dict, dict]:
    """Load a ClientIntegration's config + secrets.

    Returns (config_dict, secrets_dict). Raises ValueError if not configured.
    """
    stmt = select(ClientIntegration).where(
        ClientIntegration.client_id == client_id,
        ClientIntegration.platform == platform,
        ClientIntegration.is_enabled == True,  # noqa: E712
    )
    integration = (await session.execute(stmt)).scalar_one_or_none()
    if integration is None:
        raise ValueError(
            f"Client {client_id} has no enabled '{platform}' integration. "
            f"Ask the client to configure it via /client/integrations."
        )
    if not integration.vault_path:
        raise ValueError(f"Integration '{platform}' has no Vault path — re-save credentials.")
    try:
        secrets = read_secret(integration.vault_path) or {}
    except VaultSecretError as exc:
        raise ValueError(f"Could not read '{platform}' credentials from Vault: {exc}") from exc
    return (integration.config or {}, secrets)


async def _build_client_integration_connector(
    session: AsyncSession,
    *,
    client_id: UUID,
    platform: str,
):
    from backend.connectors.registry import CONNECTORS, connector_key as _connector_key

    key = _connector_key(platform)
    connector_cls = CONNECTORS.get(key)
    if connector_cls is None:
        raise ValueError(
            f"Platform '{platform}' has no built-in connector implementation registered."
        )

    config, secrets = await _resolve_integration(session, client_id, platform)
    base_url = (
        config.get("url")
        or config.get("api_base_url")
        or config.get(f"{key}_url")
    )

    # Minimal shim that satisfies BaseConnector's attribute access without
    # depending on the ClientConnector ORM model.
    shim_env = type("_EnvShim", (), {"client_id": client_id, "id": None})()
    shim_connector = type(
        "_ConnShim",
        (),
        {
            "id": None,
            "base_url": base_url,
            "config": config,
            "vault_path": None,  # secrets are passed via fallback_secret below
            "environment": shim_env,
            "environment_id": None,
        },
    )()
    return connector_cls(
        connector=shim_connector,
        fallback_secret=secrets,
    )


def _collect_source_logs(source: Source, client: Client, limit: int) -> list[ClientLogEntry]:
    if source.type == SourceType.MANUAL:
        payload_text = _read_source_payload(source)
        return _parse_log_entries(payload_text, limit)

    if source.type == SourceType.SECUREWORKS:
        if not client.api_key_vault_path:
            raise ValueError(
                f"Client '{client.name}' does not define a Vault path for Secureworks credentials."
            )
        alerts = pull_alerts_for_client(
            client.api_key_vault_path,
            client.secureworks_url or source.url,
        )
        secureworks_logs = build_secureworks_log_records(
            alerts,
            limit=limit,
            source_name=source.name,
            event_type="secureworks_alert",
        )
        return [ClientLogEntry.model_validate(item) for item in secureworks_logs]

    raise ValueError(f"Unsupported collector type '{source.type.value}'.")


async def _collect_via_client_integration(
    session: AsyncSession,
    *,
    client_id: UUID,
    platform: str,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = 200,
) -> dict:
    """Pull data via a ClientIntegration the client configured.

    The client portal writes platform credentials to `client_integrations`
    (config in JSONB, secrets in Vault). This helper finds the enabled
    integration for the requested platform, instantiates the matching
    built-in connector against that config + Vault secret, runs its
    `collect_data()` for the connector's default data types, and ingests
    the results into Elasticsearch so the hunt's downstream stages can
    consume them.
    """
    from backend.services.secrets import sanitize_error_message

    implementation = await _build_client_integration_connector(
        session,
        client_id=client_id,
        platform=platform,
    )
    # Connector construction reads integration config from Postgres. Close that
    # transaction before calling a real vendor API, otherwise a slow Taegis call
    # can trip idle_in_transaction_session_timeout.
    await session.commit()

    data_types = implementation.default_data_types() or ["alerts"]
    collected_logs: list[ClientLogEntry] = []
    errors: list[str] = []
    normalized_records = 0
    normalized_observables_created = 0
    for data_type in data_types:
        try:
            raw_records = await asyncio.to_thread(
                implementation.collect_data,
                data_type,
                start_time=start_time,
                end_time=end_time,
            )
        except Exception as exc:
            errors.append(f"{data_type}: {sanitize_error_message(exc)}")
            continue
        for raw in raw_records or []:
            if len(collected_logs) >= limit:
                break
            if platform == "secureworks":
                try:
                    from backend.services.secureworks.service import upsert_secureworks_normalized_record

                    normalized_result = await upsert_secureworks_normalized_record(
                        session,
                        client_id=client_id,
                        record=raw,
                        data_type=data_type,
                    )
                    normalized_records += 1
                    normalized_observables_created += int(
                        normalized_result.get("observables_created") or 0
                    )
                except Exception as exc:
                    errors.append(f"{data_type} normalization: {sanitize_error_message(exc)}")
            entry = _raw_to_client_log_entry(raw, platform=platform, data_type=data_type)
            if entry is not None:
                collected_logs.append(entry)
        await session.commit()
        if len(collected_logs) >= limit:
            break

    if not collected_logs:
        if errors:
            raise ValueError(
                f"No logs collected from '{platform}': " + "; ".join(errors)
            )
        raise ValueError(f"No logs collected from '{platform}' integration.")

    # Normalized rows are durable before the ES ingest starts, and no DB
    # transaction sits idle while Elasticsearch work happens.
    await session.commit()
    index_name, ingested_count = await asyncio.to_thread(
        ingest_client_logs,
        client_id,
        collected_logs,
    )

    notes = [f"collected {ingested_count} records via '{platform}' (built-in connector)"]
    if platform == "secureworks":
        notes.append(
            "normalized "
            f"{normalized_records} Secureworks record(s) with "
            f"{normalized_observables_created} observable(s)"
        )
    notes.extend(errors)
    return {
        "client_id": client_id,
        "index_name": index_name,
        "ingested_count": ingested_count,
        "normalized_records": normalized_records,
        "normalized_observables_created": normalized_observables_created,
        "source_ids": [],
        "sources_processed": 1,
        "notes": notes,
    }


def _raw_to_client_log_entry(
    raw: dict,
    *,
    platform: str,
    data_type: str,
) -> ClientLogEntry | None:
    """Convert a built-in connector's mapped record dict to a ClientLogEntry."""
    message = (
        raw.get("message")
        or raw.get("description")
        or raw.get("title")
        or raw.get("name")
        or f"{platform} {data_type}"
    )
    if not isinstance(message, str):
        message = str(message)
    message = message.strip()
    if not message:
        message = f"{platform} {data_type}"

    external_id = raw.get("external_id") or raw.get("event_id") or raw.get("id")
    return ClientLogEntry(
        message=message[:20000],
        hostname=raw.get("hostname"),
        ip_address=raw.get("ip_address") or raw.get("source_ip"),
        username=raw.get("username") or raw.get("user_name"),
        source=platform,
        event_type=f"{platform}_{data_type}",
        external_id=str(external_id)[:255] if external_id else None,
        raw_event=raw.get("raw_event") or raw,
    )


async def execute_platform_hunt_queries(
    session: AsyncSession,
    *,
    client_id: UUID,
    platform: str,
    translated_queries: list[dict],
    limit_per_query: int = 50,
) -> dict:
    """Execute platform-native hunt queries and ingest returned records.

    Secureworks supports this through Taegis `alertsServiceSearch`. Returned
    detections are normalized into the same client-log index used by the
    correlation stage, which keeps alert creation, duplicate suppression, and
    reporting behavior consistent.
    """
    from backend.services.secrets import sanitize_error_message

    if not translated_queries:
        return {
            "supported": False,
            "executed_queries": 0,
            "failed_queries": 0,
            "native_matches": 0,
            "native_logs_ingested": 0,
            "notes": [],
        }

    if platform != "secureworks":
        return {
            "supported": False,
            "executed_queries": 0,
            "failed_queries": 0,
            "native_matches": 0,
            "native_logs_ingested": 0,
            "notes": [f"native query execution is not implemented for '{platform}'"],
        }

    implementation = await _build_client_integration_connector(
        session,
        client_id=client_id,
        platform=platform,
    )
    await session.commit()
    execute_query = getattr(implementation, "execute_hunt_query", None)
    if not callable(execute_query):
        return {
            "supported": False,
            "executed_queries": 0,
            "failed_queries": 0,
            "native_matches": 0,
            "native_logs_ingested": 0,
            "notes": [f"connector '{platform}' does not support native hunt query execution"],
        }

    collected_logs: list[ClientLogEntry] = []
    notes: list[str] = []
    executed_queries = 0
    failed_queries = 0
    native_matches = 0
    normalized_records = 0
    normalized_observables_created = 0

    for item in translated_queries:
        query = str(item.get("query") or "").strip()
        label = item.get("hypothesis") or item.get("hypothesis_id") or "hunt query"
        if not query:
            failed_queries += 1
            item["executed"] = False
            item["execution_error"] = "empty query"
            notes.append(f"native Taegis query for '{label}' skipped: empty query")
            continue

        item["execution_mode"] = "native_taegis_detection_search"
        item["matching_backend"] = "secureworks_taegis"
        try:
            raw_records = await asyncio.to_thread(
                execute_query,
                query,
                limit=limit_per_query,
            )
        except Exception as exc:
            failed_queries += 1
            error = sanitize_error_message(exc)
            item["executed"] = False
            item["execution_error"] = error
            notes.append(f"native Taegis query for '{label}' failed: {error}")
            continue

        records = list(raw_records or [])
        executed_queries += 1
        native_matches += len(records)
        item["executed"] = True
        item["native_matches"] = len(records)
        notes.append(f"native Taegis query for '{label}' returned {len(records)} detection(s)")

        for raw in records:
            try:
                from backend.services.secureworks.service import upsert_secureworks_normalized_record

                normalized_result = await upsert_secureworks_normalized_record(
                    session,
                    client_id=client_id,
                    record=raw,
                    data_type="native_query",
                )
                normalized_records += 1
                normalized_observables_created += int(
                    normalized_result.get("observables_created") or 0
                )
            except Exception as exc:
                error = sanitize_error_message(exc)
                notes.append(f"native Taegis normalization for '{label}' failed: {error}")
            entry = _raw_to_client_log_entry(
                raw,
                platform=platform,
                data_type="native_query",
            )
            if entry is not None:
                collected_logs.append(entry)
        await session.commit()

    index_name = None
    native_logs_ingested = 0
    if collected_logs:
        await session.commit()
        index_name, native_logs_ingested = await asyncio.to_thread(
            ingest_client_logs,
            client_id,
            collected_logs,
        )
        notes.append(
            f"ingested {native_logs_ingested} Secureworks native-query detection(s) into client logs"
        )

    return {
        "supported": True,
        "index_name": index_name,
        "executed_queries": executed_queries,
        "failed_queries": failed_queries,
        "native_matches": native_matches,
        "native_logs_ingested": native_logs_ingested,
        "native_records_normalized": normalized_records,
        "native_observables_created": normalized_observables_created,
        "notes": notes,
    }


async def collect_client_logs(
    session: AsyncSession,
    *,
    client_id: UUID,
    payload: ClientLogCollectionRequest | None = None,
    platform: str | None = None,
    period_days: int | None = None,
) -> dict:
    # ── Platform fast-path: pull directly from a ClientIntegration ────────────
    if platform is not None:
        client_statement = select(Client).where(Client.id == client_id)
        _require_active_client(
            (await session.execute(client_statement)).scalar_one_or_none(),
            client_id,
        )
        await session.commit()
        limit = payload.limit if payload is not None else 200
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=period_days) if period_days else None

        if platform == "secureworks":
            # Route through the modern SecureworksConnector so region +
            # tenant_id from ClientIntegration.config reach the real Taegis
            # GraphQL client (legacy pull_alerts_for_client doesn't support
            # tenant_id and uses hardcoded base URLs).
            return await _collect_via_client_integration(
                session,
                client_id=client_id,
                platform=platform,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
            )

        elif platform == "openvas":
            config, _secrets = await _resolve_integration(session, client_id, platform)
            await session.commit()
            from backend.integrations.openvas_client import pull_scan_results_for_client
            vault_path_row = (await session.execute(
                select(ClientIntegration.vault_path).where(
                    ClientIntegration.client_id == client_id,
                    ClientIntegration.platform == platform,
                )
            )).scalar_one_or_none()
            await session.commit()
            url = config.get("url") or config.get("openvas_url")
            findings = await asyncio.to_thread(
                pull_scan_results_for_client,
                vault_path_row,
                url,
            )
            collected_logs = [
                ClientLogEntry(
                    message=f"{f.get('name', 'OpenVAS finding')} — severity {f.get('severity', 'N/A')}",
                    event_type="openvas_finding",
                    source=platform,
                    raw_event=f,
                )
                for f in findings[:limit]
            ]

        else:
            return await _collect_via_client_integration(
                session,
                client_id=client_id,
                platform=platform,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
            )

        if not collected_logs:
            raise ValueError(f"No logs collected from '{platform}' integration.")

        index_name, ingested_count = await asyncio.to_thread(
            ingest_client_logs,
            client_id,
            collected_logs,
        )
        return {
            "client_id": client_id,
            "index_name": index_name,
            "ingested_count": ingested_count,
            "source_ids": [],
            "sources_processed": 1,
            "notes": [f"collected {ingested_count} records via '{platform}' integration"],
        }

    # ── Legacy path: Source rows ───────────────────────────────────────────────
    if payload is None:
        payload = ClientLogCollectionRequest()

    client_statement = select(Client).where(Client.id == client_id)
    client = _require_active_client(
        (await session.execute(client_statement)).scalar_one_or_none(),
        client_id,
    )
    await session.commit()

    statement = select(Source).where(
        Source.is_active.is_(True),
        Source.client_id == client_id,
    )
    if payload.source_id is not None:
        statement = statement.where(Source.id == payload.source_id)

    sources = (await session.execute(statement.order_by(Source.created_at.desc()))).scalars().all()
    if not sources:
        raise ValueError("No active client-scoped sources found for client log collection.")

    collected_logs: list[ClientLogEntry] = []
    processed_source_ids: list[UUID] = []
    notes: list[str] = []
    remaining = payload.limit

    for source in sources:
        if source.type not in _SUPPORTED_SOURCE_TYPES:
            notes.append(
                f"source '{source.name}' skipped: unsupported collector type '{source.type.value}'"
            )
            continue
        if remaining <= 0:
            break

        source.last_attempted_at = datetime.now(timezone.utc)
        await session.commit()
        try:
            source_logs = await asyncio.to_thread(_collect_source_logs, source, client, remaining)
        except Exception as exc:
            notes.append(
                _record_source_failure(
                    source,
                    error=exc,
                    failed_at=datetime.now(timezone.utc),
                )
            )
            continue

        if not source_logs:
            notes.append(f"source '{source.name}' returned no logs")
            _record_source_success(source, datetime.now(timezone.utc))
            await session.commit()
            continue

        collected_logs.extend(source_logs)
        processed_source_ids.append(source.id)
        _record_source_success(source, datetime.now(timezone.utc))
        remaining -= len(source_logs)
        notes.append(f"source '{source.name}' returned {len(source_logs)} logs")
        await session.commit()

    await session.commit()

    if not collected_logs:
        raise ValueError("No client logs were collected from the configured sources.")

    index_name, ingested_count = await asyncio.to_thread(
        ingest_client_logs,
        client_id,
        collected_logs,
    )

    return {
        "client_id": client_id,
        "index_name": index_name,
        "ingested_count": ingested_count,
        "source_ids": processed_source_ids,
        "sources_processed": len(processed_source_ids),
        "notes": notes,
    }
