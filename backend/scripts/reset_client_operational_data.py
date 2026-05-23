"""Reset generated client data while preserving the client/integration setup.

This is intentionally a command-line maintenance tool, not application startup
logic. It clears hunt output, alerts, normalized telemetry, reports, and the
client's Elasticsearch log index. Client rows, users, and integration
configuration are left intact.

Usage:
    python -m backend.scripts.reset_client_operational_data <client_uuid>
    python -m backend.scripts.reset_client_operational_data <client_uuid> --yes

Use ``--delete-assets`` or ``--delete-sources`` only when you also want the
client to look brand new in local/dev testing.
"""

from __future__ import annotations

import argparse
import asyncio
from uuid import UUID

from sqlalchemy import text

from backend.db.database import AsyncSessionLocal
from backend.integrations.elasticsearch_client import (
    client_logs_index_name,
    delete_client_logs_index,
)


_RESET_STATEMENTS: tuple[tuple[str, str], ...] = (
    ("notifications", "DELETE FROM notifications WHERE client_id = :client_id"),
    ("enrichment_results", "DELETE FROM enrichment_results WHERE client_id = :client_id"),
    ("alerts", "DELETE FROM alerts WHERE client_id = :client_id"),
    ("correlation_findings", "DELETE FROM correlation_findings WHERE client_id = :client_id"),
    ("reports", "DELETE FROM reports WHERE client_id = :client_id"),
    ("sigma_matches", "DELETE FROM sigma_matches WHERE client_id = :client_id"),
    ("sigma_executions", "DELETE FROM sigma_executions WHERE client_id = :client_id"),
    ("normalized_observables", "DELETE FROM normalized_observables WHERE client_id = :client_id"),
    ("normalized_events", "DELETE FROM normalized_events WHERE client_id = :client_id"),
    ("internal_telemetry_events", "DELETE FROM internal_telemetry_events WHERE client_id = :client_id"),
    ("openvas_findings", "DELETE FROM openvas_findings WHERE client_id = :client_id"),
    ("secureworks_alerts", "DELETE FROM secureworks_alerts WHERE client_id = :client_id"),
    ("secureworks_entities", "DELETE FROM secureworks_entities WHERE client_id = :client_id"),
    ("secureworks_investigations", "DELETE FROM secureworks_investigations WHERE client_id = :client_id"),
    ("vulnerabilities", "DELETE FROM vulnerabilities WHERE client_id = :client_id"),
    (
        "hunt_scoped_threats",
        "DELETE FROM threats WHERE hunting_job_id IN "
        "(SELECT id FROM hunting_jobs WHERE client_id = :client_id)",
    ),
    (
        "hunt_scoped_article_chunks",
        "DELETE FROM article_chunks WHERE hunting_job_id IN "
        "(SELECT id FROM hunting_jobs WHERE client_id = :client_id)",
    ),
    (
        "hunt_scoped_iocs",
        "DELETE FROM iocs WHERE hunting_job_id IN "
        "(SELECT id FROM hunting_jobs WHERE client_id = :client_id)",
    ),
    ("hunting_jobs", "DELETE FROM hunting_jobs WHERE client_id = :client_id"),
    (
        "orphan_article_chunks",
        "DELETE FROM article_chunks WHERE article_id IN "
        "(SELECT id FROM articles a WHERE NOT EXISTS "
        "(SELECT 1 FROM article_hunt_links ahl WHERE ahl.article_id = a.id))",
    ),
    (
        "orphan_articles",
        "DELETE FROM articles a WHERE NOT EXISTS "
        "(SELECT 1 FROM article_hunt_links ahl WHERE ahl.article_id = a.id)",
    ),
    (
        "orphan_iocs",
        "DELETE FROM iocs i WHERE NOT EXISTS "
        "(SELECT 1 FROM hunt_ioc_links hil WHERE hil.ioc_id = i.id) "
        "AND NOT EXISTS (SELECT 1 FROM alert_iocs ai WHERE ai.ioc_id = i.id) "
        "AND NOT EXISTS (SELECT 1 FROM threat_iocs ti WHERE ti.ioc_id = i.id)",
    ),
)


_COUNT_QUERIES: tuple[tuple[str, str], ...] = (
    ("hunting_jobs", "SELECT count(*) FROM hunting_jobs WHERE client_id = :client_id"),
    ("alerts", "SELECT count(*) FROM alerts WHERE client_id = :client_id"),
    ("reports", "SELECT count(*) FROM reports WHERE client_id = :client_id"),
    ("normalized_events", "SELECT count(*) FROM normalized_events WHERE client_id = :client_id"),
    ("normalized_observables", "SELECT count(*) FROM normalized_observables WHERE client_id = :client_id"),
    ("secureworks_alerts", "SELECT count(*) FROM secureworks_alerts WHERE client_id = :client_id"),
    ("assets", "SELECT count(*) FROM assets WHERE client_id = :client_id"),
)


async def _client_exists(client_id: UUID) -> bool:
    async with AsyncSessionLocal() as session:
        found = await session.execute(
            text("SELECT 1 FROM clients WHERE id = :client_id"),
            {"client_id": client_id},
        )
        return found.scalar_one_or_none() is not None


async def _counts(client_id: UUID) -> dict[str, int]:
    async with AsyncSessionLocal() as session:
        result: dict[str, int] = {}
        for label, query in _COUNT_QUERIES:
            count = await session.execute(text(query), {"client_id": client_id})
            result[label] = int(count.scalar_one() or 0)
        return result


async def _reset_postgres(
    client_id: UUID,
    *,
    delete_assets: bool,
    delete_sources: bool,
) -> dict[str, int]:
    params = {"client_id": client_id}
    rowcounts: dict[str, int] = {}
    async with AsyncSessionLocal() as session:
        async with session.begin():
            for label, query in _RESET_STATEMENTS:
                result = await session.execute(text(query), params)
                rowcounts[label] = max(int(result.rowcount or 0), 0)

            if delete_assets:
                result = await session.execute(
                    text("DELETE FROM assets WHERE client_id = :client_id"),
                    params,
                )
                rowcounts["assets"] = max(int(result.rowcount or 0), 0)

            if delete_sources:
                result = await session.execute(text("DELETE FROM sources"))
                rowcounts["sources"] = max(int(result.rowcount or 0), 0)
    return rowcounts


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client_id", type=UUID, help="Client UUID to reset")
    parser.add_argument("--yes", action="store_true", help="Actually perform the reset")
    parser.add_argument(
        "--delete-assets",
        action="store_true",
        help="Also remove assets discovered for this client",
    )
    parser.add_argument(
        "--delete-sources",
        action="store_true",
        help="Also remove global source-feed rows in this dev database",
    )
    return parser


async def _main() -> int:
    args = _build_parser().parse_args()
    client_id: UUID = args.client_id

    if not await _client_exists(client_id):
        print(f"Client not found: {client_id}")
        return 2

    index_name = client_logs_index_name(client_id)
    before = await _counts(client_id)
    print(f"Client: {client_id}")
    print(f"Elasticsearch index: {index_name}")
    print("Current Postgres counts:")
    for label, count in before.items():
        print(f"  {label}: {count}")

    if not args.yes:
        print("\nDry run only. Re-run with --yes to delete operational data and the ES index.")
        return 0

    rowcounts = await _reset_postgres(
        client_id,
        delete_assets=args.delete_assets,
        delete_sources=args.delete_sources,
    )
    deleted_index, es_deleted = await asyncio.to_thread(delete_client_logs_index, client_id)
    after = await _counts(client_id)

    print("\nDeleted Postgres rows:")
    for label, count in rowcounts.items():
        print(f"  {label}: {count}")
    print(f"\nDeleted Elasticsearch index {deleted_index}: {es_deleted}")
    print("\nRemaining Postgres counts:")
    for label, count in after.items():
        print(f"  {label}: {count}")
    return 0


def main() -> None:
    raise SystemExit(asyncio.run(_main()))


if __name__ == "__main__":
    main()
