#!/usr/bin/env python
"""Seed the default HUNTER threat-intelligence sources.

This script is idempotent. Sources that already exist by name are skipped.
It is useful for an already-running stack:

    docker exec hunter-backend python scripts/seed_sources.py

Authenticated feeds are created disabled unless their API key is available in
the environment. Set OTX_API_KEY and ABUSE_CH_AUTH_KEY to enable those feeds.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from backend.db.database import AsyncSessionLocal, engine
from backend.models import Base
from backend.models.article import Article
from backend.models.source import Source
from backend.models.source_data import SourceData
from backend.models.enums import SourceType
from backend.services.deduplication import article_content_fingerprint
from backend.services.rag import vector_store
from backend.services.sources.defaults import DEFAULT_INTELLIGENCE_SOURCES, build_source_from_default

_RSS_TIMEOUT_SECONDS = 20
_NVD_TIMEOUT_SECONDS = 60
_NVD_MAX_RESULTS = 100  # Set to 0 for no limit.


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_channel(root: ET.Element) -> ET.Element:
    if _local_name(root.tag) == "channel":
        return root
    for node in root.iter():
        if _local_name(node.tag) == "channel":
            return node
    return root


def _child_text(parent: ET.Element, child_name: str) -> str:
    for child in parent:
        if _local_name(child.tag) == child_name:
            return (child.text or "").strip()
    return ""


def _extract_item(item: ET.Element) -> dict[str, str]:
    return {
        "title": _child_text(item, "title"),
        "link": _child_text(item, "link"),
        "pub_date": _child_text(item, "pubDate"),
        "description": _child_text(item, "description"),
    }


def _extract_rss_items(url: str, *, timeout: int) -> list[dict[str, str]]:
    request = Request(url, headers={"User-Agent": "HUNTER-SeedSources/1.0"})
    with urlopen(request, timeout=timeout) as response:
        status_code = getattr(response, "status", 200)
        if status_code >= 400:
            raise RuntimeError(f"HTTP {status_code} while fetching {url}")
        payload = response.read()

    root = ET.fromstring(payload)
    channel = _find_channel(root)

    items: list[dict[str, str]] = []
    for node in channel:
        if _local_name(node.tag) != "item":
            continue
        item = _extract_item(node)
        if not item["link"] and not item["title"] and not item["description"]:
            continue
        items.append(item)
    return items


def _extract_nvd_description(cve: dict) -> str:
    descriptions = cve.get("descriptions") or []
    english = next(
        (
            str(description.get("value") or "").strip()
            for description in descriptions
            if str(description.get("lang") or "").strip().lower() == "en"
            and str(description.get("value") or "").strip()
        ),
        "",
    )
    if english:
        return english

    return next(
        (str(description.get("value") or "").strip() for description in descriptions if str(description.get("value") or "").strip()),
        "",
    )


def _extract_nvd_link(cve: dict) -> str:
    references = cve.get("references") or []
    for reference in reversed(references):
        url = str(reference.get("url") or "").strip()
        if url:
            return url
    cve_id = str(cve.get("id") or "").strip()
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else ""


def _add_query_params(url: str, params: dict[str, str | int]) -> str:
    parsed = urlparse(url)
    existing = dict(parse_qsl(parsed.query, keep_blank_values=True))
    existing.update({key: str(value) for key, value in params.items()})
    return urlunparse(parsed._replace(query=urlencode(existing)))


def _fetch_json(url: str, timeout: int) -> dict:
    request = Request(url, headers={"User-Agent": "HUNTER-SeedSources/1.0"})
    with urlopen(request, timeout=timeout) as response:
        status_code = getattr(response, "status", 200)
        if status_code >= 400:
            raise RuntimeError(f"HTTP {status_code} while fetching {url}")
        payload = response.read().decode("utf-8")
    return json.loads(payload)


def _extract_nvd_items(url: str, *, timeout: int) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    start_index = 0
    total_results: int | None = None
    results_per_page = 2000

    while True:
        page_url = _add_query_params(
            url,
            {
                "resultsPerPage": results_per_page,
                "startIndex": start_index,
            },
        )
        payload = _fetch_json(page_url, timeout=timeout)
        vulnerabilities = payload.get("vulnerabilities") or []

        for vulnerability in vulnerabilities:
            cve = vulnerability.get("cve") or {}
            cve_id = str(cve.get("id") or "").strip()
            if not cve_id:
                continue

            items.append({
                "title": cve_id,
                "link": _extract_nvd_link(cve),
                "pub_date": str(cve.get("published") or "").strip(),
                "description": _extract_nvd_description(cve),
            })
            if _NVD_MAX_RESULTS > 0 and len(items) >= _NVD_MAX_RESULTS:
                return items

        if total_results is None:
            total_results = int(payload.get("totalResults") or len(vulnerabilities) or 0)

        if not vulnerabilities:
            break

        start_index += len(vulnerabilities)
        if not vulnerabilities or start_index >= total_results:
            break

    return items


async def _persist_articles_for_rag(session, source: Source, items: list[dict[str, str]]) -> tuple[int, list]:
    article_rows: list[dict[str, object]] = []
    seen_sha: set[str] = set()

    for item in items:
        title = (item.get("title") or "").strip()
        link = (item.get("link") or "").strip() or None
        description = (item.get("description") or "").strip()

        content = "\n".join(part for part in [title, description, link or ""] if part).strip()
        if not content:
            continue

        sha = article_content_fingerprint(content)
        if sha in seen_sha:
            continue
        seen_sha.add(sha)

        article_rows.append({
            "source_id": source.id,
            "title": title or None,
            "url": link,
            "content": content,
            "published_at": None,
            "content_sha256": sha,
            "lang": "en",
            "source_name": source.name,
            "source_type": source.type.value,
        })

    if not article_rows:
        return 0, []

    await session.execute(
        pg_insert(Article)
        .values(article_rows)
        .on_conflict_do_nothing(index_elements=[Article.content_sha256])
    )
    await session.flush()

    rows = (
        await session.execute(
            select(Article.id).where(Article.content_sha256.in_(list(seen_sha)))
        )
    ).all()
    article_ids = [row.id for row in rows]

    return len(article_ids), article_ids


async def _vectorize_articles(article_ids: list) -> int:
    if not article_ids:
        return 0

    for attempt in range(2):
        async with AsyncSessionLocal() as vector_session:
            try:
                return await vector_store.index_article_chunks(
                    vector_session,
                    article_ids=article_ids,
                )
            except Exception:
                await vector_session.rollback()
                if attempt == 1:
                    raise
    return 0


async def _upsert_source_data(session, source: Source) -> tuple[bool, str]:
    if source.type not in {SourceType.RSS, SourceType.NVD} or not (source.url or "").strip():
        return False, ""

    try:
        if source.type == SourceType.RSS:
            items = await asyncio.to_thread(
                _extract_rss_items,
                source.url or "",
                timeout=_RSS_TIMEOUT_SECONDS,
            )
        else:
            items = await asyncio.to_thread(
                _extract_nvd_items,
                source.url or "",
                timeout=_NVD_TIMEOUT_SECONDS,
            )

        await session.execute(delete(SourceData).where(SourceData.source_id == source.id))

        now = datetime.now(timezone.utc)
        rows = [
            SourceData(
                source_id=source.id,
                link=item["link"],
                title=item["title"] or "(untitled)",
                pub_date=item["pub_date"] or None,
                description=item["description"] or None,
                fetched_at=now,
            )
            for item in items
        ]
        if rows:
            session.add_all(rows)

        article_count, article_ids = await _persist_articles_for_rag(session, source, items)
        await session.commit()

        chunked_count = await _vectorize_articles(article_ids)

        return True, f"{len(rows)} item(s), {article_count} article(s), {chunked_count} vectorized"
    except Exception as exc:
        await session.rollback()
        return False, str(exc)


async def _seed() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        existing_sources = {
            source.name: source
            for source in (await session.execute(select(Source))).scalars().all()
        }

        created = 0
        skipped = 0
        source_data_saved = 0
        source_data_errors = 0
        for definition in DEFAULT_INTELLIGENCE_SOURCES:
            source = existing_sources.get(definition.name)
            if source is not None:
                print(f"  [skip]    {definition.name} - already in database")
                skipped += 1
            else:
                source = build_source_from_default(definition)
                session.add(source)
                await session.flush()
                existing_sources[definition.name] = source
                state = "active" if source.is_active else "disabled until API key is configured"
                print(f"  [created] {definition.name} ({definition.type.value}) - {state}")
                created += 1

            saved, detail = await _upsert_source_data(session, source)
            if source.type in {SourceType.RSS, SourceType.NVD}:
                if saved:
                    label = "RSS payload" if source.type == SourceType.RSS else "NVD payload"
                    print(f"  [data]    {source.name} - saved {label} ({detail})")
                    source_data_saved += 1
                else:
                    label = "RSS payload" if source.type == SourceType.RSS else "NVD payload"
                    print(f"  [data]    {source.name} - failed {label} extraction: {detail}")
                    source_data_errors += 1

        await session.commit()

    print(
        f"\nDone - {created} source(s) created, {skipped} skipped, "
        f"{source_data_saved} payload(s) saved, {source_data_errors} payload error(s)."
    )


def main() -> None:
    print("=" * 60)
    print("  HUNTER - Seed default intelligence sources")
    print("=" * 60)
    asyncio.run(_seed())


if __name__ == "__main__":
    main()
