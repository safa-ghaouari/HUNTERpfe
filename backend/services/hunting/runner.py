import asyncio
import uuid as _uuid_mod
from datetime import date, datetime, timezone
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm.attributes import flag_modified

from backend.correlation.engine import correlate_for_client as run_scoped_correlation
from backend.db.database import AsyncSessionLocal, engine
from backend.models.correlation import CorrelationFinding
from backend.models.enums import JobStatus, JobType, ReportStatus, ReportType, Severity, ThreatType, TlpLevel
from backend.models.article import Article, ArticleHuntLink
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.source_data import SourceData
from backend.models.report import Report
from backend.models.source import Source
from backend.models.threat import Threat
from backend.models.hunt_hypothesis import HuntHypothesis
from backend.services.correlation import (
    collect_connector_warnings,
    run_hypothesis_hunts_for_client,
)
from backend.services.deduplication import article_content_fingerprint
from backend.services.ioc_extraction import extract_iocs
from backend.services.sources.collection import collect_source_entries
from backend.tasks.nlp_pipeline import run_nlp_for_job
from backend.models.enums import IocType as _IocType

_VT_ELIGIBLE_TYPES = frozenset({
    _IocType.IP, _IocType.DOMAIN, _IocType.URL,
    _IocType.MD5, _IocType.SHA1, _IocType.SHA256,
})

# ── Focus category → seed keywords injected into hunt theme ──────────────────
_FOCUS_CATEGORY_SEEDS: dict[str, str] = {
    "ransomware":           "ransomware encryption ransom extortion wiper lockbit blackcat",
    "c2":                   "command control c2 beaconing cobalt strike callback beacon",
    "credential_theft":     "credential theft password dumping mimikatz lsass harvesting ntlm",
    "lateral_movement":     "lateral movement pass-the-hash smb rdp wmi pivoting impacket",
    "initial_access":       "initial access phishing spear-phishing exploit drive-by download",
    "exfiltration":         "data exfiltration dns tunneling cloud upload theft staging",
    "persistence":          "persistence registry scheduled task web shell startup cron",
    "defense_evasion":      "defense evasion lolbins obfuscation timestomping process injection",
    "privilege_escalation": "privilege escalation local exploit token manipulation uac bypass",
    "reconnaissance":       "reconnaissance scanning osint port enumeration nmap shodan",
    "impact":               "impact destruction ddos wiper damage disruption sabotage",
    "supply_chain":         "supply chain compromised package vendor attack dependency solarwinds",
}

# ── Extract target key → IocType set ─────────────────────────────────────────
_EXTRACT_TARGET_TYPES: dict[str, frozenset] = {
    "ip":          frozenset({_IocType.IP}),
    "domain":      frozenset({_IocType.DOMAIN}),
    "url":         frozenset({_IocType.URL}),
    "hash":        frozenset({_IocType.MD5, _IocType.SHA1, _IocType.SHA256}),
    "md5":         frozenset({_IocType.MD5}),
    "sha1":        frozenset({_IocType.SHA1}),
    "sha256":      frozenset({_IocType.SHA256}),
    "email":       frozenset({_IocType.EMAIL}),
    "cve":         frozenset({_IocType.CVE}),
    "filename":    frozenset({_IocType.FILENAME}),
    "mutex":       frozenset({_IocType.MUTEX}),
    # Hypothesis observable types map to the IoC families those log/data
    # surfaces are expected to expose.
    "authentication_logs": frozenset({_IocType.IP, _IocType.DOMAIN, _IocType.EMAIL}),
    "network_connections": frozenset({_IocType.IP, _IocType.DOMAIN, _IocType.URL}),
    "dns_queries": frozenset({_IocType.DOMAIN, _IocType.IP}),
    "process_execution": frozenset({_IocType.FILENAME, _IocType.MD5, _IocType.SHA1, _IocType.SHA256, _IocType.MUTEX}),
    "file_system": frozenset({_IocType.FILENAME, _IocType.MD5, _IocType.SHA1, _IocType.SHA256}),
    "registry": frozenset({_IocType.FILENAME, _IocType.MUTEX}),
    "email_headers": frozenset({_IocType.EMAIL, _IocType.DOMAIN, _IocType.IP, _IocType.URL}),
    "http_traffic": frozenset({_IocType.URL, _IocType.DOMAIN, _IocType.IP}),
    "endpoint_alerts": frozenset({
        _IocType.IP, _IocType.DOMAIN, _IocType.URL,
        _IocType.MD5, _IocType.SHA1, _IocType.SHA256,
        _IocType.EMAIL, _IocType.FILENAME, _IocType.CVE, _IocType.MUTEX,
    }),
    "vulnerability_scan": frozenset({_IocType.CVE, _IocType.IP, _IocType.DOMAIN}),
    # Shodan / OTX targets fall back to their closest IoC types
    "shodan_ip":   frozenset({_IocType.IP}),
    "shodan_vuln": frozenset({_IocType.CVE}),
    "otx_pulse":   frozenset({_IocType.IP, _IocType.DOMAIN, _IocType.MD5, _IocType.SHA256}),
    "vt_sample":   frozenset({_IocType.MD5, _IocType.SHA1, _IocType.SHA256}),
    # targets with no mapped type are recorded in notes and ignored.
}


def _coerce_published_at(value) -> datetime | None:
    """Coerce a collector-supplied publication date into a datetime, or None.

    Collectors emit ISO-8601 strings (RSS via feedparser, NVD via its API). The
    articles.published_at column is timestamptz, so we parse defensively and
    drop anything unparseable rather than fail the whole knowledge-base write.
    """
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


def _build_allowed_ioc_types(extract_targets: list[str]) -> frozenset | None:
    """Return the union of IoC types for the given extract target keys.

    Returns None if no targets were selected (meaning: extract everything).
    Returns an empty frozenset if targets were selected but none map to IoC
    families.
    """
    if not extract_targets:
        return None
    allowed: set = set()
    for key in extract_targets:
        allowed |= _EXTRACT_TARGET_TYPES.get(key, frozenset())
    return frozenset(allowed)


def _ignored_extract_targets(extract_targets: list[str]) -> list[str]:
    return sorted({str(key) for key in extract_targets if str(key) not in _EXTRACT_TARGET_TYPES})


async def _matched_asset_ids_for_hunt(session, hunting_job_id: UUID) -> set[UUID]:
    rows = (
        await session.execute(
            select(CorrelationFinding.asset_id).where(
                CorrelationFinding.hunt_id == hunting_job_id,
                CorrelationFinding.asset_id.is_not(None),
            )
        )
    ).scalars().all()
    return {asset_id for asset_id in rows if asset_id is not None}


def _enrich_theme_from_focus(base_theme: str, focus_categories: list[str]) -> str:
    """Append focus-category keyword seeds to the hunt theme string."""
    if not focus_categories:
        return base_theme
    seed_parts = [_FOCUS_CATEGORY_SEEDS[cat] for cat in focus_categories if cat in _FOCUS_CATEGORY_SEEDS]
    if not seed_parts:
        return base_theme
    return f"{base_theme} {' '.join(seed_parts)}"

_SOURCE_AUTO_DISABLE_FAILURE_THRESHOLD = 5
_SOURCE_ERROR_MESSAGE_LIMIT = 1000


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


def _iocs_from_entry(
    entry: dict,
    job_id: UUID,
    allowed_types: frozenset | None = None,
) -> list[IoC]:
    """Build IoC ORM objects from a collection entry.

    Entries produced by structured sources (OTX, CIRCL) carry a `raw_iocs` list
    of pre-typed dicts so we skip regex.  RSS and Abuse.ch entries carry free-text
    `content` and go through the regex extractor.

    If `allowed_types` is provided, only IoCs whose type is in that set are kept.
    """
    description_prefix = f"{entry['source_name']} :: {entry.get('title', '')}"
    ioc_objects: list[IoC] = []

    if entry.get("raw_iocs"):
        for ioc_data in entry["raw_iocs"]:
            if allowed_types is not None and ioc_data["type"] not in allowed_types:
                continue
            ioc_objects.append(IoC(
                type=ioc_data["type"],
                value=ioc_data["value"],
                value_normalized=ioc_data["value_normalized"],
                severity=ioc_data.get("severity") or Severity.MEDIUM,
                confidence=ioc_data.get("confidence") or 70,
                tlp=TlpLevel.AMBER,
                source_type=entry["source_type"],
                description=ioc_data.get("description") or description_prefix,
                enrichment=ioc_data.get("enrichment") or None,
                hunting_job_id=job_id,
            ))
    else:
        for extracted in extract_iocs(
            text=entry["content"],
            source_type=entry["source_type"],
            description_prefix=description_prefix,
        ):
            if allowed_types is not None and extracted["type"] not in allowed_types:
                continue
            ioc_objects.append(IoC(
                type=extracted["type"],
                value=extracted["value"],
                value_normalized=extracted["value_normalized"],
                severity=extracted["severity"],
                confidence=extracted["confidence"],
                tlp=extracted["tlp"],
                source_type=extracted["source_type"],
                description=extracted["description"],
                hunting_job_id=job_id,
            ))

    return ioc_objects


async def _upsert_iocs(session, new_iocs: list[IoC]) -> tuple[list[IoC], int]:
    """Insert new IoCs; for duplicates already in DB update last_seen_at instead.

    Returns (inserted_iocs, updated_count).  The unique index
    uq_iocs_type_value_normalized makes the final INSERT atomic so concurrent
    collection jobs cannot produce duplicates even when the pre-check races.
    """
    if not new_iocs:
        return [], 0

    now = datetime.now(timezone.utc)

    # Dedup within the incoming batch before touching the DB.
    candidates: dict[tuple[str, str], IoC] = {}
    for ioc in new_iocs:
        key = (ioc.type.value, ioc.value_normalized.lower())
        candidates.setdefault(key, ioc)

    norm_values = list({norm for _, norm in candidates})
    existing_rows = (
        await session.execute(
            select(IoC.id, IoC.type, IoC.value_normalized).where(
                IoC.value_normalized.in_(norm_values)
            )
        )
    ).all()

    existing_key_to_id: dict[tuple[str, str], object] = {
        (row.type.value, row.value_normalized.lower()): row.id
        for row in existing_rows
    }

    to_insert: list[IoC] = []
    ids_to_touch: list[object] = []

    for key, ioc in candidates.items():
        if (existing_id := existing_key_to_id.get(key)) is not None:
            ids_to_touch.append(existing_id)
        else:
            to_insert.append(ioc)

    if ids_to_touch:
        _ID_BATCH = 32767
        for i in range(0, len(ids_to_touch), _ID_BATCH):
            await session.execute(
                update(IoC).where(IoC.id.in_(ids_to_touch[i : i + _ID_BATCH])).values(last_seen_at=now)
            )

    if to_insert:
        rows = []
        for ioc in to_insert:
            # pg_insert bypasses the ORM, so column defaults (default=uuid4,
            # default=True, etc.) never fire — apply them explicitly here.
            if ioc.id is None:
                ioc.id = _uuid_mod.uuid4()
            rows.append({
                "id": ioc.id,
                "type": ioc.type,
                "value": ioc.value,
                "value_normalized": ioc.value_normalized,
                "severity": ioc.severity if ioc.severity is not None else Severity.MEDIUM,
                "confidence": ioc.confidence if ioc.confidence is not None else 50,
                "tlp": ioc.tlp if ioc.tlp is not None else TlpLevel.AMBER,
                "source_type": ioc.source_type,
                "description": ioc.description,
                "is_active": True if ioc.is_active is None else ioc.is_active,
                "first_seen_at": now,
                "last_seen_at": now,
                "enrichment": ioc.enrichment or None,
                "hunting_job_id": ioc.hunting_job_id,
            })
        # asyncpg caps query arguments at 32767; with 16 columns per row the
        # safe batch ceiling is 32767 // 16 = 2047 rows.
        _BATCH = 2000
        for i in range(0, len(rows), _BATCH):
            await session.execute(
                pg_insert(IoC)
                .values(rows[i : i + _BATCH])
                .on_conflict_do_update(
                    index_elements=[IoC.type, func.lower(IoC.value_normalized)],
                    set_={"last_seen_at": now},
                )
            )
        await session.flush()

    return to_insert, len(ids_to_touch)


async def _link_iocs_to_hunt(session, hunt_id: UUID, ioc_ids: list) -> None:
    """Record (hunt_id, ioc_id) in hunt_ioc_links for every IoC the hunt touched.

    Uses ON CONFLICT DO NOTHING so re-running a hunt is idempotent. This is the
    authoritative record of which IoCs a given hunt extracted — the legacy
    iocs.hunting_job_id column only points to the FIRST hunt that ever inserted
    the IoC, so it under-counts every hunt that re-extracts a known IoC.
    """
    if not ioc_ids:
        return
    now = datetime.now(timezone.utc)
    rows = [{"hunting_job_id": hunt_id, "ioc_id": ioc_id, "first_extracted_at": now} for ioc_id in ioc_ids]
    # 3 columns per row → safe batch ceiling is 32767 // 3
    _BATCH = 10000
    from sqlalchemy import text
    for i in range(0, len(rows), _BATCH):
        await session.execute(
            text(
                "INSERT INTO hunt_ioc_links (hunting_job_id, ioc_id, first_extracted_at) "
                "VALUES (:hunting_job_id, :ioc_id, :first_extracted_at) "
                "ON CONFLICT DO NOTHING"
            ),
            rows[i : i + _BATCH],
        )


async def _resolve_ioc_ids_for_hunt(session, deduplicated_iocs: list[IoC]) -> list:
    """Return all IoC IDs for the given (type, value_normalized) pairs.

    Used after _upsert_iocs to find IDs of pre-existing IoCs (which keep their
    original DB id) so they can be linked to the current hunt via hunt_ioc_links.
    """
    if not deduplicated_iocs:
        return []
    norm_values = list({i.value_normalized for i in deduplicated_iocs})
    rows = (await session.execute(
        select(IoC.id, IoC.type, IoC.value_normalized).where(IoC.value_normalized.in_(norm_values))
    )).all()
    wanted = {(i.type.value, i.value_normalized.lower()) for i in deduplicated_iocs}
    return [row.id for row in rows if (row.type.value, row.value_normalized.lower()) in wanted]


async def _load_iocs_by_ids(session, ioc_ids: list) -> list[IoC]:
    if not ioc_ids:
        return []
    rows = (
        await session.execute(
            select(IoC).where(IoC.id.in_(ioc_ids))
        )
    ).scalars().all()
    by_id = {ioc.id: ioc for ioc in rows}
    return [by_id[ioc_id] for ioc_id in ioc_ids if ioc_id in by_id]


async def _resolve_entries(job: HuntingJob, session) -> tuple[list[dict[str, str]], list[str]]:
    entries: list[dict[str, str]] = []
    notes: list[str] = []

    seed_text = str(job.params.get("seed_text") or "").strip()
    if seed_text:
        entries.append(
            {
                "source_name": "seed_text",
                "source_type": "manual",
                "content": seed_text,
                "title": "Manual hunt input",
            }
        )
        notes.append("manual input processed")

    statement = select(Source).where(Source.is_active.is_(True))
    if job.source_id is not None:
        statement = statement.where(Source.id == job.source_id)
    sources = (await session.execute(statement.order_by(Source.created_at.desc()))).scalars().all()

    attempt_started_at = datetime.now(timezone.utc)
    for source in sources:
        source.last_attempted_at = attempt_started_at
    if sources:
        await session.commit()

    async def _fetch_source(source):
        try:
            source_entries, source_notes = await asyncio.to_thread(collect_source_entries, source)
            return source, source_entries, source_notes, None
        except Exception as exc:
            return source, [], [], exc

    results = await asyncio.gather(*[_fetch_source(s) for s in sources])

    for source, source_entries, source_notes, error in results:
        completed_at = datetime.now(timezone.utc)
        if error:
            notes.append(_record_source_failure(source, error=error, failed_at=completed_at))
            continue
        notes.extend(source_notes)
        if not source_entries:
            notes.append(f"source '{source.name}' returned no entries")
            _record_source_success(source, completed_at)
            continue
        _record_source_success(source, completed_at)
        entries.extend(source_entries)
        notes.append(f"source '{source.name}' returned {len(source_entries)} entries")

    if sources:
        await session.commit()

    return entries, notes


def _deduplicate_iocs(extracted_iocs: list[IoC]) -> list[IoC]:
    unique_ioc_keys: set[tuple[str, str]] = set()
    deduplicated_iocs: list[IoC] = []
    for ioc in extracted_iocs:
        key = (ioc.type.value, ioc.value_normalized.lower())
        if key in unique_ioc_keys:
            continue
        unique_ioc_keys.add(key)
        deduplicated_iocs.append(ioc)
    return deduplicated_iocs


async def _persist_articles_and_links(
    job: HuntingJob, session, entries: list[dict], notes: list[str]
) -> list:
    """Persist collected article bodies into the global knowledge base and link
    each one to the current hunt.

    Articles are deduplicated platform-wide by content_sha256 (strip +
    whitespace-collapse, NOT lowercased). The article_hunt_links row records
    that THIS hunt collected the article — because the same article is collected
    by many hunts, this M2M is what lets later NLP/RAG re-runs (for any hunt)
    reload the real article text instead of the UI-only preview metadata.

    Best-effort and self-contained: it commits its own unit and, on any failure,
    rolls back and records a note so a knowledge-base hiccup never sinks a hunt.
    Call it at the TOP of a job branch, before other uncommitted work exists.
    Returns the list of touched article IDs (for future chunk-indexing — not
    used yet).
    """
    article_rows: list[dict] = []
    seen_sha: set[str] = set()
    for entry in entries:
        content = (entry.get("content") or "").strip()
        if not content:
            continue
        sha = article_content_fingerprint(content)
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        article_rows.append({
            "id": _uuid_mod.uuid4(),
            # source_id / published_at are stamped by the collector dispatcher
            # (collect_source_entries) and per-feed parsers when available; they
            # stay None for manual seed_text and feeds that expose no date.
            "source_id": entry.get("source_id"),
            "title": entry.get("title"),
            "url": entry.get("link"),
            "content": entry["content"],
            "published_at": _coerce_published_at(entry.get("published_at")),
            "content_sha256": sha,
            "lang": "en",
            "source_name": entry.get("source_name") or "unknown",
            "source_type": entry.get("source_type") or "manual",
        })

    if not article_rows:
        return []

    try:
        _BATCH = 500
        for i in range(0, len(article_rows), _BATCH):
            await session.execute(
                pg_insert(Article)
                .values(article_rows[i : i + _BATCH])
                .on_conflict_do_nothing(index_elements=[Article.content_sha256])
            )
        await session.flush()

        # Resolve real article IDs by content_sha256 (covers both rows we just
        # inserted and pre-existing rows collected by earlier hunts).
        rows = (await session.execute(
            select(Article.id, Article.content_sha256).where(
                Article.content_sha256.in_(list(seen_sha))
            )
        )).all()
        article_ids = [row.id for row in rows]

        now = datetime.now(timezone.utc)
        link_rows = [
            {
                "id": _uuid_mod.uuid4(),
                "article_id": row.id,
                "hunting_job_id": job.id,
                "source_id": None,
                "seen_at": now,
                "relationship_type": "collected",
            }
            for row in rows
        ]
        for i in range(0, len(link_rows), _BATCH):
            await session.execute(
                pg_insert(ArticleHuntLink)
                .values(link_rows[i : i + _BATCH])
                .on_conflict_do_nothing(
                    index_elements=[
                        ArticleHuntLink.article_id,
                        ArticleHuntLink.hunting_job_id,
                    ]
                )
            )
        await session.commit()
        notes.append(
            f"knowledge base: {len(article_ids)} article(s) stored/linked for this hunt"
        )
        return article_ids
    except Exception as exc:
        await session.rollback()
        notes.append(f"article persistence skipped: {exc}")
        return []


async def _persist_source_data_entries(session, entries: list[dict], notes: list[str]) -> dict[str, int]:
    """Persist source items into source_data with duplicate protection.

    Dedup happens at three layers:
      1) in-batch key dedup before touching the DB,
      2) pre-check against existing rows (normalizing NULL pub_date -> ""),
      3) DB-level ON CONFLICT DO NOTHING on the unique source_data key.
    """
    now = datetime.now(timezone.utc)
    seen_keys: set[tuple[str, str, str, str]] = set()
    rows: list[dict] = []

    for entry in entries:
        source_id = entry.get("source_id")
        if source_id is None:
            continue

        link = str(entry.get("link") or "").strip()
        title = str(entry.get("title") or "").strip() or "(untitled)"
        # Normalize missing publication dates to empty string so duplicates are
        # consistently comparable even when legacy rows stored NULL.
        pub_date = str(entry.get("published_at") or entry.get("pub_date") or "").strip()
        description = str(entry.get("content") or entry.get("description") or "").strip() or None

        dedup_key = (str(source_id), link, title, pub_date)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        rows.append({
            "id": _uuid_mod.uuid4(),
            "source_id": source_id,
            "link": link,
            "title": title,
            "pub_date": pub_date,
            "description": description,
            "fetched_at": now,
        })

    if not rows:
        return {"source_data_saved": 0, "source_data_duplicates": 0}

    source_ids = list({row["source_id"] for row in rows})
    links = list({row["link"] for row in rows})
    titles = list({row["title"] for row in rows})

    existing = (
        await session.execute(
            select(SourceData.source_id, SourceData.link, SourceData.title, SourceData.pub_date).where(
                SourceData.source_id.in_(source_ids),
                SourceData.link.in_(links),
                SourceData.title.in_(titles),
            )
        )
    ).all()
    existing_keys = {
        (str(row.source_id), str(row.link or ""), str(row.title or ""), str(row.pub_date or "").strip())
        for row in existing
    }

    to_insert: list[dict] = []
    pre_skipped = 0
    for row in rows:
        key = (
            str(row["source_id"]),
            str(row["link"] or ""),
            str(row["title"] or ""),
            str(row["pub_date"] or "").strip(),
        )
        if key in existing_keys:
            pre_skipped += 1
            continue
        to_insert.append(row)

    inserted = 0
    if to_insert:
        _BATCH = 1000
        for i in range(0, len(to_insert), _BATCH):
            result = await session.execute(
                pg_insert(SourceData)
                .values(to_insert[i : i + _BATCH])
                .on_conflict_do_nothing(
                    index_elements=[
                        SourceData.source_id,
                        SourceData.link,
                        SourceData.title,
                        SourceData.pub_date,
                    ]
                )
            )
            inserted += max(int(result.rowcount or 0), 0)

    conflict_skipped = max(len(to_insert) - inserted, 0)
    duplicates = pre_skipped + conflict_skipped
    notes.append(f"source_data: saved {inserted} item(s), skipped {duplicates} duplicate(s)")
    return {"source_data_saved": inserted, "source_data_duplicates": duplicates}


async def _run_collection_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    # Persist full article text into the knowledge base before any other
    # uncommitted work exists in this session (self-committing, best-effort).
    await _persist_articles_and_links(job, session, entries, notes)
    source_data_summary = await _persist_source_data_entries(session, entries, notes)

    extract_targets = list(job.params.get("extract_targets") or [])
    allowed_types = _build_allowed_ioc_types(extract_targets)
    ignored_extract_targets = _ignored_extract_targets(extract_targets)
    if ignored_extract_targets:
        notes.append(
            "extract target(s) ignored because they do not map to IoC types: "
            + ", ".join(ignored_extract_targets)
        )
    source_names = sorted({entry["source_name"] for entry in entries})
    raw_iocs: list[IoC] = []
    for entry in entries:
        raw_iocs.extend(_iocs_from_entry(entry, job.id, allowed_types))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)
    sync_summary: dict = {"iocs_updated_existing": updated, **source_data_summary}

    # Record m2m link for every IoC this hunt touched (new + re-extracted),
    # so the "IoCs from this hunt" view stays accurate as IoCs are reused.
    touched_ids = await _resolve_ioc_ids_for_hunt(session, deduplicated_iocs)
    await _link_iocs_to_hunt(session, job.id, touched_ids)

    # Queue async VT enrichment for each newly inserted eligible IoC
    if inserted:
        from backend.tasks.vt_enrichment_tasks import enrich_ioc_vt_task
        for ioc in inserted:
            if ioc.type in _VT_ELIGIBLE_TYPES:
                enrich_ioc_vt_task.delay(str(ioc.id))

    await session.commit()

    # preview_items is UI-ONLY (dashboard preview). It deliberately carries no
    # article body. NLP/RAG and NLP re-runs must NOT read content from here —
    # they load full text from the `articles` table via `article_hunt_links`
    # (see _persist_articles_and_links and tasks/nlp_pipeline.py).
    preview_items = [
        {
            "source_name": entry["source_name"],
            "title": entry["title"],
            "link": entry.get("link"),
        }
        for entry in entries[:10]
    ]

    # Run NLP pipeline on collected entries (classification, NER, clustering)
    nlp_result: dict = {}
    try:
        base_theme = str(job.params.get("theme") or "threat intelligence")
        focus_cats = list(job.params.get("focus_categories") or [])
        nlp_result = await run_nlp_for_job(
            session,
            job=job,
            entries=entries,
            iocs=inserted or deduplicated_iocs,
            theme=_enrich_theme_from_focus(base_theme, focus_cats),
        )
        await session.commit()
    except Exception as nlp_exc:
        await session.rollback()
        nlp_result = {"error": str(nlp_exc)}

    job.result_summary = {
        "sources_processed": len(source_names),
        "items_processed": len(entries),
        # iocs_extracted is kept (backward compat) and equals iocs_new. The
        # explicit trio below distinguishes brand-new IoCs from ones that
        # already existed and were merely re-linked to this hunt, plus the
        # total this hunt is linked to via hunt_ioc_links.
        "iocs_extracted": len(inserted),
        "iocs_seen_before": updated,
        "iocs_new": len(inserted),
        "iocs_reused": updated,
        "iocs_linked_total": len(touched_ids),
        "preview_items": preview_items,
        "notes": notes,
        "nlp": nlp_result,
        **sync_summary,
    }
    flag_modified(job, "result_summary")


async def _run_full_hunt_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> UUID | None:
    """Run the full hunt pipeline inside one session.

    Returns the freshly-created Report id (UUID) when a report row was
    inserted, else None.  The caller (`run_hunting_job`) is responsible
    for invoking PDF generation AFTER this session is closed — keeping
    PDF rendering on a fresh asyncpg connection avoids stale-connection
    failures after long-running collection/NLP/correlation phases.
    """
    # Persist full article text into the knowledge base before other
    # uncommitted work exists in this session (self-committing, best-effort).
    await _persist_articles_and_links(job, session, entries, notes)
    source_data_summary = await _persist_source_data_entries(session, entries, notes)

    base_theme = str(job.params.get("theme") or "threat activity").strip() or "threat activity"
    focus_categories = list(job.params.get("focus_categories") or [])
    extract_targets = list(job.params.get("extract_targets") or [])
    theme = _enrich_theme_from_focus(base_theme, focus_categories)
    allowed_types = _build_allowed_ioc_types(extract_targets)
    ignored_extract_targets = _ignored_extract_targets(extract_targets)
    if ignored_extract_targets:
        notes.append(
            "extract target(s) ignored because they do not map to IoC types: "
            + ", ".join(ignored_extract_targets)
        )

    source_names: set[str] = set()
    raw_iocs: list[IoC] = []

    for entry in entries:
        source_names.add(entry["source_name"])
        raw_iocs.extend(_iocs_from_entry(entry, job.id, allowed_types))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    if not deduplicated_iocs:
        raise ValueError("The hunt ran successfully but no IoCs were extracted from the collected content.")

    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)
    # Record m2m link for every IoC this hunt touched (new + re-extracted).
    touched_ids = await _resolve_ioc_ids_for_hunt(session, deduplicated_iocs)
    await _link_iocs_to_hunt(session, job.id, touched_ids)
    correlation_iocs = await _load_iocs_by_ids(session, touched_ids)

    sync_summary: dict = {"iocs_seen_before": updated, **source_data_summary}

    # MITRE techniques: use the merged list from _apply_hypothesis if multi,
    # otherwise the single technique from the chosen hypothesis, otherwise default.
    mitre_list = (
        list(job.params.get("hypothesis_mitre_techniques") or [])
        or ([job.params["hypothesis_mitre"]] if job.params.get("hypothesis_mitre") else [])
        or ["T1566.001"]
    )

    hypothesis_names = list(job.params.get("hypothesis_names") or [])
    is_multi_hyp = len(hypothesis_names) > 1
    if is_multi_hyp:
        threat_description = (
            f"Multi-pattern hunt cluster covering {len(hypothesis_names)} attack patterns "
            f"({', '.join(hypothesis_names)}) generated from {len(entries)} collected items."
        )
    else:
        threat_description = f"Real collection cluster generated from {len(entries)} collected items."

    # Threat name shown on customer reports — keep human-readable.
    # threats.name is unique, so scope it per-hunt (theme + short hunt id) to
    # avoid colliding with prior hunts on the same theme AND to keep each
    # threat's IoC set bounded to a single hunt (a shared canonical threat
    # would accumulate IoCs across every hunt and blow up relationship loads).
    threat_name = f"{theme.title()[:240]} ({str(job.id)[:8]})"
    threat = Threat(
        name=threat_name,
        type=ThreatType.CAMPAIGN,
        description=threat_description,
        mitre_techniques=mitre_list,
        severity=Severity.MEDIUM,
        hunting_job_id=job.id,
    )
    session.add(threat)
    await session.flush()
    threat_id = threat.id

    # Link IoCs to the threat via the association table directly. Loading IoC
    # ORM objects to populate threat.iocs would trigger a selectin load of the
    # IoC.threats back-ref and an 8-table eager join across every touched IoC,
    # which exceeds statement_timeout on large hunts.
    if touched_ids:
        from backend.models.associations import threat_iocs
        assoc_rows = [{"threat_id": threat.id, "ioc_id": iid} for iid in touched_ids]
        _ASSOC_BATCH = 10000
        for i in range(0, len(assoc_rows), _ASSOC_BATCH):
            await session.execute(
                pg_insert(threat_iocs)
                .values(assoc_rows[i : i + _ASSOC_BATCH])
                .on_conflict_do_nothing()
            )
        await session.flush()

    # Persist the extracted IoCs and threat before long-running NLP.  The NLP
    # pipeline can spend more than db_idle_in_transaction_timeout_ms inside
    # model/RAG work, so keeping a DB transaction open here causes Postgres to
    # invalidate the connection and roll back the hunt.
    await session.commit()

    # --- Phase 3: NLP pipeline (NER + SecBERT + clustering + RAG) ---
    nlp_result: dict = {}
    try:
        nlp_result = await run_nlp_for_job(
            session,
            job=job,
            entries=entries,
            iocs=deduplicated_iocs,
            theme=theme,
        )
        await session.commit()
    except Exception as nlp_exc:
        await session.rollback()
        await session.refresh(job)
        nlp_result = {"error": str(nlp_exc)}

    report_id = None
    alerts_created = 0
    impacted_assets = 0
    platform = (job.params or {}).get("platform")
    try:
        period_days = int((job.params or {}).get("period_days")) if (job.params or {}).get("period_days") else None
    except (TypeError, ValueError):
        period_days = None
    # Hypotheses loaded for query translation are reused to execute the patterns
    # against the client's logs further down — load them once here.
    hypothesis_rows: list = []
    hypothesis_row_ids: list = []
    translated_queries: list[dict] = []

    # Gap 3 — translate each hypothesis into a platform-native reference query
    # for the analyst. The automated pattern execution below still searches
    # ingested client logs unless a connector implements native query execution.
    if platform and (job.params or {}).get("hypothesis_ids"):
        try:
            from backend.services.query_translator import translate as _translate_query

            raw_hyp_ids = job.params.get("hypothesis_ids") or []
            hyp_uuids: list = []
            for h in raw_hyp_ids:
                try:
                    hyp_uuids.append(_uuid_mod.UUID(str(h)))
                except (TypeError, ValueError):
                    continue

            if hyp_uuids:
                hypothesis_rows = list((await session.execute(
                    select(HuntHypothesis).where(HuntHypothesis.id.in_(hyp_uuids))
                )).scalars().all())
                hypothesis_row_ids = [hyp.id for hyp in hypothesis_rows]
                for hyp in hypothesis_rows:
                    q = _translate_query(hyp, platform, period_days)
                    native_secureworks = platform in {"secureworks", "secureworks_taegis_xdr"}
                    translated_queries.append({
                        "hypothesis_id": str(hyp.id),
                        "hypothesis": hyp.attack_name,
                        "mitre": hyp.mitre_technique_id,
                        "platform": platform,
                        "query": q,
                        "execution_mode": (
                            "native_taegis_detection_search" if native_secureworks else "reference_only"
                        ),
                        "matching_backend": (
                            "secureworks_taegis" if native_secureworks else "ingested_log_keyword_search"
                        ),
                        "executed": False,
                    })
                    if native_secureworks:
                        notes.append(
                            f"[{platform}] native Taegis query prepared for '{hyp.attack_name}' "
                            f"({hyp.mitre_technique_id}): {q[:280]}"
                        )
                    else:
                        notes.append(
                            f"[{platform}] reference query for '{hyp.attack_name}' ({hyp.mitre_technique_id}) "
                            f"(automated detections use ingested-log pattern matching): "
                            f"{q[:280]}"
                        )
            if translated_queries:
                job.params["translated_queries"] = translated_queries
                native_secureworks = platform in {"secureworks", "secureworks_taegis_xdr"}
                job.params["translated_query_execution"] = {
                    "mode": (
                        "native_taegis_detection_search" if native_secureworks else "reference_only"
                    ),
                    "matching_backend": (
                        "secureworks_taegis" if native_secureworks else "ingested_log_keyword_search"
                    ),
                    "executed": False,
                    "status": "pending" if native_secureworks else "reference_only",
                    "description": (
                        "Platform-native queries will be submitted to Secureworks Taegis; "
                        "returned detections are ingested locally before correlation."
                        if native_secureworks
                        else (
                            "Platform-native queries are retained as analyst references; "
                            "automated detections search the client's ingested logs."
                        )
                    ),
                }
                flag_modified(job, "params")
        except Exception as _xlate_exc:
            notes.append(f"query translation for '{platform}' failed: {_xlate_exc}")

    logs_ingested = 0
    native_query_stats: dict[str, int] = {
        "native_queries_executed": 0,
        "native_query_failures": 0,
        "native_query_matches": 0,
        "native_query_logs_ingested": 0,
        "native_query_records_normalized": 0,
        "native_query_observables_created": 0,
    }
    pattern_alerts_created = 0
    pattern_stats: dict[str, int] = {
        "patterns_evaluated": 0,
        "patterns_skipped": 0,
        "pattern_log_matches": 0,
        "pattern_unique_log_matches": 0,
        "pattern_duplicate_alerts_skipped": 0,
    }
    if job.client_id is not None:
        if platform:
            from backend.services.ingestion.client_logs import collect_client_logs
            try:
                await session.commit()
                collection_result = await collect_client_logs(
                    session,
                    client_id=job.client_id,
                    platform=platform,
                    period_days=period_days,
                )
                # Surface what the platform collection actually pulled — previously
                # the result (ingested count + notes) was discarded, so a hunt that
                # collected real telemetry looked identical to one that collected
                # nothing.
                logs_ingested = int(collection_result.get("ingested_count") or 0)
                notes.append(
                    f"platform '{platform}' log collection: {logs_ingested} record(s) ingested"
                )
                notes.extend(collection_result.get("notes") or [])
            except Exception as _collect_exc:
                await session.rollback()
                await session.refresh(job)
                notes.append(f"platform log collection for '{platform}' failed: {_collect_exc}")

            if translated_queries and platform in {"secureworks", "secureworks_taegis_xdr"}:
                try:
                    from backend.services.ingestion.client_logs import execute_platform_hunt_queries

                    await session.commit()
                    native_result = await execute_platform_hunt_queries(
                        session,
                        client_id=job.client_id,
                        platform="secureworks",
                        translated_queries=translated_queries,
                        limit_per_query=50,
                    )
                    native_query_stats = {
                        "native_queries_executed": int(native_result.get("executed_queries") or 0),
                        "native_query_failures": int(native_result.get("failed_queries") or 0),
                        "native_query_matches": int(native_result.get("native_matches") or 0),
                        "native_query_logs_ingested": int(native_result.get("native_logs_ingested") or 0),
                        "native_query_records_normalized": int(native_result.get("native_records_normalized") or 0),
                        "native_query_observables_created": int(native_result.get("native_observables_created") or 0),
                    }
                    logs_ingested += native_query_stats["native_query_logs_ingested"]
                    notes.extend(native_result.get("notes") or [])
                    job.params["translated_queries"] = translated_queries
                    job.params["translated_query_execution"] = {
                        "mode": "native_taegis_detection_search",
                        "matching_backend": "secureworks_taegis",
                        "executed": native_query_stats["native_queries_executed"] > 0,
                        "status": (
                            "success"
                            if native_query_stats["native_query_failures"] == 0
                            else "partial"
                        ),
                        "description": (
                            "Native Secureworks Taegis detection queries were submitted; "
                            "returned detections were ingested locally before correlation."
                        ),
                        **native_query_stats,
                    }
                    flag_modified(job, "params")
                except Exception as _native_exc:
                    await session.rollback()
                    await session.refresh(job)
                    native_query_stats["native_query_failures"] = len(translated_queries)
                    notes.append(f"native Taegis query execution failed: {_native_exc}")

        await session.commit()
        await session.refresh(job)
        correlation_iocs = await _load_iocs_by_ids(session, touched_ids)
        threat = await session.get(Threat, threat_id)
        correlation_result = await run_scoped_correlation(
            session,
            client_id=job.client_id,
            hunting_job_id=job.id,
            iocs=correlation_iocs,
            include_sigma=False,
        )
        alerts_created = int(correlation_result.get("alerts_created") or 0)
        matched_asset_ids = await _matched_asset_ids_for_hunt(session, job.id)
        notes.append(
            "correlation engine: "
            f"{correlation_result.get('iocs_correlated', len(correlation_iocs))} IoC(s), "
            f"{correlation_result.get('findings_created', 0)} finding(s) created, "
            f"{correlation_result.get('findings_updated', 0)} updated, "
            f"{alerts_created} alert(s) created"
        )
        await session.commit()

        # Execute the selected attack patterns against the client's ingested logs
        # so pattern selection actually drives detections (not just a rendered
        # query in the report). Non-fatal: a failure here must not sink the hunt.
        if hypothesis_row_ids:
            try:
                hypothesis_rows = list((await session.execute(
                    select(HuntHypothesis).where(HuntHypothesis.id.in_(hypothesis_row_ids))
                )).scalars().all())
                pattern_alerts, pattern_notes, pattern_stats = await run_hypothesis_hunts_for_client(
                    session,
                    client_id=job.client_id,
                    hunting_job_id=job.id,
                    hypotheses=hypothesis_rows,
                    threat=threat,
                    period_days=period_days,
                )
                pattern_alerts_created = len(pattern_alerts)
                alerts_created += pattern_alerts_created
                matched_asset_ids.update(
                    alert.asset_id for alert in pattern_alerts if alert.asset_id is not None
                )
                notes.extend(pattern_notes)
            except Exception as _pattern_exc:
                await session.rollback()
                await session.refresh(job)
                notes.append(f"pattern execution against client logs failed: {_pattern_exc}")

        impacted_assets = len(matched_asset_ids)
        await session.commit()

        # Run Sigma scan linked to this hunt so Sigma alerts appear in the report
        from backend.tasks.sigma_scan import run_sigma_scan_for_client as _sigma_scan
        sigma_alerts = await _sigma_scan(job.client_id, hunting_job_id=job.id)
        alerts_created += sigma_alerts

        if is_multi_hyp:
            report_title = f"Multi-Pattern Threat Hunt — {len(hypothesis_names)} attack patterns"
        else:
            report_title = f"{theme.title()} Threat Hunt Report"

        report = Report(
            client_id=job.client_id,
            hunting_job_id=job.id,
            generated_by=job.initiated_by,
            report_type=ReportType.THREAT_HUNT,
            title=report_title,
            period_start=date.today(),
            period_end=date.today(),
            status=ReportStatus.GENERATING,
        )
        session.add(report)
        await session.flush()

        hypothesis_summary = {}
        if job.params.get("hypothesis_name"):
            hypothesis_summary = {
                "hypothesis_name": job.params["hypothesis_name"],
                "hypothesis_mitre": job.params.get("hypothesis_mitre"),
                "hypothesis_tactic": job.params.get("hypothesis_tactic"),
            }
        if is_multi_hyp:
            hypothesis_summary["hypothesis_names"] = hypothesis_names
            hypothesis_summary["hypothesis_mitre_techniques"] = list(job.params.get("hypothesis_mitre_techniques") or [])
            hypothesis_summary["hypothesis_count"] = len(hypothesis_names)

        hunt_config_summary: dict = {}
        if focus_categories:
            hunt_config_summary["focus_categories"] = focus_categories
        if extract_targets:
            hunt_config_summary["extract_targets"] = extract_targets
        if ignored_extract_targets:
            hunt_config_summary["ignored_extract_targets"] = ignored_extract_targets

        # Persist hunt state so the PDF generator (which opens its own
        # session) can read everything back. We deliberately do NOT call
        # generate_report_pdf here — see the docstring on this function.
        job.result_summary = {
            "theme": base_theme,
            "sources_processed": len(source_names),
            "items_processed": len(entries),
            # iocs_extracted == iocs_new (kept for backward compat); the trio
            # below separates new vs re-used IoCs and the hunt's total link count.
            "iocs_extracted": len(inserted),
            "iocs_seen_before": updated,
            "iocs_new": len(inserted),
            "iocs_reused": updated,
            "iocs_linked_total": len(touched_ids),
            "alerts_created": alerts_created,
            "correlation_iocs": int(correlation_result.get("iocs_correlated") or 0),
            "correlation_findings_created": int(correlation_result.get("findings_created") or 0),
            "correlation_findings_updated": int(correlation_result.get("findings_updated") or 0),
            # Total across ALL correlation types (IoC + MITRE + identity + pattern),
            # so the dashboard/report don't undercount when IoC overlap is 0.
            "correlation_findings_total": (
                int(correlation_result.get("findings_created") or 0)
                + int(pattern_stats.get("pattern_findings_created") or 0)
            ),
            "correlation_mitre_findings": int(correlation_result.get("mitre_findings") or 0),
            "correlation_identity_findings": int(correlation_result.get("identity_findings") or 0),
            "correlation_pattern_findings": int(pattern_stats.get("pattern_findings_created") or 0),
            "correlation_matches_by_type": correlation_result.get("matches_by_type") or {},
            "correlation_ioc_types": correlation_result.get("ioc_types") or {},
            "correlation_normalized_observable_types": correlation_result.get("normalized_observable_types") or {},
            "correlation_normalized_event_signals": correlation_result.get("normalized_event_signals") or {},
            "correlation_skipped_normalized_ioc_types": correlation_result.get("skipped_normalized_ioc_types") or [],
            "correlation_zero_match_reason": correlation_result.get("zero_match_reason"),
            "pattern_alerts_created": pattern_alerts_created,
            **native_query_stats,
            **pattern_stats,
            "matched_assets": impacted_assets,
            "logs_ingested": logs_ingested,
            "notes": notes,
            "nlp": nlp_result,
            **sync_summary,
            **hypothesis_summary,
            **hunt_config_summary,
        }
        flag_modified(job, "result_summary")
        await session.commit()
        return report.id

    return None


async def _run_nlp_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    # Persist full article text into the knowledge base before other
    # uncommitted work exists in this session (self-committing, best-effort).
    await _persist_articles_and_links(job, session, entries, notes)

    base_theme = str(job.params.get("theme") or "threat activity").strip() or "threat activity"
    focus_categories = list(job.params.get("focus_categories") or [])
    extract_targets = list(job.params.get("extract_targets") or [])
    theme = _enrich_theme_from_focus(base_theme, focus_categories)
    allowed_types = _build_allowed_ioc_types(extract_targets)
    ignored_extract_targets = _ignored_extract_targets(extract_targets)
    if ignored_extract_targets:
        notes.append(
            "extract target(s) ignored because they do not map to IoC types: "
            + ", ".join(ignored_extract_targets)
        )
    raw_iocs: list[IoC] = []
    for entry in entries:
        raw_iocs.extend(_iocs_from_entry(entry, job.id, allowed_types))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)
    touched_ids = await _resolve_ioc_ids_for_hunt(session, deduplicated_iocs)
    await _link_iocs_to_hunt(session, job.id, touched_ids)
    await session.commit()

    try:
        nlp_result = await run_nlp_for_job(
            session,
            job=job,
            entries=entries,
            iocs=inserted or deduplicated_iocs,
            theme=theme,
        )
        await session.commit()
    except Exception as nlp_exc:
        await session.rollback()
        nlp_result = {"error": str(nlp_exc)}
    job.result_summary = {
        "theme": base_theme,
        "items_processed": len(entries),
        # iocs_extracted == iocs_new (kept for backward compat); see trio below.
        "iocs_extracted": len(inserted),
        "iocs_seen_before": updated,
        "iocs_new": len(inserted),
        "iocs_reused": updated,
        "iocs_linked_total": len(touched_ids),
        "notes": notes,
        "nlp": nlp_result,
    }
    flag_modified(job, "result_summary")


async def _run_correlation_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    if job.client_id is None:
        raise ValueError("Correlation jobs require a client_id.")

    statement = select(IoC).order_by(IoC.first_seen_at.desc()).limit(250)
    iocs = list((await session.execute(statement)).scalars().all())
    if not iocs:
        await _run_collection_job(job, session, entries, notes)
        await session.flush()
        iocs = list((await session.execute(select(IoC).where(IoC.hunting_job_id == job.id))).scalars().all())

    threat = Threat(
        name=f"Correlation Pass {str(job.id)[:8]}",
        type=ThreatType.CAMPAIGN,
        description="Correlation-only pass across existing indicators and client telemetry.",
        mitre_techniques=["T1041"],
        severity=Severity.MEDIUM,
        hunting_job_id=job.id,
        iocs=iocs[:50],
    )
    session.add(threat)
    await session.flush()

    correlation_result = await run_scoped_correlation(
        session,
        client_id=job.client_id,
        hunting_job_id=job.id,
        iocs=iocs,
        include_sigma=False,
    )
    matched_asset_ids = await _matched_asset_ids_for_hunt(session, job.id)
    job.result_summary = {
        "items_processed": len(entries),
        "iocs_correlated": len(iocs),
        "alerts_created": int(correlation_result.get("alerts_created") or 0),
        "findings_created": int(correlation_result.get("findings_created") or 0),
        "findings_updated": int(correlation_result.get("findings_updated") or 0),
        "matches_by_type": correlation_result.get("matches_by_type") or {},
        "ioc_types": correlation_result.get("ioc_types") or {},
        "normalized_observable_types": correlation_result.get("normalized_observable_types") or {},
        "normalized_event_signals": correlation_result.get("normalized_event_signals") or {},
        "skipped_normalized_ioc_types": correlation_result.get("skipped_normalized_ioc_types") or [],
        "zero_match_reason": correlation_result.get("zero_match_reason"),
        "matched_assets": len(matched_asset_ids),
        "notes": notes,
    }
    job.result_summary["connector_warnings"] = await collect_connector_warnings(session, job.client_id)
    flag_modified(job, "result_summary")


async def _run_report_gen_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    if job.client_id is None:
        raise ValueError("Report generation jobs require a client_id.")

    theme = str(job.params.get("theme") or "threat intelligence").strip() or "threat intelligence"
    report = Report(
        client_id=job.client_id,
        hunting_job_id=job.id,
        generated_by=job.initiated_by,
        report_type=ReportType.THREAT_HUNT,
        title=f"{theme.title()} Threat Hunt Report",
        period_start=date.today(),
        period_end=date.today(),
        status=ReportStatus.GENERATING,
    )
    session.add(report)
    job.result_summary = {
        "theme": theme,
        "sources_processed": len({entry["source_name"] for entry in entries}),
        "items_processed": len(entries),
        "iocs_extracted": 0,
        "alerts_created": 0,
        "matched_assets": 0,
        "notes": notes,
    }
    await session.flush()
    await session.commit()

    from backend.tasks.report_gen import generate_report_pdf

    await generate_report_pdf(report.id, job.id)
    job.result_summary["report_id"] = str(report.id)
    flag_modified(job, "result_summary")


async def _apply_hypothesis(job: HuntingJob, session) -> None:
    """If this job was created from one or more hypotheses, merge their data into params.

    Supports either:
      - `hypothesis_id` (single, legacy) — one hypothesis drives the hunt.
      - `hypothesis_ids` (list, preferred) — N hypotheses merged into a single hunt:
        seed_text is the union of their keywords, observable_types is the union of
        their IoC types, and MITRE techniques become a list.

    Called once at the start of run_hunting_job before any phase runs.
    """
    raw_ids = job.params.get("hypothesis_ids") or []
    if not raw_ids and job.params.get("hypothesis_id"):
        raw_ids = [job.params["hypothesis_id"]]

    if not raw_ids:
        return

    uuid_ids: list = []
    for raw in raw_ids:
        try:
            uuid_ids.append(_uuid_mod.UUID(str(raw)))
        except (TypeError, ValueError):
            continue
    if not uuid_ids:
        return

    rows = (await session.execute(
        select(HuntHypothesis).where(HuntHypothesis.id.in_(uuid_ids))
    )).scalars().all()
    # Preserve user-specified order when displaying / reporting
    by_id = {h.id: h for h in rows}
    hyps = [by_id[i] for i in uuid_ids if i in by_id]
    if not hyps:
        return

    is_multi = len(hyps) > 1

    # Theme: single → attack_name; multi → "Multi-Pattern Hunt (N patterns)"
    if is_multi:
        job.params["theme"] = f"Multi-Pattern Hunt ({len(hyps)} patterns)"
    else:
        job.params["theme"] = hyps[0].attack_name

    # Seed text: union of all hypothesis keywords (dedup, order-preserving)
    if not job.params.get("seed_text"):
        seen: set[str] = set()
        keywords: list[str] = []
        for h in hyps:
            for kw in (h.search_keywords or []):
                key = kw.lower().strip()
                if key and key not in seen:
                    seen.add(key)
                    keywords.append(kw)
        if keywords:
            job.params["seed_text"] = " ".join(keywords)

    # Observable types: union across all hypotheses
    obs_seen: set = set()
    merged_obs: list = []
    for h in hyps:
        for t in (h.observable_types or []):
            if t not in obs_seen:
                obs_seen.add(t)
                merged_obs.append(t)

    # Severity hint: take the worst (critical > high > medium > low) across all
    _SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    worst_sev = max(
        (h.severity_hint for h in hyps if h.severity_hint),
        key=lambda s: _SEV_RANK.get(str(s).lower(), 0),
        default=hyps[0].severity_hint,
    )

    if is_multi:
        job.params["hypothesis_names"] = [h.attack_name for h in hyps]
        job.params["hypothesis_mitre_techniques"] = [h.mitre_technique_id for h in hyps if h.mitre_technique_id]
        job.params["hypothesis_tactics"] = sorted({h.mitre_tactic for h in hyps if h.mitre_tactic})
    # Legacy single-hypothesis keys (kept for downstream report code & backward compat)
    job.params["hypothesis_name"] = hyps[0].attack_name
    job.params["hypothesis_mitre"] = hyps[0].mitre_technique_id
    job.params["hypothesis_tactic"] = hyps[0].mitre_tactic
    job.params["hypothesis_observable_types"] = merged_obs
    job.params["hypothesis_severity_hint"] = worst_sev

    flag_modified(job, "params")


async def _mark_hunt_ready_for_report(session, job_id: UUID, report_id: UUID) -> None:
    """Mark hunt phases successful before report rendering reads job state."""
    job = (await session.execute(
        select(HuntingJob).where(HuntingJob.id == job_id)
    )).scalar_one_or_none()
    if job is None:
        return
    job.status = JobStatus.SUCCESS
    job.finished_at = datetime.now(timezone.utc)
    summary = job.result_summary or {}
    summary["report_id"] = str(report_id)
    job.result_summary = summary
    flag_modified(job, "result_summary")


async def run_hunting_job(job_id: UUID) -> None:
    """Run a hunting job end-to-end.

    Connection-lifecycle design:
      1. Session A: holds open through collection/IoC-extraction/NLP/correlation/
         sigma. These phases can take 3+ minutes. We never call WeasyPrint or
         touch the report PDF inside this session.
      2. Session A closes (`async with` exits) — pool releases the connection.
      3. `engine.dispose()` drops every pooled connection so the next session
         starts against a fresh asyncpg connection. This is the fix for the
         "InterfaceError: connection is closed" error that appeared when long-
         running hunts ended on a connection that Postgres had killed via
         `idle_in_transaction_session_timeout`.
      4. Session B: marks the hunt phases SUCCESS so report content does not
         snapshot a stale RUNNING status.
      5. Session C: opens inside generate_report_pdf, renders the PDF, commits.
      6. Session D: writes the final job.status, flipping to FAILED if PDF
         generation failed.
    """
    report_id: UUID | None = None
    pdf_error: str | None = None
    final_status: JobStatus = JobStatus.SUCCESS

    # ── Phase 1-N: hunt logic (session A) ───────────────────────────────────
    async with AsyncSessionLocal() as session:
        statement = select(HuntingJob).where(HuntingJob.id == job_id)
        job = (await session.execute(statement)).scalar_one_or_none()
        if job is None:
            return

        try:
            job.status = JobStatus.RUNNING
            job.started_at = datetime.now(timezone.utc)
            job.error_message = None
            # Apply hypothesis data before any phase runs
            await _apply_hypothesis(job, session)
            await session.commit()

            entries, notes = await _resolve_entries(job, session)
            if not entries and job.type in {JobType.COLLECTION, JobType.FULL_HUNT, JobType.NLP}:
                detail = " ; ".join(notes) if notes else "no collection notes available"
                raise ValueError(
                    "No hunt input available. Provide seed_text or configure active RSS sources. "
                    f"Collector notes: {detail}"
                )
            if job.type == JobType.COLLECTION:
                await _run_collection_job(job, session, entries, notes)
            elif job.type == JobType.FULL_HUNT:
                # _run_full_hunt_job returns the report id (or None) — the
                # PDF render is deliberately deferred to outside this session.
                report_id = await _run_full_hunt_job(job, session, entries, notes)
            elif job.type == JobType.NLP:
                await _run_nlp_job(job, session, entries, notes)
            elif job.type == JobType.CORRELATION:
                await _run_correlation_job(job, session, entries, notes)
            elif job.type == JobType.REPORT_GEN:
                await _run_report_gen_job(job, session, entries, notes)
            else:
                raise ValueError(f"Job type '{job.type.value}' is not implemented yet.")

            # For non-FULL_HUNT branches we can mark success in session A;
            # FULL_HUNT defers the SUCCESS write until after PDF render.
            if job.type != JobType.FULL_HUNT:
                job.status = JobStatus.SUCCESS
                job.finished_at = datetime.now(timezone.utc)
                await session.commit()
        except Exception as exc:
            await session.rollback()
            failure_statement = select(HuntingJob).where(HuntingJob.id == job_id)
            failed_job = (await session.execute(failure_statement)).scalar_one_or_none()
            if failed_job is None:
                return

            failed_job.status = JobStatus.FAILED
            failed_job.result_summary = failed_job.result_summary or {}
            failed_job.error_message = str(exc)
            failed_job.finished_at = datetime.now(timezone.utc)
            await session.commit()
            # One summary email even on failure, so the SOC knows a hunt ran.
            from backend.services.email_service import notify_hunt_summary
            await notify_hunt_summary(session, failed_job)
            return  # Hunt phases failed — no PDF to render.

    # ── PDF generation (sessions B/C, fresh connections) ────────────────────
    if report_id is not None:
        # Drop every connection in the pool so the PDF render starts on a
        # connection that has NOT been sitting idle for the hunt's duration.
        await engine.dispose()
        async with AsyncSessionLocal() as session:
            await _mark_hunt_ready_for_report(session, job_id, report_id)
            await session.commit()
        await engine.dispose()
        try:
            from backend.tasks.report_gen import generate_report_pdf
            await generate_report_pdf(report_id, job_id)
        except Exception as pdf_exc:
            pdf_error = f"PDF generation failed: {pdf_exc}"
            final_status = JobStatus.FAILED

    # ── Final job + report writeback (session D, also fresh) ────────────────
    await engine.dispose()
    async with AsyncSessionLocal() as session:
        final_job = (await session.execute(
            select(HuntingJob).where(HuntingJob.id == job_id)
        )).scalar_one_or_none()
        if final_job is None:
            return

        final_job.status = final_status
        final_job.finished_at = datetime.now(timezone.utc)
        if pdf_error:
            final_job.error_message = pdf_error
            # Also mark the report row failed so the UI shows red instead of "generating".
            if report_id is not None:
                from backend.models.report import Report
                from backend.models.enums import ReportStatus
                report_row = await session.get(Report, report_id)
                if report_row is not None and report_row.status != ReportStatus.READY:
                    report_row.status = ReportStatus.FAILED

        if final_status == JobStatus.SUCCESS and report_id is not None:
            summary = final_job.result_summary or {}
            summary["report_id"] = str(report_id)
            final_job.result_summary = summary
            flag_modified(final_job, "result_summary")

        await session.commit()

        # One summary email per hunt (replaces per-alert emails). Best-effort.
        from backend.services.email_service import notify_hunt_summary
        await notify_hunt_summary(session, final_job)

        # In-app notification for the client when their hunt completes. Best-effort:
        # never let a notification failure affect the hunt outcome.
        try:
            if final_status == JobStatus.SUCCESS:
                from backend.services.notifications.service import notify_all_soc, notify_client_users

                rs = final_job.result_summary or {}
                alerts_raised = int(rs.get("alerts_created", 0) or 0)
                theme = rs.get("theme") or (final_job.params or {}).get("theme") or "threat hunt"

                if final_job.client_id is not None:
                    if alerts_raised > 0:
                        await notify_client_users(
                            session,
                            client_id=final_job.client_id,
                            title=f"{alerts_raised} new alert(s) from your threat hunt",
                            message=(
                                f"A {theme} hunt completed and raised {alerts_raised} alert(s) "
                                "for your environment. Review them in Alerts."
                            ),
                            notification_type="alert",
                            severity="high",
                        )
                    else:
                        await notify_client_users(
                            session,
                            client_id=final_job.client_id,
                            title="Threat hunt completed",
                            message=f"A {theme} hunt completed for your environment with no new alerts.",
                            notification_type="info",
                            severity="low",
                        )

                # Surface hunts that raised alerts to the SOC team's bell.
                if alerts_raised > 0:
                    await notify_all_soc(
                        session,
                        title=f"Hunt raised {alerts_raised} alert(s)",
                        message=f"A {theme} hunt completed and raised {alerts_raised} alert(s) for triage.",
                        notification_type="alert",
                        severity="high",
                        client_id=final_job.client_id,
                    )
                await session.commit()
        except Exception:
            pass
