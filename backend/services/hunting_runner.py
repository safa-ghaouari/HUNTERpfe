import asyncio
import uuid as _uuid_mod
from datetime import date, datetime, timezone
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm.attributes import flag_modified

from backend.db.database import AsyncSessionLocal
from backend.models.enums import JobStatus, JobType, ReportStatus, ReportType, Severity, ThreatType, TlpLevel
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.report import Report
from backend.models.source import Source
from backend.models.threat import Threat
from backend.models.hunt_hypothesis import HuntHypothesis
from backend.services.correlation import correlate_iocs_for_client
from backend.services.ioc_extraction import extract_iocs
from backend.services.source_collection import collect_source_entries
from backend.tasks.nlp_pipeline import run_nlp_for_job
from backend.models.enums import IocType as _IocType

_VT_ELIGIBLE_TYPES = frozenset({
    _IocType.IP, _IocType.DOMAIN, _IocType.URL,
    _IocType.MD5, _IocType.SHA1, _IocType.SHA256,
})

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


def _iocs_from_entry(entry: dict, job_id: UUID) -> list[IoC]:
    """Build IoC ORM objects from a collection entry.

    Entries produced by structured sources (OTX, CIRCL) carry a `raw_iocs` list
    of pre-typed dicts so we skip regex.  RSS and Abuse.ch entries carry free-text
    `content` and go through the regex extractor.
    """
    description_prefix = f"{entry['source_name']} :: {entry.get('title', '')}"
    ioc_objects: list[IoC] = []

    if entry.get("raw_iocs"):
        for ioc_data in entry["raw_iocs"]:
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
        await session.execute(
            update(IoC).where(IoC.id.in_(ids_to_touch)).values(last_seen_at=now)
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
        await session.execute(
            pg_insert(IoC)
            .values(rows)
            .on_conflict_do_update(
                index_elements=[IoC.type, func.lower(IoC.value_normalized)],
                set_={"last_seen_at": now},
            )
        )
        await session.flush()

    return to_insert, len(ids_to_touch)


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


async def _run_collection_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    source_names = sorted({entry["source_name"] for entry in entries})
    raw_iocs: list[IoC] = []
    for entry in entries:
        raw_iocs.extend(_iocs_from_entry(entry, job.id))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)
    sync_summary: dict = {"iocs_updated_existing": updated}

    # Queue async VT enrichment for each newly inserted eligible IoC
    if inserted:
        from backend.tasks.vt_enrichment_tasks import enrich_ioc_vt_task
        for ioc in inserted:
            if ioc.type in _VT_ELIGIBLE_TYPES:
                enrich_ioc_vt_task.delay(str(ioc.id))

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
        nlp_result = await run_nlp_for_job(
            session,
            job=job,
            entries=entries,
            iocs=inserted or deduplicated_iocs,
            theme=str(job.params.get("theme") or "threat intelligence"),
        )
    except Exception as nlp_exc:
        nlp_result = {"error": str(nlp_exc)}

    job.result_summary = {
        "sources_processed": len(source_names),
        "items_processed": len(entries),
        "iocs_extracted": len(inserted),
        "iocs_seen_before": updated,
        "preview_items": preview_items,
        "notes": notes,
        "nlp": nlp_result,
        **sync_summary,
    }
    flag_modified(job, "result_summary")


async def _run_full_hunt_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    theme = str(job.params.get("theme") or "threat activity").strip() or "threat activity"
    source_names: set[str] = set()
    raw_iocs: list[IoC] = []

    for entry in entries:
        source_names.add(entry["source_name"])
        raw_iocs.extend(_iocs_from_entry(entry, job.id))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    if not deduplicated_iocs:
        raise ValueError("The hunt ran successfully but no IoCs were extracted from the collected content.")

    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)
    # The threat needs all deduplicated IoCs (including previously seen ones fetched from DB)
    all_ioc_ids = [ioc.id for ioc in inserted]
    if updated:
        existing_stmt = select(IoC).where(
            IoC.value_normalized.in_([ioc.value_normalized for ioc in deduplicated_iocs]),
            IoC.type.in_([ioc.type for ioc in deduplicated_iocs]),
        ).limit(updated + len(inserted))
        all_iocs_for_threat = list((await session.execute(existing_stmt)).scalars().all())
    else:
        all_iocs_for_threat = inserted

    sync_summary: dict = {"iocs_seen_before": updated}

    _suffix = f" [{str(job.id)[:8]}]"
    _max_theme = 255 - len(_suffix)
    threat = Threat(
        name=f"{theme.title()[:_max_theme]}{_suffix}",
        type=ThreatType.CAMPAIGN,
        description=f"Real collection cluster generated from {len(entries)} collected items.",
        mitre_techniques=["T1566.001"],
        severity=Severity.MEDIUM,
        hunting_job_id=job.id,
        iocs=all_iocs_for_threat,
    )
    session.add(threat)
    await session.flush()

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
    except Exception as nlp_exc:
        nlp_result = {"error": str(nlp_exc)}

    report_id = None
    alerts_created = 0
    impacted_assets = 0
    platform = (job.params or {}).get("platform")
    if job.client_id is not None:
        if platform:
            from backend.services.client_log_collection import collect_client_logs
            try:
                await collect_client_logs(
                    session,
                    client_id=job.client_id,
                    platform=platform,
                )
            except Exception as _collect_exc:
                notes.append(f"platform log collection for '{platform}' failed: {_collect_exc}")

        created_alerts = await correlate_iocs_for_client(
            session,
            client_id=job.client_id,
            hunting_job_id=job.id,
            iocs=deduplicated_iocs,
            threat=threat,
        )
        alerts_created = len(created_alerts)
        impacted_assets = len({alert.asset_id for alert in created_alerts if alert.asset_id is not None})

        # Run Sigma scan linked to this hunt so Sigma alerts appear in the report
        from backend.tasks.sigma_scan import run_sigma_scan_for_client as _sigma_scan
        sigma_alerts = await _sigma_scan(job.client_id, hunting_job_id=job.id)
        alerts_created += sigma_alerts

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
        await session.flush()

        hypothesis_summary = {}
        if job.params.get("hypothesis_name"):
            hypothesis_summary = {
                "hypothesis_name": job.params["hypothesis_name"],
                "hypothesis_mitre": job.params.get("hypothesis_mitre"),
                "hypothesis_tactic": job.params.get("hypothesis_tactic"),
            }

        # Commit current job state so report_gen can read it back
        job.result_summary = {
            "theme": theme,
            "sources_processed": len(source_names),
            "items_processed": len(entries),
            "iocs_extracted": len(inserted),
            "iocs_seen_before": updated,
            "alerts_created": alerts_created,
            "matched_assets": impacted_assets,
            "notes": notes,
            "nlp": nlp_result,
            **sync_summary,
            **hypothesis_summary,
        }
        flag_modified(job, "result_summary")
        await session.commit()

        from backend.tasks.report_gen import generate_report_pdf
        try:
            await generate_report_pdf(report.id, job.id)
        except Exception as pdf_exc:
            report.status = ReportStatus.FAILED
            await session.commit()
            raise RuntimeError(f"PDF generation failed: {pdf_exc}") from pdf_exc

        report_id = str(report.id)

    # Append report_id now that generation is complete
    if job.result_summary is not None:
        job.result_summary["report_id"] = report_id
        flag_modified(job, "result_summary")


async def _run_nlp_job(job: HuntingJob, session, entries: list[dict[str, str]], notes: list[str]) -> None:
    theme = str(job.params.get("theme") or "threat activity").strip() or "threat activity"
    raw_iocs: list[IoC] = []
    for entry in entries:
        raw_iocs.extend(_iocs_from_entry(entry, job.id))

    deduplicated_iocs = _deduplicate_iocs(raw_iocs)
    inserted, updated = await _upsert_iocs(session, deduplicated_iocs)

    nlp_result = await run_nlp_for_job(
        session,
        job=job,
        entries=entries,
        iocs=inserted or deduplicated_iocs,
        theme=theme,
    )
    job.result_summary = {
        "theme": theme,
        "items_processed": len(entries),
        "iocs_extracted": len(inserted),
        "iocs_seen_before": updated,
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

    alerts = await correlate_iocs_for_client(
        session,
        client_id=job.client_id,
        hunting_job_id=job.id,
        iocs=iocs,
        threat=threat,
    )
    job.result_summary = {
        "items_processed": len(entries),
        "iocs_correlated": len(iocs),
        "alerts_created": len(alerts),
        "matched_assets": len({alert.asset_id for alert in alerts if alert.asset_id is not None}),
        "notes": notes,
    }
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
    """If this job was created from a hypothesis, inject its data into params.

    This enriches the pipeline with the hypothesis name as theme, its keywords
    as additional seed context, and stores the MITRE technique for later mapping.
    Called once at the start of run_hunting_job before any phase runs.
    """
    hypothesis_id = job.params.get("hypothesis_id")
    if not hypothesis_id:
        return

    hyp = (await session.execute(
        select(HuntHypothesis).where(HuntHypothesis.id == _uuid_mod.UUID(str(hypothesis_id)))
    )).scalar_one_or_none()
    if not hyp:
        return

    # Override theme with the hypothesis attack name so NLP + report title are accurate
    job.params["theme"] = hyp.attack_name

    # Inject keywords as seed text if no manual seed text was provided
    if not job.params.get("seed_text") and hyp.search_keywords:
        job.params["seed_text"] = " ".join(hyp.search_keywords)

    # Store for result_summary and downstream MITRE mapping
    job.params["hypothesis_name"] = hyp.attack_name
    job.params["hypothesis_mitre"] = hyp.mitre_technique_id
    job.params["hypothesis_tactic"] = hyp.mitre_tactic
    job.params["hypothesis_observable_types"] = hyp.observable_types
    job.params["hypothesis_severity_hint"] = hyp.severity_hint
    flag_modified(job, "params")


async def run_hunting_job(job_id: UUID) -> None:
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
                await _run_full_hunt_job(job, session, entries, notes)
            elif job.type == JobType.NLP:
                await _run_nlp_job(job, session, entries, notes)
            elif job.type == JobType.CORRELATION:
                await _run_correlation_job(job, session, entries, notes)
            elif job.type == JobType.REPORT_GEN:
                await _run_report_gen_job(job, session, entries, notes)
            else:
                raise ValueError(f"Job type '{job.type.value}' is not implemented yet.")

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
