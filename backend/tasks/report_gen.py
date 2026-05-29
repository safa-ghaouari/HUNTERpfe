"""Phase 6 — WeasyPrint PDF report generation task.

Generates a professional Threat Hunt PDF report from a completed HuntingJob
and uploads it to MinIO. Called inline from hunting_runner after the full
hunt pipeline completes, and also available as a standalone Celery task for
regenerating reports on demand.

Public API:
    generate_report_pdf(report_id, job_id) -> bytes
    run_report_gen_task.delay(str(report_id), str(job_id))
"""

from __future__ import annotations

import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import UUID

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import or_, select
from sqlalchemy.orm import selectinload

from backend.db.database import AsyncSessionLocal
from backend.models.associations import hunt_ioc_links
from backend.models.alert import Alert
from backend.models.correlation import CorrelationFinding
from backend.models.enums import JobStatus, JobType, ReportStatus, Severity
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.report import Report
from backend.models.threat import Threat
from backend.services.reports.builder import populate_report_content
from backend.storage.minio_client import upload_file
from backend.config import settings
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

_TEMPLATES_DIR = Path(__file__).parent.parent / "reports" / "templates"

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


# ---------------------------------------------------------------------------
# Jinja2 environment
# ---------------------------------------------------------------------------

def _markdown_to_html(text: str) -> str:
    """Lightweight markdown → HTML for AI-generated summaries.

    Handles **bold**, *italic*, `code`, line breaks, and paragraph splitting.
    Avoids a heavy markdown dependency for what is always short LLM output.
    """
    import re
    import html as _html

    if not text:
        return ""

    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    rendered: list[str] = []
    for para in paragraphs:
        safe = _html.escape(para)
        safe = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", safe)
        safe = re.sub(r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)", r"<em>\1</em>", safe)
        safe = re.sub(r"`([^`]+)`", r"<code>\1</code>", safe)
        safe = safe.replace("\n", "<br/>")
        rendered.append(f"<p>{safe}</p>")
    return "\n".join(rendered)


def _make_jinja_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["markdown"] = _markdown_to_html
    return env


# ---------------------------------------------------------------------------
# Recommendation builder
# ---------------------------------------------------------------------------

def _build_recommendations(
    iocs: list[IoC],
    alerts: list[Alert],
    threats: list[Threat],
) -> list[dict]:
    recs: list[dict] = []

    critical_iocs = [i for i in iocs if i.severity.value == "critical"]
    high_iocs     = [i for i in iocs if i.severity.value == "high"]
    open_alerts   = [a for a in alerts if a.status.value == "open"]

    if critical_iocs:
        recs.append({
            "priority": 1,
            "title": "Immediately block critical-severity indicators",
            "body": (
                f"{len(critical_iocs)} critical-severity IoC(s) were identified. "
                "Add these to your perimeter firewall, DNS sinkholes, and EDR blocklists without delay. "
                "Verify no internal hosts have communicated with these indicators."
            ),
        })

    if open_alerts:
        recs.append({
            "priority": 1,
            "title": f"Triage {len(open_alerts)} open alert(s)",
            "body": (
                "Open alerts indicate potential matches between external threat indicators and "
                "your environment. Each alert should be investigated within 24 hours. "
                "Escalate to incident response if confirmed malicious activity is found."
            ),
        })

    if high_iocs:
        recs.append({
            "priority": 2,
            "title": "Review and action high-severity indicators",
            "body": (
                f"{len(high_iocs)} high-severity IoC(s) require prompt review. "
                "Block at network perimeter where operationally possible and monitor for related activity."
            ),
        })

    mitre_techniques = set()
    for threat in threats:
        mitre_techniques.update(threat.mitre_techniques or [])
    if mitre_techniques:
        recs.append({
            "priority": 2,
            "title": "Update detection rules for observed ATT&CK techniques",
            "body": (
                f"Techniques observed: {', '.join(sorted(mitre_techniques))}. "
                "Review your SIEM detection rules, EDR policies, and Sigma rule coverage "
                "to ensure these techniques are detected if executed in your environment."
            ),
        })

    recs.append({
        "priority": 3,
        "title": "Share indicators with trusted communities",
        "body": (
            "Extracted indicators should be reviewed for TLP classification before sharing. "
            "Export the IoC list from this report and distribute through applicable threat-sharing channels "
            "(ISACs, partner feeds, or direct peer exchange) under the appropriate TLP level."
        ),
    })

    recs.append({
        "priority": 3,
        "title": "Schedule follow-up hunt in 7 days",
        "body": (
            "Threat landscapes evolve rapidly. A follow-up hunt on the same theme in one week "
            "will capture newly published indicators and validate that no missed activity has since surfaced."
        ),
    })

    return recs


# ---------------------------------------------------------------------------
# Core PDF generation
# ---------------------------------------------------------------------------

def _render_pdf(context: dict) -> bytes:
    from weasyprint import HTML, CSS  # imported here — heavy import, lazy-loaded

    env = _make_jinja_env()
    template = env.get_template("threat_hunt.html")
    html_content = template.render(**context)

    base_url = str(_TEMPLATES_DIR) + "/"
    pdf_bytes = HTML(string=html_content, base_url=base_url).write_pdf()
    return pdf_bytes


async def generate_report_pdf(report_id: UUID, job_id: UUID) -> bytes:
    """Load data, render template, generate PDF, upload to MinIO.

    Returns the raw PDF bytes. Updates the Report row in the database.
    """
    import asyncio

    async with AsyncSessionLocal() as session:
        # Load report + client + analyst
        report_stmt = (
            select(Report)
            .where(Report.id == report_id)
            .options(
                selectinload(Report.client),
                selectinload(Report.generated_by_user),
                selectinload(Report.hunting_job),
            )
        )
        report = (await session.execute(report_stmt)).scalar_one_or_none()
        if report is None:
            raise ValueError(f"Report {report_id} not found")

        # Build the structured client-facing snapshot before rendering. This
        # keeps the PDF, review metadata, and report_sections aligned.
        await populate_report_content(session, report)

        # Load IoCs for the job, sorted by severity
        iocs_stmt = (
            select(IoC)
            .where(
                or_(
                    IoC.hunting_job_id == job_id,
                    IoC.id.in_(
                        select(hunt_ioc_links.c.ioc_id).where(
                            hunt_ioc_links.c.hunting_job_id == job_id
                        )
                    ),
                )
            )
            .options(selectinload(IoC.tags), selectinload(IoC.threats))
        )
        iocs: list[IoC] = list(
            (await session.execute(iocs_stmt)).scalars().all()
        )
        iocs.sort(key=lambda i: (_SEVERITY_ORDER.get(i.severity.value, 99), i.type.value))

        # Load alerts for the job
        alerts_stmt = (
            select(Alert)
            .where(Alert.hunting_job_id == job_id)
            .options(selectinload(Alert.asset), selectinload(Alert.iocs))
        )
        alerts: list[Alert] = list(
            (await session.execute(alerts_stmt)).scalars().all()
        )
        alerts.sort(key=lambda a: _SEVERITY_ORDER.get(a.severity.value, 99))

        # Load correlation findings for this client + hunt. These are the
        # confirmed matches between collected intelligence and the client's own
        # telemetry — the core of a client-facing threat-hunt report.
        correlations_stmt = (
            select(CorrelationFinding)
            .where(
                CorrelationFinding.client_id == report.client_id,
                CorrelationFinding.hunt_id == job_id,
            )
            .options(selectinload(CorrelationFinding.asset))
            .order_by(CorrelationFinding.risk_score.desc())
        )
        correlations: list[CorrelationFinding] = list(
            (await session.execute(correlations_stmt)).scalars().all()
        )

        # Load threats for the job
        threats_stmt = (
            select(Threat)
            .where(Threat.hunting_job_id == job_id)
        )
        threats: list[Threat] = list(
            (await session.execute(threats_stmt)).scalars().all()
        )

        # Build client-facing stats. Internal pipeline counters stay available
        # in the database, but the PDF leads with impact and actionability.
        crit_high_iocs = sum(1 for i in iocs if i.severity.value in ("critical", "high"))
        critical_alerts = sum(1 for a in alerts if a.severity.value == "critical")
        high_alerts = sum(1 for a in alerts if a.severity.value == "high")
        critical_high_alerts = critical_alerts + high_alerts
        result = report.hunting_job.result_summary or {}
        nlp_data = result.get("nlp", {})
        risk_summary = report.risk_summary or {}
        global_risk = str(risk_summary.get("global_risk_level") or "").lower()
        if not global_risk:
            if critical_alerts:
                global_risk = "critical"
            elif high_alerts:
                global_risk = "high"
            elif alerts:
                global_risk = "medium"
            else:
                global_risk = "low"
        if global_risk == "critical":
            action_priority = "Immediate"
        elif global_risk == "high":
            action_priority = "High"
        elif alerts:
            action_priority = "Planned"
        else:
            action_priority = "Monitor"

        stats = {
            "iocs_total":           len(iocs),
            "iocs_critical_high":   crit_high_iocs,
            "alerts_total":         len(alerts),
            "critical_alerts":      critical_alerts,
            "high_alerts":          high_alerts,
            "critical_high_alerts": critical_high_alerts,
            "assets_impacted":      result.get("matched_assets", 0),
            "findings_total":       len(correlations) or risk_summary.get(
                "correlation_findings",
                result.get("correlation_findings_total", 0),
            ),
            "global_risk":          global_risk,
            "action_priority":      action_priority,
            # Kept for appendix/scope footnotes only.
            "sources_processed":    result.get("sources_processed", 0),
            "items_collected":      result.get("items_processed", 0),
        }

        # AI summary — stored under nlp.rag.summary
        ai_summary: str = ""
        rag = nlp_data.get("rag", {})
        if isinstance(rag, dict):
            ai_summary = rag.get("summary", "")
        if not ai_summary:
            nlp_summary = nlp_data.get("summary", {})
            if isinstance(nlp_summary, dict):
                ai_summary = nlp_summary.get("summary", "")
            elif isinstance(nlp_summary, str):
                ai_summary = nlp_summary

        # NLP context for template
        nlp_ctx: dict = {}
        classification = nlp_data.get("classification", {})
        if classification:
            nlp_ctx["classification"] = classification
        ner = nlp_data.get("ner_entities", [])
        if ner:
            type_counts: dict[str, int] = {}
            for entity in ner:
                label = entity.get("label", "OTHER")
                type_counts[label] = type_counts.get(label, 0) + 1
            nlp_ctx["ner_summary"] = ", ".join(
                f"{count} {label}" for label, count in sorted(type_counts.items())
            )
        clustering = nlp_data.get("clustering", {})
        clusters = nlp_data.get("clusters", clustering.get("kmeans", []))
        if clusters:
            nlp_ctx["cluster_count"] = len(clusters)

        theme = result.get("theme", report.title.replace(" Threat Hunt Report", ""))
        now = datetime.now(timezone.utc)
        hunt_job = report.hunting_job

        def _as_dt(d) -> datetime | None:
            if d is None:
                return None
            if isinstance(d, datetime):
                return d
            return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)

        _period_start = (
            _as_dt(report.period_start)
            or (hunt_job.created_at if hunt_job else None)
            or now
        )
        _period_end = (
            _as_dt(report.period_end)
            or (hunt_job.finished_at if hunt_job else None)
            or now
        )

        context = {
            "report":       report,
            "report_id":    str(report.id)[:8].upper(),
            "job_id":       str(job_id)[:8].upper(),
            "client":       report.client,
            "theme":        theme,
            "analyst_email": report.generated_by_user.email if report.generated_by_user else "SOC Team",
            "generated_at": now.strftime("%d %B %Y, %H:%M UTC"),
            "period_start": _period_start.strftime("%d %B %Y"),
            "period_end":   _period_end.strftime("%d %B %Y"),
            "iocs":         iocs,
            "alerts":       alerts,
            "correlations": correlations,
            "threats":      threats,
            "stats":        stats,
            "ai_summary":   ai_summary,
            "nlp":          nlp_ctx if nlp_ctx else None,
            "client_summary": report.executive_summary,
            "technical_summary": report.technical_summary,
            "risk_summary": risk_summary,
            "recommendations": report.recommendations or _build_recommendations(iocs, alerts, threats),
        }

        # Render PDF in thread (WeasyPrint is synchronous/CPU-bound)
        pdf_bytes: bytes = await asyncio.to_thread(_render_pdf, context)

        # Upload to MinIO
        object_key = f"reports/{report.client_id}/{report.id}.pdf"
        upload_file(
            bucket=settings.minio_bucket,
            name=object_key,
            data=pdf_bytes,
            content_type="application/pdf",
        )

        # Update report record
        report.status = ReportStatus.READY
        report.minio_object_key = object_key
        report.file_size_bytes = len(pdf_bytes)
        report.review_status = "generated"
        await session.commit()

    return pdf_bytes


# ---------------------------------------------------------------------------
# Celery task (for on-demand regeneration)
# ---------------------------------------------------------------------------

@celery_app.task(name="backend.tasks.run_report_gen")
def run_report_gen_task(report_id: str, job_id: str) -> dict:
    async def _run():
        pdf_bytes = await generate_report_pdf(UUID(report_id), UUID(job_id))
        return {"status": "ok", "size_bytes": len(pdf_bytes)}

    return run_async(_run())
