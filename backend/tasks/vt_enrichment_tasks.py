"""Celery task: async VirusTotal enrichment for newly collected IoCs."""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy import select

from backend.db.database import AsyncSessionLocal
from backend.integrations.enrichment_client import enrich_virustotal
from backend.models.enums import IocType, Severity
from backend.models.ioc import IoC
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async

logger = logging.getLogger(__name__)

_VT_ELIGIBLE = frozenset({
    IocType.IP, IocType.DOMAIN, IocType.URL,
    IocType.MD5, IocType.SHA1, IocType.SHA256,
})


def _vt_severity(malicious: int, suspicious: int) -> Severity:
    if malicious >= 15:
        return Severity.CRITICAL
    if malicious >= 7:
        return Severity.HIGH
    if malicious >= 3 or suspicious >= 10:
        return Severity.MEDIUM
    if malicious >= 1 or suspicious >= 3:
        return Severity.LOW
    return Severity.INFO


def _vt_confidence(malicious: int, suspicious: int, total: int) -> int:
    if total == 0:
        return 30
    ratio = (malicious + suspicious * 0.5) / total
    if ratio >= 0.50:
        return 95
    if ratio >= 0.20:
        return 82
    if ratio >= 0.05:
        return 62
    if ratio > 0:
        return 38
    return 15  # VT says clean → low likelihood of being malicious


async def _run_vt_enrichment(ioc_id: UUID) -> dict:
    async with AsyncSessionLocal() as session:
        ioc = (await session.execute(select(IoC).where(IoC.id == ioc_id))).scalar_one_or_none()
        if ioc is None:
            return {"error": f"IoC {ioc_id} not found"}

        if ioc.type not in _VT_ELIGIBLE:
            return {"skipped": f"VT does not support type {ioc.type.value}"}

        vt = enrich_virustotal(ioc.type, ioc.value_normalized)

        enrichment = dict(ioc.enrichment or {})
        enrichment["virustotal"] = vt
        ioc.enrichment = enrichment

        if vt.get("error") or not vt.get("found"):
            await session.commit()
            return {"ioc_id": str(ioc_id), "outcome": "not_found_or_error", "vt": vt}

        malicious  = int(vt.get("malicious",  0))
        suspicious = int(vt.get("suspicious", 0))
        harmless   = int(vt.get("harmless",   0))
        undetected = int(vt.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        ioc.severity   = _vt_severity(malicious, suspicious)
        ioc.confidence = _vt_confidence(malicious, suspicious, total)

        await session.commit()

        return {
            "ioc_id":         str(ioc_id),
            "vt_malicious":   malicious,
            "vt_suspicious":  suspicious,
            "vt_total":       total,
            "new_severity":   ioc.severity.value,
            "new_confidence": ioc.confidence,
        }


@celery_app.task(name="backend.tasks.enrich_ioc_vt", rate_limit="4/m")
def enrich_ioc_vt_task(ioc_id: str) -> dict:
    """Fetch VirusTotal reputation for one IoC and update its severity/confidence/enrichment."""
    result = run_async(_run_vt_enrichment(UUID(ioc_id)))
    logger.info("VT enrichment IoC %s → %s", ioc_id, result)
    return result
