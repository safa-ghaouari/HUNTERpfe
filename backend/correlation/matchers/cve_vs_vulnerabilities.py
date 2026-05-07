"""Match CVE IoCs against Vulnerability (universal) and OpenVASFinding (legacy).

For each CVE IoC, queries both:
  1. `vulnerabilities` table — universal model populated by any scanner connector
  2. `openvas_findings` table — legacy OpenVAS-specific records

Returns one MatchResult per affected asset, with references to the specific
vulnerability records that triggered the match.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import Asset
from backend.models.ioc import IoC
from backend.models.normalized import Vulnerability
from backend.models.openvas import OpenVASFinding

from . import MatchResult

logger = logging.getLogger(__name__)


def _is_recent(dt: datetime | None) -> bool:
    if not dt:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - dt < timedelta(hours=24)


async def _asset_criticality(session: AsyncSession, asset_id: UUID | None) -> str | None:
    if not asset_id:
        return None
    result = await session.get(Asset, asset_id)
    return result.criticality.value if result else None


async def match_cve_vs_vulnerabilities(
    session: AsyncSession,
    *,
    client_id: UUID,
    ioc: IoC,
    is_cisa_kev: bool = False,
    investigation_linked: bool = False,
) -> list[MatchResult]:
    """Return MatchResults for a CVE IoC against vulnerability records."""
    value = ioc.value_normalized.strip()
    cve_upper = value.upper()

    results: list[MatchResult] = []

    # 1. Universal Vulnerability table (Phase 4 model)
    vuln_stmt = select(Vulnerability).where(
        Vulnerability.client_id == client_id,
        Vulnerability.cve_id == cve_upper,
    )
    vulns: list[Vulnerability] = list((await session.execute(vuln_stmt)).scalars().all())

    for vuln in vulns:
        criticality = await _asset_criticality(session, vuln.asset_id)
        detected = vuln.detected_at
        results.append(
            MatchResult(
                matched_value=cve_upper,
                match_type="cve",
                source_internal=f"vulnerability:{vuln.id}",
                asset_id=vuln.asset_id,
                asset_criticality=criticality,
                event_ids=[],
                vulnerability_ids=[str(vuln.id)],
                first_seen=detected,
                last_seen=detected,
                frequency=1,
                is_recent=_is_recent(detected),
                is_cisa_kev=is_cisa_kev,
                investigation_linked=investigation_linked,
                extra={
                    "cvss_score": vuln.cvss_score,
                    "severity": vuln.severity,
                    "service": vuln.service,
                    "port": vuln.port,
                    "connector_id": str(vuln.connector_id) if vuln.connector_id else None,
                    "source": "vulnerability",
                },
            )
        )

    # 2. Legacy OpenVASFinding table
    ov_stmt = select(OpenVASFinding).where(
        OpenVASFinding.client_id == client_id,
        OpenVASFinding.cve_id == cve_upper,
    )
    ov_findings: list[OpenVASFinding] = list((await session.execute(ov_stmt)).scalars().all())

    for finding in ov_findings:
        # Skip if we already have a universal Vulnerability record for same asset+CVE
        already_covered = any(
            r.asset_id == finding.asset_id for r in results if finding.asset_id
        )
        if already_covered:
            continue

        criticality = await _asset_criticality(session, finding.asset_id)
        results.append(
            MatchResult(
                matched_value=cve_upper,
                match_type="cve",
                source_internal=f"openvas:{finding.id}",
                asset_id=finding.asset_id,
                asset_criticality=criticality,
                event_ids=[],
                vulnerability_ids=[str(finding.id)],
                first_seen=None,
                last_seen=None,
                frequency=1,
                is_recent=False,
                openvas_finding_id=finding.id,
                is_cisa_kev=is_cisa_kev,
                investigation_linked=investigation_linked,
                extra={
                    "cvss_score": finding.cvss_score,
                    "severity": finding.severity,
                    "service": finding.service,
                    "port": finding.port,
                    "source": "openvas_legacy",
                },
            )
        )

    return results
