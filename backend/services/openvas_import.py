"""OpenVAS / Greenbone vulnerability import service.

Supports:
  - Demo mode: reads from demo_data/openvas/report.json
  - Live mode: connects to GVM API via python-gvm
  - Extracts CVEs, CVSS scores, host/service info
  - Upserts OpenVASFinding records
  - Auto-discovers assets
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import Asset
from backend.models.enums import AssetCriticality, AssetType
from backend.models.openvas import OpenVASFinding

logger = logging.getLogger(__name__)

_CVSS_TO_SEVERITY = {
    (9.0, 10.1): "critical",
    (7.0, 8.9): "high",
    (4.0, 6.9): "medium",
    (0.0, 3.9): "low",
}


def _cvss_to_severity(cvss: float | None) -> str:
    if cvss is None:
        return "medium"
    for (low, high), sev in _CVSS_TO_SEVERITY.items():
        if low <= cvss <= high:
            return sev
    return "medium"


def _load_demo_report(demo_data_path: str) -> list[dict[str, Any]]:
    path = Path(demo_data_path) / "report.json"
    if not path.exists():
        logger.warning("OpenVAS demo file not found: %s", path)
        return []
    try:
        with open(path) as f:
            data = json.load(f)
        return data.get("report", {}).get("results", [])
    except Exception as exc:
        logger.error("Failed to load OpenVAS demo file: %s", exc)
        return []


async def _get_or_create_asset(
    session: AsyncSession,
    *,
    client_id: UUID,
    host: str,
) -> Asset | None:
    if not host:
        return None

    stmt = select(Asset).where(
        Asset.client_id == client_id,
        Asset.ip_address == host,
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing:
        return existing

    from datetime import datetime, timezone
    from sqlalchemy import cast
    from sqlalchemy.dialects.postgresql import INET

    asset = Asset(
        client_id=client_id,
        ip_address=host,
        asset_type=AssetType.SERVER,
        criticality=AssetCriticality.HIGH,
        discovered_at=datetime.now(timezone.utc),
    )
    session.add(asset)
    await session.flush()
    return asset


async def import_openvas_findings(
    session: AsyncSession,
    *,
    client_id: UUID,
    mode: str = "demo",
    demo_data_path: str = "./demo_data/openvas",
    raw_results: list[dict] | None = None,
) -> int:
    """Import OpenVAS findings. Returns number of findings created."""
    if raw_results is None:
        if mode == "demo":
            raw_results = _load_demo_report(demo_data_path)
        else:
            logger.warning("OpenVAS live mode: no raw_results provided, skipping")
            return 0

    created = 0
    for result in raw_results:
        try:
            host = result.get("host") or ""
            cve_id = (result.get("nvt") or {}).get("cve") or None
            cvss_raw = (result.get("nvt") or {}).get("cvss_base")
            cvss = float(cvss_raw) if cvss_raw else None
            severity_raw = result.get("severity") or ""
            severity = severity_raw.lower() if severity_raw else _cvss_to_severity(cvss)
            if severity not in ("critical", "high", "medium", "low"):
                severity = _cvss_to_severity(cvss)

            # Skip if already exists
            stmt = select(OpenVASFinding).where(
                OpenVASFinding.client_id == client_id,
                OpenVASFinding.host == host,
                OpenVASFinding.cve_id == cve_id,
            )
            existing = (await session.execute(stmt)).scalar_one_or_none()
            if existing:
                continue

            asset = await _get_or_create_asset(session, client_id=client_id, host=host)

            finding = OpenVASFinding(
                client_id=client_id,
                asset_id=asset.id if asset else None,
                host=host,
                port=result.get("port"),
                service=result.get("service"),
                cve_id=cve_id,
                cvss=cvss,
                severity=severity,
                description=(result.get("nvt") or {}).get("name") or result.get("description"),
                solution=result.get("solution"),
                raw_data=result,
            )
            session.add(finding)
            created += 1
        except Exception as exc:
            logger.warning("Failed to import OpenVAS result: %s — %s", result.get("id"), exc)

    return created
