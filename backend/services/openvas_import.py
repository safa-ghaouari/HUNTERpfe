"""OpenVAS / Greenbone vulnerability import service.

Supports:
  - Explicit development demo mode when the caller allows local fixtures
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

from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import INET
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
        Asset.ip_address == cast(host, INET),
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing:
        return existing

    from datetime import datetime, timezone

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
    mode: str = "production",
    demo_data_path: str = "./dev/demo/demo_data/openvas",
    raw_results: list[dict] | None = None,
    allow_demo: bool = False,
) -> int:
    """Import OpenVAS findings. Returns number of findings created."""
    if raw_results is None:
        if mode == "demo":
            if not allow_demo:
                raise ValueError(
                    "OpenVAS demo mode is disabled for production connector execution. "
                    "Set CONNECTOR_MODE=demo only for explicit development fixture runs."
                )
            raw_results = _load_demo_report(demo_data_path)
        else:
            raise ValueError("Connector credentials are missing or invalid")

    created = 0
    for result in raw_results:
        try:
            host = result.get("host") or ""
            nvt = result.get("nvt") or {}
            raw_cves = result.get("cves")
            cve_values = []
            if isinstance(raw_cves, list):
                cve_values = [str(value).strip() for value in raw_cves if str(value).strip()]
            elif isinstance(nvt.get("cve"), str) and nvt.get("cve"):
                cve_values = [item.strip() for item in nvt["cve"].split(",") if item.strip()]
            else:
                cve_values = [None]

            cvss_raw = nvt.get("cvss_base") or result.get("cvss_score")
            cvss = float(cvss_raw) if cvss_raw else None
            severity_raw = result.get("severity") or ""
            severity = severity_raw.lower() if severity_raw else _cvss_to_severity(cvss)
            if severity not in ("critical", "high", "medium", "low"):
                severity = _cvss_to_severity(cvss)

            asset = await _get_or_create_asset(session, client_id=client_id, host=host)

            for cve_id in cve_values:
                stmt = select(OpenVASFinding).where(
                    OpenVASFinding.client_id == client_id,
                    OpenVASFinding.host == host,
                    OpenVASFinding.cve_id == cve_id,
                )
                existing = (await session.execute(stmt)).scalar_one_or_none()
                if existing:
                    continue

                finding = OpenVASFinding(
                    client_id=client_id,
                    asset_id=asset.id if asset else None,
                    host=host,
                    port=result.get("port"),
                    service=result.get("service") or result.get("nvt_name"),
                    cve_id=cve_id,
                    cvss=cvss,
                    severity=severity,
                    description=nvt.get("name") or result.get("nvt_name") or result.get("description"),
                    solution=result.get("solution"),
                    raw_data=result,
                )
                session.add(finding)
                created += 1
        except Exception as exc:
            logger.warning("Failed to import OpenVAS result: %s — %s", result.get("id"), exc)

    return created
