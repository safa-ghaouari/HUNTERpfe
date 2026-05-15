"""MITRE ATT&CK live sync service.

Downloads the official Enterprise ATT&CK STIX 2.1 bundle from the MITRE CTI
GitHub repository and upserts all techniques and sub-techniques into the
mitre_techniques table.

Usage (from a Celery task):
    count = await sync_mitre_attack()
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.database import AsyncSessionLocal
from backend.models.mitre import MitreTechnique

logger = logging.getLogger(__name__)

_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)

# Maps ATT&CK kill-chain phase names to display tactic labels
_TACTIC_LABELS: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def _parse_stix_bundle(data: dict[str, Any]) -> list[dict[str, str]]:
    """Extract technique records from a raw STIX 2.1 bundle dict."""
    techniques: list[dict[str, str]] = []

    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("x_mitre_deprecated") or obj.get("revoked"):
            continue

        # Technique ID from external references
        technique_id: str | None = None
        technique_url: str | None = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "").strip().upper()
                technique_url = ref.get("url", "")
                break

        if not technique_id or not technique_id.startswith("T"):
            continue

        # Primary tactic from kill_chain_phases
        tactic = ""
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                phase_name = phase.get("phase_name", "")
                tactic = _TACTIC_LABELS.get(phase_name, phase_name.replace("-", " ").title())
                break

        name = obj.get("name", "").strip()
        description = (obj.get("description") or "").strip()
        # Trim description to 1000 chars to stay within DB column
        if len(description) > 1000:
            description = description[:997] + "…"

        techniques.append({
            "technique_id": technique_id,
            "name": name,
            "tactic": tactic or "Unknown",
            "description": description,
            "url": technique_url or f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
        })

    return techniques


async def sync_mitre_attack() -> dict[str, int]:
    """Fetch the MITRE ATT&CK STIX bundle and upsert all techniques.

    Returns a dict with keys: fetched, created, updated, skipped, errors.
    """
    logger.info("MITRE ATT&CK sync: fetching STIX bundle from %s", _STIX_URL)

    try:
        async with httpx.AsyncClient(timeout=120.0, follow_redirects=True) as http:
            response = await http.get(_STIX_URL)
            response.raise_for_status()
            data = response.json()
    except httpx.HTTPStatusError as exc:
        logger.error("MITRE ATT&CK sync: HTTP %s from STIX endpoint", exc.response.status_code)
        return {"fetched": 0, "created": 0, "updated": 0, "skipped": 0, "errors": 1}
    except Exception as exc:
        logger.error("MITRE ATT&CK sync: network error — %s", exc)
        return {"fetched": 0, "created": 0, "updated": 0, "skipped": 0, "errors": 1}

    techniques = _parse_stix_bundle(data)
    logger.info("MITRE ATT&CK sync: parsed %d techniques from STIX bundle", len(techniques))

    if not techniques:
        logger.warning("MITRE ATT&CK sync: no techniques parsed — bundle may be malformed")
        return {"fetched": 0, "created": 0, "updated": 0, "skipped": 0, "errors": 1}

    created = updated = skipped = 0

    async with AsyncSessionLocal() as session:
        # Load all existing technique IDs in one query
        existing_ids: set[str] = set(
            (await session.execute(select(MitreTechnique.technique_id))).scalars().all()
        )

        for tech in techniques:
            tid = tech["technique_id"]
            if tid in existing_ids:
                # Update mutable fields
                result = await session.execute(
                    select(MitreTechnique).where(MitreTechnique.technique_id == tid)
                )
                row = result.scalar_one_or_none()
                if row is None:
                    skipped += 1
                    continue
                changed = False
                for field in ("name", "tactic", "description", "url"):
                    new_val = tech[field]
                    if getattr(row, field) != new_val:
                        setattr(row, field, new_val)
                        changed = True
                if changed:
                    updated += 1
                else:
                    skipped += 1
            else:
                session.add(MitreTechnique(
                    technique_id=tid,
                    name=tech["name"],
                    tactic=tech["tactic"],
                    description=tech["description"],
                    url=tech["url"],
                ))
                existing_ids.add(tid)
                created += 1

        await session.commit()

    logger.info(
        "MITRE ATT&CK sync complete: fetched=%d created=%d updated=%d skipped=%d",
        len(techniques), created, updated, skipped,
    )
    return {"fetched": len(techniques), "created": created, "updated": updated, "skipped": skipped, "errors": 0}
