"""MITRE ATT&CK Navigator layer builder.

Queries all Alert rows that carry a MITRE technique ID and builds a Navigator
layer JSON (format 4.5, compatible with attack-navigator v5.x).

The layer can be:
  - Scoped to a single MSSP client or covering all clients
  - Restricted to a rolling time window (default 90 days)
  - Downloaded as a .json file and imported directly into the Navigator UI
    running at http://hunter-mitre-navigator:4200

Technique scoring
-----------------
score = number of distinct alerts that reference the technique.
Severity breakdown is included in the technique comment so analysts can see
at a glance whether the hits are mostly low-noise or genuine critical findings.

Technique ID normalisation
--------------------------
The DB may hold IDs in any of these forms — all are normalised to uppercase
with a dot separator:
  t1550.002  →  T1550.002
  T1550/002  →  T1550.002
  T1550      →  T1550
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.enums import AlertStatus

# Navigator / ATT&CK version constants
_LAYER_FORMAT_VERSION = "4.5"
_NAVIGATOR_VERSION = "5.2"
_ATTACK_VERSION = "14"
_DOMAIN = "enterprise-attack"

# Colour gradient: light red (1 hit) → vivid red (many hits)
_GRADIENT_LOW = "#ffcccc"
_GRADIENT_HIGH = "#c40000"

# Severity display order for the comment line
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


# ── Normalisation ─────────────────────────────────────────────────────────────

def _normalise_technique_id(raw: str) -> str | None:
    """Return a canonical ATT&CK technique ID or None if unparseable.

    Handles formats produced by Sigma tags and stored by the correlation engine:
        attack.t1550.002  →  T1550.002
        T1566/001         →  T1566.001
        t1059             →  T1059
    """
    if not raw:
        return None

    # Strip common prefixes written by Sigma tag parsers
    cleaned = re.sub(r"^attack\.", "", raw.strip(), flags=re.IGNORECASE)

    # Normalise separators
    cleaned = cleaned.replace("/", ".").replace("-", ".")

    # Must start with T followed by digits (optional sub-technique)
    match = re.fullmatch(r"(T\d{4})(?:\.(\d{3}))?", cleaned, re.IGNORECASE)
    if not match:
        return None

    parent = match.group(1).upper()
    sub = match.group(2)
    return f"{parent}.{sub}" if sub else parent


# ── Core query ────────────────────────────────────────────────────────────────

async def _fetch_technique_alerts(
    session: AsyncSession,
    *,
    client_id: UUID | None,
    since: datetime,
) -> list[Alert]:
    """Return all non-false-positive alerts with a MITRE technique ID."""
    stmt = (
        select(Alert)
        .where(
            Alert.mitre_technique_id.is_not(None),
            Alert.status != AlertStatus.FALSE_POSITIVE,
            Alert.created_at >= since,
        )
    )
    if client_id is not None:
        stmt = stmt.where(Alert.client_id == client_id)

    return list((await session.execute(stmt)).scalars().all())


# ── Layer builder ─────────────────────────────────────────────────────────────

def _build_technique_entries(alerts: list[Alert]) -> list[dict]:
    """Aggregate alerts by technique and return the Navigator techniques list."""
    counts: Counter[str] = Counter()
    severity_by_tech: defaultdict[str, Counter[str]] = defaultdict(Counter)

    for alert in alerts:
        tid = _normalise_technique_id(alert.mitre_technique_id or "")
        if not tid:
            continue
        counts[tid] += 1
        severity_by_tech[tid][alert.severity.value if alert.severity else "info"] += 1

    if not counts:
        return []

    max_score = max(counts.values())

    entries = []
    for tid, score in sorted(counts.items(), key=lambda x: -x[1]):
        sev_parts = [
            f"{severity_by_tech[tid][sev]} {sev}"
            for sev in _SEVERITY_ORDER
            if severity_by_tech[tid].get(sev, 0) > 0
        ]
        comment = f"{score} detection{'s' if score != 1 else ''} — " + ", ".join(sev_parts)

        entries.append({
            "techniqueID": tid,
            "tactic": "",
            "score": score,
            "color": "",
            "comment": comment,
            "enabled": True,
            "metadata": [],
            "links": [],
            "showSubtechniques": False,
        })

    return entries, max_score


def _build_layer(
    *,
    name: str,
    description: str,
    techniques: list[dict],
    max_score: int,
) -> dict:
    """Assemble the complete Navigator layer 4.5 JSON structure."""
    return {
        "name": name,
        "versions": {
            "attack": _ATTACK_VERSION,
            "navigator": _NAVIGATOR_VERSION,
            "layer": _LAYER_FORMAT_VERSION,
        },
        "domain": _DOMAIN,
        "description": description,
        "filters": {
            "platforms": [
                "Windows", "Linux", "macOS",
                "Network", "Cloud", "Containers",
            ],
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "sum",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": [_GRADIENT_LOW, _GRADIENT_HIGH],
            "minValue": 0,
            "maxValue": max(max_score, 1),
        },
        "legendItems": [
            {"label": "1 detection", "color": _GRADIENT_LOW},
            {"label": f"{max(max_score, 1)} detections", "color": _GRADIENT_HIGH},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


# ── Public API ────────────────────────────────────────────────────────────────

async def build_navigator_layer(
    session: AsyncSession,
    *,
    client_id: UUID | None = None,
    days: int = 90,
    layer_name: str | None = None,
) -> dict:
    """Build and return a Navigator 4.5 layer dict.

    Args:
        session:    Active async DB session.
        client_id:  Restrict to one MSSP client; None = all clients.
        days:       Rolling window in days (default 90).
        layer_name: Override the layer name shown in the Navigator UI.

    Returns:
        A dict ready for ``json.dumps()`` / ``JSONResponse``.
    """
    since = datetime.now(timezone.utc) - timedelta(days=days)

    alerts = await _fetch_technique_alerts(session, client_id=client_id, since=since)

    if not alerts:
        # Return a valid but empty layer so the Navigator still opens it
        scope = f"client {client_id}" if client_id else "all clients"
        return _build_layer(
            name=layer_name or "HUNTER — No detections",
            description=f"No MITRE-mapped detections in the last {days} days ({scope}).",
            techniques=[],
            max_score=1,
        )

    result = _build_technique_entries(alerts)
    techniques, max_score = result

    scope = f"client {client_id}" if client_id else "all clients"
    default_name = f"HUNTER Detection Coverage — last {days} days"
    description = (
        f"Generated by HUNTER. {len(techniques)} technique(s) across "
        f"{len(alerts)} alert(s) — {scope}."
    )

    return _build_layer(
        name=layer_name or default_name,
        description=description,
        techniques=techniques,
        max_score=max_score,
    )
