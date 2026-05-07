"""Shared types for correlation matchers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID


@dataclass
class MatchResult:
    """A single correlation match between an IoC and client-side data."""

    matched_value: str
    match_type: str  # ip | domain | url | hash | cve | email

    # Canonical source reference used for dedup (stable across re-runs)
    source_internal: str

    asset_id: UUID | None
    asset_criticality: str | None  # low | medium | high | critical

    event_ids: list[str]  # NormalizedEvent / legacy event IDs matched
    first_seen: datetime | None
    last_seen: datetime | None
    frequency: int
    is_recent: bool  # last_seen within 24 h

    # Legacy vendor references (preserved for backward compat)
    secureworks_alert_id: UUID | None = None
    openvas_finding_id: UUID | None = None
    telemetry_event_id: UUID | None = None
    vulnerability_ids: list[str] = field(default_factory=list)
    investigation_linked: bool = False
    is_cisa_kev: bool = False

    # Optional extra metadata for evidence builder
    extra: dict = field(default_factory=dict)
