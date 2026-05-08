from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


IngestionFormat = Literal[
    "json",
    "ndjson",
    "csv",
    "syslog",
    "cef",
    "leef",
    "elastic_ecs",
    "windows_event_json",
]


class UniversalIngestRequest(BaseModel):
    connector_id: UUID | None = None
    format: IngestionFormat = "json"
    records: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    events: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    logs: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    alerts: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    assets: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    vulnerabilities: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    raw_text: str | None = Field(default=None, max_length=2_000_000)

    model_config = ConfigDict(extra="forbid")

    def records_for(self, data_type: str) -> list[dict[str, Any]] | None:
        explicit = getattr(self, data_type, None)
        if explicit is not None:
            return explicit
        if data_type == "logs" and self.events is not None:
            return self.events
        if data_type == "alerts" and self.events is not None:
            return self.events
        return self.records


class UniversalIngestResponse(BaseModel):
    status: str
    records_received: int
    records_normalized: int
    records_created: int = 0
    records_updated: int = 0
    records_skipped: int = 0
    records_failed: int
    errors: list[dict[str, Any]] = Field(default_factory=list)
