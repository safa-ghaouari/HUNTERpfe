"""Base connector interface."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.connectors.auth import ConnectorAuthHandler
from backend.connectors.errors import ConnectorConfigurationError
from backend.connectors.mapping import apply_field_mappings
from backend.connectors.normalization import normalize_asset, normalize_event, normalize_vulnerability


class BaseConnector:
    """Base interface implemented by all connector types."""

    connector_key = "base"
    records_are_mapped = False

    def __init__(
        self,
        *,
        connector: Any,
        template: Any | None = None,
        auth_profile: Any | None = None,
        endpoints: list[Any] | None = None,
        mappings: list[Any] | None = None,
        fallback_secret: dict[str, Any] | None = None,
        legacy_config: Any | None = None,
        timeout: int = 30,
        max_retries: int = 3,
    ) -> None:
        self.connector = connector
        self.template = template
        self.auth_profile = auth_profile
        self.endpoints = endpoints or []
        self.mappings = mappings or []
        self.timeout = timeout
        self.max_retries = max_retries
        self.legacy_config = legacy_config
        self._fallback_secret = fallback_secret or {}
        self.auth = self._build_auth_handler(self._fallback_secret)

    def _build_auth_handler(self, fallback_secret: dict[str, Any]) -> ConnectorAuthHandler:
        if self.auth_profile is None:
            return ConnectorAuthHandler(auth_type="NO_AUTH", fallback_secret=fallback_secret, timeout=self.timeout)
        return ConnectorAuthHandler(
            auth_type=self.auth_profile.auth_type,
            vault_path=self.auth_profile.vault_path or self.connector.vault_path,
            token_url=self.auth_profile.token_url,
            oauth_grant_type=self.auth_profile.oauth_grant_type,
            headers_config=self.auth_profile.headers_config,
            fallback_secret=fallback_secret,
            timeout=self.timeout,
        )

    def test_connection(self) -> dict[str, Any]:
        raise ConnectorConfigurationError(f"{self.connector_key} does not implement test_connection")

    def collect_alerts(self, start_time: datetime | None = None, end_time: datetime | None = None) -> list[dict[str, Any]]:
        return self.collect_data("alerts", start_time=start_time, end_time=end_time)

    def collect_logs(self, start_time: datetime | None = None, end_time: datetime | None = None) -> list[dict[str, Any]]:
        return self.collect_data("logs", start_time=start_time, end_time=end_time)

    def collect_assets(self) -> list[dict[str, Any]]:
        return self.collect_data("assets")

    def collect_vulnerabilities(self) -> list[dict[str, Any]]:
        return self.collect_data("vulnerabilities")

    def collect_data(
        self,
        data_type: str,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        raise ConnectorConfigurationError(f"{self.connector_key} does not implement collect_data")

    def default_data_types(self) -> list[str]:
        return []

    def map_record(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        if not self.mappings:
            mapped = dict(raw_data)
            mapped["raw_event"] = raw_data
            return mapped
        return apply_field_mappings(raw_data, self.mappings)

    def normalize(self, raw_data: dict[str, Any], data_type: str) -> dict[str, Any]:
        mapped = self.map_record(raw_data)
        environment_id = getattr(self.connector, "environment_id", None)
        connector_id = getattr(self.connector, "id", None)
        client_id = getattr(getattr(self.connector, "environment", None), "client_id", None)
        if data_type in {"assets", "devices", "users"}:
            return normalize_asset(mapped, client_id=client_id, connector_id=connector_id)
        if data_type == "vulnerabilities":
            return normalize_vulnerability(mapped, client_id=client_id, connector_id=connector_id)
        return normalize_event(
            mapped,
            client_id=client_id,
            environment_id=environment_id,
            connector_id=connector_id,
            source_type=data_type,
        )

    def health_check(self) -> dict[str, Any]:
        return self.test_connection()
