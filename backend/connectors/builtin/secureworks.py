"""Built-in Secureworks Taegis XDR connector adapter."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from backend.config import settings
from backend.connectors.base import BaseConnector
from backend.connectors.errors import ConnectorAuthError, ConnectorConnectionError
from backend.integrations.vault_client import read_secret
from backend.services.secureworks.client import SecureworksClient, _REGION_URLS
from backend.services.secureworks.exceptions import SecureworksError
from backend.services.secureworks.mapper import map_alert, map_entity, map_investigation
from backend.services.secrets import sanitize_error_message

logger = logging.getLogger(__name__)

_MISSING_CREDENTIALS_MESSAGE = "Connector credentials are missing or invalid"


class SecureworksConnector(BaseConnector):
    connector_key = "secureworks"
    records_are_mapped = True

    def default_data_types(self) -> list[str]:
        return ["alerts"]

    def test_connection(self) -> dict[str, Any]:
        client = self._client()
        result = client.test_connection()
        if result.get("status") == "error":
            return {"status": "error", "message": result.get("message") or _MISSING_CREDENTIALS_MESSAGE}
        return result

    def collect_data(
        self,
        data_type: str,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        enabled_types = {ep.data_type for ep in self.endpoints if ep.enabled}
        if self.endpoints and not enabled_types:
            logger.warning(
                "SecureworksConnector: connector %s has endpoint records but none are enabled — "
                "no data will be collected. Enable at least one data type in the connector settings.",
                getattr(self.connector, "id", "?"),
            )
        client = self._client()
        try:
            if data_type in {"alerts", "logs"}:
                return [self._alert_to_normalized(raw) for raw in client.get_alerts(start_time, end_time)]
            if data_type in {"investigations"}:
                return [self._investigation_to_normalized(raw) for raw in client.get_investigations(start_time, end_time)]
            if data_type in {"assets", "devices", "entities"}:
                return [self._entity_to_asset(raw) for raw in client.get_entities(start_time, end_time)]
        except SecureworksError as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc
        return []

    def search_observable(self, value: str) -> dict[str, Any] | None:
        return self._client().search_observable(value)

    def execute_hunt_query(self, query: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """Execute a native Taegis detection query for a threat hunt."""
        try:
            return [
                self._alert_to_normalized(raw)
                for raw in self._client().search_detections(query, limit=limit)
            ]
        except SecureworksError as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc

    def _client(self) -> SecureworksClient:
        credentials = self._load_credentials()
        client_id = credentials.get("secureworks_client_id") or credentials.get("client_id")
        client_secret = credentials.get("secureworks_client_secret") or credentials.get("client_secret")

        legacy = self.legacy_config
        secureworks_mode = str(getattr(legacy, "mode", None) or settings.secureworks_mode).strip().lower()
        demo_enabled = settings.connector_demo_enabled and secureworks_mode in {"demo", "development", "dev", "test", "testing"}
        credentials_missing = not client_id or not client_secret

        if credentials_missing and not demo_enabled:
            raise ConnectorAuthError(_MISSING_CREDENTIALS_MESSAGE)

        connector_config = getattr(self.connector, "config", None) or {}

        base_url = (
            self.connector.base_url
            or getattr(legacy, "api_base_url", None)
            or connector_config.get("api_base_url")
            or connector_config.get("url")
        )
        _norm = (base_url or "").rstrip("/")
        config_region = connector_config.get("region")
        region = next(
            (r for r, url in _REGION_URLS.items() if url.rstrip("/") == _norm),
            getattr(legacy, "region", None) or config_region or "US1",
        )
        tenant_id = (
            getattr(legacy, "tenant_id", None)
            or connector_config.get("tenant_id")
        )
        verify_ssl_value = getattr(legacy, "verify_ssl", None)
        if verify_ssl_value is None:
            verify_ssl_value = connector_config.get("verify_ssl", True)
        verify_ssl = bool(verify_ssl_value)
        timeout = getattr(legacy, "timeout", None) or self.timeout

        mode = "demo" if (demo_enabled or credentials_missing) else "production"
        if mode == "demo":
            logger.info(
                "SecureworksConnector: using demo mode for connector %s (%s)",
                getattr(self.connector, "id", "?"),
                "CONNECTOR_MODE=demo" if demo_enabled else "credentials missing",
            )

        return SecureworksClient(
            client_id=str(client_id or "demo"),
            client_secret=str(client_secret or "demo"),
            region=region,
            tenant_id=tenant_id,
            base_url=base_url,
            verify_ssl=verify_ssl,
            timeout=timeout,
            mode=mode,
            demo_data_path=settings.secureworks_demo_data_path,
            allow_demo=mode == "demo",
        )

    def _load_credentials(self) -> dict[str, Any]:
        secret = self._read_secret(self._vault_path())
        if secret:
            return secret

        # ClientIntegration path: secrets are pre-loaded from Vault and
        # injected via fallback_secret on the connector constructor.
        if self._fallback_secret:
            return dict(self._fallback_secret)

        client = getattr(getattr(self.connector, "environment", None), "client", None)
        secret = self._read_secret(getattr(client, "api_key_vault_path", None))
        if secret:
            return secret

        legacy = self.legacy_config
        legacy_client_id = getattr(legacy, "secureworks_client_id", None)
        legacy_client_secret = getattr(legacy, "secureworks_client_secret", None)
        if legacy_client_id or legacy_client_secret:
            # Deprecated compatibility path. New Secureworks secrets must be
            # stored in Vault, never in PostgreSQL.
            return {
                "secureworks_client_id": legacy_client_id,
                "secureworks_client_secret": legacy_client_secret,
            }
        return {}

    def _vault_path(self) -> str | None:
        return (
            getattr(self.auth_profile, "vault_path", None)
            or getattr(self.connector, "vault_path", None)
        )

    def _read_secret(self, vault_path: str | None) -> dict[str, Any]:
        if not vault_path:
            return {}
        try:
            return read_secret(vault_path) or {}
        except Exception as exc:
            raise ConnectorAuthError(_MISSING_CREDENTIALS_MESSAGE) from exc

    def _alert_to_normalized(self, raw: dict[str, Any]) -> dict[str, Any]:
        mapped = map_alert(raw)
        return {
            "external_event_id": mapped.get("secureworks_alert_id"),
            "event_id": mapped.get("secureworks_alert_id"),
            "event_time": mapped.get("event_time"),
            "hostname": mapped.get("hostname"),
            "user_name": mapped.get("username"),
            "source_ip": mapped.get("src_ip"),
            "destination_ip": mapped.get("dst_ip"),
            "domain": mapped.get("domain"),
            "url": mapped.get("url"),
            "file_hash": mapped.get("file_hash"),
            "process_name": mapped.get("process_name"),
            "command_line": mapped.get("command_line"),
            "event_category": "secureworks_alert",
            "event_action": mapped.get("status"),
            "severity": mapped.get("severity_normalized"),
            "title": mapped.get("title"),
            "description": mapped.get("description"),
            "raw_event": raw,
        }

    def _investigation_to_normalized(self, raw: dict[str, Any]) -> dict[str, Any]:
        mapped = map_investigation(raw)
        return {
            "external_event_id": mapped.get("secureworks_investigation_id"),
            "event_id": mapped.get("secureworks_investigation_id"),
            "event_time": mapped.get("created_time"),
            "event_category": "secureworks_investigation",
            "event_action": mapped.get("status"),
            "severity": mapped.get("severity_normalized"),
            "title": mapped.get("title"),
            "description": mapped.get("description"),
            "raw_event": raw,
        }

    def _entity_to_asset(self, raw: dict[str, Any]) -> dict[str, Any]:
        mapped = map_entity(raw)
        return {
            "asset_id": mapped.get("secureworks_entity_id"),
            "hostname": mapped.get("hostname") or mapped.get("value"),
            "ip_address": mapped.get("ip_address"),
            "mac_address": mapped.get("mac_address"),
            "owner": mapped.get("username"),
            "asset_type": "other",
            "raw_event": raw,
        }
