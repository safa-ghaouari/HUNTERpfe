"""Built-in Secureworks Taegis XDR connector adapter."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from backend.connectors.base import BaseConnector

logger = logging.getLogger(__name__)
from backend.connectors.errors import ConnectorAuthError, ConnectorConnectionError
from backend.integrations.vault_client import read_secret
from backend.services.secureworks.client import SecureworksClient, _REGION_URLS
from backend.services.secureworks.exceptions import SecureworksError
from backend.services.secureworks.mapper import map_alert, map_entity, map_investigation
from backend.services.secrets import sanitize_error_message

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

    def _client(self) -> SecureworksClient:
        credentials = self._load_credentials()
        client_id = credentials.get("secureworks_client_id") or credentials.get("client_id")
        client_secret = credentials.get("secureworks_client_secret") or credentials.get("client_secret")
        if not client_id or not client_secret:
            raise ConnectorAuthError(_MISSING_CREDENTIALS_MESSAGE)

        legacy = self.legacy_config
        base_url = self.connector.base_url or getattr(legacy, "api_base_url", None)
        # Derive region from base_url by reverse-mapping the known region endpoints.
        # This is necessary for clients onboarded via the new wizard which sets
        # connector.base_url from the region dropdown but does not create a
        # SecureworksConfig row (so legacy_config is None).
        _norm = (base_url or "").rstrip("/")
        region = next(
            (r for r, url in _REGION_URLS.items() if url.rstrip("/") == _norm),
            getattr(legacy, "region", None) or "US1",
        )
        verify_ssl = getattr(legacy, "verify_ssl", True)
        timeout = getattr(legacy, "timeout", None) or self.timeout

        return SecureworksClient(
            client_id=str(client_id),
            client_secret=str(client_secret),
            region=region,
            base_url=base_url,
            verify_ssl=verify_ssl,
            timeout=timeout,
            mode="production",
            allow_demo=False,
        )

    def _load_credentials(self) -> dict[str, Any]:
        secret = self._read_secret(self._vault_path())
        if secret:
            return secret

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
