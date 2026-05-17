"""Built-in Fortinet firewall / network security connector."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import requests

from backend.connectors.base import BaseConnector
from backend.connectors.errors import ConnectorAuthError, ConnectorConnectionError
from backend.integrations.vault_client import read_secret
from backend.services.secrets import sanitize_error_message

_MISSING_CREDENTIALS = "Fortinet connector credentials are missing or invalid"


class FortinetConnector(BaseConnector):
    connector_key = "fortinet"
    records_are_mapped = True

    def default_data_types(self) -> list[str]:
        return ["network_logs"]

    def test_connection(self) -> dict[str, Any]:
        try:
            headers = self._auth_headers()
            base_url = self._base_url()
            resp = requests.get(
                f"{base_url}/api/v2/cmdb/system/status",
                headers=headers,
                verify=self._verify_tls(),
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return {"status": "ok", "message": "Fortinet API authentication successful."}
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code in (401, 403):
                return {"status": "error", "message": _MISSING_CREDENTIALS}
            return {"status": "error", "message": sanitize_error_message(exc)}
        except ConnectorAuthError as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        except Exception as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}

    def collect_data(
        self,
        data_type: str,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        headers = self._auth_headers()
        base_url = self._base_url()

        try:
            if data_type in {"network_logs", "traffic_events"}:
                return self._fetch_traffic(base_url, headers)
            if data_type in {"blocked_connections"}:
                return self._fetch_security(base_url, headers)
        except requests.RequestException as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc
        return []

    # ── Internal ───────────────────────────────────────────────────────────────

    def _auth_headers(self) -> dict[str, str]:
        creds = self._load_credentials()
        api_key = creds.get("api_key") or creds.get("bearer_token") or creds.get("token")
        if not api_key:
            auth_type = getattr(self.auth_profile, "auth_type", None) or ""
            hc = getattr(self.auth_profile, "headers_config", None) or {}
            header_name = hc.get("header_name", "Authorization")
            if auth_type == "BEARER_TOKEN":
                bearer = creds.get("bearer_token")
                if not bearer:
                    raise ConnectorAuthError(_MISSING_CREDENTIALS)
                return {"Authorization": f"Bearer {bearer}"}
            raise ConnectorAuthError(_MISSING_CREDENTIALS)

        auth_type = getattr(self.auth_profile, "auth_type", None) or ""
        hc = getattr(self.auth_profile, "headers_config", None) or {}
        if auth_type == "BEARER_TOKEN":
            return {"Authorization": f"Bearer {api_key}"}
        # Default: API_KEY_HEADER
        header_name = hc.get("header_name", "Authorization")
        return {header_name: api_key}

    def _fetch_traffic(self, base_url: str, headers: dict) -> list[dict[str, Any]]:
        resp = requests.get(
            f"{base_url}/api/v2/log/traffic",
            headers=headers,
            params={"rows": 500},
            verify=self._verify_tls(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        items = resp.json().get("results") or []
        return [self._map_traffic(item) for item in items]

    def _fetch_security(self, base_url: str, headers: dict) -> list[dict[str, Any]]:
        resp = requests.get(
            f"{base_url}/api/v2/log/security",
            headers=headers,
            params={"rows": 500},
            verify=self._verify_tls(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        items = resp.json().get("results") or []
        return [self._map_traffic(item) for item in items]

    def _map_traffic(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "source_ip": raw.get("srcip"),
            "destination_ip": raw.get("dstip"),
            "source_port": raw.get("srcport"),
            "destination_port": raw.get("dstport"),
            "action": raw.get("action"),
            "severity": raw.get("level"),
            "event_time": raw.get("time") or raw.get("date"),
            "event_category": "firewall_event",
            "raw_event": raw,
        }

    def _base_url(self) -> str:
        url = (self.connector.base_url or "").rstrip("/")
        if not url:
            raise ConnectorConnectionError("Fortinet base_url is required")
        return url

    def _verify_tls(self) -> bool:
        config = getattr(self.connector, "config", None) or {}
        return config.get("verify_tls") is not False

    def _vault_path(self) -> str | None:
        return (
            getattr(self.auth_profile, "vault_path", None)
            or getattr(self.connector, "vault_path", None)
        )

    def _load_credentials(self) -> dict[str, Any]:
        path = self._vault_path()
        if path:
            try:
                return read_secret(path) or {}
            except Exception as exc:
                raise ConnectorAuthError(_MISSING_CREDENTIALS) from exc
        return {}
