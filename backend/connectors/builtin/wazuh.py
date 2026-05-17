"""Built-in Wazuh SIEM connector."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import requests

from backend.connectors.base import BaseConnector
from backend.connectors.errors import ConnectorAuthError, ConnectorConnectionError
from backend.integrations.vault_client import read_secret
from backend.services.secrets import sanitize_error_message

_MISSING_CREDENTIALS = "Wazuh connector credentials are missing or invalid"


class WazuhConnector(BaseConnector):
    connector_key = "wazuh"
    records_are_mapped = True

    def default_data_types(self) -> list[str]:
        return ["alerts"]

    def test_connection(self) -> dict[str, Any]:
        try:
            token = self._authenticate()
            if not token:
                return {"status": "error", "message": _MISSING_CREDENTIALS}
            return {"status": "ok", "message": "Wazuh authentication successful."}
        except ConnectorAuthError as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        except ConnectorConnectionError as exc:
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
        token = self._authenticate()
        base_url = self._base_url()
        headers = {"Authorization": f"Bearer {token}"}

        try:
            if data_type == "alerts":
                return self._fetch_alerts(base_url, headers, start_time, end_time)
            if data_type in {"assets", "devices"}:
                return self._fetch_agents(base_url, headers)
            if data_type == "vulnerabilities":
                return self._fetch_vulnerabilities(base_url, headers)
        except requests.RequestException as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc
        return []

    # ── Internal ───────────────────────────────────────────────────────────────

    def _authenticate(self) -> str:
        creds = self._load_credentials()
        username = creds.get("username")
        password = creds.get("password")
        if not username or not password:
            raise ConnectorAuthError(_MISSING_CREDENTIALS)
        base_url = self._base_url()
        try:
            resp = requests.post(
                f"{base_url}/security/user/authenticate",
                auth=(str(username), str(password)),
                verify=self._verify_tls(),
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()["data"]["token"]
        except requests.HTTPError as exc:
            raise ConnectorAuthError(_MISSING_CREDENTIALS) from exc
        except Exception as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc

    def _fetch_alerts(
        self, base_url: str, headers: dict, start_time: datetime | None, end_time: datetime | None
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": 500, "sort": "-timestamp"}
        if start_time:
            params["q"] = f"timestamp>{start_time.isoformat()}"
        resp = requests.get(
            f"{base_url}/alerts",
            headers=headers,
            params=params,
            verify=self._verify_tls(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        items = resp.json().get("data", {}).get("affected_items", [])
        return [self._map_alert(item) for item in items]

    def _fetch_agents(self, base_url: str, headers: dict) -> list[dict[str, Any]]:
        resp = requests.get(
            f"{base_url}/agents",
            headers=headers,
            params={"limit": 500},
            verify=self._verify_tls(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        items = resp.json().get("data", {}).get("affected_items", [])
        return [self._map_agent(item) for item in items]

    def _fetch_vulnerabilities(self, base_url: str, headers: dict) -> list[dict[str, Any]]:
        resp = requests.get(
            f"{base_url}/vulnerability",
            headers=headers,
            params={"limit": 500},
            verify=self._verify_tls(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        items = resp.json().get("data", {}).get("affected_items", [])
        return [self._map_vulnerability(item) for item in items]

    def _map_alert(self, raw: dict[str, Any]) -> dict[str, Any]:
        agent = raw.get("agent") or {}
        rule = raw.get("rule") or {}
        data = raw.get("data") or {}
        return {
            "hostname": agent.get("name"),
            "ip_address": agent.get("ip"),
            "message": rule.get("description"),
            "severity": str(rule.get("level", "")),
            "event_time": raw.get("timestamp"),
            "source_ip": data.get("srcip"),
            "destination_ip": data.get("dstip"),
            "event_category": "wazuh_alert",
            "raw_event": raw,
        }

    def _map_agent(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "hostname": raw.get("name"),
            "ip_address": raw.get("ip"),
            "asset_type": "server",
            "raw_event": raw,
        }

    def _map_vulnerability(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "asset_ip": raw.get("agent", {}).get("ip") or raw.get("ip"),
            "hostname": raw.get("agent", {}).get("name"),
            "cve_id": raw.get("cve"),
            "severity": raw.get("severity"),
            "description": raw.get("name"),
            "raw_event": raw,
        }

    def _base_url(self) -> str:
        url = (self.connector.base_url or "").rstrip("/")
        if not url:
            raise ConnectorConnectionError("Wazuh base_url is required")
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
