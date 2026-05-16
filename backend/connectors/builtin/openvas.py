"""Built-in OpenVAS / Greenbone connector adapter."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.connectors.base import BaseConnector
from backend.connectors.errors import ConnectorAuthError, ConnectorConnectionError
from backend.integrations.openvas_client import (
    OpenVASClientError,
    _gmp_available,
    get_openvas_version,
    pull_scan_results,
)
from backend.integrations.vault_client import read_secret
from backend.services.secrets import sanitize_error_message

_MISSING_CREDENTIALS_MESSAGE = "Connector credentials are missing or invalid"


class OpenVASConnector(BaseConnector):
    connector_key = "openvas"
    records_are_mapped = True

    def default_data_types(self) -> list[str]:
        return ["vulnerabilities"]

    def test_connection(self) -> dict[str, Any]:
        """Authenticate and call get_version() — fast connectivity test, no data pulled."""
        if not _gmp_available():
            return {
                "status": "error",
                "message": "python-gvm is not installed. OpenVAS live connection is unavailable.",
            }
        credentials = self._load_credentials()
        username = credentials.get("openvas_username") or credentials.get("username")
        password = credentials.get("openvas_password") or credentials.get("password")
        if not username or not password:
            return {"status": "error", "message": _MISSING_CREDENTIALS_MESSAGE}
        host, port = self._host_port()
        if not host:
            return {"status": "error", "message": "OpenVAS host is required (configure base_url as host:port)"}
        try:
            version = get_openvas_version(
                host=host,
                port=port,
                username=str(username),
                password=str(password),
            )
            return {
                "status": "ok",
                "message": f"Connected to OpenVAS / Greenbone GMP. Protocol version: {version}",
            }
        except ConnectorAuthError as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        except ConnectorConnectionError as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        except OpenVASClientError as exc:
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
        if data_type not in {"vulnerabilities"}:
            return []
        # Use start_time if provided; otherwise use the connector's last_run_at for
        # incremental sync so only new/updated findings are fetched on each scheduled run.
        since = start_time or getattr(self.connector, "last_run_at", None)
        return [
            record
            for finding in self._pull_findings(since_datetime=since)
            for record in self._finding_to_records(finding)
        ]

    def _pull_findings(
        self,
        *,
        min_severity: float = 0.0,
        since_datetime: datetime | None = None,
    ) -> list[dict[str, Any]]:
        if not _gmp_available():
            raise ConnectorConnectionError("python-gvm is not installed. OpenVAS live connection is unavailable.")
        credentials = self._load_credentials()
        username = credentials.get("openvas_username") or credentials.get("username")
        password = credentials.get("openvas_password") or credentials.get("password")
        if not username or not password:
            raise ConnectorAuthError(_MISSING_CREDENTIALS_MESSAGE)
        host, port = self._host_port()
        if not host:
            raise ConnectorConnectionError("OpenVAS host is required (configure base_url as host:port)")
        try:
            return pull_scan_results(
                host=host,
                port=port,
                username=str(username),
                password=str(password),
                min_severity=min_severity,
                since_datetime=since_datetime,
            )
        except OpenVASClientError as exc:
            raise ConnectorConnectionError(sanitize_error_message(exc)) from exc

    def _load_credentials(self) -> dict[str, Any]:
        secret = self._read_secret(self._vault_path())
        if secret:
            return secret
        client = getattr(getattr(self.connector, "environment", None), "client", None)
        secret = self._read_secret(getattr(client, "api_key_vault_path", None))
        if secret:
            return secret
        if self._fallback_secret:
            return self._fallback_secret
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

    def _host_port(self) -> tuple[str, int]:
        client = getattr(getattr(self.connector, "environment", None), "client", None)
        openvas_url = self.connector.base_url or getattr(client, "openvas_url", None)
        if not openvas_url:
            return "", 9390
        parts = str(openvas_url).rsplit(":", 1)
        host = parts[0].replace("https://", "").replace("http://", "")
        port = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 9390
        return host, port

    def _finding_to_records(self, finding: dict[str, Any]) -> list[dict[str, Any]]:
        cves = finding.get("cves")
        if isinstance(cves, list):
            cve_values = [str(value).strip().upper() for value in cves if str(value).strip()]
        else:
            cve = finding.get("cve") or finding.get("cve_id")
            cve_values = [str(cve).strip().upper()] if cve else [None]
        return [self._finding_to_record(finding, cve_id) for cve_id in cve_values]

    def _finding_to_record(self, finding: dict[str, Any], cve_id: str | None) -> dict[str, Any]:
        port, protocol = self._parse_port(finding.get("port"))
        return {
            "host": finding.get("host"),
            "ip_address": finding.get("host"),
            "cve_id": cve_id,
            "cvss_score": finding.get("cvss_score"),
            "severity": finding.get("severity"),
            "service": finding.get("service") or finding.get("nvt_name"),
            "port": port,
            "protocol": protocol,
            "description": finding.get("description") or finding.get("nvt_name"),
            "solution": finding.get("solution"),
            "raw_event": finding,
        }

    def _parse_port(self, value: Any) -> tuple[int | None, str | None]:
        if value in (None, ""):
            return None, None
        text = str(value)
        port_text, _, protocol = text.partition("/")
        try:
            return int(port_text), protocol or None
        except ValueError:
            return None, protocol or None
