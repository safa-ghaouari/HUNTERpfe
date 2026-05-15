"""Secureworks Taegis XDR API client.

Supports:
  - OAuth2 client_credentials authentication
  - Regional API endpoints
  - GraphQL queries with pagination
  - Retry logic with exponential backoff
  - Explicit development demo mode only when allowed by caller
  - Source health updates
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from backend.services.secureworks.exceptions import (
    SecureworksAuthError,
    SecureworksConnectionError,
    SecureworksDemoModeError,
    SecureworksQueryError,
)
from backend.services.secureworks.queries import (
    ALERTS_QUERY,
    ENTITIES_QUERY,
    INVESTIGATION_DETAILS_QUERY,
    INVESTIGATIONS_QUERY,
    OBSERVABLE_SEARCH_QUERY,
    TEST_CONNECTION_QUERY,
)
from backend.services.secrets import sanitize_error_message

logger = logging.getLogger(__name__)

_REGION_URLS: dict[str, str] = {
    "US1": "https://api.ctpx.secureworks.com",
    "US2": "https://api.delta.taegis.secureworks.com",
    "US3": "https://api.foxtrot.taegis.secureworks.com",
    "EU1": "https://api.echo.taegis.secureworks.com",
    "EU2": "https://api.golf.taegis.secureworks.com",
}


def _build_session(verify_ssl: bool = True, timeout: int = 30) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=1.0,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "POST"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.verify = verify_ssl
    return session


_MISSING_CREDENTIALS_MESSAGE = "Connector credentials are missing or invalid"


class SecureworksClient:
    """Full Secureworks Taegis XDR client.

    Demo data loading is intentionally opt-in. Production callers must not
    silently use local JSON fixtures when credentials are absent.
    """

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        region: str = "US1",
        tenant_id: str | None = None,
        base_url: str | None = None,
        verify_ssl: bool = True,
        timeout: int = 30,
        mode: str = "live",
        demo_data_path: str = "./dev/demo/demo_data/secureworks",
        allow_demo: bool = False,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.region = region.upper()
        self.tenant_id = tenant_id
        self.base_url = (base_url or _REGION_URLS.get(self.region, _REGION_URLS["US1"])).rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.mode = mode.lower()
        self.demo_data_path = Path(demo_data_path)
        self.allow_demo = allow_demo

        self._access_token: str | None = None
        self._token_expires_at: float = 0.0
        self._session: requests.Session = _build_session(verify_ssl, timeout)

    def _ensure_demo_allowed(self) -> None:
        if self.allow_demo:
            return
        raise SecureworksDemoModeError(
            "Secureworks demo mode is disabled for production connector execution. "
            "Set CONNECTOR_MODE=demo only for explicit development fixture runs."
        )

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def authenticate(self) -> None:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            self._access_token = "demo-token"
            self._token_expires_at = time.time() + 3600
            return

        if not self.client_id or not self.client_secret:
            raise SecureworksAuthError(_MISSING_CREDENTIALS_MESSAGE)

        token_url = f"{self.base_url}/auth/api/v2/auth/token"
        try:
            resp = self._session.post(
                token_url,
                json={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                },
                timeout=self.timeout,
            )
        except requests.ConnectionError as exc:
            raise SecureworksConnectionError(f"Cannot reach {token_url}: {exc}") from exc

        if resp.status_code != 200:
            raise SecureworksAuthError(
                f"Authentication failed ({resp.status_code}): {resp.text[:300]}"
            )
        data = resp.json()
        self._access_token = data.get("access_token")
        expires_in = data.get("expires_in", 3600)
        self._token_expires_at = time.time() + int(expires_in) - 60

    def refresh_token_if_needed(self) -> None:
        if self._access_token is None or time.time() >= self._token_expires_at:
            self.authenticate()

    def get_token(self) -> str:
        self.refresh_token_if_needed()
        return self._access_token or ""

    # ------------------------------------------------------------------
    # GraphQL
    # ------------------------------------------------------------------

    def graphql_query(self, query: str, variables: dict | None = None) -> dict[str, Any]:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return {}

        self.refresh_token_if_needed()
        graphql_url = f"{self.base_url}/graphql"
        headers = {"Authorization": f"Bearer {self._access_token}", "Content-Type": "application/json"}
        if self.tenant_id:
            headers["X-Tenant-Context"] = self.tenant_id

        try:
            resp = self._session.post(
                graphql_url,
                json={"query": query, "variables": variables or {}},
                headers=headers,
                timeout=self.timeout,
            )
        except requests.ConnectionError as exc:
            raise SecureworksConnectionError(f"GraphQL connection error: {exc}") from exc

        if resp.status_code == 401:
            self._access_token = None
            self.authenticate()
            headers["Authorization"] = f"Bearer {self._access_token}"
            resp = self._session.post(
                graphql_url,
                json={"query": query, "variables": variables or {}},
                headers=headers,
                timeout=self.timeout,
            )

        if resp.status_code != 200:
            raise SecureworksQueryError(
                f"GraphQL error ({resp.status_code}): {resp.text[:300]}"
            )

        data = resp.json()
        if "errors" in data:
            raise SecureworksQueryError(f"GraphQL errors: {data['errors']}")
        return data.get("data") or {}

    # ------------------------------------------------------------------
    # Test connection
    # ------------------------------------------------------------------

    def test_connection(self) -> dict[str, Any]:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return {"status": "ok", "mode": "demo", "region": self.region}
        try:
            data = self.graphql_query(TEST_CONNECTION_QUERY)
            user = data.get("currentUser") or {}
            return {
                "status": "ok",
                "mode": "live",
                "region": self.region,
                "user_id": user.get("id"),
                "email": user.get("email"),
            }
        except SecureworksAuthError as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        except Exception as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}

    def get_health(self) -> dict[str, Any]:
        return self.test_connection()

    # ------------------------------------------------------------------
    # Demo data loader
    # ------------------------------------------------------------------

    def _load_demo_file(self, filename: str) -> list[dict]:
        self._ensure_demo_allowed()
        path = self.demo_data_path / filename
        if not path.exists():
            logger.warning("Demo file not found: %s", path)
            return []
        try:
            with open(path) as f:
                data = json.load(f)
            return data if isinstance(data, list) else data.get("data", [])
        except Exception as exc:
            logger.error("Failed to load demo file %s: %s", path, exc)
            return []

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def get_alerts(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return self._load_demo_file("alerts.json")

        variables: dict[str, Any] = {"limit": min(limit, 100), "offset": 0}
        if start_time:
            variables["fromDate"] = start_time.isoformat()
        if end_time:
            variables["toDate"] = end_time.isoformat()

        all_alerts: list[dict] = []
        while True:
            data = self.graphql_query(ALERTS_QUERY, variables)
            result = (data.get("alertsServiceSearch") or {})
            alerts = result.get("alerts") or []
            all_alerts.extend(alerts)
            if len(alerts) < variables["limit"] or len(all_alerts) >= limit:
                break
            variables["offset"] = variables.get("offset", 0) + variables["limit"]
        return all_alerts[:limit]

    # ------------------------------------------------------------------
    # Investigations
    # ------------------------------------------------------------------

    def get_investigations(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return self._load_demo_file("investigations.json")

        variables: dict[str, Any] = {"limit": min(limit, 100), "offset": 0}
        if start_time:
            variables["fromDate"] = start_time.isoformat()
        if end_time:
            variables["toDate"] = end_time.isoformat()

        all_investigations: list[dict] = []
        while True:
            data = self.graphql_query(INVESTIGATIONS_QUERY, variables)
            result = (data.get("investigationsSearch") or {})
            investigations = result.get("investigations") or []
            all_investigations.extend(investigations)
            if len(investigations) < variables["limit"] or len(all_investigations) >= limit:
                break
            variables["offset"] = variables.get("offset", 0) + variables["limit"]
        return all_investigations[:limit]

    def get_investigation_by_id(self, investigation_id: str) -> dict[str, Any] | None:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            investigations = self._load_demo_file("investigations.json")
            return next((i for i in investigations if str(i.get("id")) == investigation_id), None)
        data = self.graphql_query(INVESTIGATION_DETAILS_QUERY, {"id": investigation_id})
        return data.get("investigationById")

    # ------------------------------------------------------------------
    # Entities
    # ------------------------------------------------------------------

    def get_entities(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return self._load_demo_file("entities.json")

        variables: dict[str, Any] = {"limit": min(limit, 100), "offset": 0}
        if start_time:
            variables["fromDate"] = start_time.isoformat()
        if end_time:
            variables["toDate"] = end_time.isoformat()

        all_entities: list[dict] = []
        while True:
            data = self.graphql_query(ENTITIES_QUERY, variables)
            result = (data.get("entitiesSearch") or {})
            entities = result.get("entities") or []
            all_entities.extend(entities)
            if len(entities) < variables["limit"] or len(all_entities) >= limit:
                break
            variables["offset"] = variables.get("offset", 0) + variables["limit"]
        return all_entities[:limit]

    # ------------------------------------------------------------------
    # Observable search
    # ------------------------------------------------------------------

    def search_observable(self, value: str) -> dict[str, Any] | None:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return {"value": value, "malicious": True, "confidence": 80}
        try:
            data = self.graphql_query(OBSERVABLE_SEARCH_QUERY, {"value": value})
            results = data.get("observableSearch") or []
            return results[0] if results else None
        except Exception:
            return None


def build_client_from_config(
    config: Any,
    demo_data_path: str = "./dev/demo/demo_data/secureworks",
    *,
    credentials: dict[str, str] | None = None,
    allow_demo: bool = False,
) -> SecureworksClient:
    """Build a SecureworksClient from a SecureworksConfig ORM object."""
    region = config.region or "US1"
    credentials = credentials or {}
    return SecureworksClient(
        client_id=credentials.get("secureworks_client_id") or config.secureworks_client_id or "",
        client_secret=credentials.get("secureworks_client_secret") or config.secureworks_client_secret or "",
        region=region,
        tenant_id=config.tenant_id,
        base_url=config.api_base_url,
        verify_ssl=config.verify_ssl if config.verify_ssl is not None else True,
        timeout=config.timeout or 30,
        mode=config.mode or "production",
        demo_data_path=demo_data_path,
        allow_demo=allow_demo,
    )
