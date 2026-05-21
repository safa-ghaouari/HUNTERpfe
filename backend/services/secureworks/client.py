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
    INVESTIGATION_DETAILS_QUERY,
    INVESTIGATIONS_QUERY,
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


# ─────────────────────────────────────────────────────────────────────────────
# Schema adapters: new Taegis response → legacy shape the mapper expects
# ─────────────────────────────────────────────────────────────────────────────

_INV_PRIORITY_TO_SEVERITY: dict[int, str] = {
    1: "critical", 2: "high", 3: "medium", 4: "low", 5: "low",
}


def _build_alerts_cql(start: datetime | None, end: datetime | None) -> str:
    # Taegis CQL only accepts relative EARLIEST (e.g. -7d / -24h / -30m) and
    # does not accept LATEST or absolute timestamps. Convert start_time into a
    # relative offset from now; end_time is ignored (defaults to "now").
    offset = _relative_earliest(start) if start else "-7d"
    return f"FROM alert EARLIEST={offset}"


def _build_investigations_cql(start: datetime | None, end: datetime | None) -> str:
    if start:
        return f"EARLIEST={_relative_earliest(start)}"
    return ""


def _relative_earliest(dt: datetime) -> str:
    """Convert an absolute past datetime into Taegis CQL relative offset."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = datetime.now(timezone.utc) - dt
    minutes = max(int(delta.total_seconds() // 60), 1)
    if minutes >= 60 * 24:
        return f"-{max(minutes // (60 * 24), 1)}d"
    if minutes >= 60:
        return f"-{max(minutes // 60, 1)}h"
    return f"-{minutes}m"


def _ts_to_iso(ts: dict | None) -> str | None:
    """Taegis Timestamp `{seconds, nanos}` → ISO 8601 UTC string."""
    if not ts or not isinstance(ts, dict):
        return None
    sec = ts.get("seconds")
    if sec is None:
        return None
    try:
        return datetime.fromtimestamp(int(sec), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return None


def _severity_bucket(value: float | None) -> str | None:
    """Map Taegis severity float (0.0–1.0) to a coarse label."""
    if value is None:
        return None
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    if v >= 0.8:
        return "critical"
    if v >= 0.6:
        return "high"
    if v >= 0.3:
        return "medium"
    return "low"


def _normalize_alert(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert an Alert2 response into the legacy shape the mapper consumes."""
    if not raw:
        return {}
    md = raw.get("metadata") or {}
    severity_val = md.get("severity")
    return {
        "id": raw.get("id"),
        "headline": md.get("title"),
        "description": md.get("description"),
        "severity": {"value": _severity_bucket(severity_val) or severity_val},
        "status": {"value": raw.get("status")},
        "confidence": {"value": md.get("confidence")},
        "createdAt": _ts_to_iso(md.get("created_at")),
        "updatedAt": _ts_to_iso(md.get("updated_at")),
        "events": [],  # entities are no longer top-level in the response
        "tags": raw.get("tags") or [],
        "attack_technique_ids": raw.get("attack_technique_ids") or [],
        "threat_score": raw.get("threat_score"),
        "priority_value": (raw.get("priority") or {}).get("value"),
        "sensor_types": raw.get("sensor_types") or [],
        "_raw": raw,
    }


def _normalize_investigation(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert an InvestigationV2 response into the legacy shape."""
    if not raw:
        return {}
    priority = raw.get("priority")
    try:
        priority_int = int(priority) if priority is not None else None
    except (TypeError, ValueError):
        priority_int = None
    return {
        "id": raw.get("id"),
        "shortId": raw.get("shortId"),
        "title": raw.get("title"),
        "description": raw.get("keyFindings"),
        "keyFindings": raw.get("keyFindings"),
        "status": raw.get("status"),
        "type": raw.get("type"),
        "severity": _INV_PRIORITY_TO_SEVERITY.get(priority_int) if priority_int else None,
        "priority": priority_int,
        "tags": raw.get("tags") or [],
        "createdAt": raw.get("createdAt"),
        "updatedAt": raw.get("updatedAt"),
        "archivedAt": raw.get("archivedAt"),
        "closeReason": raw.get("closeReason"),
        "alertsEvidenceCount": raw.get("alertsEvidenceCount"),
        "eventsEvidenceCount": raw.get("eventsEvidenceCount"),
        "assetsEvidenceCount": raw.get("assetsEvidenceCount"),
        "alerts": [
            {"id": e.get("alertId"), "headline": None}
            for e in (raw.get("alertsEvidence") or [])
        ],
        "_raw": raw,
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
        demo_data_path: str = "./demo_data/secureworks",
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
            subject = data.get("currentSubject") or {}
            return {
                "status": "ok",
                "mode": "live",
                "region": self.region,
                "user_id": subject.get("id"),
                "email": subject.get("id"),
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

        page_size = min(limit, 100)
        offset = 0
        all_alerts: list[dict] = []
        while True:
            in_arg: dict[str, Any] = {
                "cql_query": _build_alerts_cql(start_time, end_time),
                "limit": page_size,
                "offset": offset,
            }
            data = self.graphql_query(ALERTS_QUERY, {"in": in_arg})
            container = ((data.get("alertsServiceSearch") or {}).get("alerts") or {})
            page = container.get("list") or []
            all_alerts.extend(_normalize_alert(a) for a in page)
            # Taegis does not reliably populate next_offset (often returns 0),
            # so advance the offset manually by the page size.
            if not page or len(page) < page_size or len(all_alerts) >= limit:
                break
            offset += page_size
        return all_alerts[:limit]

    def search_detections(
        self,
        cql_query: str,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Run a native Taegis detection search and return normalized alerts.

        This is used by threat hunts after query translation. The query is sent
        to Secureworks' `alertsServiceSearch` endpoint, so detections are found
        in Taegis first and then ingested locally for HUNTER correlation.
        """
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return self._load_demo_file("alerts.json")[:limit]

        query = (cql_query or "").strip()
        if not query:
            return []

        page_size = min(max(limit, 1), 100)
        offset = 0
        all_alerts: list[dict] = []
        while True:
            in_arg: dict[str, Any] = {
                "cql_query": query,
                "limit": page_size,
                "offset": offset,
            }
            data = self.graphql_query(ALERTS_QUERY, {"in": in_arg})
            container = ((data.get("alertsServiceSearch") or {}).get("alerts") or {})
            page = container.get("list") or []
            all_alerts.extend(_normalize_alert(a) for a in page)
            if not page or len(page) < page_size or len(all_alerts) >= limit:
                break
            offset += page_size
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

        per_page = min(limit, 100)
        page = 1
        all_investigations: list[dict] = []
        while True:
            args = {
                "cql": _build_investigations_cql(start_time, end_time),
                "page": page,
                "perPage": per_page,
            }
            data = self.graphql_query(INVESTIGATIONS_QUERY, {"arguments": args})
            container = data.get("investigationsV2") or {}
            page_items = container.get("investigations") or []
            all_investigations.extend(_normalize_investigation(i) for i in page_items)
            if not page_items or len(page_items) < per_page or len(all_investigations) >= limit:
                break
            page += 1
        return all_investigations[:limit]

    def get_investigation_by_id(self, investigation_id: str) -> dict[str, Any] | None:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            investigations = self._load_demo_file("investigations.json")
            return next((i for i in investigations if str(i.get("id")) == investigation_id), None)
        data = self.graphql_query(
            INVESTIGATION_DETAILS_QUERY,
            {"arguments": {"id": investigation_id}},
        )
        raw = data.get("investigationV2")
        return _normalize_investigation(raw) if raw else None

    # ------------------------------------------------------------------
    # Entities / observables
    # ------------------------------------------------------------------
    # The current Taegis schema no longer exposes standalone entitiesSearch /
    # observableSearch queries — entities are embedded inside alerts (see
    # Alert2.key_entities / source_entities / target_entities). These methods
    # are kept as no-ops so legacy callers don't break; the mapper extracts
    # observable values from alert descriptions instead.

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
        return []

    def search_observable(self, value: str) -> dict[str, Any] | None:
        if self.mode == "demo":
            self._ensure_demo_allowed()
            return {"value": value, "malicious": True, "confidence": 80}
        return None


def build_client_from_config(
    config: Any,
    demo_data_path: str = "./demo_data/secureworks",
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
