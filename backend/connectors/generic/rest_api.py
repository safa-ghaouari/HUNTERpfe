"""Configurable generic REST API connector."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any
from urllib.parse import urljoin

import requests

from backend.connectors.base import BaseConnector
from backend.connectors.errors import ConnectorConnectionError, ConnectorRateLimitError
from backend.connectors.mapping import extract_value
from backend.services.secrets import sanitize_error_message


class GenericRestConnector(BaseConnector):
    connector_key = "generic_rest"

    def test_connection(self) -> dict[str, Any]:
        target = self.connector.base_url
        if not target:
            return {"status": "error", "message": "Connector base_url is required"}
        try:
            auth = self.auth.build()
            response = requests.get(target, headers=auth.headers, auth=auth.auth, timeout=self.timeout)
        except Exception as exc:
            return {"status": "error", "message": sanitize_error_message(exc)}
        if response.status_code in {401, 403}:
            return {"status": "error", "message": "Connector credentials are missing or invalid"}
        if response.status_code == 429:
            return {"status": "error", "message": "Connector is rate limited"}
        if response.status_code >= 400:
            return {"status": "error", "message": f"Connector returned HTTP {response.status_code}"}
        return {"status": "ok", "message": "Connection successful"}

    def collect_data(
        self,
        data_type: str,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for endpoint in self.endpoints:
            if not endpoint.enabled or endpoint.data_type != data_type:
                continue
            records.extend(self._collect_endpoint(endpoint, start_time=start_time, end_time=end_time))
        return records

    def _collect_endpoint(
        self,
        endpoint: Any,
        *,
        start_time: datetime | None,
        end_time: datetime | None,
    ) -> list[dict[str, Any]]:
        url = self._endpoint_url(endpoint.path)
        query_params = self._render_template(endpoint.query_params or {}, start_time, end_time)
        body = self._render_template(endpoint.body_template or {}, start_time, end_time)
        pagination_type = (endpoint.pagination_type or "none").lower()
        pagination_config = endpoint.pagination_config or {}
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        page = int(pagination_config.get("start_page", 1))
        offset = int(pagination_config.get("start_offset", 0))
        next_url: str | None = None

        while True:
            current_url = next_url or url
            current_params = dict(query_params)
            if pagination_type == "page_limit":
                current_params[pagination_config.get("page_param", "page")] = page
                current_params[pagination_config.get("limit_param", "limit")] = pagination_config.get("limit", 100)
            elif pagination_type == "offset_limit":
                current_params[pagination_config.get("offset_param", "offset")] = offset
                current_params[pagination_config.get("limit_param", "limit")] = pagination_config.get("limit", 100)
            elif pagination_type == "cursor" and cursor:
                current_params[pagination_config.get("cursor_param", "cursor")] = cursor

            payload = self._request(endpoint.method, current_url, params=current_params, json_body=body or None)
            items = self._extract_items(payload, endpoint.response_data_path)
            collected.extend(items)

            if pagination_type == "none" or not items:
                break
            if pagination_type == "page_limit":
                if len(items) < int(pagination_config.get("limit", 100)):
                    break
                page += 1
            elif pagination_type == "offset_limit":
                if len(items) < int(pagination_config.get("limit", 100)):
                    break
                offset += int(pagination_config.get("limit", 100))
            elif pagination_type == "cursor":
                cursor = extract_value(payload, pagination_config.get("cursor_path", "$.next_cursor"))
                if not cursor:
                    break
            elif pagination_type == "next_url":
                next_url = extract_value(payload, pagination_config.get("next_url_path", "$.next"))
                if not next_url:
                    break
            else:
                break

            max_pages = pagination_config.get("max_pages")
            if max_pages and page > int(max_pages):
                break
        return collected

    def _request(self, method: str, url: str, *, params: dict[str, Any], json_body: dict[str, Any] | None) -> dict[str, Any]:
        auth = self.auth.build()
        method = method.upper()
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = requests.request(
                    method,
                    url,
                    params=params,
                    json=json_body if method in {"POST", "PUT", "PATCH"} else None,
                    headers=auth.headers,
                    auth=auth.auth,
                    timeout=self.timeout,
                )
                if response.status_code == 429:
                    if attempt < self.max_retries:
                        time.sleep(min(2 ** attempt, 30))
                        continue
                    raise ConnectorRateLimitError("Connector is rate limited")
                if response.status_code in {401, 403}:
                    raise ConnectorConnectionError("Connector credentials are missing or invalid")
                if response.status_code >= 400:
                    raise ConnectorConnectionError(f"Connector returned HTTP {response.status_code}")
                data = response.json()
                return data if isinstance(data, dict) else {"data": data}
            except ConnectorConnectionError:
                raise
            except Exception as exc:
                last_error = exc
                if attempt < self.max_retries:
                    time.sleep(min(2 ** attempt, 30))
                    continue
        safe_error = sanitize_error_message(last_error) if last_error else "Connector request failed"
        raise ConnectorConnectionError(safe_error)

    def _extract_items(self, payload: dict[str, Any], response_data_path: str | None) -> list[dict[str, Any]]:
        extracted = extract_value(payload, response_data_path or "$", payload)
        if isinstance(extracted, list):
            return [item for item in extracted if isinstance(item, dict)]
        if isinstance(extracted, dict):
            return [extracted]
        return []

    def _endpoint_url(self, path: str) -> str:
        base_url = (self.connector.base_url or "").rstrip("/") + "/"
        return urljoin(base_url, path.lstrip("/"))

    def _render_template(
        self,
        value: Any,
        start_time: datetime | None,
        end_time: datetime | None,
    ) -> Any:
        if isinstance(value, dict):
            return {k: self._render_template(v, start_time, end_time) for k, v in value.items()}
        if isinstance(value, list):
            return [self._render_template(v, start_time, end_time) for v in value]
        if isinstance(value, str):
            rendered = value
            if start_time:
                rendered = rendered.replace("{{start_time}}", start_time.isoformat())
            if end_time:
                rendered = rendered.replace("{{end_time}}", end_time.isoformat())
            return rendered
        return value
