"""Connector authentication and secret handling."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

import requests

from backend.connectors.errors import ConnectorAuthError, ConnectorSecretError
from backend.integrations.vault_client import read_secret

_SECRET_KEYS = ("api_key", "token", "bearer_token", "access_token", "password", "client_secret")


def mask_secret(value: str | None) -> str | None:
    if not value:
        return value
    if len(value) <= 8:
        return "********"
    return f"{value[:4]}********{value[-4:]}"


def mask_mapping(data: dict[str, Any]) -> dict[str, Any]:
    masked = {}
    for key, value in data.items():
        if any(secret_key in key.lower() for secret_key in _SECRET_KEYS):
            masked[key] = mask_secret(str(value)) if value is not None else None
        else:
            masked[key] = value
    return masked


@dataclass
class RequestAuth:
    headers: dict[str, str]
    auth: tuple[str, str] | None = None


class ConnectorAuthHandler:
    def __init__(
        self,
        *,
        auth_type: str,
        vault_path: str | None = None,
        token_url: str | None = None,
        oauth_grant_type: str | None = None,
        headers_config: dict[str, Any] | None = None,
        fallback_secret: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> None:
        self.auth_type = (auth_type or "NO_AUTH").upper()
        self.vault_path = vault_path
        self.token_url = token_url
        self.oauth_grant_type = oauth_grant_type or "client_credentials"
        self.headers_config = headers_config or {}
        self.fallback_secret = fallback_secret or {}
        self.timeout = timeout
        self._oauth_token: str | None = None

    def load_secret(self) -> dict[str, Any]:
        if self.auth_type == "NO_AUTH":
            return {}
        if self.vault_path:
            try:
                return read_secret(self.vault_path) or {}
            except Exception as exc:
                if self.fallback_secret:
                    return self.fallback_secret
                raise ConnectorSecretError("Connector credentials are missing or invalid") from exc
        if self.fallback_secret:
            return self.fallback_secret
        raise ConnectorSecretError("Connector credentials are missing or invalid")

    def build(self) -> RequestAuth:
        secret = self.load_secret()
        headers: dict[str, str] = {}

        if self.auth_type == "NO_AUTH":
            return RequestAuth(headers=headers)

        if self.auth_type == "API_KEY_HEADER":
            header_name = self.headers_config.get("header_name") or self.headers_config.get("api_key_header") or "X-API-Key"
            key_name = self.headers_config.get("secret_key") or "api_key"
            api_key = secret.get(key_name) or secret.get("api_key")
            if not api_key:
                raise ConnectorAuthError("Connector credentials are missing or invalid")
            prefix = self.headers_config.get("prefix")
            headers[header_name] = f"{prefix} {api_key}" if prefix else str(api_key)
            return RequestAuth(headers=headers)

        if self.auth_type == "BEARER_TOKEN":
            token = secret.get("bearer_token") or secret.get("token") or secret.get("access_token")
            if not token:
                raise ConnectorAuthError("Connector credentials are missing or invalid")
            headers["Authorization"] = f"Bearer {token}"
            return RequestAuth(headers=headers)

        if self.auth_type == "BASIC_AUTH":
            username = secret.get("username") or secret.get("client_id")
            password = secret.get("password") or secret.get("client_secret")
            if not username or not password:
                raise ConnectorAuthError("Connector credentials are missing or invalid")
            return RequestAuth(headers=headers, auth=(str(username), str(password)))

        if self.auth_type == "OAUTH2_CLIENT_CREDENTIALS":
            headers["Authorization"] = f"Bearer {self._get_oauth_token(secret)}"
            return RequestAuth(headers=headers)

        if self.auth_type == "CUSTOM_HEADERS":
            for header_name, configured_value in self.headers_config.items():
                if isinstance(configured_value, str) and configured_value.startswith("secret:"):
                    secret_key = configured_value.split(":", 1)[1]
                    value = secret.get(secret_key)
                    if value is None:
                        raise ConnectorAuthError("Connector credentials are missing or invalid")
                    headers[header_name] = str(value)
                else:
                    headers[header_name] = str(configured_value)
            return RequestAuth(headers=headers)

        raise ConnectorAuthError(f"Unsupported connector auth type: {self.auth_type}")

    def _get_oauth_token(self, secret: dict[str, Any]) -> str:
        if self._oauth_token:
            return self._oauth_token
        if not self.token_url:
            raise ConnectorAuthError("OAuth2 token_url is required")
        client_id = secret.get("client_id")
        client_secret = secret.get("client_secret")
        if not client_id or not client_secret:
            raise ConnectorAuthError("Connector credentials are missing or invalid")
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        response = requests.post(
            self.token_url,
            data={"grant_type": self.oauth_grant_type},
            headers={"Authorization": f"Basic {basic}"},
            timeout=self.timeout,
        )
        if response.status_code >= 400:
            raise ConnectorAuthError("Connector credentials are missing or invalid")
        token = response.json().get("access_token")
        if not token:
            raise ConnectorAuthError("OAuth2 token response did not include access_token")
        self._oauth_token = str(token)
        return self._oauth_token
