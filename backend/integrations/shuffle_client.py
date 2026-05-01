from __future__ import annotations

import requests

from backend.config import settings


class ShuffleClientError(RuntimeError):
    pass


class ShuffleClient:
    def __init__(self, api_key: str | None = None) -> None:
        if not settings.shuffle_url:
            raise ShuffleClientError("SHUFFLE_URL is not configured.")
        self.base_url = settings.shuffle_url.rstrip("/")
        self.api_key = str(api_key or "").strip()
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "HUNTER-Shuffle-Client/0.1",
            }
        )
        if self.api_key:
            self.session.headers["Authorization"] = f"Bearer {self.api_key}"

    def health(self) -> dict:
        response = self.session.get(f"{self.base_url}/api/v1/health", timeout=10)
        return {"status_code": response.status_code, "ok": response.status_code < 500}

    def trigger_webhook(self, webhook_path: str, payload: dict) -> dict:
        path = webhook_path if webhook_path.startswith("/") else f"/{webhook_path}"
        response = self.session.post(f"{self.base_url}{path}", json=payload, timeout=30)
        if response.status_code >= 400:
            raise ShuffleClientError(f"Shuffle webhook failed ({response.status_code}): {response.text[:300]}")
        try:
            return response.json()
        except ValueError:
            return {"status": "accepted", "body": response.text}


def trigger_shuffle_webhook(webhook_path: str, payload: dict, api_key: str | None = None) -> dict:
    return ShuffleClient(api_key=api_key).trigger_webhook(webhook_path, payload)
