from __future__ import annotations

import requests

from backend.config import settings


class CortexClientError(RuntimeError):
    pass


class CortexClient:
    def __init__(self, api_key: str | None = None) -> None:
        self.base_url = settings.cortex_url.rstrip("/")
        self.api_key = str(api_key or settings.thehive_api_key or "").strip()
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "HUNTER-Cortex-Client/0.1",
            }
        )
        if self.api_key:
            self.session.headers["Authorization"] = f"Bearer {self.api_key}"

    def health(self) -> dict:
        response = self.session.get(f"{self.base_url}/api/status", timeout=10)
        return {"status_code": response.status_code, "ok": response.status_code < 500}

    def analyzers(self) -> list[dict]:
        response = self.session.get(f"{self.base_url}/api/analyzer", timeout=20)
        if response.status_code >= 400:
            raise CortexClientError(f"Cortex analyzer list failed ({response.status_code}): {response.text[:300]}")
        payload = response.json()
        return payload if isinstance(payload, list) else []

    def run_analyzer(self, analyzer_id: str, *, data: str, data_type: str, tlp: int = 2) -> dict:
        payload = {"data": data, "dataType": data_type, "tlp": tlp}
        response = self.session.post(
            f"{self.base_url}/api/analyzer/{analyzer_id}/run",
            json=payload,
            timeout=30,
        )
        if response.status_code >= 400:
            raise CortexClientError(f"Cortex analyzer run failed ({response.status_code}): {response.text[:300]}")
        return response.json()


def cortex_health() -> dict:
    return CortexClient().health()
