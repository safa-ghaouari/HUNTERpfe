"""Groq async chat client for the HUNTER Assistant (SOC analyst chat).

This module is the *only* path through which the HUNTER Assistant talks to
Groq + Llama 3.3 70B Versatile. It is intentionally isolated from the
existing Ollama integration: Ollama is unaffected, and a Groq failure is
NEVER routed to Ollama as a fallback. On any Groq failure the caller is
expected to surface the controlled error message:

    "Groq assistant is currently unavailable. Please try again later."

Public surface:
    GroqClient.stream_chat(messages, *, request_id=None) -> AsyncIterator[str]
    GroqClient.complete_chat(messages, *, request_id=None) -> str
    GroqUnavailableError              # raised on any controlled failure
    USER_FACING_UNAVAILABLE_MESSAGE   # the exact string to show to analysts
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Sequence
from typing import Any

import httpx

from backend.config import settings

logger = logging.getLogger("hunter.groq")

USER_FACING_UNAVAILABLE_MESSAGE = (
    "Groq assistant is currently unavailable. Please try again later."
)


class GroqUnavailableError(RuntimeError):
    """Raised when the Groq backend cannot serve a request.

    Carries an internal `reason` (for logs / debugging) and exposes a
    user-safe message via `user_message` that callers should forward to
    the SOC analyst verbatim.
    """

    def __init__(self, reason: str, *, status_code: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status_code = status_code
        self.user_message = USER_FACING_UNAVAILABLE_MESSAGE


ChatMessage = dict[str, str]


class GroqClient:
    """Thin async wrapper around the Groq OpenAI-compatible chat API.

    Uses httpx to avoid pulling in an extra SDK — httpx is already a
    backend dependency. All requests are tagged with a `request_id` that
    appears in every log line so failures can be traced end-to-end.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: int | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        enabled: bool | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.groq_api_key
        self._base_url = (base_url or settings.groq_api_base_url).rstrip("/")
        self._model = model or settings.groq_model
        self._timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else settings.groq_timeout_seconds
        )
        self._max_tokens = max_tokens if max_tokens is not None else settings.groq_max_tokens
        self._temperature = (
            temperature if temperature is not None else settings.groq_temperature
        )
        self._enabled = enabled if enabled is not None else settings.groq_enabled

    # ------------------------------------------------------------------
    # Configuration helpers
    # ------------------------------------------------------------------
    @property
    def model(self) -> str:
        return self._model

    @property
    def is_configured(self) -> bool:
        return bool(self._enabled and self._api_key)

    def _ensure_configured(self, request_id: str) -> None:
        if not self._enabled:
            logger.warning(
                "groq_request_blocked",
                extra={
                    "request_id": request_id,
                    "reason": "groq_disabled",
                    "model": self._model,
                },
            )
            raise GroqUnavailableError("groq_disabled")
        if not self._api_key:
            logger.warning(
                "groq_request_blocked",
                extra={
                    "request_id": request_id,
                    "reason": "missing_api_key",
                    "model": self._model,
                },
            )
            raise GroqUnavailableError("missing_api_key")

    def _build_payload(self, messages: Sequence[ChatMessage], *, stream: bool) -> dict[str, Any]:
        return {
            "model": self._model,
            "messages": list(messages),
            "max_tokens": self._max_tokens,
            "temperature": self._temperature,
            "stream": stream,
        }

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    # ------------------------------------------------------------------
    # Public: streaming
    # ------------------------------------------------------------------
    async def stream_chat(
        self,
        messages: Sequence[ChatMessage],
        *,
        request_id: str | None = None,
    ) -> AsyncIterator[str]:
        """Stream the assistant response token-by-token.

        Yields plain text deltas as they arrive from Groq. Callers can
        wrap each delta into an SSE frame. Raises GroqUnavailableError
        for any controlled failure (missing key, timeout, rate limit,
        connection issue, malformed response).
        """
        rid = request_id or str(uuid.uuid4())
        self._ensure_configured(rid)
        payload = self._build_payload(messages, stream=True)
        url = f"{self._base_url}/chat/completions"
        start = time.monotonic()
        first_token_at: float | None = None
        chunks_seen = 0

        try:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as http:
                async with http.stream("POST", url, headers=self._headers(), json=payload) as resp:
                    if resp.status_code == 429:
                        logger.warning(
                            "groq_rate_limited",
                            extra={"request_id": rid, "model": self._model, "status": 429},
                        )
                        raise GroqUnavailableError("rate_limited", status_code=429)
                    if resp.status_code >= 400:
                        body = (await resp.aread()).decode("utf-8", errors="replace")[:500]
                        logger.error(
                            "groq_http_error",
                            extra={
                                "request_id": rid,
                                "model": self._model,
                                "status": resp.status_code,
                                "body": body,
                            },
                        )
                        raise GroqUnavailableError(
                            f"http_{resp.status_code}", status_code=resp.status_code
                        )

                    async for raw_line in resp.aiter_lines():
                        if not raw_line:
                            continue
                        if not raw_line.startswith("data:"):
                            continue
                        data = raw_line[len("data:") :].strip()
                        if not data or data == "[DONE]":
                            if data == "[DONE]":
                                break
                            continue
                        try:
                            event = json.loads(data)
                        except json.JSONDecodeError:
                            logger.warning(
                                "groq_invalid_chunk",
                                extra={"request_id": rid, "chunk": data[:200]},
                            )
                            continue
                        delta = _extract_delta_content(event)
                        if not delta:
                            continue
                        if first_token_at is None:
                            first_token_at = time.monotonic()
                        chunks_seen += 1
                        yield delta
        except httpx.TimeoutException as exc:
            logger.error(
                "groq_timeout",
                extra={
                    "request_id": rid,
                    "model": self._model,
                    "timeout_seconds": self._timeout_seconds,
                    "error": str(exc),
                },
            )
            raise GroqUnavailableError("timeout") from exc
        except httpx.HTTPError as exc:
            logger.error(
                "groq_connection_error",
                extra={"request_id": rid, "model": self._model, "error": str(exc)},
            )
            raise GroqUnavailableError("connection_error") from exc

        total_ms = int((time.monotonic() - start) * 1000)
        ttft_ms = (
            int((first_token_at - start) * 1000) if first_token_at is not None else None
        )
        logger.info(
            "groq_stream_complete",
            extra={
                "request_id": rid,
                "model": self._model,
                "status": "ok",
                "latency_ms": total_ms,
                "time_to_first_token_ms": ttft_ms,
                "chunks": chunks_seen,
            },
        )

    # ------------------------------------------------------------------
    # Public: non-streaming
    # ------------------------------------------------------------------
    async def complete_chat(
        self,
        messages: Sequence[ChatMessage],
        *,
        request_id: str | None = None,
    ) -> str:
        """Non-streaming single-shot completion — used for tests and
        admin tooling that does not need SSE.
        """
        rid = request_id or str(uuid.uuid4())
        self._ensure_configured(rid)
        payload = self._build_payload(messages, stream=False)
        url = f"{self._base_url}/chat/completions"
        start = time.monotonic()

        try:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as http:
                resp = await http.post(url, headers=self._headers(), json=payload)
        except httpx.TimeoutException as exc:
            logger.error(
                "groq_timeout",
                extra={
                    "request_id": rid,
                    "model": self._model,
                    "timeout_seconds": self._timeout_seconds,
                    "error": str(exc),
                },
            )
            raise GroqUnavailableError("timeout") from exc
        except httpx.HTTPError as exc:
            logger.error(
                "groq_connection_error",
                extra={"request_id": rid, "model": self._model, "error": str(exc)},
            )
            raise GroqUnavailableError("connection_error") from exc

        latency_ms = int((time.monotonic() - start) * 1000)
        if resp.status_code == 429:
            logger.warning(
                "groq_rate_limited",
                extra={"request_id": rid, "model": self._model, "status": 429},
            )
            raise GroqUnavailableError("rate_limited", status_code=429)
        if resp.status_code >= 400:
            logger.error(
                "groq_http_error",
                extra={
                    "request_id": rid,
                    "model": self._model,
                    "status": resp.status_code,
                    "body": resp.text[:500],
                },
            )
            raise GroqUnavailableError(
                f"http_{resp.status_code}", status_code=resp.status_code
            )

        try:
            data = resp.json()
        except ValueError as exc:
            logger.error(
                "groq_invalid_response",
                extra={"request_id": rid, "body": resp.text[:500]},
            )
            raise GroqUnavailableError("invalid_response") from exc

        choices = data.get("choices") or []
        if not choices:
            logger.error(
                "groq_invalid_response",
                extra={"request_id": rid, "reason": "no_choices", "body": str(data)[:500]},
            )
            raise GroqUnavailableError("invalid_response")
        message = (choices[0].get("message") or {}).get("content")
        if not isinstance(message, str):
            logger.error(
                "groq_invalid_response",
                extra={"request_id": rid, "reason": "no_message_content"},
            )
            raise GroqUnavailableError("invalid_response")

        logger.info(
            "groq_complete",
            extra={
                "request_id": rid,
                "model": self._model,
                "status": "ok",
                "latency_ms": latency_ms,
                "response_chars": len(message),
            },
        )
        return message


def _extract_delta_content(event: dict[str, Any]) -> str:
    """Pull the incremental text out of a Groq streaming chunk.

    Groq returns OpenAI-style chunks: choices[0].delta.content. Returns
    an empty string for control frames (role-only deltas, tool calls).
    """
    choices = event.get("choices") or []
    if not choices:
        return ""
    delta = choices[0].get("delta") or {}
    content = delta.get("content")
    return content if isinstance(content, str) else ""


def get_groq_client() -> GroqClient:
    """FastAPI dependency factory — returns a fresh client per request.

    Cheap to construct (no network I/O until a call is made) so we do
    not bother caching across requests.
    """
    return GroqClient()
