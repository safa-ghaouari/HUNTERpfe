"""Tests for the HUNTER Assistant (Groq + Llama 3.3 70B SOC chat).

Covers:
  - GroqClient: missing key, disabled flag, 429 rate limit, timeout,
    connection error, malformed response, successful non-streaming
    completion, successful streaming completion.
  - Context retriever: message hint extraction (CVE, UUID, IP, hash).
  - System prompt: persona + context block assembly.
  - Chat router: stream endpoint persists turns, history list/get,
    feedback create/update, admin-only RBAC, controlled Groq-down
    error message reaches the SSE stream.
"""

from __future__ import annotations

import json
import uuid
from typing import AsyncIterator
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from backend.services.groq_client import (
    GroqClient,
    GroqUnavailableError,
    USER_FACING_UNAVAILABLE_MESSAGE,
)
from backend.services.hunter_assistant.context_retrieval import (
    ContextFilters,
    extract_message_hints,
)
from backend.services.hunter_assistant.system_prompt import (
    HUNTER_ASSISTANT_SYSTEM_PROMPT,
    build_system_messages,
)


# ---------------------------------------------------------------------------
# GroqClient — configuration guards
# ---------------------------------------------------------------------------


class TestGroqClientConfiguration:
    @pytest.mark.asyncio
    async def test_missing_api_key_raises_unavailable(self):
        client = GroqClient(api_key=None, enabled=True)
        with pytest.raises(GroqUnavailableError) as exc:
            await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "missing_api_key"
        assert exc.value.user_message == USER_FACING_UNAVAILABLE_MESSAGE

    @pytest.mark.asyncio
    async def test_disabled_flag_raises_unavailable(self):
        client = GroqClient(api_key="sk-fake", enabled=False)
        with pytest.raises(GroqUnavailableError) as exc:
            await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "groq_disabled"


# ---------------------------------------------------------------------------
# GroqClient — non-streaming path
# ---------------------------------------------------------------------------


def _mock_async_client(post_response=None, *, raises: Exception | None = None):
    """Patch httpx.AsyncClient with a context-manager that returns one
    pre-baked response (or raises a transport error)."""
    instance = MagicMock()
    if raises is not None:
        instance.post = AsyncMock(side_effect=raises)
    else:
        instance.post = AsyncMock(return_value=post_response)
    instance.__aenter__ = AsyncMock(return_value=instance)
    instance.__aexit__ = AsyncMock(return_value=None)
    return instance


class TestGroqClientComplete:
    @pytest.mark.asyncio
    async def test_successful_completion(self):
        body = {
            "choices": [{"message": {"role": "assistant", "content": "hello"}}]
        }
        response = MagicMock(spec=httpx.Response)
        response.status_code = 200
        response.json = MagicMock(return_value=body)
        response.text = json.dumps(body)

        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_mock_async_client(post_response=response),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            result = await client.complete_chat([{"role": "user", "content": "hi"}])
        assert result == "hello"

    @pytest.mark.asyncio
    async def test_429_returns_rate_limited(self):
        response = MagicMock(spec=httpx.Response)
        response.status_code = 429
        response.text = "rate limit"

        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_mock_async_client(post_response=response),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            with pytest.raises(GroqUnavailableError) as exc:
                await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "rate_limited"
        assert exc.value.status_code == 429

    @pytest.mark.asyncio
    async def test_timeout_returns_unavailable(self):
        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_mock_async_client(raises=httpx.TimeoutException("slow")),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            with pytest.raises(GroqUnavailableError) as exc:
                await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "timeout"

    @pytest.mark.asyncio
    async def test_connection_error_returns_unavailable(self):
        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_mock_async_client(raises=httpx.ConnectError("nope")),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            with pytest.raises(GroqUnavailableError) as exc:
                await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "connection_error"

    @pytest.mark.asyncio
    async def test_invalid_json_returns_unavailable(self):
        response = MagicMock(spec=httpx.Response)
        response.status_code = 200
        response.json = MagicMock(side_effect=ValueError("not json"))
        response.text = "not-json"

        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_mock_async_client(post_response=response),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            with pytest.raises(GroqUnavailableError) as exc:
                await client.complete_chat([{"role": "user", "content": "hi"}])
        assert exc.value.reason == "invalid_response"


# ---------------------------------------------------------------------------
# GroqClient — streaming path
# ---------------------------------------------------------------------------


class _FakeStreamResponse:
    def __init__(self, lines, status_code=200):
        self.status_code = status_code
        self._lines = lines

    async def aiter_lines(self):
        for line in self._lines:
            yield line

    async def aread(self):
        return b""

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return None


class _FakeAsyncHttp:
    def __init__(self, response):
        self._response = response

    def stream(self, method, url, **kwargs):
        return self._response

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return None


class TestGroqClientStream:
    @pytest.mark.asyncio
    async def test_stream_yields_deltas(self):
        chunk_a = json.dumps({"choices": [{"delta": {"content": "Hel"}}]})
        chunk_b = json.dumps({"choices": [{"delta": {"content": "lo"}}]})
        lines = [f"data: {chunk_a}", f"data: {chunk_b}", "data: [DONE]"]
        response = _FakeStreamResponse(lines)

        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_FakeAsyncHttp(response),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            collected = []
            async for delta in client.stream_chat(
                [{"role": "user", "content": "hi"}]
            ):
                collected.append(delta)
        assert collected == ["Hel", "lo"]

    @pytest.mark.asyncio
    async def test_stream_429_raises_rate_limited(self):
        response = _FakeStreamResponse([], status_code=429)
        with patch(
            "backend.services.groq_client.httpx.AsyncClient",
            return_value=_FakeAsyncHttp(response),
        ):
            client = GroqClient(api_key="sk-fake", enabled=True)
            with pytest.raises(GroqUnavailableError) as exc:
                async for _ in client.stream_chat(
                    [{"role": "user", "content": "hi"}]
                ):
                    pass
        assert exc.value.reason == "rate_limited"


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------


class TestSystemPrompt:
    def test_persona_always_first(self):
        messages = build_system_messages(None)
        assert messages[0]["role"] == "system"
        assert messages[0]["content"] == HUNTER_ASSISTANT_SYSTEM_PROMPT
        assert len(messages) == 1

    def test_context_block_appended_when_provided(self):
        messages = build_system_messages("alert 123 sev=high")
        assert len(messages) == 2
        assert messages[1]["role"] == "system"
        assert "stored platform data" in messages[1]["content"]
        assert "alert 123 sev=high" in messages[1]["content"]

    def test_empty_context_block_ignored(self):
        messages = build_system_messages("   \n  ")
        assert len(messages) == 1


# ---------------------------------------------------------------------------
# Context retrieval helpers
# ---------------------------------------------------------------------------


class TestExtractMessageHints:
    def test_extracts_cve_ids(self):
        hints = extract_message_hints("Check cve-2024-1234 on host01")
        assert "CVE-2024-1234" in hints.cve_ids

    def test_extracts_uuid(self):
        ref = uuid.uuid4()
        hints = extract_message_hints(f"look at alert {ref}")
        assert ref in hints.uuids

    def test_extracts_ip_and_domain(self):
        hints = extract_message_hints("seeing 10.0.0.5 talk to evil.example.com")
        assert "10.0.0.5" in hints.ioc_values
        assert "evil.example.com" in hints.ioc_values

    def test_extracts_hash(self):
        h = "a" * 64
        hints = extract_message_hints(f"hash is {h}")
        assert h in hints.ioc_values

    def test_empty_message_returns_empty_hints(self):
        hints = extract_message_hints("")
        assert hints.cve_ids == []
        assert hints.uuids == []
        assert hints.ioc_values == []


class TestContextFilters:
    def test_from_payload_parses_time_token(self):
        filters = ContextFilters.from_payload(
            {"client_id": str(uuid.uuid4()), "severity": "HIGH", "time_range": "24h"}
        )
        assert filters.severity == "high"
        assert filters.time_range_hours == 24
        assert filters.client_id is not None

    def test_from_payload_handles_day_token(self):
        filters = ContextFilters.from_payload({"time_range": "7d"})
        assert filters.time_range_hours == 24 * 7

    def test_from_payload_empty(self):
        filters = ContextFilters.from_payload(None)
        assert filters.client_id is None
        assert filters.severity is None
        assert filters.time_range_hours is None


# ---------------------------------------------------------------------------
# Chat router — integration
# ---------------------------------------------------------------------------


def _install_fake_groq(stream_fn):
    """Register a fake GroqClient in app.dependency_overrides so the
    chat router uses it instead of constructing a real client. Returns
    a callable that removes the override.
    """
    from backend.main import app
    from backend.services.groq_client import get_groq_client

    fake = MagicMock(model="llama-3.3-70b-versatile")
    fake.stream_chat = stream_fn
    app.dependency_overrides[get_groq_client] = lambda: fake

    def _remove():
        app.dependency_overrides.pop(get_groq_client, None)

    return _remove


@pytest.mark.asyncio
async def test_stream_endpoint_persists_turns(client, auth_headers, admin_user):
    async def fake_stream(*args, **kwargs) -> AsyncIterator[str]:
        for piece in ["Hel", "lo"]:
            yield piece

    remove_override = _install_fake_groq(fake_stream)
    try:
        response = await client.post(
            "/hunter/chat/stream",
            headers=auth_headers,
            json={"message": "hello"},
        )
        assert response.status_code == 200
        body = response.text
        assert "event: meta" in body
        assert "event: token" in body
        assert "event: done" in body
        assert "Hel" in body and "lo" in body

        convos = await client.get(
            "/hunter/chat/conversations", headers=auth_headers
        )
        assert convos.status_code == 200
        items = convos.json()
        assert len(items) == 1
        assert items[0]["message_count"] == 2

        convo_id = items[0]["id"]
        detail = await client.get(
            f"/hunter/chat/conversations/{convo_id}", headers=auth_headers
        )
        assert detail.status_code == 200
        transcript = detail.json()
        roles = [m["role"] for m in transcript["messages"]]
        assert roles == ["user", "assistant"]
        assistant_msg = transcript["messages"][1]
        assert "Hello".lower() in assistant_msg["content"].lower()
    finally:
        remove_override()


@pytest.mark.asyncio
async def test_stream_endpoint_returns_controlled_error_when_groq_fails(
    client, auth_headers
):
    async def fake_stream(*args, **kwargs) -> AsyncIterator[str]:
        raise GroqUnavailableError("rate_limited", status_code=429)
        yield  # pragma: no cover — never reached

    remove_override = _install_fake_groq(fake_stream)
    try:
        response = await client.post(
            "/hunter/chat/stream",
            headers=auth_headers,
            json={"message": "trigger failure"},
        )
    finally:
        remove_override()

    assert response.status_code == 200
    assert "event: error" in response.text
    assert USER_FACING_UNAVAILABLE_MESSAGE in response.text
    assert "event: done" not in response.text


@pytest.mark.asyncio
async def test_chat_endpoints_reject_unauthenticated(client):
    resp = await client.post("/hunter/chat/stream", json={"message": "hi"})
    assert resp.status_code == 401
    resp = await client.get("/hunter/chat/conversations")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_chat_endpoints_reject_client_role(client, db_session):
    from backend.auth.jwt import create_access_token
    from backend.auth.password import get_password_hash
    from backend.models.client import Client
    from backend.models.user import User, UserRole

    customer = Client(name="acme", api_key_vault_path="secret/clients/acme")
    db_session.add(customer)
    await db_session.flush()
    portal_user = User(
        email="cli@hunter.test",
        hashed_password=get_password_hash("Pw!2345"),
        role=UserRole.CLIENT,
        client_id=customer.id,
    )
    db_session.add(portal_user)
    await db_session.commit()
    await db_session.refresh(portal_user)
    token = create_access_token(portal_user.id, portal_user.role.value, str(customer.id))
    headers = {"Authorization": f"Bearer {token}"}

    resp = await client.get("/hunter/chat/conversations", headers=headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_feedback_create_and_update(client, auth_headers, db_session, admin_user):
    from backend.models.hunter_chat import (
        ChatConversation,
        ChatMessage,
        ChatRole,
    )

    convo = ChatConversation(user_id=admin_user.id, title="t", model="m")
    db_session.add(convo)
    await db_session.flush()
    assistant_msg = ChatMessage(
        conversation_id=convo.id,
        role=ChatRole.ASSISTANT,
        content="some answer",
    )
    db_session.add(assistant_msg)
    await db_session.commit()
    await db_session.refresh(assistant_msg)

    resp = await client.post(
        f"/hunter/chat/messages/{assistant_msg.id}/feedback",
        headers=auth_headers,
        json={"rating": "up"},
    )
    assert resp.status_code == 201
    assert resp.json()["rating"] == "up"

    resp = await client.post(
        f"/hunter/chat/messages/{assistant_msg.id}/feedback",
        headers=auth_headers,
        json={"rating": "down", "comment": "wrong"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["rating"] == "down"
    assert body["comment"] == "wrong"
