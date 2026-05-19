"""HUNTER Assistant chat router — admin-only SOC analyst chat backed
by Groq + Llama 3.3 70B.

Endpoints (all mounted under /hunter/chat):
  POST   /hunter/chat/stream
            SSE stream of an assistant response.
  GET    /hunter/chat/conversations
            List the calling admin's conversations (newest first).
  GET    /hunter/chat/conversations/{conversation_id}
            Full transcript for one conversation.
  DELETE /hunter/chat/conversations/{conversation_id}
            Hard-delete a conversation (cascades to messages + feedback).
  POST   /hunter/chat/messages/{message_id}/feedback
            Record analyst thumbs-up / thumbs-down on an assistant turn.

SSE event format (Groq deltas wrapped per chunk):
  event: meta        data: {"conversation_id": "...", "user_message_id": "...",
                            "assistant_message_id": "...", "model": "..."}
  event: token       data: {"delta": "..."}                # repeated
  event: done        data: {"latency_ms": 1234}            # success only
  event: error       data: {"message": "Groq assistant is currently
                            unavailable. Please try again later.",
                            "reason": "rate_limited"}      # failure only

Ollama is not touched in any code path here; Groq failures return a
controlled error, never an Ollama fallback.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import require_admin_soc
from backend.db.database import AsyncSessionLocal, get_db_session
from backend.models.hunter_chat import (
    ChatConversation,
    ChatFeedbackRating,
    ChatMessage,
    ChatMessageFeedback,
    ChatRole,
)
from backend.models.user import User
from backend.schemas.hunter_chat import (
    ChatConversationRead,
    ChatConversationSummary,
    ChatFeedbackRead,
    ChatStreamRequest,
    FeedbackRequest,
)
from backend.services.groq_client import (
    GroqClient,
    GroqUnavailableError,
    USER_FACING_UNAVAILABLE_MESSAGE,
    get_groq_client,
)
from backend.services.hunter_assistant.context_retrieval import (
    ContextFilters,
    build_context_block,
)
from backend.services.hunter_assistant.system_prompt import build_system_messages

logger = logging.getLogger("hunter.assistant.router")

router = APIRouter(prefix="/hunter/chat", tags=["hunter-assistant"])

_HISTORY_TURN_LIMIT = 20  # last N turns fed back into Groq for context continuity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sse_event(event: str, data: dict) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode("utf-8")


async def _load_owned_conversation(
    session: AsyncSession, conversation_id: UUID, user: User
) -> ChatConversation:
    convo = await session.get(ChatConversation, conversation_id)
    if convo is None or convo.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        )
    return convo


def _derive_title(message: str) -> str:
    snippet = " ".join(message.strip().split())
    return snippet[:80] if snippet else "New chat"


async def _recent_turns_for_groq(
    session: AsyncSession, conversation_id: UUID
) -> list[dict[str, str]]:
    stmt = (
        select(ChatMessage)
        .where(ChatMessage.conversation_id == conversation_id)
        .order_by(ChatMessage.created_at.desc())
        .limit(_HISTORY_TURN_LIMIT)
    )
    rows = (await session.execute(stmt)).scalars().all()
    ordered = list(reversed(rows))
    history: list[dict[str, str]] = []
    for m in ordered:
        if m.role == ChatRole.SYSTEM:
            continue
        if m.role == ChatRole.ASSISTANT and m.error_reason:
            # Failed turns are not replayed back to the model.
            continue
        history.append({"role": m.role.value, "content": m.content})
    return history


# ---------------------------------------------------------------------------
# POST /hunter/chat/stream
# ---------------------------------------------------------------------------

@router.post("/stream")
async def stream_chat(
    payload: ChatStreamRequest,
    current_user: User = Depends(require_admin_soc),
    session: AsyncSession = Depends(get_db_session),
    groq: GroqClient = Depends(get_groq_client),
) -> StreamingResponse:
    """Stream a HUNTER Assistant response via Server-Sent Events.

    Persistence is performed inside the generator (using a fresh session)
    so that records survive even if the analyst disconnects mid-stream.
    """

    filters = ContextFilters.from_payload(
        payload.context_filters.model_dump() if payload.context_filters else None
    )

    # 1. Locate or create the conversation, then persist the user turn.
    if payload.conversation_id is not None:
        convo = await _load_owned_conversation(
            session, payload.conversation_id, current_user
        )
    else:
        convo = ChatConversation(
            user_id=current_user.id,
            title=_derive_title(payload.message),
            model=groq.model,
            context_filters=payload.context_filters.model_dump()
            if payload.context_filters
            else None,
        )
        session.add(convo)
        await session.flush()

    user_msg = ChatMessage(
        conversation_id=convo.id,
        role=ChatRole.USER,
        content=payload.message,
    )
    session.add(user_msg)
    convo.updated_at = datetime.now(tz=timezone.utc)
    await session.commit()
    await session.refresh(convo)
    await session.refresh(user_msg)

    # 2. Build the model call payload.
    context_block = await build_context_block(
        session, message=payload.message, filters=filters
    )
    system_messages = build_system_messages(context_block)
    history = await _recent_turns_for_groq(session, convo.id)
    model_messages = system_messages + history

    conversation_id = convo.id
    user_message_id = user_msg.id
    assistant_message_id = uuid.uuid4()
    model_name = groq.model
    request_id = str(uuid.uuid4())

    async def event_stream() -> AsyncIterator[bytes]:
        yield _sse_event(
            "meta",
            {
                "conversation_id": str(conversation_id),
                "user_message_id": str(user_message_id),
                "assistant_message_id": str(assistant_message_id),
                "model": model_name,
            },
        )

        chunks: list[str] = []
        start = time.monotonic()
        failure_reason: str | None = None

        try:
            async for delta in groq.stream_chat(
                model_messages, request_id=request_id
            ):
                if not delta:
                    continue
                chunks.append(delta)
                yield _sse_event("token", {"delta": delta})
        except GroqUnavailableError as exc:
            failure_reason = exc.reason
            logger.warning(
                "hunter_chat_groq_failure",
                extra={
                    "request_id": request_id,
                    "conversation_id": str(conversation_id),
                    "user_id": str(current_user.id),
                    "reason": exc.reason,
                },
            )
            yield _sse_event(
                "error",
                {
                    "message": USER_FACING_UNAVAILABLE_MESSAGE,
                    "reason": exc.reason,
                },
            )

        latency_ms = int((time.monotonic() - start) * 1000)
        assistant_content = "".join(chunks) if chunks else ""

        # 3. Persist the assistant turn in its own session so a
        #    mid-stream disconnect cannot corrupt anything.
        try:
            async with AsyncSessionLocal() as bg_session:
                bg_session.add(
                    ChatMessage(
                        id=assistant_message_id,
                        conversation_id=conversation_id,
                        role=ChatRole.ASSISTANT,
                        content=assistant_content
                        if failure_reason is None
                        else USER_FACING_UNAVAILABLE_MESSAGE,
                        context_summary=context_block or None,
                        latency_ms=latency_ms,
                        error_reason=failure_reason,
                    )
                )
                convo_bg = await bg_session.get(ChatConversation, conversation_id)
                if convo_bg is not None:
                    convo_bg.updated_at = datetime.now(tz=timezone.utc)
                await bg_session.commit()
        except Exception as exc:  # pragma: no cover — persistence guardrail
            logger.exception(
                "hunter_chat_persist_failed",
                extra={
                    "request_id": request_id,
                    "conversation_id": str(conversation_id),
                    "error": str(exc),
                },
            )

        if failure_reason is None:
            yield _sse_event("done", {"latency_ms": latency_ms})

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# History endpoints
# ---------------------------------------------------------------------------

@router.get(
    "/conversations",
    response_model=list[ChatConversationSummary],
    status_code=status.HTTP_200_OK,
)
async def list_conversations(
    current_user: User = Depends(require_admin_soc),
    session: AsyncSession = Depends(get_db_session),
) -> list[ChatConversationSummary]:
    msg_count = (
        select(func.count(ChatMessage.id))
        .where(ChatMessage.conversation_id == ChatConversation.id)
        .scalar_subquery()
    )
    stmt = (
        select(ChatConversation, msg_count.label("message_count"))
        .where(ChatConversation.user_id == current_user.id)
        .order_by(ChatConversation.updated_at.desc())
    )
    rows = (await session.execute(stmt)).all()
    return [
        ChatConversationSummary(
            id=convo.id,
            title=convo.title,
            model=convo.model,
            created_at=convo.created_at,
            updated_at=convo.updated_at,
            message_count=int(count or 0),
        )
        for convo, count in rows
    ]


@router.get(
    "/conversations/{conversation_id}",
    response_model=ChatConversationRead,
    status_code=status.HTTP_200_OK,
)
async def get_conversation(
    conversation_id: UUID,
    current_user: User = Depends(require_admin_soc),
    session: AsyncSession = Depends(get_db_session),
) -> ChatConversationRead:
    convo = await _load_owned_conversation(session, conversation_id, current_user)
    return ChatConversationRead.model_validate(convo)


@router.delete(
    "/conversations/{conversation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_conversation(
    conversation_id: UUID,
    current_user: User = Depends(require_admin_soc),
    session: AsyncSession = Depends(get_db_session),
):
    convo = await _load_owned_conversation(session, conversation_id, current_user)
    await session.delete(convo)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Feedback endpoint
# ---------------------------------------------------------------------------

@router.post(
    "/messages/{message_id}/feedback",
    response_model=ChatFeedbackRead,
    status_code=status.HTTP_201_CREATED,
)
async def submit_message_feedback(
    message_id: UUID,
    payload: FeedbackRequest,
    current_user: User = Depends(require_admin_soc),
    session: AsyncSession = Depends(get_db_session),
) -> ChatFeedbackRead:
    msg = await session.get(ChatMessage, message_id)
    if msg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found.",
        )
    convo = await session.get(ChatConversation, msg.conversation_id)
    if convo is None or convo.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found.",
        )
    if msg.role != ChatRole.ASSISTANT:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Feedback may only be attached to assistant messages.",
        )

    existing = (
        await session.execute(
            select(ChatMessageFeedback).where(
                ChatMessageFeedback.message_id == message_id
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.rating = ChatFeedbackRating(payload.rating)
        existing.rating_score = payload.rating_score
        existing.comment = payload.comment
        existing.analyst_id = current_user.id
        await session.commit()
        await session.refresh(existing)
        return ChatFeedbackRead.model_validate(existing)

    feedback = ChatMessageFeedback(
        message_id=message_id,
        analyst_id=current_user.id,
        rating=ChatFeedbackRating(payload.rating),
        rating_score=payload.rating_score,
        comment=payload.comment,
    )
    session.add(feedback)
    await session.commit()
    await session.refresh(feedback)
    return ChatFeedbackRead.model_validate(feedback)
