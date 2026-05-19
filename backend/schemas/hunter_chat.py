"""HUNTER Assistant chat request/response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ChatContextFilters(BaseModel):
    """Operator-supplied scoping hints for stored HUNTER context."""

    client_id: UUID | None = None
    severity: str | None = None
    time_range: str | int | None = Field(
        default=None,
        description="Hours as int, or token like '24h', '7d', '30m'",
    )


class ChatStreamRequest(BaseModel):
    """POST /hunter/chat/stream body."""

    message: str = Field(min_length=1, max_length=8000)
    conversation_id: UUID | None = None
    context_filters: ChatContextFilters | None = None


class FeedbackRequest(BaseModel):
    """POST /hunter/chat/messages/{message_id}/feedback body."""

    rating: Literal["up", "down"]
    rating_score: int | None = Field(default=None, ge=1, le=5)
    comment: str | None = Field(default=None, max_length=2000)


class ChatMessageRead(BaseModel):
    id: UUID
    conversation_id: UUID
    role: Literal["user", "assistant", "system"]
    content: str
    latency_ms: int | None = None
    error_reason: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ChatConversationSummary(BaseModel):
    id: UUID
    title: str | None
    model: str
    created_at: datetime
    updated_at: datetime
    message_count: int

    model_config = ConfigDict(from_attributes=True)


class ChatConversationRead(BaseModel):
    id: UUID
    title: str | None
    model: str
    context_filters: dict | None = None
    created_at: datetime
    updated_at: datetime
    messages: list[ChatMessageRead] = []

    model_config = ConfigDict(from_attributes=True)


class ChatFeedbackRead(BaseModel):
    id: UUID
    message_id: UUID
    rating: Literal["up", "down"]
    rating_score: int | None = None
    comment: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
