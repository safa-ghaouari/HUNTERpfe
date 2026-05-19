"""HUNTER Assistant chat models.

Persists multi-turn SOC analyst chat sessions powered by Groq + Llama
3.3 70B. The HUNTER Assistant is admin-only; each conversation is
owned by a single SOC admin user and any admin can open multiple
parallel sessions (one per browser tab) without collisions.

Tables:
  - chat_conversations   : one row per chat session
  - chat_messages        : ordered turns inside a conversation
  - chat_message_feedback: optional analyst thumbs-up/down per message
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum

from sqlalchemy import (
    DateTime,
    Enum as SqlEnum,
    ForeignKey,
    Integer,
    SmallInteger,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from backend.models.base import Base


class ChatRole(str, Enum):
    """Role of a chat message author.

    `system` rows are persisted only when an analyst customises the
    HUNTER Assistant prompt for a session; the default system prompt is
    injected at request time and not stored per message.
    """

    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"


class ChatFeedbackRating(str, Enum):
    UP = "up"
    DOWN = "down"


class ChatConversation(Base):
    __tablename__ = "chat_conversations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
        comment="SOC admin who owns this conversation",
    )
    title: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="Auto-derived from the first user message; analyst-renamable",
    )
    model: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        default="llama-3.3-70b-versatile",
        comment="Groq model used for this conversation",
    )
    context_filters: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Client/severity/time filters applied when retrieving stored HUNTER context",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    user: Mapped["User"] = relationship(  # noqa: F821
        "User", foreign_keys=[user_id], lazy="joined"
    )
    messages: Mapped[list["ChatMessage"]] = relationship(
        "ChatMessage",
        back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="ChatMessage.created_at",
        lazy="selectin",
    )


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("chat_conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[ChatRole] = mapped_column(
        SqlEnum(
            ChatRole,
            name="chat_role_enum",
            values_callable=lambda enum_cls: [m.value for m in enum_cls],
        ),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    context_summary: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Stored HUNTER context snippet injected for this turn (assistant rows only)",
    )
    latency_ms: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        comment="Groq end-to-end latency for assistant rows",
    )
    token_count: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        comment="Best-effort token count for budgeting; null when unknown",
    )
    error_reason: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        comment="Internal Groq failure reason; user-facing message is constant",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    conversation: Mapped[ChatConversation] = relationship(
        "ChatConversation", back_populates="messages", lazy="joined"
    )
    feedback: Mapped["ChatMessageFeedback | None"] = relationship(
        "ChatMessageFeedback",
        back_populates="message",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="joined",
    )


class ChatMessageFeedback(Base):
    __tablename__ = "chat_message_feedback"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("chat_messages.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    analyst_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rating: Mapped[ChatFeedbackRating] = mapped_column(
        SqlEnum(
            ChatFeedbackRating,
            name="chat_feedback_rating_enum",
            values_callable=lambda enum_cls: [m.value for m in enum_cls],
        ),
        nullable=False,
    )
    rating_score: Mapped[int | None] = mapped_column(
        SmallInteger,
        nullable=True,
        comment="Optional 1-5 rating supplementing the thumbs signal",
    )
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    message: Mapped[ChatMessage] = relationship(
        "ChatMessage", back_populates="feedback", lazy="joined"
    )
    analyst: Mapped["User"] = relationship(  # noqa: F821
        "User", foreign_keys=[analyst_id], lazy="joined"
    )
