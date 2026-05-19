"""HUNTER Assistant chat tables (Groq + Llama 3.3 70B SOC chat).

Adds chat_conversations, chat_messages, and chat_message_feedback for
the admin-only SOC analyst chat assistant. The Ollama integration is
unaffected.

Revision ID: 20260518_0034
Revises: 20260518_0033
Create Date: 2026-05-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB

revision = "20260518_0034"
down_revision = "20260518_0033"
branch_labels = None
depends_on = None


def _enum_type_exists(conn, name: str) -> bool:
    result = conn.execute(
        sa.text("SELECT 1 FROM pg_type WHERE typname = :n"),
        {"n": name},
    )
    return result.scalar() is not None


def upgrade() -> None:
    conn = op.get_bind()
    if not _enum_type_exists(conn, "chat_role_enum"):
        op.execute(
            sa.text(
                "CREATE TYPE chat_role_enum AS ENUM ('user', 'assistant', 'system')"
            )
        )
    if not _enum_type_exists(conn, "chat_feedback_rating_enum"):
        op.execute(
            sa.text(
                "CREATE TYPE chat_feedback_rating_enum AS ENUM ('up', 'down')"
            )
        )

    # Use postgresql.ENUM directly (not sa.Enum) — its create_type=False
    # flag is reliably honoured by the table-create event listener.
    chat_role_enum = postgresql.ENUM(
        "user",
        "assistant",
        "system",
        name="chat_role_enum",
        create_type=False,
    )
    chat_feedback_rating_enum = postgresql.ENUM(
        "up",
        "down",
        name="chat_feedback_rating_enum",
        create_type=False,
    )

    op.create_table(
        "chat_conversations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(255), nullable=True),
        sa.Column(
            "model",
            sa.String(128),
            nullable=False,
            server_default="llama-3.3-70b-versatile",
        ),
        sa.Column("context_filters", JSONB, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_chat_conversations_user_id",
        "chat_conversations",
        ["user_id"],
    )

    op.create_table(
        "chat_messages",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "conversation_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("chat_conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("role", chat_role_enum, nullable=False),
        sa.Column("content", sa.Text, nullable=False),
        sa.Column("context_summary", sa.Text, nullable=True),
        sa.Column("latency_ms", sa.Integer, nullable=True),
        sa.Column("token_count", sa.Integer, nullable=True),
        sa.Column("error_reason", sa.String(64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_chat_messages_conversation_id",
        "chat_messages",
        ["conversation_id"],
    )
    op.create_index(
        "ix_chat_messages_created_at",
        "chat_messages",
        ["created_at"],
    )

    op.create_table(
        "chat_message_feedback",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "message_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("chat_messages.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "analyst_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("rating", chat_feedback_rating_enum, nullable=False),
        sa.Column("rating_score", sa.SmallInteger, nullable=True),
        sa.Column("comment", sa.Text, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_chat_message_feedback_message_id",
        "chat_message_feedback",
        ["message_id"],
    )
    op.create_index(
        "ix_chat_message_feedback_analyst_id",
        "chat_message_feedback",
        ["analyst_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_chat_message_feedback_analyst_id",
        table_name="chat_message_feedback",
    )
    op.drop_index(
        "ix_chat_message_feedback_message_id",
        table_name="chat_message_feedback",
    )
    op.drop_table("chat_message_feedback")

    op.drop_index("ix_chat_messages_created_at", table_name="chat_messages")
    op.drop_index("ix_chat_messages_conversation_id", table_name="chat_messages")
    op.drop_table("chat_messages")

    op.drop_index(
        "ix_chat_conversations_user_id", table_name="chat_conversations"
    )
    op.drop_table("chat_conversations")

    op.execute(sa.text("DROP TYPE IF EXISTS chat_feedback_rating_enum"))
    op.execute(sa.text("DROP TYPE IF EXISTS chat_role_enum"))
