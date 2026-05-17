import os
from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.config import settings

# In Celery workers each task runs `asyncio.run(...)` in a fresh event loop.
# A pooled asyncpg connection's protocol callbacks bind to the loop that
# opened them, so reusing a pooled connection on the next task's loop blows
# up with "Task ... got Future ... attached to a different loop". NullPool
# opens a fresh connection per session and disposes it on release — the
# only reliable cure when the engine is shared across event loops.
_use_null_pool = os.environ.get("HUNTER_DB_NULL_POOL", "").lower() in {"1", "true", "yes"}

_engine_kwargs: dict = {
    "connect_args": {
        "server_settings": {
            "idle_in_transaction_session_timeout": str(
                settings.db_idle_in_transaction_timeout_ms
            ),
            "statement_timeout": str(settings.db_statement_timeout_ms),
        },
    },
}
if _use_null_pool:
    _engine_kwargs["poolclass"] = NullPool
else:
    _engine_kwargs.update(
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
        pool_recycle=settings.db_pool_recycle_seconds,
    )

engine = create_async_engine(settings.database_url, **_engine_kwargs)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


# Alias used by newer route modules
get_session = get_db_session

