"""Per-task asyncio runner for Celery workers.

A fresh event loop and a fresh SQLAlchemy async connection pool are used per
task. Reusing a cached loop across tasks in a prefork worker eventually leads
to ``Task ... got Future ... attached to a different loop`` because asyncpg
protocol callbacks bind to the loop that opened the connection.
"""

import asyncio
from collections.abc import Awaitable
from typing import TypeVar

T = TypeVar("T")


async def _run_and_dispose(awaitable: Awaitable[T]) -> T:
    # Import inside the new loop so the engine's pool is created against it.
    from backend.db.database import engine

    try:
        return await awaitable
    finally:
        # Drop every pooled connection so the next task starts clean. The
        # engine itself is reusable; SQLAlchemy reopens connections on demand.
        await engine.dispose()


def run_async(awaitable: Awaitable[T]) -> T:
    return asyncio.run(_run_and_dispose(awaitable))
