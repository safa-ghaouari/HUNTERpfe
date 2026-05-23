#!/usr/bin/env python
"""Seed the default HUNTER threat-intelligence sources.

This script is idempotent. Sources that already exist by name are skipped.
It is useful for an already-running stack:

    docker exec hunter-backend python scripts/seed_sources.py

Authenticated feeds are created disabled unless their API key is available in
the environment. Set OTX_API_KEY and ABUSE_CH_AUTH_KEY to enable those feeds.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import select

from backend.db.database import AsyncSessionLocal, engine
from backend.models import Base
from backend.models.source import Source
from backend.services.sources.defaults import DEFAULT_INTELLIGENCE_SOURCES, build_source_from_default


async def _seed() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        existing_names = set((await session.execute(select(Source.name))).scalars().all())

        created = 0
        skipped = 0
        for definition in DEFAULT_INTELLIGENCE_SOURCES:
            if definition.name in existing_names:
                print(f"  [skip]    {definition.name} - already in database")
                skipped += 1
                continue

            source = build_source_from_default(definition)
            session.add(source)
            state = "active" if source.is_active else "disabled until API key is configured"
            print(f"  [created] {definition.name} ({definition.type.value}) - {state}")
            created += 1

        await session.commit()

    print(f"\nDone - {created} source(s) created, {skipped} skipped.")


def main() -> None:
    print("=" * 60)
    print("  HUNTER - Seed default intelligence sources")
    print("=" * 60)
    asyncio.run(_seed())


if __name__ == "__main__":
    main()
