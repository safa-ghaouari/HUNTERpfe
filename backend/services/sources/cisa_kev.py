"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Fetches the live CISA KEV JSON feed and caches the result in Redis for 24 hours.
Falls back to a minimal static set when the network or Redis is unreachable so
that the correlation engine never has an empty KEV reference.

Public API
----------
    cve_set = await get_cisa_kev_set()   # returns frozenset[str]
    count   = await refresh_kev_cache()  # force-refresh + return count
"""

from __future__ import annotations

import json
import logging

import httpx
import redis.asyncio as aioredis

from backend.config import settings

logger = logging.getLogger(__name__)

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
_REDIS_KEY = "hunter:cisa_kev:cve_set"
_TTL_SECONDS = 86_400  # 24 hours

# Minimal fallback used only when both CISA API and Redis are unreachable.
_FALLBACK_CVES: frozenset[str] = frozenset(
    {
        "CVE-2024-21413",
        "CVE-2021-44228",
        "CVE-2021-45046",
        "CVE-2017-0144",
        "CVE-2019-0708",
        "CVE-2023-27350",
        "CVE-2021-34527",
        "CVE-2020-1472",
        "CVE-2021-26855",
    }
)


async def get_cisa_kev_set() -> frozenset[str]:
    """Return the current CISA KEV CVE set.

    Resolution order:
      1. Redis cache (TTL 24 h)
      2. Live CISA JSON feed → written to Redis
      3. Static fallback set
    """
    cached = await _read_cache()
    if cached:
        return cached
    return await _fetch_and_cache()


async def refresh_kev_cache() -> int:
    """Force a live fetch and cache refresh. Returns the number of CVEs loaded."""
    cve_ids = await _fetch_and_cache()
    return len(cve_ids)


# ── Internal helpers ──────────────────────────────────────────────────────────


async def _read_cache() -> frozenset[str] | None:
    """Read CVE set from Redis. Returns None on cache miss or any error."""
    try:
        async with aioredis.from_url(settings.redis_url, decode_responses=True) as redis:
            raw = await redis.get(_REDIS_KEY)
        if raw:
            return frozenset(json.loads(raw))
    except Exception as exc:  # pragma: no cover
        logger.warning("CISA KEV cache read failed: %s", exc)
    return None


async def _write_cache(cve_ids: frozenset[str]) -> None:
    """Persist CVE set to Redis with a 24-hour TTL."""
    try:
        async with aioredis.from_url(settings.redis_url, decode_responses=True) as redis:
            await redis.setex(_REDIS_KEY, _TTL_SECONDS, json.dumps(sorted(cve_ids)))
    except Exception as exc:  # pragma: no cover
        logger.warning("CISA KEV cache write failed: %s", exc)


async def _fetch_and_cache() -> frozenset[str]:
    """Fetch the CISA KEV JSON feed, parse CVE IDs, write to Redis, and return them."""
    try:
        async with httpx.AsyncClient(timeout=30.0) as http:
            response = await http.get(CISA_KEV_URL)
            response.raise_for_status()
            data = response.json()

        cve_ids = frozenset(
            entry["cveID"].upper()
            for entry in data.get("vulnerabilities", [])
            if entry.get("cveID")
        )

        if not cve_ids:
            logger.warning("CISA KEV response contained no vulnerabilities — using fallback")
            return _FALLBACK_CVES

        logger.info("CISA KEV catalog loaded: %d CVEs", len(cve_ids))
        await _write_cache(cve_ids)
        return cve_ids

    except httpx.HTTPStatusError as exc:
        logger.error("CISA KEV HTTP error %s — using fallback", exc.response.status_code)
    except httpx.RequestError as exc:
        logger.error("CISA KEV network error: %s — using fallback", exc)
    except Exception as exc:
        logger.error("CISA KEV unexpected error: %s — using fallback", exc)

    return _FALLBACK_CVES
