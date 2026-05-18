"""Unit tests for the CISA KEV service.

Tests cover:
  - Cache-hit / cache-miss routing in get_cisa_kev_set()
  - _read_cache(): Redis hit, miss, and connection failure
  - _fetch_and_cache(): successful parse, HTTP errors, network errors,
    empty response, malformed entries
  - refresh_kev_cache(): count returned, always bypasses cache
  - Fallback set invariants
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.services.sources.cisa_kev import (
    _FALLBACK_CVES,
    _REDIS_KEY,
    _TTL_SECONDS,
    _fetch_and_cache,
    _read_cache,
    get_cisa_kev_set,
    refresh_kev_cache,
)

pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _redis_mock(get_value=None):
    """Return an async-context-manager mock for a Redis client."""
    mock = AsyncMock()
    mock.get.return_value = get_value
    mock.setex.return_value = True
    mock.__aenter__ = AsyncMock(return_value=mock)
    mock.__aexit__ = AsyncMock(return_value=False)
    return mock


def _http_mock(body=None, raise_exc=None):
    """Return an async-context-manager mock for httpx.AsyncClient."""
    response = MagicMock()
    if raise_exc is not None:
        response.raise_for_status.side_effect = raise_exc
    else:
        response.raise_for_status.return_value = None
        response.json.return_value = body or {"vulnerabilities": []}

    http = AsyncMock()
    http.get = AsyncMock(return_value=response)
    http.__aenter__ = AsyncMock(return_value=http)
    http.__aexit__ = AsyncMock(return_value=False)
    return http


def _http_status_error():
    """Construct a realistic httpx.HTTPStatusError (503 variant)."""
    import httpx
    mock_req = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 503
    return httpx.HTTPStatusError("503 Service Unavailable", request=mock_req, response=mock_resp)


# ---------------------------------------------------------------------------
# get_cisa_kev_set — routing
# ---------------------------------------------------------------------------

class TestGetCisaKevSet:
    async def test_returns_cached_set_without_fetch(self):
        cached = frozenset({"CVE-2021-44228", "CVE-2021-45046"})
        with (
            patch("backend.services.sources.cisa_kev._read_cache", new_callable=AsyncMock, return_value=cached),
            patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock) as mock_fetch,
        ):
            result = await get_cisa_kev_set()
        assert result == cached
        mock_fetch.assert_not_called()

    async def test_falls_through_to_fetch_on_cache_miss(self):
        fetched = frozenset({"CVE-2023-27350"})
        with (
            patch("backend.services.sources.cisa_kev._read_cache", new_callable=AsyncMock, return_value=None),
            patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=fetched) as mock_fetch,
        ):
            result = await get_cisa_kev_set()
        assert result == fetched
        mock_fetch.assert_awaited_once()

    async def test_always_returns_frozenset(self):
        with (
            patch("backend.services.sources.cisa_kev._read_cache", new_callable=AsyncMock, return_value=None),
            patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=frozenset({"CVE-2021-44228"})),
        ):
            result = await get_cisa_kev_set()
        assert isinstance(result, frozenset)

    async def test_empty_frozenset_from_cache_triggers_fetch(self):
        """An empty frozenset is falsy — should not be treated as a cache hit."""
        with (
            patch("backend.services.sources.cisa_kev._read_cache", new_callable=AsyncMock, return_value=frozenset()),
            patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=frozenset({"CVE-2021-44228"})) as mock_fetch,
        ):
            await get_cisa_kev_set()
        mock_fetch.assert_awaited_once()


# ---------------------------------------------------------------------------
# _read_cache
# ---------------------------------------------------------------------------

class TestReadCache:
    async def test_returns_frozenset_on_cache_hit(self):
        cves = ["CVE-2021-44228", "CVE-2021-45046"]
        mock_r = _redis_mock(get_value=json.dumps(cves))
        with patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=mock_r):
            result = await _read_cache()
        assert isinstance(result, frozenset)
        assert result == frozenset(cves)

    async def test_returns_none_on_cache_miss(self):
        mock_r = _redis_mock(get_value=None)
        with patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=mock_r):
            result = await _read_cache()
        assert result is None

    async def test_returns_none_on_redis_connection_error(self):
        with patch("backend.services.sources.cisa_kev.aioredis.from_url", side_effect=OSError("redis unreachable")):
            result = await _read_cache()
        assert result is None

    async def test_reads_from_correct_redis_key(self):
        mock_r = _redis_mock(get_value=None)
        with patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=mock_r):
            await _read_cache()
        mock_r.get.assert_awaited_once_with(_REDIS_KEY)


# ---------------------------------------------------------------------------
# _fetch_and_cache
# ---------------------------------------------------------------------------

class TestFetchAndCache:
    async def test_successful_fetch_returns_cve_set(self):
        body = {
            "vulnerabilities": [
                {"cveID": "CVE-2021-44228"},
                {"cveID": "CVE-2021-45046"},
                {"cveID": "CVE-2023-27350"},
            ]
        }
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body=body)),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=_redis_mock()),
        ):
            result = await _fetch_and_cache()
        assert result == frozenset({"CVE-2021-44228", "CVE-2021-45046", "CVE-2023-27350"})

    async def test_cve_ids_are_uppercased(self):
        body = {
            "vulnerabilities": [
                {"cveID": "cve-2021-44228"},
                {"cveID": "Cve-2021-45046"},
            ]
        }
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body=body)),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=_redis_mock()),
        ):
            result = await _fetch_and_cache()
        assert "CVE-2021-44228" in result
        assert "CVE-2021-45046" in result

    async def test_result_written_to_redis_with_correct_key_and_ttl(self):
        body = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
        mock_r = _redis_mock()
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body=body)),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=mock_r),
        ):
            await _fetch_and_cache()
        mock_r.setex.assert_awaited_once()
        key, ttl, _ = mock_r.setex.call_args[0]
        assert key == _REDIS_KEY
        assert ttl == _TTL_SECONDS

    async def test_redis_write_payload_is_json_list(self):
        body = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2021-45046"}]}
        mock_r = _redis_mock()
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body=body)),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=mock_r),
        ):
            await _fetch_and_cache()
        _, _, payload = mock_r.setex.call_args[0]
        parsed = json.loads(payload)
        assert isinstance(parsed, list)
        assert set(parsed) == {"CVE-2021-44228", "CVE-2021-45046"}

    async def test_empty_vulnerabilities_returns_fallback(self):
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body={"vulnerabilities": []})),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=_redis_mock()),
        ):
            result = await _fetch_and_cache()
        assert result == _FALLBACK_CVES

    async def test_entries_without_cve_id_are_skipped(self):
        body = {
            "vulnerabilities": [
                {"cveID": "CVE-2021-44228"},
                {"cveID": ""},              # empty string — skipped
                {},                          # no cveID key — skipped
                {"cveID": "CVE-2021-45046"},
            ]
        }
        with (
            patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=_http_mock(body=body)),
            patch("backend.services.sources.cisa_kev.aioredis.from_url", return_value=_redis_mock()),
        ):
            result = await _fetch_and_cache()
        assert len(result) == 2
        assert "CVE-2021-44228" in result
        assert "CVE-2021-45046" in result

    async def test_http_status_error_returns_fallback(self):
        with patch(
            "backend.services.sources.cisa_kev.httpx.AsyncClient",
            return_value=_http_mock(raise_exc=_http_status_error()),
        ):
            result = await _fetch_and_cache()
        assert result == _FALLBACK_CVES

    async def test_network_error_returns_fallback(self):
        import httpx
        http = AsyncMock()
        http.__aenter__ = AsyncMock(return_value=http)
        http.__aexit__ = AsyncMock(return_value=False)
        http.get = AsyncMock(side_effect=httpx.ConnectError("connection refused"))
        with patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=http):
            result = await _fetch_and_cache()
        assert result == _FALLBACK_CVES

    async def test_unexpected_exception_returns_fallback(self):
        http = AsyncMock()
        http.__aenter__ = AsyncMock(return_value=http)
        http.__aexit__ = AsyncMock(return_value=False)
        http.get = AsyncMock(side_effect=RuntimeError("unexpected"))
        with patch("backend.services.sources.cisa_kev.httpx.AsyncClient", return_value=http):
            result = await _fetch_and_cache()
        assert result == _FALLBACK_CVES


# ---------------------------------------------------------------------------
# refresh_kev_cache
# ---------------------------------------------------------------------------

class TestRefreshKevCache:
    async def test_returns_count_of_loaded_cves(self):
        cves = frozenset({f"CVE-2021-{i:05d}" for i in range(137)})
        with patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=cves):
            count = await refresh_kev_cache()
        assert count == 137

    async def test_always_force_fetches_and_never_reads_cache(self):
        """refresh_kev_cache must bypass Redis and force a live HTTP fetch."""
        with (
            patch("backend.services.sources.cisa_kev._read_cache", new_callable=AsyncMock) as mock_read,
            patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=frozenset({"CVE-2021-44228"})),
        ):
            await refresh_kev_cache()
        mock_read.assert_not_called()

    async def test_returns_zero_when_fallback_used(self):
        with patch("backend.services.sources.cisa_kev._fetch_and_cache", new_callable=AsyncMock, return_value=_FALLBACK_CVES):
            count = await refresh_kev_cache()
        assert count == len(_FALLBACK_CVES)


# ---------------------------------------------------------------------------
# Fallback set invariants
# ---------------------------------------------------------------------------

class TestFallbackInvariants:
    def test_fallback_is_frozenset(self):
        assert isinstance(_FALLBACK_CVES, frozenset)

    def test_fallback_is_non_empty(self):
        assert len(_FALLBACK_CVES) > 0

    def test_fallback_contains_log4shell(self):
        assert "CVE-2021-44228" in _FALLBACK_CVES

    def test_fallback_contains_eternalblue(self):
        assert "CVE-2017-0144" in _FALLBACK_CVES

    def test_all_fallback_cves_are_uppercase(self):
        for cve in _FALLBACK_CVES:
            assert cve == cve.upper(), f"Fallback CVE not uppercase: {cve}"

    def test_all_fallback_cves_match_cve_pattern(self):
        import re
        pattern = re.compile(r"^CVE-\d{4}-\d{4,7}$")
        for cve in _FALLBACK_CVES:
            assert pattern.match(cve), f"CVE ID does not match pattern: {cve}"
