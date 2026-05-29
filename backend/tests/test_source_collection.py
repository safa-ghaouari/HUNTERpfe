from __future__ import annotations

from unittest.mock import patch

import pytest
import requests

from backend.models.enums import SourceType
from backend.models.source import Source
from backend.services.sources.collection import (
    _build_abuse_ch_dataset_url,
    collect_source_entries,
)


def test_build_abuse_ch_dataset_url_rewrites_legacy_url() -> None:
    url = _build_abuse_ch_dataset_url(
        "https://urlhaus-api.abuse.ch/v1/urls/recent/",
        "test-auth-key",
    )

    assert url == "https://urlhaus-api.abuse.ch/v2/files/exports/test-auth-key/recent.csv"


def test_collect_abuse_ch_entries_requires_auth_key() -> None:
    source = Source(
        name="Abuse.ch URLhaus",
        type=SourceType.ABUSE_CH,
        url="https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
        is_active=True,
        polling_interval_minutes=120,
    )

    with pytest.raises(ValueError, match="Auth-Key"):
        collect_source_entries(source)


def test_collect_abuse_ch_entries_uses_resolved_dataset_url() -> None:
    source = Source(
        name="Abuse.ch URLhaus",
        type=SourceType.ABUSE_CH,
        url="https://urlhaus-api.abuse.ch/v1/urls/recent/",
        is_active=True,
        polling_interval_minutes=120,
        api_key_vault_path="secret/sources/abuse-ch",
    )
    payload = (
        "# header\n"
        "1,2026-04-24 00:00:00,http://malware.test/payload.exe,online,,malware_download,"
        "test-tag,https://urlhaus.abuse.ch/url/1/,researcher\n"
    )

    with (
        patch("backend.services.sources.collection.read_secret", return_value={"api_key": "test-auth-key"}),
        patch("backend.services.sources.collection._read_text_from_url", return_value=payload) as mock_read,
    ):
        entries, notes = collect_source_entries(source)

    assert not notes
    assert entries[0]["link"] == "https://urlhaus.abuse.ch/url/1/"
    assert "http://malware.test/payload.exe" in entries[0]["content"]
    mock_read.assert_called_once_with(
        "https://urlhaus-api.abuse.ch/v2/files/exports/test-auth-key/recent.csv",
        {"User-Agent": "HUNTER-Collector/0.3", "Auth-Key": "test-auth-key"},
    )


def test_collect_rss_entries_uses_feed_content_for_known_blocked_article_hosts() -> None:
    source = Source(
        name="BleepingComputer",
        type=SourceType.RSS,
        url="https://example.test/feed.xml",
        is_active=True,
        polling_interval_minutes=60,
    )
    payload = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0">
      <channel>
        <item>
          <title>Blocked full article</title>
          <link>https://www.bleepingcomputer.com/news/security/test-story/</link>
          <description><![CDATA[Feed summary with CVE-2026-12345 details.]]></description>
        </item>
      </channel>
    </rss>
    """

    with (
        patch("backend.services.sources.collection._read_text_from_url", return_value=payload),
        patch("backend.services.sources.collection._scrape_article_text") as mock_scrape,
    ):
        entries, notes = collect_source_entries(source)

    mock_scrape.assert_not_called()
    assert entries[0]["title"] == "Blocked full article"
    assert "Feed summary with CVE-2026-12345 details." in entries[0]["content"]
    assert not any("article scrape failed" in note for note in notes)
    assert any("RSS article body fallback used for 1 item(s)" in note for note in notes)


def test_collect_rss_entries_falls_back_to_feed_content_on_403() -> None:
    source = Source(
        name="Generic RSS",
        type=SourceType.RSS,
        url="https://example.test/feed.xml",
        is_active=True,
        polling_interval_minutes=60,
    )
    payload = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0">
      <channel>
        <item>
          <title>Protected full article</title>
          <link>https://news.example.test/protected-story</link>
          <description><![CDATA[RSS summary remains available.]]></description>
        </item>
      </channel>
    </rss>
    """
    response = requests.Response()
    response.status_code = 403
    error = requests.HTTPError("403 Client Error: Forbidden for url")
    error.response = response

    with (
        patch("backend.services.sources.collection._read_text_from_url", return_value=payload),
        patch("backend.services.sources.collection._scrape_article_text", side_effect=error) as mock_scrape,
    ):
        entries, notes = collect_source_entries(source)

    mock_scrape.assert_called_once()
    assert entries[0]["title"] == "Protected full article"
    assert "RSS summary remains available." in entries[0]["content"]
    assert not any("article scrape failed" in note for note in notes)
    assert any("full article access was blocked" in note for note in notes)
