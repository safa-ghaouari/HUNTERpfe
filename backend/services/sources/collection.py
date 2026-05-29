from __future__ import annotations

import csv
import io
import json
import logging
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import feedparser
import requests
from bs4 import BeautifulSoup

from backend.integrations.vault_client import read_secret
from backend.models.enums import IocType, Severity, SourceType, TlpLevel
from backend.models.source import Source
from backend.services.ioc_extraction import confidence_for_type, severity_for_type

logger = logging.getLogger(__name__)

_RSS_ITEM_LIMIT = 20
_ABUSE_CH_ITEM_LIMIT = 500   # URLhaus CSV has thousands of rows; take the freshest 500
_STRUCTURED_IOC_LIMIT = 500  # per collection run for OTX / CIRCL structured extraction
_CIRCL_EVENTS_TO_FETCH = 5  # most-recent MISP events to download from the CIRCL manifest
_ARTICLE_TEXT_LIMIT = 12_000
_RSS_FEED_CONTENT_HOSTS = {
    "isc.sans.edu",
    "bleepingcomputer.com",
    "www.bleepingcomputer.com",
}

DEFAULT_ABUSE_CH_DATASET_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
PUBLIC_ABUSE_CH_RECENT_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
_ABUSE_CH_AUTH_KEY_PLACEHOLDER = "{auth_key}"
_ABUSE_CH_LEGACY_RECENT_URLS = {
    "https://urlhaus-api.abuse.ch/v1/urls/recent",
    "https://urlhaus-api.abuse.ch/v1/urls/recent/",
}
_ABUSE_CH_PUBLIC_RECENT_CSV_URLS = {
    "https://urlhaus.abuse.ch/downloads/csv_recent",
    "https://urlhaus.abuse.ch/downloads/csv_recent/",
}

# OTX indicator type → IocType (None = skip that indicator type)
_OTX_TYPE_MAP: dict[str, IocType | None] = {
    "IPv4": IocType.IP,
    "IPv6": IocType.IP,
    "domain": IocType.DOMAIN,
    "hostname": IocType.DOMAIN,
    "FQDN": IocType.DOMAIN,
    "URL": IocType.URL,
    "URI": IocType.URL,
    "email": IocType.EMAIL,
    "FileHash-MD5": IocType.MD5,
    "FileHash-SHA1": IocType.SHA1,
    "FileHash-SHA256": IocType.SHA256,
    "MD5": IocType.MD5,
    "SHA1": IocType.SHA1,
    "SHA256": IocType.SHA256,
    "CVE": IocType.CVE,
    "Mutex": IocType.MUTEX,
    "CIDR": None,        # IP range — not a single indicator
    "BitcoinAddress": None,
    "JA3": None,
    "imphash": None,
}

# CIRCL / MISP attribute type → IocType (None = skip)
_CIRCL_TYPE_MAP: dict[str, IocType | None] = {
    "ip-dst": IocType.IP,
    "ip-src": IocType.IP,
    "ip-dst|port": None,
    "ip-src|port": None,
    "domain": IocType.DOMAIN,
    "hostname": IocType.DOMAIN,
    "url": IocType.URL,
    "uri": IocType.URL,
    "email-src": IocType.EMAIL,
    "email-dst": IocType.EMAIL,
    "email-reply-to": IocType.EMAIL,
    "md5": IocType.MD5,
    "sha1": IocType.SHA1,
    "sha256": IocType.SHA256,
    "filename|md5": IocType.MD5,
    "filename|sha1": IocType.SHA1,
    "filename|sha256": IocType.SHA256,
    "filename": IocType.FILENAME,
    "vulnerability": IocType.CVE,
    "mutex": IocType.MUTEX,
    "regkey": None,
    "pattern-in-file": None,
    "text": None,
    "comment": None,
    "other": None,
}

# newspaper4k is optional — degrades to BeautifulSoup if unavailable
try:
    from newspaper import Article as _NewspaperArticle  # type: ignore[import-untyped]
    _NEWSPAPER_AVAILABLE = True
except ImportError:
    _NEWSPAPER_AVAILABLE = False

# Browser-like headers used only for article HTML scraping (not API calls).
# Cloudflare and similar WAFs block obvious bot User-Agents like "HUNTER-Collector/0.3".
_BROWSER_SCRAPE_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}


# ---------------------------------------------------------------------------
# Shared HTTP helpers
# ---------------------------------------------------------------------------

def _source_headers(source: Source) -> dict[str, str]:
    headers = {"User-Agent": "HUNTER-Collector/0.3"}
    if not source.api_key_vault_path:
        return headers
    try:
        secret = read_secret(source.api_key_vault_path)
    except Exception:
        return headers

    api_key = str(secret.get("api_key") or "").strip()
    if not api_key:
        return headers

    if source.type == SourceType.OTX:
        headers["X-OTX-API-KEY"] = api_key
    elif source.type == SourceType.ABUSE_CH:
        headers["Auth-Key"] = api_key
    else:
        headers["Authorization"] = api_key
    return headers


def _http_get(url: str, headers: dict[str, str], timeout: int = 60) -> str:
    """Authenticated HTTP(S) GET with SSL verification enabled."""
    response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, verify=True)
    response.raise_for_status()
    return response.text


def _read_text_from_url(url: str, headers: dict[str, str]) -> str:
    parsed = urlparse(url)
    if parsed.scheme == "file":
        file_path = parsed.path
        if parsed.netloc:
            file_path = f"/{parsed.netloc}{parsed.path}"
        return Path(file_path).read_text(encoding="utf-8")
    if parsed.scheme in {"http", "https"}:
        return _http_get(url, headers)
    raise ValueError(f"Unsupported source URL scheme '{parsed.scheme or 'missing'}'.")


# ---------------------------------------------------------------------------
# Structured IoC dict builder (used by OTX and CIRCL parsers)
# ---------------------------------------------------------------------------

def _make_ioc_dict(ioc_type: IocType, value: str, description: str = "") -> dict | None:
    """Return a structured IoC dict ready for direct DB insertion, or None if value is unusable."""
    value = value.strip()
    if not value or len(value) > 2048:
        return None

    # Normalise value by type
    if ioc_type in {IocType.MD5, IocType.SHA1, IocType.SHA256}:
        normalized = value.lower()
    elif ioc_type == IocType.CVE:
        normalized = value.upper()
    elif ioc_type in {IocType.DOMAIN, IocType.EMAIL}:
        normalized = value.lower()
    elif ioc_type == IocType.IP:
        normalized = value
    else:
        normalized = value

    return {
        "type": ioc_type,
        "value": value,
        "value_normalized": normalized,
        "severity": severity_for_type(ioc_type),
        "confidence": confidence_for_type(ioc_type),
        "description": description,
    }


# ---------------------------------------------------------------------------
# RSS collection
# ---------------------------------------------------------------------------

def _scrape_article_with_newspaper(url: str) -> tuple[str, str]:
    article = _NewspaperArticle(
        url,
        language="en",
        fetch_images=False,
        browser_user_agent=_BROWSER_SCRAPE_HEADERS["User-Agent"],
        headers=_BROWSER_SCRAPE_HEADERS,
    )
    article.download()
    article.parse()
    return (article.title or "").strip(), (article.text or "").strip()[:_ARTICLE_TEXT_LIMIT]


def _scrape_article_with_bs4(url: str, headers: dict[str, str]) -> tuple[str, str]:
    scrape_headers = dict(_BROWSER_SCRAPE_HEADERS)
    for key in ("Authorization", "Auth-Key", "X-OTX-API-KEY"):
        if headers.get(key):
            scrape_headers[key] = headers[key]
    html = _read_text_from_url(url, scrape_headers)
    soup = BeautifulSoup(html, "html.parser")
    title = (soup.title.get_text(" ", strip=True) if soup.title else "").strip()
    container = soup.find("article") or soup.find("main") or soup.body or soup
    paragraphs = [n.get_text(" ", strip=True) for n in container.find_all(["p", "li", "h1", "h2", "h3"])]
    body = " ".join(p for p in paragraphs if p).strip()
    return title, body[:_ARTICLE_TEXT_LIMIT]


def _scrape_article_text(url: str, headers: dict[str, str]) -> tuple[str, str]:
    parsed = urlparse(url)
    if _NEWSPAPER_AVAILABLE and parsed.scheme in {"http", "https"}:
        try:
            return _scrape_article_with_newspaper(url)
        except Exception:
            pass
    return _scrape_article_with_bs4(url, headers)


def _uses_feed_content_for_article(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in _RSS_FEED_CONTENT_HOSTS


def _http_status_from_exception(exc: Exception) -> int | None:
    response = getattr(exc, "response", None)
    status_code = getattr(response, "status_code", None)
    if isinstance(status_code, int):
        return status_code
    return None


def _clean_html_text(value: str | None) -> str:
    if not value:
        return ""
    return BeautifulSoup(value, "html.parser").get_text(" ", strip=True)


def _parse_feed_datetime(feed_entry) -> str | None:
    """Return a feed item's publication time as an ISO-8601 UTC string, or None.

    feedparser exposes the parsed date as a ``time.struct_time`` (UTC) under
    ``published_parsed``/``updated_parsed``. We serialise to ISO so the value
    survives the in-memory entry dict and the JSON-friendly persistence layer;
    ``_persist_articles_and_links`` writes it to ``articles.published_at``.
    """
    import calendar
    from datetime import datetime, timezone

    struct = feed_entry.get("published_parsed") or feed_entry.get("updated_parsed")
    if not struct:
        return None
    try:
        return datetime.fromtimestamp(calendar.timegm(struct), tz=timezone.utc).isoformat()
    except Exception:
        return None


def _collect_rss_entries(source: Source) -> tuple[list[dict], list[str]]:
    headers = _source_headers(source)
    payload = _read_text_from_url(source.url or "", headers)
    parsed_feed = feedparser.parse(payload)
    notes: list[str] = []
    entries: list[dict] = []
    blocked_fallbacks = 0
    unavailable_fallbacks = 0

    for feed_entry in parsed_feed.entries[:_RSS_ITEM_LIMIT]:
        title = str(feed_entry.get("title") or source.name).strip()
        link = str(feed_entry.get("link") or "").strip()
        summary = _clean_html_text(feed_entry.get("summary") or feed_entry.get("description"))
        article_title, article_body = "", ""
        if link and not _uses_feed_content_for_article(link):
            try:
                article_title, article_body = _scrape_article_text(link, headers)
            except Exception as exc:
                status_code = _http_status_from_exception(exc)
                if status_code in {401, 403}:
                    blocked_fallbacks += 1
                else:
                    unavailable_fallbacks += 1
                    logger.debug("RSS article scrape fallback for %s: %s", link, exc)
        elif link:
            blocked_fallbacks += 1

        content = "\n".join(p for p in [title, summary, article_title, article_body, link] if p).strip()
        if not content:
            continue

        entries.append({
            "source_name": source.name,
            "source_type": source.type.value,
            "title": article_title or title,
            "link": link,
            "content": content,
            "published_at": _parse_feed_datetime(feed_entry),
        })

    if blocked_fallbacks:
        notes.append(
            f"RSS article body fallback used for {blocked_fallbacks} item(s) after full article access was blocked; "
            "feed title/summary was stored instead"
        )
    if unavailable_fallbacks:
        notes.append(
            f"RSS article body fallback used for {unavailable_fallbacks} item(s) after full article scraping was unavailable; "
            "feed title/summary was stored instead"
        )

    return entries, notes


# ---------------------------------------------------------------------------
# Abuse.ch URLhaus (CSV)
# ---------------------------------------------------------------------------

_URLHAUS_CSV_COLUMNS = ("id", "date_added", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter")


def _build_abuse_ch_dataset_url(url_template: str, auth_key: str) -> str:
    template = (url_template or "").strip() or DEFAULT_ABUSE_CH_DATASET_URL
    if template.rstrip("/") in {u.rstrip("/") for u in _ABUSE_CH_LEGACY_RECENT_URLS}:
        template = DEFAULT_ABUSE_CH_DATASET_URL

    if _ABUSE_CH_AUTH_KEY_PLACEHOLDER in template:
        return template.replace(_ABUSE_CH_AUTH_KEY_PLACEHOLDER, auth_key)

    parsed = urlparse(template)
    path_parts = [p for p in parsed.path.split("/") if p]
    if path_parts[:3] != ["v2", "files", "exports"]:
        raise ValueError(
            "Abuse.ch URLhaus sources must use the v2 dataset download endpoint "
            "or include the '{auth_key}' placeholder in the URL."
        )

    dataset_parts = path_parts[3:] if len(path_parts) == 4 else path_parts[4:]
    if not dataset_parts:
        raise ValueError("Abuse.ch URLhaus dataset URL is missing the export filename.")

    updated_path = "/" + "/".join(["v2", "files", "exports", auth_key, *dataset_parts])
    return urlunparse(parsed._replace(path=updated_path))


def _resolve_abuse_ch_dataset_url(source: Source) -> str:
    source_url = (source.url or "").strip()
    if source_url.rstrip("/") in {u.rstrip("/") for u in _ABUSE_CH_PUBLIC_RECENT_CSV_URLS}:
        return source_url or PUBLIC_ABUSE_CH_RECENT_CSV_URL

    if not source.api_key_vault_path:
        raise ValueError(
            "Abuse.ch URLhaus collection requires an Auth-Key stored in Vault. "
            "Update the source with an API key before enabling it, or use the public "
            f"recent CSV feed at {PUBLIC_ABUSE_CH_RECENT_CSV_URL}."
        )

    try:
        secret = read_secret(source.api_key_vault_path)
    except Exception as exc:
        raise ValueError(
            f"Abuse.ch URLhaus Auth-Key could not be read from Vault path '{source.api_key_vault_path}'."
        ) from exc

    auth_key = str(secret.get("api_key") or secret.get("auth_key") or "").strip()
    if not auth_key:
        raise ValueError(
            "Abuse.ch URLhaus collection requires an Auth-Key in Vault under 'api_key' or 'auth_key'."
        )

    return _build_abuse_ch_dataset_url(source.url or DEFAULT_ABUSE_CH_DATASET_URL, auth_key)


def _collect_abuse_ch_csv_entries(source: Source) -> tuple[list[dict], list[str]]:
    headers = _source_headers(source)
    payload_text = _read_text_from_url(_resolve_abuse_ch_dataset_url(source), headers)

    data_lines = [line for line in payload_text.splitlines() if line and not line.startswith("#")]
    if not data_lines:
        return [], [f"source '{source.name}' returned empty CSV"]

    reader = csv.DictReader(data_lines, fieldnames=_URLHAUS_CSV_COLUMNS)
    entries: list[dict] = []
    for row in reader:
        url_value = (row.get("url") or "").strip()
        if not url_value or url_value.lower() == "url":
            continue
        threat = (row.get("threat") or "").strip()
        tags = (row.get("tags") or "").strip()
        content = f"Malicious URL: {url_value}. Threat: {threat}. Tags: {tags}."
        entries.append({
            "source_name": source.name,
            "source_type": source.type.value,
            "title": f"URLhaus: {threat or 'malware'} — {url_value[:80]}",
            "link": row.get("urlhaus_link") or url_value,
            "content": content,
        })
        if len(entries) >= _ABUSE_CH_ITEM_LIMIT:
            break

    if not entries:
        return [], [f"source '{source.name}' CSV contained no usable URL rows"]
    return entries, []


# ---------------------------------------------------------------------------
# OTX (AlienVault) — structured pulse/indicator parsing
# ---------------------------------------------------------------------------

def _collect_otx_entries(source: Source) -> tuple[list[dict], list[str]]:
    """Parse AlienVault OTX subscribed pulses. Indicators are extracted directly
    from the API response without regex, preserving their typed structure."""
    headers = _source_headers(source)
    notes: list[str] = []
    entries: list[dict] = []
    total_iocs = 0

    try:
        payload_text = _read_text_from_url(source.url or "", headers)
        data = json.loads(payload_text)
    except Exception as exc:
        return [], [f"OTX fetch failed: {exc}"]

    pulses = data.get("results") or []
    if not pulses:
        return [], ["OTX returned 0 pulses"]

    for pulse in pulses:
        pulse_name = str(pulse.get("name") or "OTX Pulse").strip()
        pulse_id = str(pulse.get("id") or "").strip()
        pulse_link = f"https://otx.alienvault.com/pulse/{pulse_id}" if pulse_id else ""
        pulse_desc = str(pulse.get("description") or "").strip()

        raw_iocs: list[dict] = []
        for ind in pulse.get("indicators") or []:
            ind_type_str = str(ind.get("type") or "").strip()
            ind_value = str(ind.get("indicator") or "").strip()
            ind_desc = str(ind.get("description") or ind.get("title") or "").strip()

            if not ind_value:
                continue

            ioc_type = _OTX_TYPE_MAP.get(ind_type_str)
            if ioc_type is None:
                continue

            # Compound values like "evil.exe|abcdef0123..." — take hash part
            if "|" in ind_value and ioc_type in {IocType.MD5, IocType.SHA1, IocType.SHA256}:
                ind_value = ind_value.split("|")[-1].strip()

            ioc_dict = _make_ioc_dict(
                ioc_type,
                ind_value,
                description=f"OTX/{pulse_name}: {ind_desc or ind_value[:80]}",
            )
            if ioc_dict:
                raw_iocs.append(ioc_dict)

            if total_iocs + len(raw_iocs) >= _STRUCTURED_IOC_LIMIT:
                break

        if raw_iocs:
            entries.append({
                "source_name": source.name,
                "source_type": source.type.value,
                "title": pulse_name,
                "link": pulse_link,
                "content": pulse_desc or pulse_name,
                "raw_iocs": raw_iocs,
            })
            total_iocs += len(raw_iocs)

        if total_iocs >= _STRUCTURED_IOC_LIMIT:
            notes.append(f"OTX: reached {_STRUCTURED_IOC_LIMIT}-IoC limit; remaining pulses skipped")
            break

    notes.append(f"OTX: {len(pulses)} pulse(s), {total_iocs} structured IoC(s)")
    return entries, notes


# ---------------------------------------------------------------------------
# CIRCL MISP feed — manifest → per-event JSON parsing
# ---------------------------------------------------------------------------

def _collect_circl_entries(source: Source) -> tuple[list[dict], list[str]]:
    """Fetch CIRCL OSINT MISP feed. Downloads manifest.json to find the most
    recent events, then fetches each event's JSON and extracts typed attributes."""
    headers = _source_headers(source)
    notes: list[str] = []

    manifest_url = (source.url or "https://www.circl.lu/doc/misp/feed-osint/manifest.json").strip()
    base_url = manifest_url.rsplit("/", 1)[0] + "/"

    try:
        manifest_text = _read_text_from_url(manifest_url, headers)
        manifest = json.loads(manifest_text)
    except Exception as exc:
        return [], [f"CIRCL manifest fetch failed: {exc}"]

    if not isinstance(manifest, dict):
        return [], ["CIRCL manifest has unexpected format"]

    # Sort event UUIDs by timestamp descending, take the N most recent
    timestamped: list[tuple[int, str]] = []
    for uuid_key, meta in manifest.items():
        ts = 0
        if isinstance(meta, dict):
            ts = int(
                meta.get("timestamp")
                or (meta.get("Event") or {}).get("timestamp")
                or 0
            )
        timestamped.append((ts, uuid_key))
    timestamped.sort(reverse=True)
    recent_uuids = [uuid for _, uuid in timestamped[:_CIRCL_EVENTS_TO_FETCH]]

    entries: list[dict] = []
    total_iocs = 0

    for event_uuid in recent_uuids:
        event_url = f"{base_url}{event_uuid}.json"
        try:
            event_text = _read_text_from_url(event_url, headers)
            event_data = json.loads(event_text)
        except Exception as exc:
            notes.append(f"CIRCL event {event_uuid[:8]} fetch failed: {exc}")
            continue

        event_obj = event_data.get("Event") or event_data
        event_info = str(event_obj.get("info") or "CIRCL MISP Event").strip()
        attributes = event_obj.get("Attribute") or []

        raw_iocs: list[dict] = []
        for attr in attributes:
            attr_type = str(attr.get("type") or "").strip().lower()
            attr_value = str(attr.get("value") or "").strip()
            attr_comment = str(attr.get("comment") or "").strip()

            if not attr_value:
                continue

            mapped_type = _CIRCL_TYPE_MAP.get(attr_type)
            if mapped_type is None:
                continue

            # Compound values — "evil.exe|<hash>" → take the relevant part
            if "|" in attr_value:
                parts = attr_value.split("|")
                if any(attr_type.endswith(sfx) for sfx in ("|sha256", "|sha1", "|md5")):
                    attr_value = parts[-1].strip()
                else:
                    attr_value = parts[0].strip()

            ioc_dict = _make_ioc_dict(
                mapped_type,
                attr_value,
                description=f"CIRCL/{event_info[:80]}: {attr_comment or attr_value[:80]}",
            )
            if ioc_dict:
                raw_iocs.append(ioc_dict)

        if raw_iocs:
            entries.append({
                "source_name": source.name,
                "source_type": source.type.value,
                "title": event_info,
                "link": event_url,
                "content": event_info,
                "raw_iocs": raw_iocs,
            })
            total_iocs += len(raw_iocs)

        if total_iocs >= _STRUCTURED_IOC_LIMIT:
            notes.append(f"CIRCL: reached {_STRUCTURED_IOC_LIMIT}-IoC limit")
            break

    notes.append(f"CIRCL: {len(recent_uuids)} event(s) fetched, {total_iocs} structured IoC(s)")
    return entries, notes


# ---------------------------------------------------------------------------
# Generic JSON fallback (unrecognised structured sources)
# ---------------------------------------------------------------------------

_GENERIC_ITEM_LIMIT = 20


def _flatten_payload_records(payload: object) -> list[str]:
    records: list[str] = []

    def visit(value: object) -> None:
        if isinstance(value, dict):
            if "indicator" in value and isinstance(value["indicator"], str):
                fields = [str(value.get(k, "")) for k in ("title", "description", "indicator", "type")]
                records.append(" ".join(p for p in fields if p).strip())
                return
            scalar_parts = [str(v) for v in value.values() if isinstance(v, (str, int, float))]
            if scalar_parts:
                records.append(" ".join(p for p in scalar_parts if p).strip())
            for nested in value.values():
                if isinstance(nested, (dict, list)):
                    visit(nested)
            return
        if isinstance(value, list):
            for item in value:
                visit(item)
            return
        if isinstance(value, (str, int, float)):
            records.append(str(value))

    visit(payload)
    return [r for r in records if r][:_GENERIC_ITEM_LIMIT]


def _collect_generic_intel_entries(source: Source) -> tuple[list[dict], list[str]]:
    headers = _source_headers(source)
    payload_text = _read_text_from_url(source.url or "", headers)
    notes: list[str] = []
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError:
        payload = payload_text

    records = _flatten_payload_records(payload)
    if not records:
        return [], [f"source '{source.name}' returned no usable records"]

    entries = [
        {
            "source_name": source.name,
            "source_type": source.type.value,
            "title": f"{source.name} record {i + 1}",
            "link": source.url or "",
            "content": record,
        }
        for i, record in enumerate(records)
    ]
    return entries, notes


# ---------------------------------------------------------------------------
# Public dispatcher
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# NVD CVE structured feed
# ---------------------------------------------------------------------------

_NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_RESULTS_PER_PAGE = 100   # keep well within rate limits (5 req/30s without key)
_NVD_DEFAULT_LOOKBACK_HOURS = 6


def _cvss_to_severity(base_score: float):
    from backend.models.enums import Severity as _Sev
    if base_score >= 9.0:
        return _Sev.CRITICAL
    if base_score >= 7.0:
        return _Sev.HIGH
    if base_score >= 4.0:
        return _Sev.MEDIUM
    if base_score > 0.0:
        return _Sev.LOW
    return _Sev.INFO


def _collect_nvd_entries(source: Source) -> tuple[list[dict], list[str]]:
    from datetime import datetime, timezone, timedelta

    now = datetime.now(timezone.utc)
    lookback = source.last_polled_at or (now - timedelta(hours=_NVD_DEFAULT_LOOKBACK_HOURS))

    # NVD API key is optional — higher rate limit with key, 2000 req/day without
    nvd_api_key: str | None = None
    if source.api_key_vault_path:
        try:
            secret = read_secret(source.api_key_vault_path)
            nvd_api_key = str(secret.get("api_key") or "").strip() or None
        except Exception:
            pass

    params: dict = {
        "pubStartDate": lookback.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": _NVD_RESULTS_PER_PAGE,
        "startIndex": 0,
    }
    if nvd_api_key:
        params["apiKey"] = nvd_api_key

    try:
        response = requests.get(
            _NVD_BASE_URL,
            params=params,
            headers={"User-Agent": "HUNTER-Collector/0.3"},
            timeout=60,
            verify=True,
        )
        response.raise_for_status()
        data = response.json()
    except Exception as exc:
        return [], [f"NVD API request failed: {exc}"]

    entries: list[dict] = []
    errors: list[str] = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "").strip().upper()
        if not cve_id:
            continue

        # English description
        description = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "",
        )

        # CVSS score — prefer v3.1, then v3.0, then v2
        cvss_score = 0.0
        cvss_vector = ""
        cvss_severity_label = ""
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key, [])
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore") or 0.0)
                cvss_vector = cvss_data.get("vectorString", "")
                cvss_severity_label = cvss_data.get("baseSeverity", "")
                break

        # CWE identifiers
        cwes: list[str] = []
        for w in cve.get("weaknesses", []):
            for d in w.get("description", []):
                v = d.get("value", "")
                if v.startswith("CWE-"):
                    cwes.append(v)

        # Top 5 references
        refs = [r["url"] for r in cve.get("references", [])[:5] if r.get("url")]

        # Affected products from CPE (vendor:product pairs)
        affected: list[str] = []
        for config in cve.get("configurations", [])[:3]:
            for node in config.get("nodes", [])[:2]:
                for cpe_match in node.get("cpeMatch", [])[:3]:
                    cpe = cpe_match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) >= 5 and parts[3] not in ("*", "") and parts[4] not in ("*", ""):
                        affected.append(f"{parts[3]}:{parts[4]}")
        affected = list(dict.fromkeys(affected))[:10]

        enrichment = {
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cvss_severity": cvss_severity_label,
            "description": description[:500],
            "cwes": cwes[:5],
            "references": refs,
            "affected_products": affected,
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
            "source": "NVD",
        }

        ioc_dict = {
            "type": IocType.CVE,
            "value": cve_id,
            "value_normalized": cve_id,
            "severity": _cvss_to_severity(cvss_score),
            "confidence": 99,
            "description": f"NVD {cve_id}: {description[:200]}",
            "enrichment": enrichment,
        }

        entries.append({
            "source_name": source.name,
            "source_type": source.type.value,
            "title": cve_id,
            "link": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "content": f"{cve_id}: {description}",
            "raw_iocs": [ioc_dict],
            "published_at": (cve.get("published") or "").strip() or None,
        })

    logger.info("NVD: collected %d CVEs (window: %s → %s)", len(entries), lookback.isoformat(), now.isoformat())
    return entries, errors


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

def collect_source_entries(source: Source) -> tuple[list[dict], list[str]]:
    if source.type == SourceType.RSS:
        entries, notes = _collect_rss_entries(source)
    elif source.type == SourceType.ABUSE_CH:
        entries, notes = _collect_abuse_ch_csv_entries(source)
    elif source.type == SourceType.OTX:
        entries, notes = _collect_otx_entries(source)
    elif source.type == SourceType.CIRCL:
        entries, notes = _collect_circl_entries(source)
    elif source.type == SourceType.NVD:
        entries, notes = _collect_nvd_entries(source)
    else:
        raise ValueError(f"Unsupported source type '{source.type.value}' for threat-intelligence collection.")

    # Stamp the canonical source id on every entry centrally so the knowledge
    # base can persist articles.source_id without each collector repeating it.
    # Individual collectors may set per-entry metadata (e.g. published_at); we
    # only fill source_id when they have not.
    for entry in entries:
        entry.setdefault("source_id", source.id)
    return entries, notes
