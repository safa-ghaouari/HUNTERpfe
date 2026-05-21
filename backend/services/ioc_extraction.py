from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from backend.models.enums import IocType, Severity, TlpLevel

_DEFANG_PATTERNS = (
    (re.compile(r"\[\.\]"), "."),
    (re.compile(r"\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"hxxps?://", re.IGNORECASE), lambda m: m.group(0).replace("hxx", "htt")),
)

# Common file extensions that the domain regex would incorrectly match
_NON_TLD_EXTENSIONS = frozenset({
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "scr", "pif",
    "zip", "rar", "7z", "tar", "gz", "bz2",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "bmp", "svg", "ico",
    "txt", "csv", "log", "xml", "json", "yaml", "yml", "ini", "cfg",
    "php", "asp", "aspx", "jsp", "html", "htm",
    "py", "rb", "sh", "pl", "c", "cpp", "h",
    "tmp", "bak", "old", "orig",
})
_COMMON_PUBLIC_TLDS = frozenset({
    "ac", "ae", "ai", "app", "ar", "at", "au", "be", "biz", "br", "ca", "cc",
    "ch", "cl", "cloud", "cn", "co", "com", "de", "dev", "dk", "dz", "edu",
    "eg", "es", "eu", "fi", "fr", "gov", "hk", "id", "ie", "il", "in", "info",
    "int", "io", "ir", "it", "jp", "kr", "live", "ma", "me", "mil", "mx",
    "my", "name", "net", "ng", "nl", "no", "online", "org", "pe", "pk", "pl",
    "pro", "pt", "ro", "ru", "sa", "se", "sg", "shop", "site", "store", "tech",
    "th", "tn", "top", "tr", "tv", "tw", "ua", "uk", "us", "vn", "xyz", "za",
})
_STRICT_DOMAIN_SOURCES = frozenset({"client_ingest", "client_log", "secureworks"})

_URL_PATTERN = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.IGNORECASE)
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b", re.IGNORECASE)
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")


# Base confidence by IoC type — represents format certainty (how unambiguous the pattern is)
_BASE_CONFIDENCE: dict[IocType, int] = {
    IocType.URL: 88,
    IocType.DOMAIN: 75,
    IocType.IP: 72,
    IocType.EMAIL: 70,
    IocType.CVE: 85,
    IocType.SHA256: 95,
    IocType.SHA1: 88,
    IocType.MD5: 80,
    IocType.FILENAME: 60,
    IocType.MUTEX: 65,
    IocType.OTHER: 50,
}

# Source trust multiplier — reflects how curated/verified each source is
_SOURCE_TRUST: dict[str, float] = {
    "nvd":          1.00,   # official NIST CVE database
    "abuse_ch":     0.97,   # machine-verified malware/botnet feeds
    "secureworks":  0.95,   # commercial threat intelligence
    "otx":          0.88,   # community feed, quality varies
    "circl":        0.85,   # curated OSINT, mostly reliable
    "rss":          0.65,   # unverified news/blog scraping
    "manual":       0.75,   # human-entered, may contain errors
    "client_ingest":0.78,
}

# Severity escalation keywords found anywhere in the source text
_CRITICAL_KEYWORDS = frozenset({
    "ransomware", "zero-day", "0-day", "actively exploited", "exploit kit",
    "wiper", "wiperware", "apt", "advanced persistent threat", "nation-state",
    "critical infrastructure", "supply chain attack",
})
_HIGH_KEYWORDS = frozenset({
    "malware", "trojan", "backdoor", "c2", "command and control", "command-and-control",
    "botnet", "phishing", "spear-phishing", "exploit", "dropper", "stealer",
    "rat", "remote access trojan", "keylogger", "infostealer", "rootkit",
    "data exfiltration", "lateral movement", "privilege escalation",
})
_MEDIUM_KEYWORDS = frozenset({
    "suspicious", "potentially malicious", "scan", "probe", "brute force",
    "bruteforce", "spam", "credential stuffing", "reconnaissance", "enumeration",
})
# Confidence adjustment keywords
_CONFIRMED_KEYWORDS = frozenset({"confirmed", "verified", "validated", "attributed", "ioc"})
_UNCERTAIN_KEYWORDS = frozenset({"suspected", "possibly", "may be", "unverified", "potential", "alleged"})


def _score_severity(base: Severity, text_lower: str) -> Severity:
    """Escalate or keep severity based on threat keywords found in context."""
    if any(kw in text_lower for kw in _CRITICAL_KEYWORDS):
        return Severity.CRITICAL
    if any(kw in text_lower for kw in _HIGH_KEYWORDS):
        return Severity.HIGH if base in (Severity.LOW, Severity.MEDIUM) else base
    if any(kw in text_lower for kw in _MEDIUM_KEYWORDS):
        return Severity.MEDIUM if base == Severity.LOW else base
    return base


def _base_severity(ioc_type: IocType) -> Severity:
    return {
        IocType.URL: Severity.HIGH,
        IocType.DOMAIN: Severity.MEDIUM,
        IocType.IP: Severity.MEDIUM,
        IocType.EMAIL: Severity.LOW,
        IocType.CVE: Severity.HIGH,
        IocType.SHA256: Severity.HIGH,
        IocType.SHA1: Severity.HIGH,
        IocType.MD5: Severity.HIGH,
        IocType.FILENAME: Severity.MEDIUM,
        IocType.MUTEX: Severity.MEDIUM,
        IocType.OTHER: Severity.LOW,
    }.get(ioc_type, Severity.MEDIUM)


def _score_confidence(ioc_type: IocType, source_type: str, text_lower: str) -> int:
    base = _BASE_CONFIDENCE.get(ioc_type, 60)
    trust = _SOURCE_TRUST.get(source_type, 0.70)
    score = base * trust
    # Context modifiers
    if any(kw in text_lower for kw in _CONFIRMED_KEYWORDS):
        score += 5
    if any(kw in text_lower for kw in _UNCERTAIN_KEYWORDS):
        score -= 8
    return max(10, min(99, round(score)))


# Keep these as public helpers for callers that use them directly
def confidence_for_type(ioc_type: IocType) -> int:
    return _BASE_CONFIDENCE.get(ioc_type, 60)


def severity_for_type(ioc_type: IocType) -> Severity:
    return _base_severity(ioc_type)


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_global
    except ValueError:
        return False


def _is_probable_domain(domain: str, source_type: str) -> bool:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return False
    if "/" in cleaned or "\\" in cleaned or "@" in cleaned:
        return False
    tld = cleaned.rsplit(".", 1)[-1]
    if tld in _NON_TLD_EXTENSIONS:
        return False
    if source_type in _STRICT_DOMAIN_SOURCES and tld not in _COMMON_PUBLIC_TLDS:
        return False
    return True


def _iter_matches(pattern: re.Pattern[str], text: str) -> Iterable[str]:
    for match in pattern.findall(text):
        yield match[0] if isinstance(match, tuple) else match


def normalize_text(text: str) -> str:
    result = text
    for pattern, replacement in _DEFANG_PATTERNS:
        if callable(replacement):
            result = pattern.sub(replacement, result)
        else:
            result = pattern.sub(replacement, result)
    return result


def extract_iocs(text: str, source_type: str, description_prefix: str) -> list[dict]:
    normalized_text = normalize_text(text)
    text_lower = normalized_text.lower()
    seen: set[tuple[IocType, str]] = set()
    results: list[dict] = []

    # Track URL hosts so we can suppress duplicate DOMAIN entries
    url_hosts: set[str] = set()

    def add_match(ioc_type: IocType, raw_value: str, normalized_value: str) -> None:
        key = normalized_value.strip().lower()
        if not key:
            return
        if (ioc_type, key) in seen:
            return
        seen.add((ioc_type, key))
        results.append({
            "type": ioc_type,
            "value": raw_value,
            "value_normalized": normalized_value,
            "severity": _score_severity(_base_severity(ioc_type), text_lower),
            "confidence": _score_confidence(ioc_type, source_type, text_lower),
            "tlp": TlpLevel.AMBER,
            "source_type": source_type,
            "description": f"{description_prefix}: {normalized_value}",
        })

    # URLs first so we can record their hosts for domain dedup
    for raw_url in _iter_matches(_URL_PATTERN, normalized_text):
        cleaned = raw_url.rstrip(".,);]>\"'")
        add_match(IocType.URL, raw_url, cleaned)
        try:
            from urllib.parse import urlparse as _up
            host = _up(cleaned).hostname or ""
            if host:
                url_hosts.add(host.lower())
        except Exception:
            pass

    # Domains — skip if already captured as part of a URL host, or if the suffix
    # is a common file extension rather than a real TLD
    for raw_domain in _iter_matches(_DOMAIN_PATTERN, normalized_text):
        cleaned = raw_domain.lower().rstrip(".")
        if cleaned in url_hosts:
            continue
        if not _is_probable_domain(cleaned, source_type):
            continue
        add_match(IocType.DOMAIN, raw_domain, cleaned)

    for raw_email in _iter_matches(_EMAIL_PATTERN, normalized_text):
        add_match(IocType.EMAIL, raw_email, raw_email.lower())

    for raw_cve in _iter_matches(_CVE_PATTERN, normalized_text):
        add_match(IocType.CVE, raw_cve, raw_cve.upper())

    # Hashes — longest first to prevent shorter patterns from matching substrings
    for raw_hash in _iter_matches(_SHA256_PATTERN, normalized_text):
        add_match(IocType.SHA256, raw_hash, raw_hash.lower())

    for raw_hash in _iter_matches(_SHA1_PATTERN, normalized_text):
        # Skip 40-char runs that are leading substrings of a 64-char SHA256 already seen
        if raw_hash.lower() not in {v for (t, v) in seen if t == IocType.SHA256}:
            add_match(IocType.SHA1, raw_hash, raw_hash.lower())

    for raw_hash in _iter_matches(_MD5_PATTERN, normalized_text):
        add_match(IocType.MD5, raw_hash, raw_hash.lower())

    # IPs — only public, globally-routable addresses
    for raw_ip in _iter_matches(_IP_PATTERN, normalized_text):
        if _is_public_ip(raw_ip):
            try:
                parsed_ip = ipaddress.ip_address(raw_ip)
                add_match(IocType.IP, raw_ip, str(parsed_ip))
            except ValueError:
                pass

    return results
