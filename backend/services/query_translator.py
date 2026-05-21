"""Per-platform query translator — Gap 3.

Given a HuntHypothesis (structured attack pattern) and a target client
platform, emit the platform-native query string a SOC analyst can paste
into the client's tool (Wazuh, Fortinet, Secureworks, OpenVAS, Elastic).

The translator never raises: unknown or empty platforms get a generic
keyword-only fallback, and any per-platform template error degrades to
that same fallback with a `# translation failed` comment.

Used by hunting_runner to attach `translated_queries` to job params and
hunt notes. Platforms that implement native query execution can submit these
queries directly and then feed the returned events/detections into the normal
correlation flow.
"""

from __future__ import annotations

from typing import Any, Callable


# ── Hypothesis accessors (tolerate dicts as well as ORM objects) ──────────


def _attr(hypothesis: Any, name: str, default: Any = None) -> Any:
    if hypothesis is None:
        return default
    if isinstance(hypothesis, dict):
        return hypothesis.get(name, default)
    return getattr(hypothesis, name, default)


def _keywords(hypothesis: Any) -> list[str]:
    raw = _attr(hypothesis, "search_keywords") or []
    return [str(k).strip() for k in raw if str(k).strip()]


def _mitre(hypothesis: Any) -> str | None:
    val = _attr(hypothesis, "mitre_technique_id")
    val = str(val).strip() if val else ""
    return val or None


def _attack_name(hypothesis: Any) -> str:
    return str(_attr(hypothesis, "attack_name") or "unknown_attack")


_DEFAULT_PERIOD_DAYS = 7
_WEAK_SECUREWORKS_KEYWORDS = {
    "base64",
    "bypass",
    "encrypt",
    "exploit",
    "patch",
    "vulnerable",
    "vulnerability",
}
_STRONG_SECUREWORKS_KEYWORDS_BY_TECHNIQUE = {
    "T1190": [
        "CVE-",
        "remote code execution",
        "RCE",
        "public-facing",
        "public facing",
        "web server",
        "web application",
        "web app",
        "VPN",
        "firewall",
        "Exchange",
        "Apache",
        "nginx",
        "Tomcat",
        "Confluence",
        "Citrix",
        "Fortinet",
        "SonicWall",
        "Ivanti",
        "proof of concept",
    ],
}


def _earliest_offset(period_days: int | None) -> str:
    """Relative Taegis CQL EARLIEST offset for the hunt's time window.

    Falls back to the historical 7-day default when no period is supplied or
    the value is unusable.
    """
    try:
        days = int(period_days)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        days = _DEFAULT_PERIOD_DAYS
    if days < 1:
        days = _DEFAULT_PERIOD_DAYS
    return f"-{days}d"


def _secureworks_keywords(hypothesis: Any) -> list[str]:
    mitre = (_mitre(hypothesis) or "").upper()
    if mitre in _STRONG_SECUREWORKS_KEYWORDS_BY_TECHNIQUE:
        return _STRONG_SECUREWORKS_KEYWORDS_BY_TECHNIQUE[mitre]
    return [
        keyword
        for keyword in _keywords(hypothesis)
        if keyword.strip().lower() not in _WEAK_SECUREWORKS_KEYWORDS
    ]


# ── Per-platform templates ────────────────────────────────────────────────


def _translate_wazuh(hypothesis: Any, period_days: int | None = None) -> str:
    """Wazuh REST API `q` filter expression.

    Reference: https://documentation.wazuh.com/current/user-manual/api/reference.html
    """
    keywords = _keywords(hypothesis)
    mitre = _mitre(hypothesis)
    clauses: list[str] = []
    if keywords:
        clauses.append("(" + " OR ".join(f'rule.description~"{k}"' for k in keywords) + ")")
    if mitre:
        clauses.append(f'rule.mitre.id~"{mitre}"')
    if not clauses:
        clauses.append(f'rule.description~"{_attack_name(hypothesis)}"')
    return " AND ".join(clauses)


def _translate_fortinet(hypothesis: Any, period_days: int | None = None) -> str:
    """FortiGate filter expression for /api/v2/log/* endpoints."""
    keywords = _keywords(hypothesis)
    parts: list[str] = []
    if keywords:
        parts.append("(" + " or ".join(f'msg=~"{k}"' for k in keywords) + ")")
    parts.append("action==deny")
    return " and ".join(parts)


def _translate_secureworks(hypothesis: Any, period_days: int | None = None) -> str:
    """Secureworks Taegis Advanced Search query for detections.

    Secureworks' Alerts GraphQL API exposes `alertsServiceSearch`, which
    accepts the same query language used by Advanced Search. Detection search
    supports fields such as `title` and `attack_technique_ids`, so keep the
    query valid for the native API instead of emitting an events-only reference.
    """
    keywords = _secureworks_keywords(hypothesis)
    mitre = _mitre(hypothesis)
    where_parts: list[str] = []
    if keywords:
        where_parts.extend(f"title CONTAINS '{_escape_taegis_string(k)}'" for k in keywords)
    if mitre:
        where_parts.append(f"attack_technique_ids CONTAINS '{_escape_taegis_string(mitre)}'")
    if not where_parts:
        where_parts.append(f"title CONTAINS '{_escape_taegis_string(_attack_name(hypothesis))}'")
    return (
        "FROM detection WHERE ("
        + " OR ".join(where_parts)
        + f") earliest={_earliest_offset(period_days)}"
    )


def _escape_taegis_string(value: str) -> str:
    """Escape a value for Taegis single-quoted query strings."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _translate_elastic(hypothesis: Any, period_days: int | None = None) -> str:
    """Elastic KQL — works in Kibana Discover and Detection rules."""
    keywords = _keywords(hypothesis)
    mitre = _mitre(hypothesis)
    parts: list[str] = []
    if keywords:
        parts.append("(" + " OR ".join(f'message: "{k}"' for k in keywords) + ")")
    if mitre:
        parts.append(f'threat.technique.id: "{mitre}"')
    if not parts:
        parts.append(f'message: "{_attack_name(hypothesis)}"')
    return " AND ".join(parts)


def _translate_openvas(hypothesis: Any, period_days: int | None = None) -> str:
    """OpenVAS / Greenbone GMP filter expression for scan results."""
    keywords = _keywords(hypothesis)
    if keywords:
        keyword_part = " ".join(f'name~"{k}"' for k in keywords)
        return f"severity>=7.0 and ({keyword_part})"
    return "severity>=7.0"


def _translate_generic(hypothesis: Any, period_days: int | None = None) -> str:
    """Fallback for platforms with no dedicated template."""
    keywords = _keywords(hypothesis)
    mitre = _mitre(hypothesis)
    if keywords:
        body = " OR ".join(f'"{k}"' for k in keywords)
    else:
        body = _attack_name(hypothesis)
    annotations: list[str] = [f"attack={_attack_name(hypothesis)!r}"]
    if mitre:
        annotations.append(f"mitre={mitre}")
    return f"{body}  # {' '.join(annotations)}"


# ── Registry ──────────────────────────────────────────────────────────────


_TRANSLATORS: dict[str, Callable[..., str]] = {
    "wazuh": _translate_wazuh,
    "fortinet": _translate_fortinet,
    "fortigate": _translate_fortinet,
    "secureworks": _translate_secureworks,
    "secureworks_taegis_xdr": _translate_secureworks,
    "elastic": _translate_elastic,
    "openvas": _translate_openvas,
    "greenbone": _translate_openvas,
}


def supported_platforms() -> list[str]:
    """Return the platform keys that have a dedicated template."""
    return sorted(_TRANSLATORS.keys())


def translate(hypothesis: Any, platform: str | None, period_days: int | None = None) -> str:
    """Return the platform-native query string for this hypothesis.

    `period_days` scopes the query's time window where the target platform
    supports it (currently Secureworks Taegis `EARLIEST`); platforms whose
    templates carry no time clause ignore it. Defaults to a 7-day lookback.

    Never raises — empty/unknown platforms get the generic fallback;
    per-platform template errors degrade to the generic fallback with a
    `# translation failed` comment so the result is always copy-pasteable.
    """
    if hypothesis is None:
        return ""
    if not platform:
        return _translate_generic(hypothesis, period_days)
    try:
        from backend.connectors.registry import connector_key
        key = connector_key(platform)
    except Exception:
        key = str(platform).strip().lower()
    translator = _TRANSLATORS.get(key, _translate_generic)
    try:
        return translator(hypothesis, period_days)
    except Exception as exc:
        return f"# translation failed: {exc!r}\n" + _translate_generic(hypothesis, period_days)
