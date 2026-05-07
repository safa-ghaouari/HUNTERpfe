"""MITRE ATT&CK mapping service.

The service stores analyst and automatic mappings for alerts and correlation
findings. Automatic rules are deliberately explainable and conservative; they
produce confidence-scored suggestions, not claims of confirmed attacker intent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.correlation import CorrelationFinding
from backend.models.mitre import AlertMitreMapping, CorrelationMitreMapping, MitreTechnique

SENSITIVE_EVIDENCE_KEYS = {
    "api_key",
    "authorization",
    "bearer",
    "client_secret",
    "password",
    "preshared_key",
    "private_key",
    "secret",
    "secret_values",
    "token",
    "vault_path",
}
_TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


@dataclass(frozen=True)
class DefaultMitreTechnique:
    technique_id: str
    name: str
    tactic: str
    description: str
    url: str


@dataclass(frozen=True)
class MitreSuggestion:
    technique_id: str
    confidence: int
    source: str
    reason: str


DEFAULT_MITRE_TECHNIQUES: tuple[DefaultMitreTechnique, ...] = (
    DefaultMitreTechnique(
        "T1059.001",
        "PowerShell",
        "Execution",
        "Command and scripting interpreter activity using PowerShell.",
        "https://attack.mitre.org/techniques/T1059/001/",
    ),
    DefaultMitreTechnique(
        "T1053.005",
        "Scheduled Task",
        "Persistence",
        "Scheduled task or job behavior commonly used for persistence.",
        "https://attack.mitre.org/techniques/T1053/005/",
    ),
    DefaultMitreTechnique(
        "T1071.001",
        "Web Protocols",
        "Command and Control",
        "Command and control or suspicious communications over web protocols.",
        "https://attack.mitre.org/techniques/T1071/001/",
    ),
    DefaultMitreTechnique(
        "T1190",
        "Exploit Public-Facing Application",
        "Initial Access",
        "Exploitation of an internet-facing application or service.",
        "https://attack.mitre.org/techniques/T1190/",
    ),
    DefaultMitreTechnique(
        "T1566.002",
        "Spearphishing Link",
        "Initial Access",
        "Phishing delivery through a malicious link.",
        "https://attack.mitre.org/techniques/T1566/002/",
    ),
    DefaultMitreTechnique(
        "T1204.002",
        "Malicious File",
        "Execution",
        "User execution of a malicious file.",
        "https://attack.mitre.org/techniques/T1204/002/",
    ),
    DefaultMitreTechnique(
        "T1003.001",
        "LSASS Memory",
        "Credential Access",
        "Credential dumping against LSASS memory.",
        "https://attack.mitre.org/techniques/T1003/001/",
    ),
)

DEFAULT_TECHNIQUE_BY_ID = {item.technique_id: item for item in DEFAULT_MITRE_TECHNIQUES}


def normalize_technique_id(value: str) -> str:
    value = (value or "").strip().upper()
    value = value.removeprefix("ATTACK.")
    return value.replace("/", ".").replace("-", ".")


async def ensure_default_mitre_techniques(session: AsyncSession) -> int:
    """Idempotently register the small built-in technique set."""
    existing_ids = set(
        (
            await session.execute(
                select(MitreTechnique.technique_id).where(
                    MitreTechnique.technique_id.in_([t.technique_id for t in DEFAULT_MITRE_TECHNIQUES])
                )
            )
        ).scalars().all()
    )
    created = 0
    for item in DEFAULT_MITRE_TECHNIQUES:
        if item.technique_id in existing_ids:
            continue
        session.add(
            MitreTechnique(
                technique_id=item.technique_id,
                name=item.name,
                tactic=item.tactic,
                description=item.description,
                url=item.url,
            )
        )
        created += 1
    if created:
        await session.flush()
    return created


def sanitize_evidence(value: Any) -> Any:
    """Return evidence with secret-looking keys removed.

    This is intentionally key-based because evidence may contain nested raw
    events from several integrations. Values are not logged or inspected for
    secrets; sensitive keys are replaced with a redaction marker.
    """
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            key_lower = key_text.lower()
            if any(marker in key_lower for marker in SENSITIVE_EVIDENCE_KEYS):
                sanitized[key_text] = "[redacted]"
            else:
                sanitized[key_text] = sanitize_evidence(item)
        return sanitized
    if isinstance(value, list):
        return [sanitize_evidence(item) for item in value[:50]]
    return value


def suggest_mitre_for_alert(alert: Alert) -> list[MitreSuggestion]:
    context = {
        "title": alert.title,
        "description": alert.description,
        "raw_log_ref": alert.raw_log_ref,
        "mitre_technique_id": alert.mitre_technique_id,
        "evidence_summary": alert.evidence_summary,
        "recommended_action": alert.recommended_action,
    }
    suggestions = _suggest_from_context(context)

    if alert.mitre_technique_id:
        suggestions.append(
            MitreSuggestion(
                technique_id=normalize_technique_id(alert.mitre_technique_id),
                confidence=85,
                source="automatic",
                reason="Alert already carries a primary MITRE technique ID.",
            )
        )
    return _dedupe_suggestions(suggestions)


def suggest_mitre_for_correlation(finding: CorrelationFinding) -> list[MitreSuggestion]:
    context = {
        "match_type": finding.match_type,
        "matched_value": finding.matched_value,
        "source_internal": finding.source_internal,
        "source_external": finding.source_external,
        "explanation": finding.explanation,
        "recommendation": finding.recommendation,
        "evidence": finding.evidence,
        "score_breakdown": finding.score_breakdown,
    }
    return _dedupe_suggestions(_suggest_from_context(context))


def _suggest_from_context(context: dict[str, Any]) -> list[MitreSuggestion]:
    text = _flatten_text(context)
    match_type = str(context.get("match_type") or "").lower()
    matched_value = str(context.get("matched_value") or "").lower()
    suggestions: list[MitreSuggestion] = []

    for technique_id in sorted({normalize_technique_id(match.group(0)) for match in _TECHNIQUE_ID_RE.finditer(text)}):
        suggestions.append(
            MitreSuggestion(
                technique_id,
                85,
                "sigma" if "sigma" in text else "automatic",
                "Existing MITRE ATT&CK technique tag was present in detection evidence.",
            )
        )

    if _contains_any(text, ("phish", "spearphish", "credential harvest", "login lure")):
        suggestions.append(MitreSuggestion("T1566.002", 75, "automatic", "Phishing URL/link context was detected."))

    if match_type in {"domain", "url"} or _contains_any(text, ("dns", "proxy", "web log", "http", "https", "url")):
        suggestions.append(
            MitreSuggestion("T1071.001", 65, "automatic", "Domain/URL or web-protocol network activity was detected.")
        )

    if match_type == "cve" or matched_value.startswith("cve-") or _contains_any(text, ("openvas", "vulnerability", "cvss", "public-facing", "internet-facing", "dmz")):
        suggestions.append(
            MitreSuggestion("T1190", 60, "automatic", "CVE/vulnerability evidence may indicate public-facing application exploitation; confirm exposure.")
        )

    if _contains_any(text, ("powershell", "pwsh", "-encodedcommand", "invoke-expression", "iex ")):
        suggestions.append(MitreSuggestion("T1059.001", 80, "automatic", "Suspicious PowerShell command context was detected."))

    if _contains_any(text, ("schtasks", "scheduled task", "task scheduler", "at.exe")):
        suggestions.append(MitreSuggestion("T1053.005", 75, "automatic", "Scheduled task behavior was detected."))

    if match_type in {"hash", "md5", "sha1", "sha256"} or _contains_any(text, ("malware", "malicious file", "file hash", "execution confirmed")):
        suggestions.append(MitreSuggestion("T1204.002", 65, "automatic", "Malicious file/hash execution context was detected."))

    if _contains_any(text, ("lsass", "mimikatz", "credential dump", "sekurlsa", "procdump")):
        suggestions.append(MitreSuggestion("T1003.001", 80, "automatic", "Credential dumping or LSASS evidence was detected."))

    return suggestions


def _contains_any(text: str, needles: Iterable[str]) -> bool:
    return any(needle in text for needle in needles)


def _flatten_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        return " ".join(f"{k} {_flatten_text(v)}" for k, v in value.items()).lower()
    if isinstance(value, list):
        return " ".join(_flatten_text(v) for v in value).lower()
    return str(value).lower()


def _dedupe_suggestions(suggestions: list[MitreSuggestion]) -> list[MitreSuggestion]:
    by_id: dict[str, MitreSuggestion] = {}
    for suggestion in suggestions:
        technique_id = normalize_technique_id(suggestion.technique_id)
        normalized = MitreSuggestion(
            technique_id=technique_id,
            confidence=suggestion.confidence,
            source=suggestion.source,
            reason=suggestion.reason,
        )
        current = by_id.get(technique_id)
        if current is None or normalized.confidence > current.confidence:
            by_id[technique_id] = normalized
    return list(by_id.values())


async def upsert_alert_mitre_mapping(
    session: AsyncSession,
    *,
    alert: Alert,
    technique_id: str,
    confidence: int,
    source: str,
    evidence: dict[str, Any] | None,
) -> tuple[AlertMitreMapping, bool]:
    technique_id = normalize_technique_id(technique_id)
    await _require_technique(session, technique_id)
    safe_evidence = sanitize_evidence(evidence)

    existing = (
        await session.execute(
            select(AlertMitreMapping).where(
                AlertMitreMapping.alert_id == alert.id,
                AlertMitreMapping.technique_id == technique_id,
                AlertMitreMapping.source == source,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.confidence = max(existing.confidence, confidence)
        if safe_evidence:
            existing.evidence = safe_evidence
        if alert.mitre_technique_id is None:
            alert.mitre_technique_id = technique_id
        return existing, False

    mapping = AlertMitreMapping(
        alert_id=alert.id,
        technique_id=technique_id,
        confidence=confidence,
        source=source,
        evidence=safe_evidence,
    )
    session.add(mapping)
    await session.flush()

    if alert.mitre_technique_id is None:
        alert.mitre_technique_id = technique_id
    return mapping, True


async def upsert_correlation_mitre_mapping(
    session: AsyncSession,
    *,
    finding: CorrelationFinding,
    technique_id: str,
    confidence: int,
    source: str,
    evidence: dict[str, Any] | None,
) -> tuple[CorrelationMitreMapping, bool]:
    technique_id = normalize_technique_id(technique_id)
    await _require_technique(session, technique_id)
    safe_evidence = sanitize_evidence(evidence)

    existing = (
        await session.execute(
            select(CorrelationMitreMapping).where(
                CorrelationMitreMapping.correlation_finding_id == finding.id,
                CorrelationMitreMapping.hunt_id == finding.hunt_id,
                CorrelationMitreMapping.technique_id == technique_id,
                CorrelationMitreMapping.source == source,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.confidence = max(existing.confidence, confidence)
        if safe_evidence:
            existing.evidence = safe_evidence
        return existing, False

    mapping = CorrelationMitreMapping(
        hunt_id=finding.hunt_id,
        correlation_finding_id=finding.id,
        technique_id=technique_id,
        confidence=confidence,
        source=source,
        evidence=safe_evidence,
    )
    session.add(mapping)
    await session.flush()
    return mapping, True


async def auto_map_alert(session: AsyncSession, alert: Alert) -> tuple[list[AlertMitreMapping], int, int]:
    await ensure_default_mitre_techniques(session)
    mappings: list[AlertMitreMapping] = []
    created = 0
    existing = 0
    for suggestion in suggest_mitre_for_alert(alert):
        mapping, was_created = await upsert_alert_mitre_mapping(
            session,
            alert=alert,
            technique_id=suggestion.technique_id,
            confidence=suggestion.confidence,
            source=suggestion.source,
            evidence={"reason": suggestion.reason, "source": "auto-map"},
        )
        mappings.append(mapping)
        created += 1 if was_created else 0
        existing += 0 if was_created else 1
    return mappings, created, existing


async def auto_map_correlation_finding(
    session: AsyncSession,
    finding: CorrelationFinding,
) -> tuple[list[CorrelationMitreMapping], int, int]:
    await ensure_default_mitre_techniques(session)
    mappings: list[CorrelationMitreMapping] = []
    created = 0
    existing = 0
    for suggestion in suggest_mitre_for_correlation(finding):
        mapping, was_created = await upsert_correlation_mitre_mapping(
            session,
            finding=finding,
            technique_id=suggestion.technique_id,
            confidence=suggestion.confidence,
            source=suggestion.source,
            evidence={"reason": suggestion.reason, "source": "auto-map"},
        )
        mappings.append(mapping)
        created += 1 if was_created else 0
        existing += 0 if was_created else 1
    return mappings, created, existing


async def _require_technique(session: AsyncSession, technique_id: str) -> MitreTechnique:
    technique = (
        await session.execute(
            select(MitreTechnique).where(MitreTechnique.technique_id == technique_id)
        )
    ).scalar_one_or_none()
    if technique is None:
        raise ValueError(f"MITRE technique {technique_id} is not registered.")
    return technique
