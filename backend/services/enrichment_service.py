"""Observable enrichment service with safe provider abstraction.

The service never fabricates successful enrichment. Missing credentials,
disabled providers, unavailable network backends, and unsupported provider
types are persisted as explicit EnrichmentResult rows.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import requests
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.integrations.vault_client import read_secret, write_secret
from backend.models.alert import Alert
from backend.models.client import Client
from backend.models.correlation import CorrelationFinding
from backend.models.enrichment import EnrichmentProvider, EnrichmentResult
from backend.services.deduplication import enrichment_fingerprint, normalize_observable_value
from backend.services.mitre.mapping import sanitize_evidence

logger = logging.getLogger(__name__)

SUPPORTED_OBSERVABLE_TYPES = {"ip", "domain", "url", "hash", "cve", "email"}
HASH_TYPES = {"md5", "sha1", "sha256", "file_hash"}
DEFAULT_TIMEOUT_SECONDS = 20
IDENTITY_ANALYTICS_PROVIDER = "HUNTER Identity Analytics"
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(frozen=True)
class DefaultEnrichmentProvider:
    name: str
    provider_type: str
    description: str
    requires_api_key: bool
    base_url: str | None = None


DEFAULT_ENRICHMENT_PROVIDERS: tuple[DefaultEnrichmentProvider, ...] = (
    DefaultEnrichmentProvider("VirusTotal", "virustotal", "VirusTotal v3 observable reputation.", True, "https://www.virustotal.com/api/v3"),
    DefaultEnrichmentProvider("AbuseIPDB", "abuseipdb", "AbuseIPDB IP reputation.", True, "https://api.abuseipdb.com/api/v2"),
    DefaultEnrichmentProvider("Shodan", "shodan", "Shodan host exposure context.", True, "https://api.shodan.io"),
    DefaultEnrichmentProvider("URLhaus", "urlhaus", "Abuse.ch URLhaus URL malware intelligence.", False, "https://urlhaus-api.abuse.ch/v1"),
    DefaultEnrichmentProvider("AlienVault OTX", "otx", "AlienVault OTX observable pulses.", True, "https://otx.alienvault.com/api/v1"),
    DefaultEnrichmentProvider("PassiveTotal", "passivetotal", "PassiveTotal/RiskIQ context placeholder.", True, None),
)


class EnrichmentServiceError(ValueError):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def normalize_observable_type(observable_type: str) -> str:
    normalized = str(observable_type or "").strip().lower()
    if normalized in HASH_TYPES:
        normalized = "hash"
    return normalized


def validate_observable(observable_type: str, observable_value: str) -> tuple[str, str]:
    normalized_type = normalize_observable_type(observable_type)
    value = normalize_observable_value(normalized_type, observable_value)
    if normalized_type not in SUPPORTED_OBSERVABLE_TYPES:
        raise EnrichmentServiceError(f"Unsupported observable type: {observable_type}", status_code=400)
    if not value:
        raise EnrichmentServiceError("Observable value is required.", status_code=400)
    return normalized_type, value


async def ensure_default_enrichment_providers(session: AsyncSession) -> int:
    existing = set(
        (
            await session.execute(
                select(EnrichmentProvider.name).where(
                    EnrichmentProvider.name.in_([provider.name for provider in DEFAULT_ENRICHMENT_PROVIDERS])
                )
            )
        ).scalars().all()
    )
    created = 0
    for provider in DEFAULT_ENRICHMENT_PROVIDERS:
        if provider.name in existing:
            continue
        session.add(
            EnrichmentProvider(
                name=provider.name,
                provider_type=provider.provider_type,
                description=provider.description,
                enabled=True,
                requires_api_key=provider.requires_api_key,
                base_url=provider.base_url,
            )
        )
        created += 1
    if created:
        await session.flush()
    return created


async def write_provider_api_key(vault_path: str | None, api_key: str | None) -> None:
    if not api_key:
        return
    if not vault_path:
        raise EnrichmentServiceError("vault_path is required when api_key is provided.", status_code=400)
    try:
        write_secret(vault_path, {"api_key": api_key})
    except Exception as exc:
        raise EnrichmentServiceError("Failed to write provider API key to Vault.", status_code=502) from exc


async def run_enrichment(
    session: AsyncSession,
    *,
    observable_type: str,
    observable_value: str,
    providers: list[str] | None = None,
    client_id: UUID | None = None,
    alert_id: UUID | None = None,
    correlation_finding_id: UUID | None = None,
    force_refresh: bool = False,
) -> list[EnrichmentResult]:
    observable_type, observable_value = validate_observable(observable_type, observable_value)
    await ensure_default_enrichment_providers(session)
    selected = await _select_providers(session, providers=providers)
    results: list[EnrichmentResult] = []

    if not selected:
        fingerprint = enrichment_fingerprint(provider="none", observable_type=observable_type, observable_value=observable_value)
        if not force_refresh:
            existing = await _fresh_enrichment_by_fingerprint(session, fingerprint, client_id=client_id)
            if existing is not None:
                return [existing]
        result = EnrichmentResult(
            client_id=client_id,
            alert_id=alert_id,
            correlation_finding_id=correlation_finding_id,
            observable_type=observable_type,
            observable_value=observable_value,
            provider="none",
            status="not_configured",
            summary="No enrichment providers are configured.",
            result={"message": "No enrichment providers are configured."},
            raw_response=None,
            error_message="No enrichment providers are configured.",
            fingerprint=fingerprint,
        )
        session.add(result)
        await session.flush()
        return [result]

    for provider in selected:
        fingerprint = enrichment_fingerprint(
            provider=provider.name,
            observable_type=observable_type,
            observable_value=observable_value,
        )
        if not force_refresh:
            existing = await _fresh_enrichment_by_fingerprint(session, fingerprint, client_id=client_id)
            if existing is not None:
                if alert_id and existing.alert_id is None:
                    existing.alert_id = alert_id
                if correlation_finding_id and existing.correlation_finding_id is None:
                    existing.correlation_finding_id = correlation_finding_id
                if client_id and existing.client_id is None:
                    existing.client_id = client_id
                results.append(existing)
                continue
        result_payload = await _run_provider(provider, observable_type, observable_value)
        result = EnrichmentResult(
            client_id=client_id,
            alert_id=alert_id,
            correlation_finding_id=correlation_finding_id,
            provider_id=provider.id,
            observable_type=observable_type,
            observable_value=observable_value,
            provider=provider.name,
            status=result_payload["status"],
            score=result_payload.get("score"),
            malicious=result_payload.get("malicious"),
            confidence=result_payload.get("confidence"),
            summary=result_payload.get("summary"),
            result=sanitize_evidence(result_payload.get("result")),
            raw_response=sanitize_evidence(result_payload.get("raw_response")),
            error_message=result_payload.get("error_message"),
            fingerprint=fingerprint,
        )
        session.add(result)
        results.append(result)

    await session.flush()
    return results


async def ensure_identity_correlation_enrichment(
    session: AsyncSession,
    finding: CorrelationFinding,
) -> list[EnrichmentResult]:
    """Persist locally derived identity-risk context for an identity finding."""
    if finding.match_type != "identity_compromise":
        raise EnrichmentServiceError("Identity analytics requires an identity compromise finding.")

    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    alerts = evidence.get("alerts") if isinstance(evidence.get("alerts"), list) else []
    signals = sorted({str(signal).strip() for signal in evidence.get("signal_types", []) if signal})
    observed_ips = sorted({
        ip
        for alert in alerts
        if isinstance(alert, dict)
        for ip in _IPV4_RE.findall(str(alert.get("title") or ""))
    })
    account = str(evidence.get("account") or finding.matched_value).strip()
    alert_count = int(evidence.get("alert_count") or len(alerts) or finding.frequency or 0)
    signal_label = ", ".join(signal.replace("_", " ") for signal in signals) or "identity anomaly"
    ip_detail = f" Observed sign-in IPs: {', '.join(observed_ips)}." if observed_ips else ""
    assessment = "likely_compromised_account" if finding.severity == "critical" else "review_required"
    summary = (
        f"Account {account} has {alert_count} correlated identity alert(s): {signal_label}."
        f"{ip_detail}"
    )
    fingerprint = enrichment_fingerprint(
        provider=IDENTITY_ANALYTICS_PROVIDER,
        observable_type="user",
        observable_value=f"{finding.id}:{account}",
    )
    result = (
        await session.execute(
            select(EnrichmentResult)
            .where(
                EnrichmentResult.correlation_finding_id == finding.id,
                EnrichmentResult.provider == IDENTITY_ANALYTICS_PROVIDER,
            )
            .order_by(EnrichmentResult.created_at.desc())
        )
    ).scalars().first()

    values = {
        "client_id": finding.client_id,
        "correlation_finding_id": finding.id,
        "observable_type": "user",
        "observable_value": account,
        "provider": IDENTITY_ANALYTICS_PROVIDER,
        "status": "success",
        "score": finding.risk_score,
        "malicious": None,
        "confidence": finding.confidence,
        "summary": summary,
        "result": sanitize_evidence({
            "analysis_type": "identity_compromise",
            "assessment": assessment,
            "account": account,
            "alert_count": alert_count,
            "signal_types": signals,
            "observed_ips": observed_ips,
            "mitre_technique": evidence.get("mitre_technique"),
            "recommendation": finding.recommendation,
        }),
        "raw_response": None,
        "error_message": None,
        "fingerprint": fingerprint,
    }
    if result is None:
        result = EnrichmentResult(**values)
        session.add(result)
    else:
        for field, value in values.items():
            setattr(result, field, value)
    await session.flush()
    return [result]


async def _fresh_enrichment_by_fingerprint(
    session: AsyncSession,
    fingerprint: str,
    *,
    client_id: UUID | None,
) -> EnrichmentResult | None:
    today = datetime.now(timezone.utc).date()
    statement = (
        select(EnrichmentResult)
        .where(EnrichmentResult.fingerprint == fingerprint)
        .order_by(EnrichmentResult.created_at.desc())
    )
    if client_id is not None:
        statement = statement.where(or_(EnrichmentResult.client_id == client_id, EnrichmentResult.client_id.is_(None)))
    else:
        statement = statement.where(EnrichmentResult.client_id.is_(None))
    result = (await session.execute(statement)).scalars().first()
    if result is None:
        return None
    created_at = result.created_at
    if created_at is not None:
        created_date = created_at.astimezone(timezone.utc).date() if created_at.tzinfo else created_at.date()
        if created_date == today:
            return result
    return None


async def get_alert_observable(alert: Alert) -> tuple[str, str] | None:
    evidence = alert.evidence_summary or {}
    extracted = _extract_observable_from_evidence(evidence)
    if extracted:
        return extracted
    if alert.iocs:
        ioc = alert.iocs[0]
        return validate_observable(ioc.type.value, ioc.value_normalized)
    return None


def get_correlation_observable(finding: CorrelationFinding) -> tuple[str, str]:
    evidence = finding.evidence or {}
    extracted = _extract_observable_from_evidence(evidence)
    if extracted:
        return extracted
    return validate_observable(_match_type_to_observable_type(finding.match_type), finding.matched_value)


def enrichment_results_to_risk_context(results: list[EnrichmentResult]) -> dict[str, Any]:
    """Build a deterministic risk_scoring enrichment dict from stored results."""
    context: dict[str, Any] = {}
    for result in results:
        provider_key = _provider_key(result.provider)
        if result.status != "success":
            continue
        if provider_key == "virustotal":
            context["virustotal"] = {
                "found": True,
                "malicious": int(result.score or 0),
                "total": 100,
            }
        elif provider_key == "abuseipdb":
            context["abuseipdb"] = {
                "found": True,
                "abuse_confidence_score": int(result.score or 0),
            }
        else:
            context[provider_key] = {
                "found": True,
                "score": result.score,
                "malicious": result.malicious,
                "confidence": result.confidence,
            }
    return context


async def _select_providers(session: AsyncSession, *, providers: list[str] | None) -> list[EnrichmentProvider]:
    if providers:
        normalized = {provider.lower() for provider in providers}
        normalized_keys = {_provider_key(provider) for provider in providers}
        statement = select(EnrichmentProvider)
        all_providers = list((await session.execute(statement)).scalars().all())
        return [
            provider for provider in all_providers
            if (
                provider.name.lower() in normalized
                or provider.provider_type.lower() in normalized
                or _provider_key(provider.name) in normalized_keys
                or _provider_key(provider.provider_type) in normalized_keys
            )
        ]
    statement = select(EnrichmentProvider).where(EnrichmentProvider.enabled.is_(True))
    return list((await session.execute(statement)).scalars().all())


async def _run_provider(provider: EnrichmentProvider, observable_type: str, observable_value: str) -> dict[str, Any]:
    provider_type = _provider_key(provider.provider_type or provider.name)
    if not provider.enabled:
        return _status("unsupported", f"Provider {provider.name} is disabled.")

    credential = _load_provider_api_key(provider)
    if provider.requires_api_key and credential["status"] != "success":
        return credential
    api_key = credential.get("api_key")

    try:
        if provider_type == "virustotal":
            return await asyncio.to_thread(_enrich_virustotal, provider, observable_type, observable_value, api_key)
        if provider_type == "abuseipdb":
            return await asyncio.to_thread(_enrich_abuseipdb, provider, observable_type, observable_value, api_key)
        if provider_type == "shodan":
            return await asyncio.to_thread(_enrich_shodan, provider, observable_type, observable_value, api_key)
        if provider_type == "urlhaus":
            return await asyncio.to_thread(_enrich_urlhaus, provider, observable_type, observable_value)
        if provider_type == "otx":
            return await asyncio.to_thread(_enrich_otx, provider, observable_type, observable_value, api_key)
        if provider_type == "passivetotal":
            return _status("unsupported", "PassiveTotal enrichment adapter is not implemented yet.")
        return _status("unsupported", f"Unsupported enrichment provider type: {provider.provider_type}")
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else None
        if status_code == 429:
            return _status("rate_limited", "Provider rate limit reached.", error_message="Provider returned HTTP 429.")
        if status_code in {401, 403}:
            return _status("not_configured", "Provider API key is missing or invalid.")
        return _status("failed", f"Provider request failed with HTTP {status_code}.")
    except requests.RequestException as exc:
        return _status("unavailable", f"Provider {provider.name} is unavailable.", error_message=exc.__class__.__name__)
    except Exception as exc:
        return _status("failed", "Provider enrichment failed.", error_message=exc.__class__.__name__)


def _load_provider_api_key(provider: EnrichmentProvider) -> dict[str, Any]:
    if not provider.requires_api_key:
        return {"status": "success", "api_key": None}

    if provider.vault_path:
        try:
            secret = read_secret(provider.vault_path) or {}
            api_key = secret.get("api_key") or secret.get("key") or secret.get("token")
            if api_key:
                return {"status": "success", "api_key": api_key}
        except Exception:
            return _status("unavailable", "Provider credentials could not be loaded from Vault.")

    fallback = _env_api_key(provider)
    if fallback:
        return {"status": "success", "api_key": fallback}

    return _status("not_configured", "Provider API key is not configured.")


def _env_api_key(provider: EnrichmentProvider) -> str | None:
    provider_type = _provider_key(provider.provider_type or provider.name)
    return {
        "virustotal": settings.virustotal_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "shodan": settings.shodan_api_key,
        "otx": settings.otx_api_key,
    }.get(provider_type)


def _enrich_virustotal(provider: EnrichmentProvider, observable_type: str, value: str, api_key: str | None) -> dict[str, Any]:
    if observable_type == "email":
        return _status("unsupported", "VirusTotal does not support email enrichment.")
    base_url = (provider.base_url or "https://www.virustotal.com/api/v3").rstrip("/")
    if observable_type == "ip":
        url = f"{base_url}/ip_addresses/{value}"
    elif observable_type == "domain":
        url = f"{base_url}/domains/{value}"
    elif observable_type == "url":
        url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        url = f"{base_url}/urls/{url_id}"
    elif observable_type == "hash":
        url = f"{base_url}/files/{value}"
    else:
        return _status("unsupported", f"VirusTotal does not support {observable_type}.")

    response = requests.get(url, headers={"x-apikey": api_key or ""}, timeout=DEFAULT_TIMEOUT_SECONDS)
    if response.status_code == 404:
        return _success(provider, {"found": False}, score=0, malicious=False, confidence=40, summary="VirusTotal did not find this observable.")
    response.raise_for_status()
    payload = response.json()
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious_count = int(stats.get("malicious") or 0)
    suspicious_count = int(stats.get("suspicious") or 0)
    total = sum(int(stats.get(key) or 0) for key in ("malicious", "suspicious", "harmless", "undetected"))
    score = min(100, int(((malicious_count + suspicious_count) / max(total, 1)) * 100))
    return _success(
        provider,
        {
            "found": True,
            "malicious": malicious_count,
            "suspicious": suspicious_count,
            "total": total,
            "reputation": attrs.get("reputation"),
            "tags": attrs.get("tags") or [],
        },
        raw_response=payload,
        score=score,
        malicious=malicious_count > 0 or suspicious_count > 0,
        confidence=80,
        summary=f"VirusTotal malicious={malicious_count} suspicious={suspicious_count}.",
    )


def _enrich_abuseipdb(provider: EnrichmentProvider, observable_type: str, value: str, api_key: str | None) -> dict[str, Any]:
    if observable_type != "ip":
        return _status("unsupported", "AbuseIPDB supports IP observables only.")
    base_url = (provider.base_url or "https://api.abuseipdb.com/api/v2").rstrip("/")
    response = requests.get(
        f"{base_url}/check",
        headers={"Key": api_key or "", "Accept": "application/json"},
        params={"ipAddress": value, "maxAgeInDays": 90, "verbose": True},
        timeout=DEFAULT_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    payload = response.json()
    data = payload.get("data", {})
    score = int(data.get("abuseConfidenceScore") or 0)
    return _success(
        provider,
        {
            "found": True,
            "abuse_confidence_score": score,
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode"),
            "usage_type": data.get("usageType"),
        },
        raw_response=payload,
        score=score,
        malicious=score >= 50,
        confidence=80,
        summary=f"AbuseIPDB confidence score {score}.",
    )


def _enrich_shodan(provider: EnrichmentProvider, observable_type: str, value: str, api_key: str | None) -> dict[str, Any]:
    if observable_type != "ip":
        return _status("unsupported", "Shodan supports IP observables only.")
    base_url = (provider.base_url or "https://api.shodan.io").rstrip("/")
    response = requests.get(f"{base_url}/shodan/host/{value}", params={"key": api_key}, timeout=DEFAULT_TIMEOUT_SECONDS)
    if response.status_code == 404:
        return _success(provider, {"found": False}, score=0, malicious=False, confidence=40, summary="Shodan did not find this host.")
    response.raise_for_status()
    payload = response.json()
    ports = payload.get("ports") or []
    vulns = list((payload.get("vulns") or {}).keys())
    score = min(100, len(ports) * 5 + len(vulns) * 15)
    return _success(
        provider,
        {
            "found": True,
            "country": payload.get("country_name"),
            "org": payload.get("org"),
            "open_ports": ports,
            "vulns": vulns,
        },
        raw_response=payload,
        score=score,
        malicious=bool(vulns),
        confidence=65,
        summary=f"Shodan found {len(ports)} open ports and {len(vulns)} vulnerabilities.",
    )


def _enrich_urlhaus(provider: EnrichmentProvider, observable_type: str, value: str) -> dict[str, Any]:
    if observable_type not in {"url", "domain"}:
        return _status("unsupported", "URLhaus supports URL/domain enrichment only.")
    base_url = (provider.base_url or "https://urlhaus-api.abuse.ch/v1").rstrip("/")
    endpoint = "url" if observable_type == "url" else "host"
    param_name = "url" if observable_type == "url" else "host"
    response = requests.post(f"{base_url}/{endpoint}/", data={param_name: value}, timeout=DEFAULT_TIMEOUT_SECONDS)
    response.raise_for_status()
    payload = response.json()
    query_status = payload.get("query_status")
    found = query_status == "ok"
    url_status = payload.get("url_status")
    score = 90 if found and url_status == "online" else 70 if found else 0
    return _success(
        provider,
        {
            "found": found,
            "query_status": query_status,
            "url_status": url_status,
            "threat": payload.get("threat"),
            "tags": payload.get("tags") or [],
        },
        raw_response=payload,
        score=score,
        malicious=found,
        confidence=75 if found else 40,
        summary="URLhaus reported this observable." if found else "URLhaus did not find this observable.",
    )


def _enrich_otx(provider: EnrichmentProvider, observable_type: str, value: str, api_key: str | None) -> dict[str, Any]:
    otx_type = {"ip": "IPv4", "domain": "domain", "url": "url", "hash": "file"}.get(observable_type)
    if otx_type is None:
        return _status("unsupported", f"OTX does not support {observable_type}.")
    base_url = (provider.base_url or "https://otx.alienvault.com/api/v1").rstrip("/")
    response = requests.get(
        f"{base_url}/indicators/{otx_type}/{value}/general",
        headers={"X-OTX-API-KEY": api_key or ""},
        timeout=DEFAULT_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    payload = response.json()
    pulses = payload.get("pulse_info", {}).get("pulses") or []
    score = min(100, len(pulses) * 15)
    return _success(
        provider,
        {"found": bool(pulses), "pulse_count": len(pulses), "pulses": [p.get("name") for p in pulses[:10]]},
        raw_response=payload,
        score=score,
        malicious=bool(pulses),
        confidence=70 if pulses else 40,
        summary=f"OTX pulse count {len(pulses)}.",
    )


def _success(
    provider: EnrichmentProvider,
    result: dict[str, Any],
    *,
    raw_response: dict[str, Any] | None = None,
    score: int | None = None,
    malicious: bool | None = None,
    confidence: int | None = None,
    summary: str | None = None,
) -> dict[str, Any]:
    return {
        "status": "success",
        "score": score,
        "malicious": malicious,
        "confidence": confidence,
        "summary": summary or f"{provider.name} enrichment completed.",
        "result": result,
        "raw_response": raw_response,
        "error_message": None,
    }


def _status(status: str, message: str, *, error_message: str | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "score": None,
        "malicious": None,
        "confidence": None,
        "summary": message,
        "result": {"message": message},
        "raw_response": None,
        "error_message": error_message or message,
    }


def _extract_observable_from_evidence(evidence: dict[str, Any]) -> tuple[str, str] | None:
    ioc = evidence.get("ioc") if isinstance(evidence, dict) else None
    if isinstance(ioc, dict) and ioc.get("type") and ioc.get("value"):
        return validate_observable(str(ioc["type"]), str(ioc["value"]))
    match = evidence.get("match") if isinstance(evidence, dict) else None
    if isinstance(match, dict) and match.get("type") and match.get("value"):
        return validate_observable(str(match["type"]), str(match["value"]))
    return None


def _match_type_to_observable_type(match_type: str | None) -> str:
    normalized = str(match_type or "").strip().lower()
    for observable_type in ("ip", "domain", "url", "hash", "cve", "email"):
        if normalized == observable_type or normalized.startswith(f"{observable_type}_"):
            return observable_type
    if "vulnerability" in normalized:
        return "cve"
    return normalized


def _provider_key(value: str | None) -> str:
    normalized = str(value or "").strip().lower()
    normalized = normalized.replace(" ", "").replace("_", "").replace("-", "")
    aliases = {
        "alienvaultotx": "otx",
        "alienvault": "otx",
        "riskiq": "passivetotal",
        "recordedfuturepassivetotal": "passivetotal",
    }
    return aliases.get(normalized, normalized)
