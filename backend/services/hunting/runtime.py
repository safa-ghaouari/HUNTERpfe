"""Resource-aware hunt runtime planning.

This module deliberately does not execute Docker or start services. It maps a
hunt's requested features and selected connectors to Docker Compose profiles so
the frontend or a host-side operator script can decide what to start.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.integrations.vault_client import read_secret
from backend.models.client_integration import ClientIntegration
from backend.models.connectors import ClientConnector, ClientEnvironment, ConnectorAuthProfile
from backend.models.enums import JobType
from backend.models.hunting_job import HuntingJob
from backend.models.secureworks import SecureworksConfig
from backend.services.health import (
    STATUS_DISABLED,
    STATUS_MISCONFIGURED,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    build_deep_health,
)
from backend.services.integration_catalog import PLATFORM_CATALOG
from backend.services.secrets import sanitize_secret_data


PROFILE_WEIGHTS: dict[str, str] = {
    "core": "light",
    "worker": "light",
    "search": "heavy",
    "ai": "very_heavy",
    "proxy": "light",
}

PROFILE_SERVICES: dict[str, list[str]] = {
    "worker": ["celery-worker", "celery-beat"],
    "search": ["elasticsearch", "logstash"],
    "ai": ["ollama"],
    "proxy": ["nginx"],
}

PROFILE_LOCAL_TOOLS: dict[str, list[str]] = {
    "worker": ["Celery worker", "Celery beat"],
    "search": ["Elasticsearch", "Logstash"],
    "ai": ["Ollama"],
    "proxy": ["Reverse proxy"],
}

PROFILE_HEALTH_COMPONENTS: dict[str, list[str]] = {
    "worker": ["celery", "redis"],
    "search": ["elasticsearch", "logstash"],
    "ai": ["ollama"],
}

HEAVY_PROFILE_WARNINGS: dict[str, str] = {
    "search": "Search profile is memory-heavy.",
    "ai": "AI profile is very heavy and may require significant RAM/CPU.",
}

WEIGHT_ORDER = {"light": 0, "medium": 1, "heavy": 2, "very_heavy": 3}
OPTIONAL_DEGRADED_PROFILES = {"search", "ai"}
NO_AUTH_TEMPLATE_KEYS = {"generic_json_upload", "json_upload", "generic_syslog", "syslog"}


class HuntRuntimeError(Exception):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class ConnectorRuntimeInfo:
    connector: ClientConnector
    template_key: str
    auth_profile: ConnectorAuthProfile | None
    credential_status: str
    explicit: bool


def _key(value: str | None) -> str:
    text = (value or "").strip().lower()
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")


def _bool_param(params: dict[str, Any], *keys: str) -> bool:
    for key in keys:
        value = params.get(key)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on", "enabled"}:
            return True
    return False


def _list_param(params: dict[str, Any], *keys: str) -> list[Any]:
    for key in keys:
        value = params.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, tuple):
            return list(value)
        if isinstance(value, str) and value.strip():
            return [item.strip() for item in value.split(",") if item.strip()]
    return []


def _selected_connector_ids(params: dict[str, Any]) -> set[UUID]:
    values = _list_param(params, "connector_ids", "selected_connector_ids", "connectors")
    selected: set[UUID] = set()
    for value in values:
        raw = value.get("id") if isinstance(value, dict) else value
        try:
            selected.add(UUID(str(raw)))
        except (TypeError, ValueError):
            continue
    return selected


def _selected_platform(params: dict[str, Any]) -> str | None:
    platform = str(params.get("platform") or "").strip().lower()
    return platform or None


def _profile_weight(profile: str) -> str:
    return PROFILE_WEIGHTS.get(profile, "light")


def estimate_runtime_weight(profiles: set[str]) -> str:
    if not profiles:
        return "light"
    return max((_profile_weight(profile) for profile in profiles), key=lambda weight: WEIGHT_ORDER[weight])


def _has_local_host(value: str | None, names: set[str]) -> bool:
    text = (value or "").strip().lower()
    return any(name in text for name in names)


def _connector_template_key(connector: ClientConnector) -> str:
    template = connector.template
    keys = [
        _key(getattr(template, "name", None)),
        _key(getattr(template, "vendor", None)),
        _key(getattr(template, "category", None)),
    ]
    unique_keys = [key for index, key in enumerate(keys) if key and key not in keys[:index]]
    return "_".join(unique_keys) if unique_keys else "unknown"


def _requires_auth(connector: ClientConnector, template_key: str, auth_profile: ConnectorAuthProfile | None) -> bool:
    if auth_profile and (auth_profile.auth_type or "").upper() == "NO_AUTH":
        return False
    if template_key in NO_AUTH_TEMPLATE_KEYS or connector.connection_mode in {"FILE_UPLOAD", "MANUAL_IMPORT", "SYSLOG"}:
        return False
    if "webhook" in template_key and auth_profile is None:
        return False
    if "generic_rest" in template_key or template_key in {"api", "generic"}:
        return auth_profile is not None and (auth_profile.auth_type or "").upper() != "NO_AUTH"
    return "secureworks" in template_key or "openvas" in template_key or "greenbone" in template_key


def _credential_status(
    connector: ClientConnector,
    template_key: str,
    auth_profile: ConnectorAuthProfile | None,
    legacy_secureworks_configs: dict[UUID, SecureworksConfig],
) -> str:
    if not _requires_auth(connector, template_key, auth_profile):
        return "not_required"
    if auth_profile and (auth_profile.vault_path or connector.vault_path):
        return "configured"
    if connector.vault_path:
        return "configured"
    if "secureworks" in template_key:
        legacy = legacy_secureworks_configs.get(connector.environment.client_id)
        if legacy and legacy.secureworks_client_id and legacy.secureworks_client_secret:
            return "legacy_fallback"
        return "missing"
    if auth_profile is None and ("generic_rest" in template_key or template_key == "api"):
        return "unspecified"
    return "missing"


def _integration_display_name(platform: str) -> str:
    catalog = PLATFORM_CATALOG.get(platform) or {}
    return str(catalog.get("display_name") or platform)


def _integration_category(platform: str) -> str | None:
    catalog = PLATFORM_CATALOG.get(platform) or {}
    category = catalog.get("category")
    return str(category) if category else None


def _integration_credential_status(integration: ClientIntegration, platform: str) -> str:
    if not integration.vault_path:
        return "missing"

    try:
        secret = read_secret(integration.vault_path) or {}
    except Exception:
        return "unavailable"

    required_fields = [
        str(field.get("key"))
        for field in (PLATFORM_CATALOG.get(platform) or {}).get("secret_fields", [])
        if field.get("required") and field.get("key")
    ]
    if required_fields and not all(str(secret.get(field) or "").strip() for field in required_fields):
        return "missing"
    if not required_fields and not any(str(value or "").strip() for value in secret.values()):
        return "missing"
    return "configured"


def _profile_sets_from_options(params: dict[str, Any], job_type: JobType) -> tuple[set[str], set[str], list[str], list[str]]:
    required: set[str] = {"worker"}
    optional: set[str] = set()
    reasons = ["Hunts are dispatched through Celery, so the worker profile is required to run them."]
    warnings: list[str] = []

    if _bool_param(params, "enable_sigma", "sigma_enabled", "use_sigma", "run_sigma"):
        required.add("search")
        reasons.append("Sigma execution requires the search profile.")

    if _bool_param(params, "use_logstash", "enable_logstash", "local_log_pipeline"):
        required.add("search")
        reasons.append("Local Logstash/syslog pipeline usage was requested.")

    if _bool_param(params, "ai_summary", "enable_ai_summary", "use_ai", "use_ollama", "ollama_summary"):
        required.add("ai")
        reasons.append("AI/Ollama summary was requested.")

    if job_type == JobType.CORRELATION:
        reasons.append("Correlation can run on normalized data already stored in PostgreSQL.")

    for profile in sorted(required | optional):
        if profile in HEAVY_PROFILE_WARNINGS:
            warnings.append(HEAVY_PROFILE_WARNINGS[profile])

    heavy_profiles = [profile for profile in required if _profile_weight(profile) in {"heavy", "very_heavy"}]
    if len(heavy_profiles) > 1:
        warnings.append("This hunt may overload a weak VM. Start only required profiles or run in stages.")

    return required, optional, reasons, warnings


def _apply_connector_profiles(
    info: ConnectorRuntimeInfo,
    required: set[str],
    reasons: list[str],
    warnings: list[str],
) -> tuple[list[str], bool]:
    connector = info.connector
    template_key = info.template_key
    connector_profiles: set[str] = set()
    external = True

    display_name = connector.name or getattr(connector.template, "name", "connector")
    if "secureworks" in template_key:
        reasons.append(f"{display_name} is an external Secureworks connector and does not require local Docker services.")
    elif "openvas" in template_key or "greenbone" in template_key:
        if _has_local_host(connector.base_url, {"openvas", "greenbone", "localhost", "127.0.0.1"}):
            warnings.append(
                f"{display_name} appears to reference a local OpenVAS/Greenbone endpoint. "
                "No OpenVAS Compose profile is registered in HUNTER yet; confirm scanner hosting manually."
            )
            external = False
        else:
            reasons.append(f"{display_name} is treated as an external OpenVAS/Greenbone connector.")
    elif "syslog" in template_key:
        if _bool_param(getattr(connector, "runtime_options", {}) or {}, "use_logstash"):
            connector_profiles.add("search")
        warnings.append(
            f"{display_name} is a syslog connector. Ensure the sender or ingestion path is configured; "
            "HUNTER does not fake syslog collection."
        )
    elif "generic_rest" in template_key or "api" in template_key:
        reasons.append(f"{display_name} uses a generic/API connector and does not require local Docker services.")
    elif "json_upload" in template_key or "webhook" in template_key:
        reasons.append(f"{display_name} is push/upload based and does not require local Docker services.")

    required.update(connector_profiles)
    return sorted(connector_profiles), external


async def _load_connector_runtime_info(
    session: AsyncSession,
    job: HuntingJob,
) -> tuple[list[ConnectorRuntimeInfo], bool, list[str]]:
    if job.client_id is None:
        return [], False, ["Hunt has no client scope; no client connectors were selected."]

    selected_ids = _selected_connector_ids(job.params or {})
    explicit_selection = bool(selected_ids)
    statement = (
        select(ClientConnector)
        .join(ClientEnvironment, ClientConnector.environment_id == ClientEnvironment.id)
        .where(ClientEnvironment.client_id == job.client_id)
        .order_by(ClientConnector.name)
    )
    if selected_ids:
        statement = statement.where(ClientConnector.id.in_(selected_ids))
    connectors = list((await session.execute(statement)).scalars().unique().all())

    notes: list[str] = []
    found_ids = {connector.id for connector in connectors}
    missing_ids = sorted(str(value) for value in selected_ids - found_ids)
    if missing_ids:
        notes.append(f"Selected connector IDs were not found for this client: {', '.join(missing_ids)}")
    if not connectors:
        notes.append("No client connectors are selected. Correlation can still run on existing normalized data.")

    connector_ids = [connector.id for connector in connectors]
    auth_profiles: dict[UUID, ConnectorAuthProfile] = {}
    if connector_ids:
        auth_profiles = {
            profile.connector_id: profile
            for profile in (
                await session.execute(
                    select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id.in_(connector_ids))
                )
            ).scalars().all()
        }

    legacy_secureworks_configs: dict[UUID, SecureworksConfig] = {}
    if job.client_id is not None:
        legacy = (
            await session.execute(
                select(SecureworksConfig).where(
                    SecureworksConfig.client_id == job.client_id,
                    SecureworksConfig.enabled.is_(True),
                )
            )
        ).scalar_one_or_none()
        if legacy is not None:
            legacy_secureworks_configs[job.client_id] = legacy

    runtime_infos = []
    for connector in connectors:
        template_key = _connector_template_key(connector)
        auth_profile = auth_profiles.get(connector.id)
        runtime_infos.append(
            ConnectorRuntimeInfo(
                connector=connector,
                template_key=template_key,
                auth_profile=auth_profile,
                credential_status=_credential_status(connector, template_key, auth_profile, legacy_secureworks_configs),
                explicit=explicit_selection,
            )
        )
    return runtime_infos, explicit_selection, notes


async def _load_selected_client_integration(
    session: AsyncSession,
    job: HuntingJob,
) -> tuple[ClientIntegration | None, list[str], list[str]]:
    params = job.params or {}
    platform = _selected_platform(params)
    if platform is None:
        return None, [], []
    if job.client_id is None:
        return None, [], [f"Selected platform '{platform}' requires a client-scoped hunt."]

    integration = (
        await session.execute(
            select(ClientIntegration).where(
                ClientIntegration.client_id == job.client_id,
                ClientIntegration.platform == platform,
            )
        )
    ).scalar_one_or_none()
    if integration is None:
        return (
            None,
            [],
            [f"Selected platform '{platform}' is not configured for this client."],
        )
    return (
        integration,
        [f"{_integration_display_name(platform)} is selected through the client integrations portal."],
        [],
    )


async def build_hunt_execution_plan(session: AsyncSession, hunt_id: UUID) -> dict[str, Any]:
    job = await session.get(HuntingJob, hunt_id)
    if job is None:
        raise HuntRuntimeError("Hunt not found", status_code=404)

    params = job.params or {}
    required_profiles, optional_profiles, reasons, warnings = _profile_sets_from_options(params, job.type)
    connectors, explicit_selection, connector_notes = await _load_connector_runtime_info(session, job)
    reasons.extend(connector_notes)
    integration, integration_notes, platform_issues = await _load_selected_client_integration(session, job)
    reasons.extend(integration_notes)
    warnings.extend(platform_issues)

    selected_connectors: list[dict[str, Any]] = []
    external_connectors: list[str] = []
    local_tools: set[str] = set()

    for info in connectors:
        connector_profiles, external = _apply_connector_profiles(info, required_profiles, reasons, warnings)
        connector = info.connector
        template = connector.template
        display_name = connector.name or template.name
        if external:
            external_connectors.append(display_name)
        for profile in connector_profiles:
            local_tools.update(PROFILE_LOCAL_TOOLS.get(profile, []))
        selected_connectors.append(
            {
                "connector_id": connector.id,
                "name": connector.name,
                "template_name": template.name,
                "vendor": template.vendor,
                "category": template.category,
                "connection_mode": connector.connection_mode,
                "status": connector.status,
                "required_profiles": connector_profiles,
                "external": external,
                "credential_status": info.credential_status,
                "explicitly_selected": explicit_selection,
            }
        )

    if integration is not None:
        platform = _selected_platform(params) or integration.platform
        display_name = _integration_display_name(platform)
        external_connectors.append(display_name)
        selected_connectors.append(
            {
                "connector_id": integration.id,
                "name": display_name,
                "template_name": display_name,
                "vendor": "Secureworks" if platform == "secureworks" else None,
                "category": _integration_category(platform),
                "connection_mode": "CLIENT_INTEGRATION",
                "status": "disabled" if not integration.is_enabled else integration.status,
                "required_profiles": [],
                "external": True,
                "credential_status": _integration_credential_status(integration, platform),
                "explicitly_selected": True,
            }
        )

    for profile in required_profiles:
        local_tools.update(PROFILE_LOCAL_TOOLS.get(profile, []))

    required_services = sorted({service for profile in required_profiles for service in PROFILE_SERVICES.get(profile, [])})
    can_run_with_core_only = not bool(required_profiles)
    estimated_weight = estimate_runtime_weight(required_profiles | optional_profiles)

    if any(_profile_weight(profile) == "very_heavy" for profile in required_profiles):
        warnings.append("One or more very heavy profiles are required. Prefer a staged run on weak machines.")

    return sanitize_secret_data(
        {
            "hunt_id": job.id,
            "client_id": job.client_id,
            "job_type": job.type.value,
            "required_profiles": sorted(required_profiles),
            "required_services": required_services,
            "optional_profiles": sorted(optional_profiles),
            "external_connectors": sorted(external_connectors),
            "local_tools": sorted(local_tools),
            "can_run_with_core_only": can_run_with_core_only,
            "estimated_weight": estimated_weight,
            "warnings": sorted(set(warnings)),
            "reasons": reasons,
            "selected_connectors": selected_connectors,
            "platform_issues": platform_issues,
            "profile_weights": {profile: _profile_weight(profile) for profile in sorted(required_profiles | optional_profiles)},
        }
    )


def _component_status(health: dict[str, Any], key: str) -> str | None:
    component = (health.get("components") or {}).get(key)
    return component.get("status") if isinstance(component, dict) else None


def _component_message(health: dict[str, Any], key: str) -> str:
    component = (health.get("components") or {}).get(key)
    if isinstance(component, dict):
        return str(component.get("message") or component.get("status") or "unknown")
    return "component status unavailable"


def _profile_missing_from_health(profile: str, health: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    for key in PROFILE_HEALTH_COMPONENTS.get(profile, []):
        component_status = _component_status(health, key)
        if component_status in {STATUS_DISABLED, STATUS_MISCONFIGURED, STATUS_UNAVAILABLE}:
            missing.append(f"{key}: {_component_message(health, key)}")
    return missing


async def build_hunt_preflight(session: AsyncSession, hunt_id: UUID) -> dict[str, Any]:
    plan = await build_hunt_execution_plan(session, hunt_id)
    required_profiles = set(plan["required_profiles"])
    blocking: list[str] = []
    warnings: list[str] = list(plan["warnings"])
    optional_missing: set[str] = set()

    if "worker" in required_profiles:
        if not settings.resolved_celery_broker_url or not settings.resolved_celery_result_backend:
            blocking.append("Celery broker/result backend configuration is missing.")

    for issue in plan.get("platform_issues", []):
        blocking.append(issue)

    for connector in plan["selected_connectors"]:
        name = connector["name"]
        status = connector["status"]
        credential_status = connector["credential_status"]
        explicit = connector["explicitly_selected"]
        if status in {"disabled", "unconfigured"}:
            message = f"Connector '{name}' is disabled or unconfigured."
            blocking.append(message) if explicit else warnings.append(message)
        elif status == "error":
            message = f"Connector '{name}' is currently reporting an error."
            blocking.append(message) if explicit else warnings.append(message)
        elif status == "unknown" and explicit:
            warnings.append(f"Connector '{name}' has not been tested recently.")
        if credential_status == "missing":
            message = f"Connector '{name}' credentials are missing or invalid."
            blocking.append(message) if explicit else warnings.append(message)
        elif credential_status == "unavailable":
            message = f"Connector '{name}' credentials could not be read from Vault."
            blocking.append(message) if explicit else warnings.append(message)
        elif credential_status == "legacy_fallback":
            warnings.append(
                f"Connector '{name}' uses deprecated DB-stored Secureworks credentials; migrate them to Vault later."
            )
        elif credential_status == "unspecified":
            warnings.append(
                f"Connector '{name}' has no auth profile. It will only work if the API endpoint accepts no authentication."
            )

    try:
        health = await build_deep_health(session, include_admin_details=True)
    except Exception as exc:
        health = {"status": "unknown", "components": {}}
        warnings.append(f"Platform health check unavailable during preflight: {exc.__class__.__name__}")

    if "worker" in required_profiles:
        for key in ("celery", "redis"):
            component_status = _component_status(health, key)
            if component_status in {STATUS_MISCONFIGURED, STATUS_UNAVAILABLE}:
                blocking.append(f"{key} is required for hunt dispatch: {_component_message(health, key)}")

    for profile in sorted(required_profiles):
        if profile == "worker":
            continue
        missing = _profile_missing_from_health(profile, health)
        if missing:
            optional_missing.add(profile)
            warnings.append(f"{profile} profile is not fully available; requested optional features may be skipped. {'; '.join(missing)}")

    status = "ok"
    if blocking:
        status = "blocked"
    elif warnings or optional_missing:
        status = "degraded"

    return sanitize_secret_data(
        {
            "hunt_id": plan["hunt_id"],
            "status": status,
            "can_run": not blocking,
            "blocking": sorted(set(blocking)),
            "warnings": sorted(set(warnings)),
            "required_profiles": plan["required_profiles"],
            "optional_missing": sorted(optional_missing),
            "execution_plan": plan,
            "components": {
                key: value
                for key, value in (health.get("components") or {}).items()
                if key in {"configuration", "celery", "redis", "vault", "elasticsearch", "logstash", "ollama"}
            },
        }
    )
