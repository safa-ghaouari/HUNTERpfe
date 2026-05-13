"""Health and platform preflight helpers.

Checks in this module are deliberately defensive: optional integrations are
skipped when disabled, network probes use short timeouts, and returned details
are sanitized before they leave the service layer.
"""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.models.connectors import ClientConnector, ConnectorHealth
from backend.models.report import Report
from backend.models.vpn import VPNConnection
from backend.services.retention import get_retention_policy
from backend.services.secrets import sanitize_error_message, sanitize_secret_data

HealthStatus = str

STATUS_OK = "ok"
STATUS_DEGRADED = "degraded"
STATUS_UNAVAILABLE = "unavailable"
STATUS_DISABLED = "disabled"
STATUS_MISCONFIGURED = "misconfigured"
STATUS_UNKNOWN = "unknown"

_CORE_FAILURE_STATUSES = {STATUS_UNAVAILABLE, STATUS_MISCONFIGURED}
_OPTIONAL_FAILURE_STATUSES = {STATUS_UNAVAILABLE, STATUS_MISCONFIGURED, STATUS_UNKNOWN}
_HTTP_OK_CODES = set(range(200, 400))
_HTTP_DEGRADED_CODES = {401, 403, 429, 472, 473}


def _try_tcp_connect(host: str, port: int, timeout: float) -> None:
    sock = socket.create_connection((host, port), timeout)
    sock.close()


def health_component(
    *,
    name: str,
    status: HealthStatus,
    message: str,
    required: bool = False,
    category: str = "platform",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return sanitize_secret_data(
        {
            "name": name,
            "status": status,
            "message": sanitize_error_message(message),
            "required": required,
            "category": category,
            "details": details or {},
        }
    )


def aggregate_status(components: dict[str, dict[str, Any]]) -> HealthStatus:
    for component in components.values():
        if component.get("required") and component.get("status") in _CORE_FAILURE_STATUSES:
            return STATUS_UNAVAILABLE
    for component in components.values():
        if not component.get("required") and component.get("status") in _OPTIONAL_FAILURE_STATUSES:
            return STATUS_DEGRADED
    return STATUS_OK


def _safe_url(value: str | None) -> str | None:
    if not value:
        return None
    parsed = urlparse(value if "://" in value else f"http://{value}")
    host = parsed.hostname or parsed.netloc or parsed.path
    netloc = host
    if parsed.port:
        netloc = f"{host}:{parsed.port}"
    return urlunparse((parsed.scheme or "http", netloc, parsed.path, "", "", ""))


def _url_with_scheme(value: str | None, default_scheme: str = "http") -> str | None:
    if not value:
        return None
    return value if "://" in value else f"{default_scheme}://{value}"


async def _http_component(
    *,
    key: str,
    name: str,
    url: str | None,
    category: str,
    enabled: bool = True,
    required: bool = False,
    timeout: float = 1.5,
    headers: dict[str, str] | None = None,
) -> tuple[str, dict[str, Any]]:
    if not enabled:
        return key, health_component(
            name=name,
            status=STATUS_DISABLED,
            message=f"{name} integration is disabled.",
            required=required,
            category=category,
        )
    if not url:
        return key, health_component(
            name=name,
            status=STATUS_MISCONFIGURED,
            message=f"{name} URL is not configured.",
            required=required,
            category=category,
        )

    started = perf_counter()
    try:
        response = await asyncio.to_thread(
            requests.get,
            url,
            headers=headers or {},
            timeout=timeout,
            allow_redirects=False,
            verify=False,
        )
        elapsed_ms = round((perf_counter() - started) * 1000)
        if response.status_code in _HTTP_OK_CODES:
            status = STATUS_OK
            message = f"HTTP {response.status_code} in {elapsed_ms} ms"
        elif response.status_code in _HTTP_DEGRADED_CODES:
            status = STATUS_DEGRADED
            message = f"HTTP {response.status_code} in {elapsed_ms} ms"
        else:
            status = STATUS_UNAVAILABLE
            message = f"HTTP {response.status_code} in {elapsed_ms} ms"
        return key, health_component(
            name=name,
            status=status,
            message=message,
            required=required,
            category=category,
            details={"url": _safe_url(url), "latency_ms": elapsed_ms},
        )
    except Exception as exc:
        return key, health_component(
            name=name,
            status=STATUS_UNAVAILABLE,
            message=f"{name} configured but not reachable: {exc.__class__.__name__}",
            required=required,
            category=category,
            details={"url": _safe_url(url)},
        )


async def _tcp_component(
    *,
    key: str,
    name: str,
    url: str | None,
    category: str,
    enabled: bool = True,
    required: bool = False,
    timeout: float = 1.0,
) -> tuple[str, dict[str, Any]]:
    if not enabled:
        return key, health_component(
            name=name,
            status=STATUS_DISABLED,
            message=f"{name} integration is disabled.",
            required=required,
            category=category,
        )
    parsed = urlparse(url or "")
    host = parsed.hostname
    port = parsed.port
    if not host or port is None:
        return key, health_component(
            name=name,
            status=STATUS_MISCONFIGURED,
            message=f"{name} host/port is not configured.",
            required=required,
            category=category,
            details={"url": _safe_url(url)},
        )
    started = perf_counter()
    try:
        await asyncio.to_thread(_try_tcp_connect, host, port, timeout)
        elapsed_ms = round((perf_counter() - started) * 1000)
        return key, health_component(
            name=name,
            status=STATUS_OK,
            message=f"TCP reachable in {elapsed_ms} ms",
            required=required,
            category=category,
            details={"host": host, "port": port, "latency_ms": elapsed_ms},
        )
    except Exception as exc:
        return key, health_component(
            name=name,
            status=STATUS_UNAVAILABLE,
            message=f"{name} configured but not reachable: {exc.__class__.__name__}",
            required=required,
            category=category,
            details={"host": host, "port": port},
        )


async def _database_component(session: AsyncSession | None) -> tuple[str, dict[str, Any]]:
    if session is None:
        return "database", health_component(
            name="PostgreSQL",
            status=STATUS_UNKNOWN,
            message="Database session was not provided.",
            required=True,
            category="core",
        )
    started = perf_counter()
    try:
        await session.execute(text("SELECT 1"))
        elapsed_ms = round((perf_counter() - started) * 1000)
        return "database", health_component(
            name="PostgreSQL",
            status=STATUS_OK,
            message=f"Database reachable in {elapsed_ms} ms",
            required=True,
            category="core",
            details={"latency_ms": elapsed_ms},
        )
    except Exception as exc:
        return "database", health_component(
            name="PostgreSQL",
            status=STATUS_UNAVAILABLE,
            message=f"Database check failed: {exc.__class__.__name__}",
            required=True,
            category="core",
        )


def _configuration_component() -> tuple[str, dict[str, Any]]:
    missing = []
    if not settings.database_url:
        missing.append("DATABASE_URL")
    if not settings.secret_key:
        missing.append("SECRET_KEY")
    if not settings.access_token_expire_minutes:
        missing.append("ACCESS_TOKEN_EXPIRE_MINUTES")
    status = STATUS_OK if not missing else STATUS_MISCONFIGURED
    message = "Core configuration loaded." if not missing else "Core configuration is missing required names."
    return "configuration", health_component(
        name="Configuration",
        status=status,
        message=message,
        required=True,
        category="core",
        details={"missing": missing},
    )


async def _migrations_component(session: AsyncSession | None) -> tuple[str, dict[str, Any]]:
    versions_dir = Path(__file__).resolve().parents[1] / "db" / "migrations" / "versions"
    files = sorted(versions_dir.glob("*.py")) if versions_dir.exists() else []
    latest_revision = _latest_revision(files)
    details: dict[str, Any] = {
        "versions_dir_exists": versions_dir.exists(),
        "migration_files": len(files),
        "latest_revision": latest_revision,
    }
    if not versions_dir.exists() or not files:
        return "migrations", health_component(
            name="Alembic migrations",
            status=STATUS_MISCONFIGURED,
            message="Migration versions directory is missing or empty.",
            category="core",
            details=details,
        )
    if session is None:
        return "migrations", health_component(
            name="Alembic migrations",
            status=STATUS_UNKNOWN,
            message="Migration files are present; database revision was not checked.",
            category="core",
            details=details,
        )
    try:
        result = await session.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))
        current_revision = result.scalar_one_or_none()
        details["database_revision"] = current_revision
        if current_revision and latest_revision and current_revision != latest_revision:
            return "migrations", health_component(
                name="Alembic migrations",
                status=STATUS_DEGRADED,
                message="Database revision differs from latest local migration.",
                category="core",
                details=details,
            )
        return "migrations", health_component(
            name="Alembic migrations",
            status=STATUS_OK if current_revision else STATUS_UNKNOWN,
            message="Migration metadata checked." if current_revision else "alembic_version table has no revision.",
            category="core",
            details=details,
        )
    except Exception as exc:
        details["error"] = exc.__class__.__name__
        return "migrations", health_component(
            name="Alembic migrations",
            status=STATUS_UNKNOWN,
            message="Migration files are present; database revision could not be checked.",
            category="core",
            details=details,
        )


def _latest_revision(files: list[Path]) -> str | None:
    revision_re = re.compile(r"^revision\s*=\s*[\"']([^\"']+)[\"']", re.MULTILINE)
    latest_file = files[-1] if files else None
    if latest_file is None:
        return None
    try:
        match = revision_re.search(latest_file.read_text(encoding="utf-8"))
        return match.group(1) if match else latest_file.stem
    except OSError:
        return latest_file.stem


def _celery_component() -> tuple[str, dict[str, Any]]:
    missing = []
    if not settings.resolved_celery_broker_url:
        missing.append("CELERY_BROKER_URL/REDIS_URL")
    if not settings.resolved_celery_result_backend:
        missing.append("CELERY_RESULT_BACKEND/REDIS_URL")
    return "celery", health_component(
        name="Celery configuration",
        status=STATUS_OK if not missing else STATUS_MISCONFIGURED,
        message="Celery broker/result backend are configured." if not missing else "Celery configuration is incomplete.",
        category="queue",
        details={"missing": missing},
    )


def _minio_config_component() -> tuple[str, dict[str, Any]]:
    missing = []
    if not settings.minio_endpoint:
        missing.append("MINIO_ENDPOINT")
    if not settings.minio_bucket:
        missing.append("MINIO_BUCKET")
    if not settings.resolved_minio_access_key:
        missing.append("MINIO_ACCESS_KEY/MINIO_ROOT_USER")
    if not settings.resolved_minio_secret_key:
        missing.append("MINIO_SECRET_KEY/MINIO_ROOT_PASSWORD")
    return "report_storage_config", health_component(
        name="Report storage configuration",
        status=STATUS_OK if not missing else STATUS_MISCONFIGURED,
        message="Report storage configuration is present." if not missing else "Report storage configuration is incomplete.",
        category="storage",
        details={"missing": missing, "bucket_configured": bool(settings.minio_bucket)},
    )


def _disk_component() -> tuple[str, dict[str, Any]]:
    usage = shutil.disk_usage(os.getcwd())
    free_percent = round((usage.free / usage.total) * 100, 2) if usage.total else 0
    free_gb = round(usage.free / (1024**3), 2)
    status = STATUS_OK if free_percent >= 10 and free_gb >= 1 else STATUS_DEGRADED
    return "disk", health_component(
        name="Disk space",
        status=status,
        message=f"{free_gb} GB free ({free_percent}%).",
        category="core",
        details={"free_gb": free_gb, "free_percent": free_percent},
    )


async def _connector_inventory_component(session: AsyncSession | None) -> tuple[str, dict[str, Any]]:
    if session is None:
        return "connectors", health_component(
            name="Connectors",
            status=STATUS_UNKNOWN,
            message="Database session was not provided.",
            category="connectors",
        )
    try:
        now = datetime.now(timezone.utc)
        total = (await session.execute(select(func.count(ClientConnector.id)))).scalar_one()
        scheduled = (
            await session.execute(
                select(func.count(ClientConnector.id)).where(ClientConnector.schedule_enabled.is_(True))
            )
        ).scalar_one()
        due = (
            await session.execute(
                select(func.count(ClientConnector.id)).where(
                    ClientConnector.schedule_enabled.is_(True),
                    ClientConnector.next_run_at.is_not(None),
                    ClientConnector.next_run_at <= now,
                    ClientConnector.status != "disabled",
                )
            )
        ).scalar_one()
        failed_scheduled = (
            await session.execute(
                select(func.count(ClientConnector.id)).where(
                    ClientConnector.schedule_enabled.is_(True),
                    ClientConnector.status == "failed",
                )
            )
        ).scalar_one()
        next_run_at = (
            await session.execute(
                select(func.min(ClientConnector.next_run_at)).where(
                    ClientConnector.schedule_enabled.is_(True),
                    ClientConnector.next_run_at.is_not(None),
                    ClientConnector.status != "disabled",
                )
            )
        ).scalar_one_or_none()
        status_rows = (
            await session.execute(select(ClientConnector.status, func.count(ClientConnector.id)).group_by(ClientConnector.status))
        ).all()
        health_rows = (
            await session.execute(select(ConnectorHealth.status, func.count(ConnectorHealth.id)).group_by(ConnectorHealth.status))
        ).all()
        return "connectors", health_component(
            name="Connectors",
            status=STATUS_OK,
            message=f"{total} configured connectors.",
            category="connectors",
            details={
                "total": total,
                "scheduled": scheduled,
                "due": due,
                "failed_scheduled": failed_scheduled,
                "next_run_at": next_run_at.isoformat() if next_run_at else None,
                "by_status": {str(status): count for status, count in status_rows},
                "health_by_status": {str(status): count for status, count in health_rows},
            },
        )
    except Exception as exc:
        return "connectors", health_component(
            name="Connectors",
            status=STATUS_UNKNOWN,
            message=f"Connector inventory unavailable: {exc.__class__.__name__}",
            category="connectors",
        )


async def _vpn_inventory_component(session: AsyncSession | None) -> tuple[str, dict[str, Any]]:
    if session is None:
        return "vpn", health_component(
            name="VPN connections",
            status=STATUS_UNKNOWN,
            message="Database session was not provided.",
            category="vpn",
        )
    try:
        total = (await session.execute(select(func.count(VPNConnection.id)))).scalar_one()
        status_rows = (
            await session.execute(select(VPNConnection.status, func.count(VPNConnection.id)).group_by(VPNConnection.status))
        ).all()
        return "vpn", health_component(
            name="VPN connections",
            status=STATUS_OK,
            message=f"{total} VPN connections configured.",
            category="vpn",
            details={"total": total, "by_status": {str(status): count for status, count in status_rows}},
        )
    except Exception as exc:
        return "vpn", health_component(
            name="VPN connections",
            status=STATUS_UNKNOWN,
            message=f"VPN inventory unavailable: {exc.__class__.__name__}",
            category="vpn",
        )


async def _reports_inventory_component(session: AsyncSession | None) -> tuple[str, dict[str, Any]]:
    if session is None:
        return "reports", health_component(
            name="Reports",
            status=STATUS_UNKNOWN,
            message="Database session was not provided.",
            category="reports",
        )
    try:
        total = (await session.execute(select(func.count(Report.id)))).scalar_one()
        status_rows = (
            await session.execute(select(Report.status, func.count(Report.id)).group_by(Report.status))
        ).all()
        return "reports", health_component(
            name="Reports",
            status=STATUS_OK,
            message=f"{total} reports tracked.",
            category="reports",
            details={"total": total, "by_status": {str(s): c for s, c in status_rows}},
        )
    except Exception as exc:
        return "reports", health_component(
            name="Reports",
            status=STATUS_UNKNOWN,
            message=f"Report inventory unavailable: {exc.__class__.__name__}",
            category="reports",
        )


def _retention_policy_component() -> tuple[str, dict[str, Any]]:
    policy = get_retention_policy()
    retention_status = STATUS_OK if policy.retention_enabled else STATUS_DISABLED
    message = (
        "Retention cleanup is enabled; guarded run confirmation is still required."
        if policy.retention_enabled
        else "Retention cleanup is disabled; dry-run remains available."
    )
    return "retention", health_component(
        name="Retention policy",
        status=retention_status,
        message=message,
        category="retention",
        details={
            "retention_enabled": policy.retention_enabled,
            "dry_run_supported": True,
            "normalized_event_retention_days": policy.normalized_event_retention_days,
            "connector_run_retention_days": policy.connector_run_retention_days,
            "audit_log_retention_days": policy.audit_log_retention_days,
            "report_retention_days": policy.report_retention_days,
            "report_file_auto_delete_enabled": policy.report_file_auto_delete_enabled,
        },
    )


async def build_deep_health(session: AsyncSession | None = None, *, include_admin_details: bool = False) -> dict[str, Any]:
    """Build a structured health response without requiring optional services."""
    components: dict[str, dict[str, Any]] = {
        "backend": health_component(
            name="Backend API",
            status=STATUS_OK,
            message="Request handler active.",
            required=True,
            category="core",
        ),
    }

    immediate_checks = [
        _configuration_component(),
        _celery_component(),
        _minio_config_component(),
        _disk_component(),
        _retention_policy_component(),
    ]
    components.update(dict(immediate_checks))

    # Run session-dependent DB checks sequentially (AsyncSession is not concurrent-safe)
    for coro in [
        _database_component(session),
        _migrations_component(session),
        _connector_inventory_component(session),
        _vpn_inventory_component(session),
        _reports_inventory_component(session),
    ]:
        k, v = await coro
        components[k] = v

    async_checks = [
        _tcp_component(
            key="redis",
            name="Redis",
            url=settings.redis_url,
            category="queue",
            required=False,
            timeout=1.0,
        ),
        _http_component(
            key="minio",
            name="MinIO",
            url=f"{_url_with_scheme(settings.minio_endpoint)}/minio/health/live" if settings.minio_endpoint else None,
            category="storage",
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="elasticsearch",
            name="Elasticsearch",
            url=f"{settings.elasticsearch_url.rstrip('/')}/_cluster/health" if settings.elasticsearch_url else None,
            category="search",
            enabled=settings.elasticsearch_enabled,
            required=False,
            timeout=1.5,
            headers={
                "Authorization": "Basic " + base64.b64encode(
                    f"{settings.elasticsearch_username or 'elastic'}:{settings.elastic_password or ''}".encode()
                ).decode()
            } if settings.elastic_password else None,
        ),
        _http_component(
            key="kibana",
            name="Kibana",
            url=f"{settings.kibana_url.rstrip('/')}/api/status" if settings.kibana_url else None,
            category="search",
            enabled=settings.elasticsearch_enabled,
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="logstash",
            name="Logstash",
            url=f"{settings.logstash_url.rstrip('/')}/_node/stats" if settings.logstash_url else None,
            category="logs",
            enabled=settings.logstash_enabled,
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="prometheus",
            name="Prometheus",
            url=f"{settings.prometheus_url.rstrip('/')}/-/ready" if settings.prometheus_url else None,
            category="monitoring",
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="grafana",
            name="Grafana",
            url=f"{settings.grafana_url.rstrip('/')}/api/health" if settings.grafana_url else None,
            category="monitoring",
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="shuffle",
            name="Shuffle SOAR",
            url=f"{settings.shuffle_url.rstrip('/')}/api/v1/health" if settings.shuffle_url else None,
            category="soc",
            enabled=settings.shuffle_enabled,
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="vault",
            name="Vault",
            url=f"{settings.vault_addr.rstrip('/')}/v1/sys/health" if settings.vault_addr else None,
            category="secrets",
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="misp",
            name="MISP",
            url=settings.misp_url,
            category="cti",
            enabled=bool(settings.misp_url and settings.misp_key),
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="opencti",
            name="OpenCTI",
            url=settings.opencti_url,
            category="cti",
            enabled=bool(settings.opencti_url and settings.opencti_token),
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="thehive",
            name="TheHive",
            url=settings.thehive_url,
            category="soc",
            enabled=settings.thehive_enabled,
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="cortex",
            name="Cortex",
            url=settings.cortex_url,
            category="soc",
            enabled=settings.cortex_enabled,
            required=False,
            timeout=1.5,
        ),
        _http_component(
            key="ollama",
            name="Ollama",
            url=f"{settings.ollama_url.rstrip('/')}/api/tags" if settings.ollama_url else None,
            category="ai",
            required=False,
            timeout=1.5,
        ),
    ]

    results = await asyncio.gather(*async_checks)
    components.update(dict(results))

    components["nlp"] = health_component(
        name="NLP features",
        status=STATUS_OK,
        message="NLP health check skipped heavy model loading by design.",
        category="ai",
        details={"heavy_model_loading": False},
    )

    if include_admin_details:
        components["feature_flags"] = health_component(
            name="Feature flags",
            status=STATUS_OK,
            message="Feature flags loaded.",
            category="configuration",
            details={
                "secureworks_enabled": settings.secureworks_enabled,
                "openvas_enabled": settings.openvas_enabled,
                "elasticsearch_enabled": settings.elasticsearch_enabled,
                "sigma_enabled": settings.sigma_enabled,
                "thehive_enabled": settings.thehive_enabled,
                "cortex_enabled": settings.cortex_enabled,
                "shuffle_enabled": settings.shuffle_enabled,
                "wireguard_enabled": settings.wireguard_enabled,
            },
        )

    return {
        "status": aggregate_status(components),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "components": components,
    }


def components_to_legacy_services(components: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the legacy platform health list shape used by older UI code."""
    status_map = {
        STATUS_OK: "ok",
        STATUS_DEGRADED: "warn",
        STATUS_DISABLED: "warn",
        STATUS_MISCONFIGURED: "warn",
        STATUS_UNKNOWN: "warn",
        STATUS_UNAVAILABLE: "err",
    }
    return [
        {
            "name": component["name"],
            "status": status_map.get(component["status"], "warn"),
            "detail": component["message"],
            "category": component.get("category"),
        }
        for component in components.values()
    ]
