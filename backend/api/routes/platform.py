from __future__ import annotations

from datetime import datetime, timezone
from math import isfinite
import socket
from time import perf_counter
from typing import Any

import requests
from fastapi import APIRouter, Depends, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.config import settings
from backend.db.database import get_db_session
from backend.models.user import User
from backend.services.health import build_deep_health, components_to_legacy_services

router = APIRouter(prefix="/admin/platform", tags=["platform"])
client_router = APIRouter(prefix="/client/platform", tags=["platform"])

GRAFANA_DASHBOARD_UID = "hunter-platform-ops"
GRAFANA_DASHBOARD_TITLE = "HUNTER Platform Operations"

PROMETHEUS_QUERIES = {
    "backend_up": 'up{job="hunter-backend"}',
    "request_rate": "sum(rate(http_requests_total[5m]))",
    "latency_p95_ms": (
        "max(histogram_quantile(0.95, "
        "sum(rate(http_request_duration_seconds_bucket[5m])) by (le, handler)) * 1000)"
    ),
    "latency_by_handler": (
        "histogram_quantile(0.95, "
        "sum(rate(http_request_duration_seconds_bucket[5m])) by (le, handler)) * 1000"
    ),
    "scrape_targets": "sum by (job) (up)",
    "host_cpu_percent": '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)',
    "host_memory_percent": "100 * (1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes))",
    "container_cpu_cores": 'sum(rate(container_cpu_usage_seconds_total{name!=""}[5m]))',
    "container_memory_bytes": 'sum(container_memory_working_set_bytes{name!=""})',
}


def _status_from_code(code: int | None) -> str:
    if code is None:
        return "err"
    if 200 <= code < 400:
        return "ok"
    if code in {401, 403}:
        return "warn"
    return "err"


def _http_check(name: str, url: str | None, *, timeout: float = 3.0) -> dict[str, Any]:
    if not url:
        return {"name": name, "status": "warn", "detail": "Not configured", "url": None}

    started = perf_counter()
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=False, verify=False)
        elapsed_ms = round((perf_counter() - started) * 1000)
        status_value = _status_from_code(response.status_code)
        return {
            "name": name,
            "status": status_value,
            "detail": f"HTTP {response.status_code} in {elapsed_ms} ms",
            "url": url,
        }
    except Exception as exc:
        return {
            "name": name,
            "status": "err",
            "detail": exc.__class__.__name__,
            "url": url,
        }


def _url_with_scheme(value: str | None, default_scheme: str = "http") -> str | None:
    if not value:
        return None
    return value if "://" in value else f"{default_scheme}://{value}"


def _thehive_license_check() -> dict[str, Any]:
    status_url = f"{settings.thehive_url.rstrip('/')}/api/status"
    started = perf_counter()
    try:
        response = requests.get(status_url, timeout=5.0, verify=False)
        elapsed_ms = round((perf_counter() - started) * 1000)
        response.raise_for_status()
        payload = response.json()
        license_payload = payload.get("license") or payload.get("licence")
        if isinstance(license_payload, dict) and license_payload:
            expiry = (
                license_payload.get("expiresAt")
                or license_payload.get("expiration")
                or license_payload.get("validUntil")
                or "no expiry returned"
            )
            return {
                "name": "TheHive License",
                "status": "ok",
                "detail": f"License data returned; expiry {expiry}",
                "url": status_url,
            }
        return {
            "name": "TheHive License",
            "status": "ok",
            "detail": f"Status API reachable in {elapsed_ms} ms; this TheHive version does not expose license fields",
            "url": status_url,
        }
    except Exception as exc:
        return {
            "name": "TheHive License",
            "status": "err",
            "detail": exc.__class__.__name__,
            "url": status_url,
        }


def _shuffle_check() -> dict[str, Any]:
    if not settings.shuffle_url:
        return {"name": "Shuffle SOAR", "status": "warn", "detail": "Not configured", "url": None}

    health_url = f"{settings.shuffle_url.rstrip('/')}/api/v1/health"
    shuffle_api_key = getattr(settings, "shuffle_api_key", None)
    headers = {}
    if shuffle_api_key:
        headers["Authorization"] = f"Bearer {shuffle_api_key}"

    started = perf_counter()
    try:
        response = requests.get(health_url, headers=headers, timeout=5.0, verify=False)
        elapsed_ms = round((perf_counter() - started) * 1000)
        if 200 <= response.status_code < 400:
            try:
                payload = response.json()
                workflows_ok = isinstance(payload, dict) and payload.get("workflows", {}).get("run")
                sub = "workflows running" if workflows_ok else "API reachable"
            except ValueError:
                sub = "API reachable"
            return {
                "name": "Shuffle SOAR",
                "status": "ok",
                "detail": f"{sub} in {elapsed_ms} ms",
                "url": health_url,
            }

        detail = f"HTTP {response.status_code} in {elapsed_ms} ms"
        try:
            payload = response.json()
            reason = payload.get("reason") if isinstance(payload, dict) else None
        except ValueError:
            reason = response.text
        if reason:
            detail = f"{detail}; {reason}"
        if response.status_code == 500 and "Set up a user and org first" in detail:
            return {
                "name": "Shuffle SOAR",
                "status": "ok",
                "detail": f"Backend reachable in {elapsed_ms} ms; first admin/org setup pending",
                "url": health_url,
            }
        return {
            "name": "Shuffle SOAR",
            "status": "warn" if response.status_code in {401, 403, 500} else "err",
            "detail": detail,
            "url": health_url,
        }
    except Exception as exc:
        return {
            "name": "Shuffle SOAR",
            "status": "err",
            "detail": exc.__class__.__name__,
            "url": health_url,
        }


def _udp_service_check(name: str, host: str, port: int) -> dict[str, Any]:
    started = perf_counter()
    try:
        socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        elapsed_ms = round((perf_counter() - started) * 1000)
        return {
            "name": name,
            "status": "ok",
            "detail": f"UDP endpoint resolves on {host}:{port} in {elapsed_ms} ms; peer handshake required for tunnel traffic",
            "url": f"udp://{host}:{port}",
        }
    except Exception as exc:
        return {
            "name": name,
            "status": "warn",
            "detail": exc.__class__.__name__,
            "url": f"udp://{host}:{port}",
        }


def _prometheus_query(expr: str, *, timeout: float = 3.0) -> dict[str, Any]:
    response = requests.get(
        f"{settings.prometheus_url}/api/v1/query",
        params={"query": expr},
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error") or "Prometheus query failed")
    return payload.get("data", {})


def _vector_value(series: dict[str, Any] | None) -> float | None:
    if not series:
        return None
    try:
        value = float(series["value"][1])
        return value if isfinite(value) else None
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def _first_value(result: list[dict[str, Any]]) -> float | None:
    return _vector_value(result[0]) if result else None


def _round_metric(value: float | None, digits: int = 2) -> float | None:
    if value is None:
        return None
    return round(value, digits)


def _metric_status(value: float | None, *, warn_when_missing: bool = True) -> str:
    if value is None:
        return "warn" if warn_when_missing else "err"
    return "ok" if value > 0 else "err"


async def _database_check(session: AsyncSession) -> dict[str, Any]:
    started = perf_counter()
    try:
        await session.execute(text("SELECT 1"))
        elapsed_ms = round((perf_counter() - started) * 1000)
        return {"name": "PostgreSQL", "status": "ok", "detail": f"query ok in {elapsed_ms} ms"}
    except Exception as exc:
        return {"name": "PostgreSQL", "status": "err", "detail": exc.__class__.__name__}


def _backend_check() -> dict[str, Any]:
    return {"name": "Backend API", "status": "ok", "detail": "request handler active"}


async def _build_platform_health(session: AsyncSession) -> list[dict[str, Any]]:
    return [
        await _database_check(session),
        _backend_check(),
        _http_check("Elasticsearch", f"{settings.elasticsearch_url}/_cluster/health"),
        _http_check("Kibana", f"{settings.kibana_url}/api/status"),
        _http_check("Logstash", f"{settings.logstash_url}/_node/stats"),
        _http_check("MISP", settings.misp_url),
        _http_check("OpenCTI", settings.opencti_url),
        _http_check("TheHive", settings.thehive_url),
        _http_check("Cortex", settings.cortex_url),
        _http_check("Prometheus", f"{settings.prometheus_url}/-/ready"),
        _http_check("Grafana", f"{settings.grafana_url}/api/health"),
        _http_check("RabbitMQ", settings.rabbitmq_url),
        _http_check("RabbitMQ Metrics", "http://rabbitmq:15692/metrics"),
        _http_check("Postgres Exporter", "http://postgres-exporter:9187/metrics"),
        _http_check("Redis Exporter", "http://redis-exporter:9121/metrics"),
        _http_check("Elasticsearch Exporter", "http://elasticsearch-exporter:9114/metrics"),
        _http_check("Container Metrics", "http://cadvisor:8080/metrics"),
        _http_check("Host Metrics", "http://node-exporter:9100/metrics"),
        _http_check("MinIO", f"{_url_with_scheme(settings.minio_endpoint)}/minio/health/live"),
        _http_check("Ollama", f"{settings.ollama_url}/api/tags"),
        _http_check("Vault", f"{settings.vault_addr}/v1/sys/health"),
        _shuffle_check(),
        _udp_service_check("WireGuard VPN", "wireguard", 51820),
        _http_check("MITRE Navigator", settings.mitre_navigator_url),
        _thehive_license_check(),
    ]


def _summarize_topbar_status(services: list[dict[str, Any]]) -> list[dict[str, str]]:
    service_by_name = {service["name"]: service for service in services}
    items = [
        ("API", "Backend API"),
        ("DB", "PostgreSQL"),
        ("Elastic", "Elasticsearch"),
        ("Monitor", "Prometheus"),
        ("Grafana", "Grafana"),
        ("Cases", "TheHive"),
    ]
    return [
        {
            "label": label,
            "tone": service_by_name.get(name, {}).get("status", "warn"),
            "detail": service_by_name.get(name, {}).get("detail", "No status returned"),
        }
        for label, name in items
    ]


@router.get("/health", status_code=status.HTTP_200_OK)
async def platform_health(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=True)
    return {**payload, "services": components_to_legacy_services(payload["components"])}


@router.get("/status", status_code=status.HTTP_200_OK)
async def admin_platform_status(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=False)
    services = components_to_legacy_services(payload["components"])
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "services": _summarize_topbar_status(services)}


@client_router.get("/status", status_code=status.HTTP_200_OK)
async def client_platform_status(
    _: User = Depends(get_current_user_with_rbac("client")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    payload = await build_deep_health(session, include_admin_details=False)
    services = components_to_legacy_services(payload["components"])
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "services": _summarize_topbar_status(services)}


@router.get("/observability", status_code=status.HTTP_200_OK)
async def platform_observability(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
) -> dict[str, Any]:
    errors: list[str] = []

    def query(name: str) -> list[dict[str, Any]]:
        try:
            data = _prometheus_query(PROMETHEUS_QUERIES[name])
            return data.get("result", [])
        except Exception as exc:
            errors.append(f"{name}: {exc.__class__.__name__}")
            return []

    backend_up = _first_value(query("backend_up"))
    request_rate = _first_value(query("request_rate"))
    latency_p95_ms = _first_value(query("latency_p95_ms"))
    host_cpu_percent = _first_value(query("host_cpu_percent"))
    host_memory_percent = _first_value(query("host_memory_percent"))
    container_cpu_cores = _first_value(query("container_cpu_cores"))
    container_memory_bytes = _first_value(query("container_memory_bytes"))
    target_results = query("scrape_targets")
    latency_results = query("latency_by_handler")

    targets = [
        {
            "job": item.get("metric", {}).get("job", "unknown"),
            "value": _round_metric(_vector_value(item), 0),
            "status": "ok" if (_vector_value(item) or 0) > 0 else "err",
        }
        for item in target_results
    ]
    up_targets = sum(1 for target in targets if target["status"] == "ok")

    latency_by_handler = sorted(
        [
            {
                "handler": item.get("metric", {}).get("handler", "unknown"),
                "latency_p95_ms": _round_metric(_vector_value(item), 2),
            }
            for item in latency_results
            if _vector_value(item) is not None
        ],
        key=lambda item: item["latency_p95_ms"] or 0,
        reverse=True,
    )[:8]

    dashboard_url = f"/grafana/d/{GRAFANA_DASHBOARD_UID}"
    embed_url = (
        f"/grafana/d-solo/{GRAFANA_DASHBOARD_UID}/hunter-platform-operations"
        "?orgId=1&panelId=2&theme=dark&from=now-6h&to=now"
    )
    metrics = [
        {
            "key": "backend_up",
            "label": "Backend Up",
            "value": _round_metric(backend_up, 0),
            "unit": "boolean",
            "status": _metric_status(backend_up, warn_when_missing=False),
            "detail": "Prometheus target hunter-backend",
            "query": PROMETHEUS_QUERIES["backend_up"],
        },
        {
            "key": "request_rate",
            "label": "API Request Rate",
            "value": _round_metric(request_rate, 3),
            "unit": "req/s",
            "status": "ok" if request_rate is not None else "warn",
            "detail": "5 minute FastAPI request rate",
            "query": PROMETHEUS_QUERIES["request_rate"],
        },
        {
            "key": "latency_p95_ms",
            "label": "API Latency p95",
            "value": _round_metric(latency_p95_ms, 2),
            "unit": "ms",
            "status": "ok" if latency_p95_ms is not None else "warn",
            "detail": "Highest p95 handler latency",
            "query": PROMETHEUS_QUERIES["latency_p95_ms"],
        },
        {
            "key": "scrape_targets",
            "label": "Scrape Targets",
            "value": up_targets,
            "unit": f"/ {len(targets)} up",
            "status": "ok" if targets and up_targets == len(targets) else "warn",
            "detail": "Prometheus jobs currently reachable",
            "query": PROMETHEUS_QUERIES["scrape_targets"],
        },
        {
            "key": "host_cpu_percent",
            "label": "Host CPU",
            "value": _round_metric(host_cpu_percent, 1),
            "unit": "%",
            "status": "ok" if host_cpu_percent is not None else "warn",
            "detail": "Node exporter CPU use",
            "query": PROMETHEUS_QUERIES["host_cpu_percent"],
        },
        {
            "key": "host_memory_percent",
            "label": "Host Memory",
            "value": _round_metric(host_memory_percent, 1),
            "unit": "%",
            "status": "ok" if host_memory_percent is not None else "warn",
            "detail": "Node exporter memory use",
            "query": PROMETHEUS_QUERIES["host_memory_percent"],
        },
        {
            "key": "container_cpu_cores",
            "label": "Container CPU",
            "value": _round_metric(container_cpu_cores, 3),
            "unit": "cores",
            "status": "ok" if container_cpu_cores is not None else "warn",
            "detail": "cAdvisor aggregate CPU",
            "query": PROMETHEUS_QUERIES["container_cpu_cores"],
        },
        {
            "key": "container_memory_bytes",
            "label": "Container Memory",
            "value": _round_metric(container_memory_bytes, 0),
            "unit": "bytes",
            "status": "ok" if container_memory_bytes is not None else "warn",
            "detail": "cAdvisor working set",
            "query": PROMETHEUS_QUERIES["container_memory_bytes"],
        },
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "grafana": {
            "title": GRAFANA_DASHBOARD_TITLE,
            "uid": GRAFANA_DASHBOARD_UID,
            "url": dashboard_url,
            "embed_url": embed_url,
            "source": "Grafana dashboard backed by Prometheus",
        },
        "metrics": metrics,
        "targets": targets,
        "latency_by_handler": latency_by_handler,
        "errors": errors,
    }
