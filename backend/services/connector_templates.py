"""Built-in connector template registration.

Inserts templates (and their default endpoints + field mappings) on startup
if they do not already exist. Safe to call multiple times.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.connectors import (
    ConnectorTemplate,
    ConnectorTemplateEndpoint,
    ConnectorTemplateMapping,
)


@dataclass(frozen=True)
class _Endpoint:
    name: str
    method: str
    path: str
    data_type: str
    response_data_path: str | None = None


@dataclass(frozen=True)
class _Mapping:
    source_field: str
    target_field: str
    transformation: str | None = None


@dataclass(frozen=True)
class BuiltinConnectorTemplate:
    name: str
    vendor: str
    category: str
    description: str
    auth_type: str
    default_base_url: str | None
    supported_auth_types: list[str]
    supported_data_types: list[str]
    endpoints: list[_Endpoint] = field(default_factory=list)
    mappings: list[_Mapping] = field(default_factory=list)


BUILTIN_CONNECTOR_TEMPLATES: tuple[BuiltinConnectorTemplate, ...] = (
    # ── SIEM ──────────────────────────────────────────────────────────────────
    BuiltinConnectorTemplate(
        name="Wazuh",
        vendor="Wazuh",
        category="SIEM",
        description="Built-in Wazuh SIEM connector for alerts, agents, and vulnerabilities.",
        auth_type="BASIC_AUTH",
        default_base_url=None,
        supported_auth_types=["BASIC_AUTH"],
        supported_data_types=["alerts", "assets", "vulnerabilities"],
        endpoints=[
            _Endpoint("Get alerts",          "GET", "/alerts",        "alerts"),
            _Endpoint("Get agents",          "GET", "/agents",        "assets"),
            _Endpoint("Get vulnerabilities", "GET", "/vulnerability", "vulnerabilities"),
        ],
        mappings=[
            _Mapping("agent.name",        "hostname"),
            _Mapping("agent.ip",          "ip_address"),
            _Mapping("rule.description",  "message"),
            _Mapping("rule.level",        "severity"),
            _Mapping("timestamp",         "event_time"),
            _Mapping("data.srcip",        "source_ip"),
            _Mapping("data.dstip",        "destination_ip"),
        ],
    ),
    # ── EDR/XDR ───────────────────────────────────────────────────────────────
    BuiltinConnectorTemplate(
        name="Secureworks Taegis XDR",
        vendor="Secureworks",
        category="EDR/XDR",
        description="Built-in Secureworks Taegis XDR connector for alerts, investigations, and entities.",
        auth_type="OAUTH2_CLIENT_CREDENTIALS",
        default_base_url=None,
        supported_auth_types=["OAUTH2_CLIENT_CREDENTIALS"],
        supported_data_types=["alerts", "investigations", "assets"],
        endpoints=[
            _Endpoint("Get alerts",          "GET", "/alerts",        "alerts"),
            _Endpoint("Get investigations",  "GET", "/incidents",     "investigations"),
            _Endpoint("Get detections",      "GET", "/detections",    "alerts"),
        ],
        mappings=[
            _Mapping("title",          "message"),
            _Mapping("severity",       "severity"),
            _Mapping("created_at",     "event_time"),
            _Mapping("device_name",    "hostname"),
            _Mapping("source_ip",      "source_ip"),
            _Mapping("destination_ip", "destination_ip"),
        ],
    ),
    # ── Vulnerability Scanner ─────────────────────────────────────────────────
    BuiltinConnectorTemplate(
        name="OpenVAS / Greenbone",
        vendor="Greenbone",
        category="Vulnerability Scanner",
        description="Built-in OpenVAS / Greenbone GMP connector for vulnerability findings.",
        auth_type="BASIC_AUTH",
        default_base_url=None,
        supported_auth_types=["BASIC_AUTH"],
        supported_data_types=["vulnerabilities", "assets"],
        endpoints=[
            _Endpoint("Get scan results", "GET", "/scans/results", "vulnerabilities"),
        ],
        mappings=[
            _Mapping("host",        "asset_ip"),
            _Mapping("hostname",    "hostname"),
            _Mapping("cve",         "cve"),
            _Mapping("severity",    "severity"),
            _Mapping("description", "message"),
        ],
    ),
    # ── Firewall / Network Security ───────────────────────────────────────────
    BuiltinConnectorTemplate(
        name="Fortinet FortiGate",
        vendor="Fortinet",
        category="Firewall / Network Security",
        description="Built-in Fortinet FortiGate connector for traffic and security logs.",
        auth_type="API_KEY_HEADER",
        default_base_url=None,
        supported_auth_types=["API_KEY_HEADER", "BEARER_TOKEN"],
        supported_data_types=["network_logs", "traffic_events", "blocked_connections"],
        endpoints=[
            _Endpoint("Get traffic logs",  "GET", "/api/v2/log/traffic",  "network_logs"),
            _Endpoint("Get security logs", "GET", "/api/v2/log/security", "blocked_connections"),
        ],
        mappings=[
            _Mapping("srcip",   "source_ip"),
            _Mapping("dstip",   "destination_ip"),
            _Mapping("srcport", "source_port"),
            _Mapping("dstport", "destination_port"),
            _Mapping("action",  "action"),
            _Mapping("level",   "severity"),
            _Mapping("time",    "event_time"),
        ],
    ),
    # ── Generic REST API ──────────────────────────────────────────────────────
    BuiltinConnectorTemplate(
        name="Generic REST API",
        vendor="Generic",
        category="Generic REST API",
        description=(
            "Configurable REST API connector. SOC analyst manually adds endpoints, "
            "field mappings, and authentication after creating the connector."
        ),
        auth_type="CUSTOM",
        default_base_url=None,
        supported_auth_types=[
            "API_KEY_HEADER",
            "BEARER_TOKEN",
            "BASIC_AUTH",
            "OAUTH2_CLIENT_CREDENTIALS",
            "CUSTOM_HEADERS",
            "NO_AUTH",
        ],
        supported_data_types=[
            "alerts",
            "logs",
            "assets",
            "vulnerabilities",
            "events",
        ],
        endpoints=[],
        mappings=[],
    ),
    # ── Push-based (kept for backward compatibility) ──────────────────────────
    BuiltinConnectorTemplate(
        name="Generic JSON Upload",
        vendor="Generic",
        category="File Upload",
        description=(
            "PUSH-BASED: data arrives via the universal ingestion API "
            "(POST /admin/clients/{client_id}/ingest/logs etc.). "
            "POST /admin/connectors/{id}/run is not supported for this type."
        ),
        auth_type="NO_AUTH",
        default_base_url=None,
        supported_auth_types=["NO_AUTH"],
        supported_data_types=["alerts", "logs", "assets", "vulnerabilities"],
    ),
    BuiltinConnectorTemplate(
        name="Generic Webhook",
        vendor="Generic",
        category="Webhook",
        description=(
            "PUSH-BASED: external systems push events to the ingestion API. "
            "POST /admin/connectors/{id}/run is not supported."
        ),
        auth_type="NO_AUTH",
        default_base_url=None,
        supported_auth_types=["API_KEY_HEADER", "BEARER_TOKEN", "CUSTOM_HEADERS", "NO_AUTH"],
        supported_data_types=["alerts", "logs", "assets", "vulnerabilities"],
    ),
    BuiltinConnectorTemplate(
        name="Generic Syslog",
        vendor="Generic",
        category="Syslog",
        description=(
            "PUSH-BASED: syslog events arrive via a dedicated listener. "
            "POST /admin/connectors/{id}/run is not supported."
        ),
        auth_type="NO_AUTH",
        default_base_url=None,
        supported_auth_types=["NO_AUTH"],
        supported_data_types=["logs", "dns_events", "proxy_events", "firewall_events"],
    ),
)


async def ensure_builtin_connector_templates(session: AsyncSession) -> int:
    existing_names = set((await session.execute(select(ConnectorTemplate.name))).scalars().all())
    created = 0
    for definition in BUILTIN_CONNECTOR_TEMPLATES:
        if definition.name in existing_names:
            continue
        template = ConnectorTemplate(
            name=definition.name,
            vendor=definition.vendor,
            category=definition.category,
            description=definition.description,
            auth_type=definition.auth_type,
            default_base_url=definition.default_base_url,
            supported_auth_types=list(definition.supported_auth_types),
            supported_data_types=list(definition.supported_data_types),
            is_builtin=True,
        )
        session.add(template)
        await session.flush()

        for ep in getattr(definition, "endpoints", []):
            session.add(ConnectorTemplateEndpoint(
                template_id=template.id,
                name=ep.name,
                method=ep.method,
                path=ep.path,
                data_type=ep.data_type,
                response_data_path=getattr(ep, "response_data_path", None),
            ))

        for mp in getattr(definition, "mappings", []):
            session.add(ConnectorTemplateMapping(
                template_id=template.id,
                source_field=mp.source_field,
                target_field=mp.target_field,
                transformation=getattr(mp, "transformation", None),
            ))

        created += 1

    if created:
        await session.commit()
    return created
