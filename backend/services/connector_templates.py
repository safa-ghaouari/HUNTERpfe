"""Built-in connector template registration."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.connectors import ConnectorTemplate


@dataclass(frozen=True)
class BuiltinConnectorTemplate:
    name: str
    vendor: str
    category: str
    description: str
    default_base_url: str | None
    supported_auth_types: list[str]
    supported_data_types: list[str]


BUILTIN_CONNECTOR_TEMPLATES: tuple[BuiltinConnectorTemplate, ...] = (
    BuiltinConnectorTemplate(
        name="Secureworks Taegis XDR",
        vendor="Secureworks",
        category="XDR",
        description="Built-in Secureworks Taegis XDR connector for alerts, investigations, and entities.",
        default_base_url=None,
        supported_auth_types=["OAUTH2_CLIENT_CREDENTIALS"],
        supported_data_types=["alerts", "investigations", "entities", "assets"],
    ),
    BuiltinConnectorTemplate(
        name="OpenVAS / Greenbone",
        vendor="Greenbone",
        category="Vulnerability Scanner",
        description="Built-in OpenVAS / Greenbone GMP connector for vulnerability findings.",
        default_base_url=None,
        supported_auth_types=["BASIC_AUTH"],
        supported_data_types=["vulnerabilities", "assets"],
    ),
    BuiltinConnectorTemplate(
        name="Generic REST API",
        vendor="Generic",
        category="API",
        description="Configurable REST API connector with auth, endpoints, pagination, and field mappings.",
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
            "investigations",
            "users",
            "devices",
            "dns_events",
            "proxy_events",
            "firewall_events",
        ],
    ),
    BuiltinConnectorTemplate(
        name="Generic JSON Upload",
        vendor="Generic",
        category="File Upload",
        description=(
            "PUSH-BASED: data arrives via the universal ingestion API "
            "(POST /admin/clients/{client_id}/ingest/logs etc.). "
            "POST /admin/connectors/{id}/run is not supported for this type — "
            "use the ingestion API endpoints instead."
        ),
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
            "POST /admin/connectors/{id}/run is not supported for this type — "
            "configure the external system to POST to the ingestion API instead."
        ),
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
            "POST /admin/connectors/{id}/run is not supported for this type — "
            "a syslog listener must be configured separately to forward events "
            "to the ingestion API."
        ),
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
        session.add(
            ConnectorTemplate(
                name=definition.name,
                vendor=definition.vendor,
                category=definition.category,
                description=definition.description,
                default_base_url=definition.default_base_url,
                supported_auth_types=list(definition.supported_auth_types),
                supported_data_types=list(definition.supported_data_types),
                is_builtin=True,
            )
        )
        created += 1
    if created:
        await session.commit()
    return created
