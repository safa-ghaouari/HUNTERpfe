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
        description="Metadata template for JSON uploads through the universal ingestion API.",
        default_base_url=None,
        supported_auth_types=["NO_AUTH"],
        supported_data_types=["alerts", "logs", "assets", "vulnerabilities"],
    ),
    BuiltinConnectorTemplate(
        name="Generic Webhook",
        vendor="Generic",
        category="Webhook",
        description="Metadata template for push-based webhook ingestion.",
        default_base_url=None,
        supported_auth_types=["API_KEY_HEADER", "BEARER_TOKEN", "CUSTOM_HEADERS", "NO_AUTH"],
        supported_data_types=["alerts", "logs", "assets", "vulnerabilities"],
    ),
    BuiltinConnectorTemplate(
        name="Generic Syslog",
        vendor="Generic",
        category="Syslog",
        description="Metadata template for syslog ingestion.",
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
