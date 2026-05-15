"""Tests for Secureworks ConnectorEndpoint onboarding and data-type toggle.

Covers:
1. Onboarding wizard creates 3 endpoint records (alerts, investigations, entities)
2. PATCH /admin/connectors/{id}/endpoints/by-type/{data_type} toggles enabled
3. PATCH rejects unknown data_type with 400
4. PATCH returns 404 when no endpoint record exists
5. SecureworksConnector.collect_data logs warning when all endpoints disabled
"""

from __future__ import annotations

import logging
import uuid
from unittest.mock import MagicMock, patch

import pytest
from httpx import AsyncClient

from backend.models.client import Client
from backend.models.connectors import (
    ClientConnector,
    ClientEnvironment,
    ConnectorAuthProfile,
    ConnectorEndpoint,
    ConnectorTemplate,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SECUREWORKS_TEMPLATE_NAME = "Secureworks Taegis XDR"


async def _seed_secureworks_connector(db_session) -> tuple[ClientConnector, ConnectorTemplate]:
    """Insert the minimum rows needed for endpoint-related tests."""
    client = Client(name="SW Endpoint Test Client", api_key_vault_path="secret/clients/sw-ep-test")
    db_session.add(client)
    await db_session.flush()

    env = ClientEnvironment(
        client_id=client.id,
        name="SW Env",
        environment_type="cloud",
        access_method="public_api",
        access_status="unknown",
    )
    db_session.add(env)
    await db_session.flush()

    template = (
        await db_session.execute(
            __import__("sqlalchemy", fromlist=["select"]).select(ConnectorTemplate).where(
                ConnectorTemplate.name == _SECUREWORKS_TEMPLATE_NAME
            )
        )
    ).scalar_one_or_none()
    if template is None:
        template = ConnectorTemplate(
            name=_SECUREWORKS_TEMPLATE_NAME,
            vendor="Secureworks",
            category="SIEM",
            supported_auth_types=["OAUTH2_CLIENT_CREDENTIALS"],
            supported_data_types=["alerts", "investigations", "entities"],
        )
        db_session.add(template)
        await db_session.flush()

    connector = ClientConnector(
        environment_id=env.id,
        connector_template_id=template.id,
        name="Secureworks XDR",
        base_url="https://api.ctpx.secureworks.com",
        connection_mode="DIRECT_API",
        status="pending",
        schedule_enabled=True,
        schedule_interval_minutes=60,
    )
    db_session.add(connector)
    await db_session.flush()

    auth_profile = ConnectorAuthProfile(
        connector_id=connector.id,
        auth_type="OAUTH2_CLIENT_CREDENTIALS",
        vault_path=f"secret/connectors/{connector.id}",
    )
    db_session.add(auth_profile)
    await db_session.commit()
    await db_session.refresh(connector)
    return connector, template


# ---------------------------------------------------------------------------
# 1. Onboarding wizard creates 3 endpoint records
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_onboard_creates_three_secureworks_endpoints(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    from sqlalchemy import select as sa_select

    template = (
        await db_session.execute(
            sa_select(ConnectorTemplate).where(ConnectorTemplate.name == _SECUREWORKS_TEMPLATE_NAME)
        )
    ).scalar_one_or_none()
    if template is None:
        template = ConnectorTemplate(
            name=_SECUREWORKS_TEMPLATE_NAME,
            vendor="Secureworks",
            category="SIEM",
            supported_auth_types=["OAUTH2_CLIENT_CREDENTIALS"],
            supported_data_types=["alerts", "investigations", "entities"],
        )
        db_session.add(template)
        await db_session.commit()

    with (
        patch("backend.api.routes.clients.write_secret"),
        patch("backend.api.routes.clients.delete_secret"),
    ):
        resp = await client.post(
            "/admin/clients/onboard",
            headers=auth_headers,
            json={
                "name": "SW EP Onboard Client",
                "api_key": "test-api-key",
                "infrastructure_type": "cloud",
                "access_method": "public_api",
                "connectors": [
                    {
                        "connector_type": "secureworks_taegis",
                        "name": "SW XDR",
                        "base_url": "https://api.ctpx.secureworks.com",
                        "schedule_interval_minutes": 60,
                        "client_id": "sw-client-id",
                        "client_secret": "sw-client-secret",
                    }
                ],
            },
        )

    assert resp.status_code == 201, resp.text
    connector_id = resp.json()["connector_ids"][0]

    ep_resp = await client.get(
        f"/admin/connectors/{connector_id}/endpoints",
        headers=auth_headers,
    )
    assert ep_resp.status_code == 200
    endpoints = ep_resp.json()
    data_types = {ep["data_type"] for ep in endpoints}
    assert data_types == {"alerts", "investigations", "entities"}
    assert all(ep["enabled"] is True for ep in endpoints)
    assert all(ep["method"] == "POST" for ep in endpoints)
    assert all(ep["path"] == "/graphql" for ep in endpoints)


# ---------------------------------------------------------------------------
# 2. PATCH by-type toggles enabled flag
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_patch_endpoint_by_type_disables(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    connector, _ = await _seed_secureworks_connector(db_session)
    ep = ConnectorEndpoint(
        connector_id=connector.id,
        data_type="investigations",
        method="POST",
        path="/graphql",
        enabled=True,
    )
    db_session.add(ep)
    await db_session.commit()

    resp = await client.patch(
        f"/admin/connectors/{connector.id}/endpoints/by-type/investigations",
        headers=auth_headers,
        json={"enabled": False},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["enabled"] is False
    assert resp.json()["data_type"] == "investigations"


@pytest.mark.asyncio
async def test_patch_endpoint_by_type_enables(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    connector, _ = await _seed_secureworks_connector(db_session)
    ep = ConnectorEndpoint(
        connector_id=connector.id,
        data_type="entities",
        method="POST",
        path="/graphql",
        enabled=False,
    )
    db_session.add(ep)
    await db_session.commit()

    resp = await client.patch(
        f"/admin/connectors/{connector.id}/endpoints/by-type/entities",
        headers=auth_headers,
        json={"enabled": True},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["enabled"] is True


# ---------------------------------------------------------------------------
# 3. PATCH rejects unknown data_type with 400
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_patch_endpoint_by_type_rejects_unknown(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    connector, _ = await _seed_secureworks_connector(db_session)

    resp = await client.patch(
        f"/admin/connectors/{connector.id}/endpoints/by-type/raw_logs",
        headers=auth_headers,
        json={"enabled": True},
    )
    assert resp.status_code == 400
    assert "data_type" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# 4. PATCH returns 404 when no endpoint record exists for that data_type
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_patch_endpoint_by_type_404_when_missing(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    connector, _ = await _seed_secureworks_connector(db_session)
    # No endpoint records seeded for this connector

    resp = await client.patch(
        f"/admin/connectors/{connector.id}/endpoints/by-type/alerts",
        headers=auth_headers,
        json={"enabled": False},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# 5. collect_data logs warning when all endpoints disabled
# ---------------------------------------------------------------------------


def test_collect_data_warns_when_all_endpoints_disabled(caplog):
    from backend.connectors.builtin.secureworks import SecureworksConnector

    disabled_ep = MagicMock()
    disabled_ep.enabled = False
    disabled_ep.data_type = "alerts"

    mock_connector = MagicMock()
    mock_connector.id = uuid.uuid4()
    mock_connector.base_url = "https://api.ctpx.secureworks.com"

    sw = SecureworksConnector.__new__(SecureworksConnector)
    sw.connector = mock_connector
    sw.endpoints = [disabled_ep]
    sw.auth_profile = None
    sw.legacy_config = None
    sw.timeout = 30

    with (
        patch.object(sw, "_client") as mock_client_factory,
        caplog.at_level(logging.WARNING, logger="backend.connectors.builtin.secureworks"),
    ):
        mock_client = MagicMock()
        mock_client.get_alerts.return_value = []
        mock_client_factory.return_value = mock_client
        result = sw.collect_data("alerts")

    assert result == []
    assert any("none are enabled" in record.message for record in caplog.records)
