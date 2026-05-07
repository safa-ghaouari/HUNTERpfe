from __future__ import annotations

from unittest.mock import patch

import pytest
from httpx import AsyncClient

from backend.models.client import Client
from backend.models.connectors import ClientConnector, ClientEnvironment, ConnectorTemplate

pytestmark = pytest.mark.asyncio


async def test_vpn_connection_metadata_lifecycle_does_not_return_secrets(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    target_client = Client(name="VPN Client", api_key_vault_path="secret/clients/vpn")
    other_client = Client(name="Other VPN Client", api_key_vault_path="secret/clients/other-vpn")
    template = ConnectorTemplate(
        name="VPN Test Generic REST",
        vendor="Generic",
        category="API",
        supported_auth_types=["BEARER_TOKEN"],
        supported_data_types=["alerts"],
    )
    db_session.add_all([target_client, other_client, template])
    await db_session.commit()
    await db_session.refresh(target_client)
    await db_session.refresh(other_client)
    await db_session.refresh(template)

    environment = ClientEnvironment(
        client_id=target_client.id,
        name="Private SIEM",
        environment_type="SIEM",
        technology_name="Custom SIEM",
    )
    other_environment = ClientEnvironment(
        client_id=other_client.id,
        name="Other SIEM",
        environment_type="SIEM",
    )
    db_session.add_all([environment, other_environment])
    await db_session.commit()
    await db_session.refresh(environment)
    await db_session.refresh(other_environment)

    connector = ClientConnector(
        environment_id=environment.id,
        connector_template_id=template.id,
        name="Private SIEM API",
        connection_mode="API_VIA_VPN",
        base_url="https://10.50.0.10/api",
        status="pending",
    )
    db_session.add(connector)
    await db_session.commit()
    await db_session.refresh(connector)

    create_resp = await client.post(
        f"/admin/clients/{target_client.id}/vpn-connections",
        headers=auth_headers,
        json={
            "environment_id": str(environment.id),
            "connector_id": str(connector.id),
            "vpn_type": "WireGuard",
            "name": "Private SIEM WireGuard",
            "allowed_ips": "10.50.0.0/24",
            "vault_path": "secret/hunter/client-vpn/private-siem",
        },
    )
    assert create_resp.status_code == 201
    vpn_data = create_resp.json()
    vpn_connection_id = vpn_data["id"]
    assert vpn_data["connector_id"] == str(connector.id)
    assert vpn_data["vault_path"] == "secret/hunter/client-vpn/private-siem"
    assert "private_key" not in create_resp.text
    assert "preshared_key" not in create_resp.text
    assert "client_config" not in create_resp.text

    connector_resp = await client.get(
        f"/admin/connectors/{connector.id}",
        headers=auth_headers,
    )
    assert connector_resp.status_code == 200
    assert connector_resp.json()["vpn_connection_id"] == vpn_connection_id

    bad_owner_resp = await client.post(
        f"/admin/clients/{target_client.id}/vpn-connections",
        headers=auth_headers,
        json={
            "environment_id": str(other_environment.id),
            "vpn_type": "WireGuard",
        },
    )
    assert bad_owner_resp.status_code == 400

    health_resp = await client.post(
        f"/admin/vpn-connections/{vpn_connection_id}/health-check",
        headers=auth_headers,
    )
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "unavailable"

    with patch("backend.services.vpn.delete_secret"):
        revoke_resp = await client.post(
            f"/admin/vpn-connections/{vpn_connection_id}/revoke",
            headers=auth_headers,
        )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"

    get_resp = await client.get(
        f"/admin/vpn-connections/{vpn_connection_id}",
        headers=auth_headers,
    )
    assert get_resp.status_code == 200
    assert get_resp.json()["status"] == "revoked"
