from __future__ import annotations

from unittest.mock import patch

import pytest
from httpx import AsyncClient

from backend.models.client import Client

pytestmark = pytest.mark.asyncio


async def test_connector_configuration_crud_does_not_return_secrets(
    client: AsyncClient,
    auth_headers,
    db_session,
):
    target_client = Client(name="Connector CRUD Client", api_key_vault_path="secret/clients/crud")
    db_session.add(target_client)
    await db_session.commit()
    await db_session.refresh(target_client)

    template_resp = await client.post(
        "/admin/connector-templates",
        headers=auth_headers,
        json={
            "name": "CRUD Generic REST API",
            "vendor": "Generic",
            "category": "API",
            "supported_auth_types": ["BEARER_TOKEN"],
            "supported_data_types": ["alerts"],
        },
    )
    assert template_resp.status_code == 201
    template_id = template_resp.json()["id"]

    env_resp = await client.post(
        f"/admin/clients/{target_client.id}/environments",
        headers=auth_headers,
        json={
            "name": "Client SIEM",
            "environment_type": "SIEM",
            "technology_name": "Custom SIEM",
        },
    )
    assert env_resp.status_code == 201
    environment_id = env_resp.json()["id"]

    connector_resp = await client.post(
        f"/admin/environments/{environment_id}/connectors",
        headers=auth_headers,
        json={
            "connector_template_id": template_id,
            "name": "Custom SIEM API",
            "connection_mode": "API",
            "base_url": "https://siem.example.test",
            "vault_path": "secret/hunter/client-crud/custom-siem",
        },
    )
    assert connector_resp.status_code == 201
    connector_id = connector_resp.json()["id"]
    assert "secret_values" not in connector_resp.text

    endpoint_resp = await client.post(
        f"/admin/connectors/{connector_id}/endpoints",
        headers=auth_headers,
        json={
            "data_type": "alerts",
            "method": "GET",
            "path": "/api/alerts",
            "response_data_path": "$.data.alerts",
        },
    )
    assert endpoint_resp.status_code == 201
    assert endpoint_resp.json()["path"] == "/api/alerts"

    mapping_resp = await client.post(
        f"/admin/connectors/{connector_id}/mappings",
        headers=auth_headers,
        json={
            "source_field": "$.network.dst_ip",
            "target_field": "destination_ip",
            "required": False,
        },
    )
    assert mapping_resp.status_code == 201
    assert mapping_resp.json()["target_field"] == "destination_ip"

    with patch("backend.api.routes.connectors.write_secret") as mock_write_secret:
        auth_resp = await client.post(
            f"/admin/connectors/{connector_id}/auth-profile",
            headers=auth_headers,
            json={
                "auth_type": "BEARER_TOKEN",
                "vault_path": "secret/hunter/client-crud/custom-siem",
                "headers_config": {"Authorization": "secret:bearer_token"},
                "secret_values": {"bearer_token": "abcdef1234567890"},
            },
        )

    assert auth_resp.status_code == 201
    auth_data = auth_resp.json()
    assert auth_data["auth_type"] == "BEARER_TOKEN"
    assert "secret_values" not in auth_data
    assert "abcdef1234567890" not in auth_resp.text
    assert auth_data["headers_config"]["Authorization"] == "secret:bearer_token"
    mock_write_secret.assert_called_once_with(
        "secret/hunter/client-crud/custom-siem",
        {"bearer_token": "abcdef1234567890"},
    )

    list_resp = await client.get(
        f"/admin/environments/{environment_id}/connectors",
        headers=auth_headers,
    )
    assert list_resp.status_code == 200
    assert list_resp.json()[0]["id"] == connector_id
