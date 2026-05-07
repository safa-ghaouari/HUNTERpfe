from uuid import uuid4

import pytest
from fastapi import HTTPException

from backend.api.routes import secureworks as secureworks_routes
from backend.models.secureworks import SecureworksConfig


class _ScalarResult:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class _Session:
    def __init__(self, config):
        self.config = config
        self.committed = False

    async def execute(self, _statement):
        return _ScalarResult(self.config)

    async def get(self, _model, _identifier):
        return None

    async def commit(self):
        self.committed = True


@pytest.mark.asyncio
async def test_secureworks_test_route_returns_400_when_demo_is_blocked(monkeypatch):
    monkeypatch.setattr(secureworks_routes.settings, "connector_mode", "production")

    client_id = uuid4()
    config = SecureworksConfig(client_id=client_id, mode="demo")
    session = _Session(config)

    with pytest.raises(HTTPException) as exc_info:
        await secureworks_routes.test_secureworks_connection(
            client_id=client_id,
            session=session,
            current_user=object(),
        )

    assert exc_info.value.status_code == 400
    assert exc_info.value.detail == (
        "Secureworks demo mode is disabled in production. "
        "Configure real credentials or enable demo only in dev/test mode."
    )
    assert config.status == "error"
    assert config.last_error == exc_info.value.detail
    assert session.committed is True
