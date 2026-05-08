from __future__ import annotations

import asyncio
from types import SimpleNamespace
from uuid import uuid4

from backend.models.audit_log import AuditLog
from backend.models.user import User, UserRole
from backend.schemas.audit import AuditLogRead
from backend.services.audit.service import audit_admin_action, log_action


class _FakeSession:
    def __init__(self) -> None:
        self.items = []

    def add(self, item) -> None:
        self.items.append(item)


def _request():
    return SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.10"),
        headers={"user-agent": "pytest", "x-forwarded-for": "198.51.100.5"},
    )


def test_audit_admin_action_sanitizes_secret_details_and_sets_actor_resource_fields():
    session = _FakeSession()
    actor = User(id=uuid4(), email="soc@example.test", role=UserRole.ADMIN_SOC)
    client_id = uuid4()
    resource_id = uuid4()

    async def _run():
        entry = await audit_admin_action(
            session,
            action="connector_auth_profile_updated",
            actor=actor,
            client_id=client_id,
            resource_type="connector_auth_profile",
            resource_id=resource_id,
            request=_request(),
            details={
                "secret_values": {"bearer_token": "raw-token"},
                "headers_config": {"Authorization": "Bearer raw-token", "X-Trace": "ok"},
            },
        )
        assert entry in session.items
        assert entry.actor_user_id == actor.id
        assert entry.actor_role == "admin_soc"
        assert entry.user_id == actor.id
        assert entry.resource_type == "connector_auth_profile"
        assert entry.object_type == "connector_auth_profile"
        assert entry.resource_id == str(resource_id)
        assert entry.client_id == client_id
        assert entry.ip_address == "198.51.100.5"
        assert entry.user_agent == "pytest"
        assert entry.details["secret_values"] == "[redacted]"
        assert entry.details["headers_config"]["Authorization"] == "[redacted]"
        assert entry.details["headers_config"]["X-Trace"] == "ok"

    asyncio.run(_run())


def test_log_action_legacy_wrapper_populates_new_resource_fields():
    session = _FakeSession()
    user_id = uuid4()

    async def _run():
        entry = await log_action(
            session,
            action="report_published",
            user_id=user_id,
            object_type="report",
            object_id="report-1",
            details={"api_key": "raw-secret", "safe": "ok"},
        )
        assert entry.actor_user_id == user_id
        assert entry.user_id == user_id
        assert entry.resource_type == "report"
        assert entry.resource_id == "report-1"
        assert entry.details["api_key"] == "[redacted]"
        assert entry.details["safe"] == "ok"

    asyncio.run(_run())


def test_audit_log_read_schema_sanitizes_details():
    read = AuditLogRead(
        id=uuid4(),
        actor_user_id=uuid4(),
        actor_role="admin_soc",
        action="login_failure",
        resource_type="auth",
        resource_id=None,
        client_id=None,
        ip_address="127.0.0.1",
        user_agent="pytest",
        details={"password": "raw-password", "email": "user@example.test"},
        created_at="2026-05-07T00:00:00Z",
    )

    assert read.details["password"] == "[redacted]"
    assert read.details["email"] == "user@example.test"
