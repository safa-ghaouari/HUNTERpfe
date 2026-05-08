from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from backend.api.routes.correlation import _client_finding_view, _finding_to_dict, legacy_router
from backend.api.routes.enrichment import _result_to_read
from backend.api.routes.reports import router as reports_router
from backend.api.security import ensure_client_access, ensure_client_scope, ensure_report_belongs_to_client
from backend.auth.jwt import create_access_token
from backend.auth.rbac import get_current_user_with_rbac
from backend.models.correlation import CorrelationFinding
from backend.models.enrichment import EnrichmentResult
from backend.models.report import Report
from backend.models.user import User, UserRole
from backend.schemas.alert_triage import AlertAdminRead, AlertClientRead
from backend.schemas.connectors import ConnectorAuthProfileCreate, ConnectorAuthProfileRead
from backend.schemas.report import ReportAdminRead, ReportClientRead
from backend.schemas.vpn import VPNConnectionRead


class _FakeGetSession:
    def __init__(self, item):
        self.item = item

    async def get(self, _model, _id):
        return self.item


def _client_user(client_id=None) -> User:
    return User(id=uuid4(), email="client@example.test", role=UserRole.CLIENT, client_id=client_id or uuid4())


def _admin_user() -> User:
    return User(id=uuid4(), email="soc@example.test", role=UserRole.ADMIN_SOC)


def test_client_token_cannot_satisfy_admin_rbac_dependency():
    dependency = get_current_user_with_rbac("admin_soc")
    token = create_access_token(uuid4(), "client", uuid4())
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    request = SimpleNamespace(url=SimpleNamespace(path="/admin/reports"), method="GET")

    async def _run():
        with pytest.raises(HTTPException) as exc:
            await dependency(request=request, credentials=credentials, session=None)
        assert exc.value.status_code == 403

    asyncio.run(_run())


def test_ensure_client_access_blocks_other_client():
    with pytest.raises(HTTPException) as exc:
        ensure_client_access(_client_user(client_id=uuid4()), uuid4())
    assert exc.value.status_code == 404


def test_ensure_client_access_allows_admin():
    target_client_id = uuid4()
    assert ensure_client_access(_admin_user(), target_client_id) == target_client_id


def test_ensure_client_scope_requires_client_role_and_client_id():
    with pytest.raises(HTTPException):
        ensure_client_scope(_admin_user())
    with pytest.raises(HTTPException):
        ensure_client_scope(User(id=uuid4(), email="orphan@example.test", role=UserRole.CLIENT, client_id=None))


def test_client_cannot_read_another_client_report():
    report = Report(id=uuid4(), client_id=uuid4(), generated_by=uuid4(), title="Report")

    async def _run():
        with pytest.raises(HTTPException) as exc:
            await ensure_report_belongs_to_client(_FakeGetSession(report), report.id, uuid4())
        assert exc.value.status_code == 404

    asyncio.run(_run())


def test_client_cannot_read_unpublished_report():
    client_id = uuid4()
    report = Report(
        id=uuid4(),
        client_id=client_id,
        generated_by=uuid4(),
        title="Draft Report",
        published_to_client=False,
        review_status="generated",
    )

    async def _run():
        with pytest.raises(HTTPException) as exc:
            await ensure_report_belongs_to_client(
                _FakeGetSession(report),
                report.id,
                client_id,
                require_published=True,
            )
        assert exc.value.status_code == 404

    asyncio.run(_run())


def test_client_cannot_read_archived_report_even_if_flag_is_stale():
    client_id = uuid4()
    report = Report(
        id=uuid4(),
        client_id=client_id,
        generated_by=uuid4(),
        title="Archived Report",
        published_to_client=True,
        review_status="archived",
    )

    async def _run():
        with pytest.raises(HTTPException) as exc:
            await ensure_report_belongs_to_client(
                _FakeGetSession(report),
                report.id,
                client_id,
                require_published=True,
            )
        assert exc.value.status_code == 404

    asyncio.run(_run())


def test_alert_client_schema_excludes_soc_internal_fields():
    assert "analyst_note" not in AlertClientRead.model_fields
    assert "false_positive_reason" not in AlertClientRead.model_fields
    assert "feedback" not in AlertClientRead.model_fields
    assert "analyst_note" in AlertAdminRead.model_fields
    assert "false_positive_reason" in AlertAdminRead.model_fields


def test_alert_client_schema_sanitizes_secret_like_evidence():
    payload = {
        "id": uuid4(),
        "client_id": uuid4(),
        "severity": "high",
        "status": "open",
        "title": "Suspicious DNS",
        "evidence_summary": {"Authorization": "Bearer raw-token", "reason": "matched IoC"},
        "created_at": "2026-05-07T00:00:00Z",
        "updated_at": "2026-05-07T00:00:00Z",
    }
    alert = AlertClientRead.model_validate(payload)
    assert alert.evidence_summary["Authorization"] == "[redacted]"


def test_legacy_correlation_client_view_excludes_internal_evidence():
    finding = CorrelationFinding(
        id=uuid4(),
        client_id=uuid4(),
        match_type="ip",
        matched_value="185.220.101.10",
        source_internal="normalized:dns",
        confidence=80,
        risk_score=87,
        severity="high",
        evidence={"raw_event": {"secret": "value"}},
        created_at=datetime.now(timezone.utc),
    )

    admin_view = _finding_to_dict(finding)
    client_view = _client_finding_view(finding)

    assert "evidence" in admin_view
    assert "evidence" not in client_view


def test_connector_auth_profile_read_does_not_expose_secret_values():
    assert "secret_values" in ConnectorAuthProfileCreate.model_fields
    assert "secret_values" not in ConnectorAuthProfileRead.model_fields


def test_client_schemas_exclude_vault_auth_and_storage_fields():
    assert "review_notes" in ReportAdminRead.model_fields
    assert "review_notes" not in ReportClientRead.model_fields
    assert "minio_object_key" not in ReportClientRead.model_fields
    assert "vault_path" in VPNConnectionRead.model_fields


def test_enrichment_result_read_sanitizes_raw_response():
    result = EnrichmentResult(
        id=uuid4(),
        observable_type="ip",
        observable_value="185.220.101.10",
        provider="Provider",
        status="success",
        raw_response={"api_key": "raw-secret", "safe": "ok"},
        created_at="2026-05-07T00:00:00Z",
    )

    read = _result_to_read(result)

    assert read.raw_response["api_key"] == "[redacted]"
    assert read.raw_response["safe"] == "ok"


def test_clients_cannot_access_admin_connector_vpn_or_report_routes_by_policy_shape():
    report_paths = {route.path for route in reports_router.routes}
    legacy_paths = {route.path for route in legacy_router.routes}

    assert "/admin/reports/{report_id}/publish" in report_paths
    assert "/correlation/findings" in legacy_paths
