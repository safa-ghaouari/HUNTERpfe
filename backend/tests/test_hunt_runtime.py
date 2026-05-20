from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest

from backend.models.client import Client
from backend.models.client_integration import ClientIntegration
from backend.models.hunting_job import HuntingJob
from backend.models.enums import IocType
from backend.models.enums import JobStatus
from backend.models.enums import JobType
from backend.services.hunting.runner import (
    _build_allowed_ioc_types,
    _ignored_extract_targets,
    _iocs_from_entry,
    _mark_hunt_ready_for_report,
)
from backend.services.hunting.runtime import (
    _profile_sets_from_options,
    build_hunt_execution_plan,
    build_hunt_preflight,
    estimate_runtime_weight,
)


def test_secureworks_style_default_requires_only_worker_profile():
    required, optional, reasons, warnings = _profile_sets_from_options({}, JobType.FULL_HUNT)

    assert required == {"worker"}
    assert optional == set()
    assert estimate_runtime_weight(required) == "light"
    assert warnings == []
    assert any("worker profile" in reason for reason in reasons)


def test_sigma_requires_search_profile():
    required, _optional, _reasons, warnings = _profile_sets_from_options({"enable_sigma": True}, JobType.FULL_HUNT)

    assert "worker" in required
    assert "search" in required
    assert estimate_runtime_weight(required) == "heavy"
    assert "Search profile is memory-heavy." in warnings


def test_ai_summary_requires_ai_profile():
    required, _optional, _reasons, warnings = _profile_sets_from_options({"ai_summary": True}, JobType.FULL_HUNT)

    assert "ai" in required
    assert estimate_runtime_weight(required) == "very_heavy"
    assert any("AI profile" in warning for warning in warnings)


def test_multiple_heavy_profiles_warn_about_weak_vms():
    required, _optional, _reasons, warnings = _profile_sets_from_options(
        {"enable_sigma": True, "ai_summary": True},
        JobType.FULL_HUNT,
    )

    assert {"search", "ai"}.issubset(required)
    assert "This hunt may overload a weak VM. Start only required profiles or run in stages." in warnings


def test_extract_targets_map_observable_types_to_ioc_types():
    allowed = _build_allowed_ioc_types(["url", "file_system", "authentication_logs"])

    assert IocType.URL in allowed
    assert IocType.FILENAME in allowed
    assert IocType.SHA256 in allowed
    assert IocType.IP in allowed
    assert IocType.EMAIL in allowed
    assert IocType.CVE not in allowed
    assert _ignored_extract_targets(["url", "not_a_target"]) == ["not_a_target"]


def test_empty_extract_target_mapping_extracts_no_iocs():
    allowed = _build_allowed_ioc_types(["not_a_target"])
    entry = {
        "source_name": "manual",
        "source_type": "test",
        "content": "Contact bad.example.test from 203.0.113.10",
    }

    assert allowed == frozenset()
    assert _iocs_from_entry(entry, uuid4(), allowed) == []


@pytest.mark.asyncio
async def test_platform_client_integration_is_selected_in_execution_plan(db_session, admin_user):
    client = Client(name="mike", api_key_vault_path="secret/clients/mike")
    db_session.add(client)
    await db_session.flush()

    integration = ClientIntegration(
        client_id=client.id,
        platform="secureworks",
        is_enabled=True,
        status="ok",
        vault_path=f"secret/integrations/{client.id}/secureworks",
        config={"region": "US2", "tenant_id": "134938"},
    )
    db_session.add(integration)
    await db_session.flush()

    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.PENDING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={"platform": "secureworks"},
    )
    db_session.add(job)
    await db_session.commit()

    with patch(
        "backend.services.hunting.runtime.read_secret",
        return_value={"client_id": "cid", "client_secret": "secret"},
    ), patch(
        "backend.services.hunting.runtime.build_deep_health",
        return_value={
            "components": {
                "celery": {"status": "ok", "message": "ready"},
                "redis": {"status": "ok", "message": "ready"},
            }
        },
    ):
        plan = await build_hunt_execution_plan(db_session, job.id)
        preflight = await build_hunt_preflight(db_session, job.id)

    selected = plan["selected_connectors"][0]
    assert selected["connector_id"] == integration.id
    assert selected["name"] == "Secureworks Taegis XDR"
    assert selected["connection_mode"] == "CLIENT_INTEGRATION"
    assert selected["credential_status"] == "configured"
    assert selected["explicitly_selected"] is True
    assert "Secureworks Taegis XDR" in plan["external_connectors"]
    assert preflight["can_run"] is True
    assert preflight["status"] in {"ok", "degraded"}
    assert not preflight["blocking"]


@pytest.mark.asyncio
async def test_selected_platform_without_integration_blocks_preflight(db_session, admin_user):
    client = Client(name="mike", api_key_vault_path="secret/clients/mike")
    db_session.add(client)
    await db_session.flush()
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.PENDING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={"platform": "secureworks"},
    )
    db_session.add(job)
    await db_session.commit()

    preflight = await build_hunt_preflight(db_session, job.id)

    assert preflight["can_run"] is False
    assert "Selected platform 'secureworks' is not configured for this client." in preflight["blocking"]


@pytest.mark.asyncio
async def test_mark_hunt_ready_for_report_sets_success_before_pdf(db_session, admin_user):
    job = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        initiated_by=admin_user.id,
        params={},
        result_summary={"alerts_created": 0},
    )
    db_session.add(job)
    await db_session.commit()

    report_id = uuid4()
    await _mark_hunt_ready_for_report(db_session, job.id, report_id)
    await db_session.flush()
    await db_session.refresh(job)

    assert job.status == JobStatus.SUCCESS
    assert job.finished_at is not None
    assert job.result_summary["report_id"] == str(report_id)


def test_orchestrator_script_imports_without_running_docker():
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "run_hunt_profiles.py"
    spec = importlib.util.spec_from_file_location("run_hunt_profiles", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert hasattr(module, "main")
