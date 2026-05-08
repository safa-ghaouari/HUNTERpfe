from __future__ import annotations

import importlib.util
from pathlib import Path

from backend.models.enums import JobType
from backend.services.hunt_runtime import _profile_sets_from_options, estimate_runtime_weight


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
        {"enable_sigma": True, "use_opencti": True, "ai_summary": True},
        JobType.FULL_HUNT,
    )

    assert {"search", "cti", "ai"}.issubset(required)
    assert "This hunt may overload a weak VM. Start only required profiles or run in stages." in warnings


def test_orchestrator_script_imports_without_running_docker():
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "run_hunt_profiles.py"
    spec = importlib.util.spec_from_file_location("run_hunt_profiles", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert hasattr(module, "main")
