from datetime import datetime, timezone

import pytest

from backend.schemas.retention import RetentionRunRequest
from backend.services.retention import (
    RETENTION_CONFIRMATION,
    RetentionError,
    calculate_cutoff,
    get_retention_policy,
    validate_retention_confirmation,
)


def test_retention_policy_defaults_are_safe():
    policy = get_retention_policy()

    assert policy.retention_enabled is False
    assert policy.normalized_event_retention_days >= 1
    assert policy.audit_log_retention_days >= 1
    assert policy.report_file_auto_delete_enabled is False


def test_calculate_cutoff_is_deterministic():
    now = datetime(2026, 5, 8, 12, 0, tzinfo=timezone.utc)

    assert calculate_cutoff(90, now=now).isoformat() == "2026-02-07T12:00:00+00:00"


def test_run_request_defaults_to_dry_run():
    payload = RetentionRunRequest()

    assert payload.dry_run is True
    assert payload.confirm is None


def test_confirmation_required_for_real_retention_run():
    with pytest.raises(RetentionError):
        validate_retention_confirmation(dry_run=False, confirm=None)

    validate_retention_confirmation(dry_run=False, confirm=RETENTION_CONFIRMATION)
    validate_retention_confirmation(dry_run=True, confirm=None)
