from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from backend.services.connector_scheduler import (
    ConnectorScheduleError,
    apply_schedule_update,
    calculate_next_run,
    validate_interval_minutes,
)


def _connector(**overrides):
    data = {
        "schedule_enabled": False,
        "schedule_interval_minutes": None,
        "last_run_at": None,
        "next_run_at": None,
        "status": "pending",
    }
    data.update(overrides)
    return SimpleNamespace(**data)


def test_calculate_next_run_is_deterministic():
    now = datetime(2026, 5, 8, 12, 0, tzinfo=timezone.utc)

    assert calculate_next_run(15, now).isoformat() == "2026-05-08T12:15:00+00:00"


def test_invalid_interval_is_rejected():
    with pytest.raises(ConnectorScheduleError):
        validate_interval_minutes(0)


def test_enable_schedule_sets_next_run():
    connector = _connector()
    now = datetime(2026, 5, 8, 12, 0, tzinfo=timezone.utc)

    apply_schedule_update(
        connector,
        schedule_enabled=True,
        schedule_interval_minutes=60,
        now=now,
    )

    assert connector.schedule_enabled is True
    assert connector.schedule_interval_minutes == 60
    assert connector.next_run_at.isoformat() == "2026-05-08T13:00:00+00:00"


def test_disable_schedule_clears_next_run_but_keeps_interval():
    connector = _connector(
        schedule_enabled=True,
        schedule_interval_minutes=15,
        next_run_at=datetime(2026, 5, 8, 12, 15, tzinfo=timezone.utc),
    )

    apply_schedule_update(connector, schedule_enabled=False)

    assert connector.schedule_enabled is False
    assert connector.schedule_interval_minutes == 15
    assert connector.next_run_at is None


def test_interval_update_recalculates_when_enabled():
    connector = _connector(schedule_enabled=True, schedule_interval_minutes=15)
    now = datetime(2026, 5, 8, 12, 0, tzinfo=timezone.utc)

    apply_schedule_update(connector, schedule_interval_minutes=30, now=now)

    assert connector.schedule_interval_minutes == 30
    assert connector.next_run_at.isoformat() == "2026-05-08T12:30:00+00:00"
