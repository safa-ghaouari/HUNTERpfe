# HUNTER Backend Connector Scheduling

Phase 19 adds scheduling metadata, API routes, and Celery task definitions for
automatic connector sync. It does not start Celery workers, Redis, Docker, or
external services.

## Model Fields

Connector schedules use existing `client_connectors` fields:

- `schedule_enabled`
- `schedule_interval_minutes`
- `last_run_at`
- `next_run_at`

No migration is required for Phase 19 because these fields already exist.

## API Flow

Admin/SOC users can manage schedules with:

- `PATCH /admin/connectors/{connector_id}/schedule`
- `POST /admin/connectors/{connector_id}/schedule/enable`
- `POST /admin/connectors/{connector_id}/schedule/disable`
- `GET /admin/connectors/scheduled`
- `GET /admin/connectors/due`

Schedule creation validates:

- connector exists
- `schedule_interval_minutes` is a positive integer
- disabled schedules set `next_run_at` to `null`

Schedule creation does not test credentials and does not run the connector.
Missing credentials fail cleanly when a manual or scheduled run actually
executes.

## Manual vs Scheduled Runs

Manual run remains:

- `POST /admin/connectors/{connector_id}/run`

Scheduled runs are selected by:

- `schedule_enabled = true`
- `next_run_at <= now`
- connector `status != disabled`

Disabled connectors are never scheduled.

## Celery Task

The task definition is:

- `backend.tasks.dispatch_due_connector_runs`

It is registered in `backend/tasks/celery_app.py` and uses the existing
collection scheduler interval. The task:

1. Lists due connectors.
2. Runs each through the existing `ConnectorRunner`.
3. Creates normal `ConnectorRun` and `ConnectorHealth` records through the
   existing runner.
4. Updates `last_run_at` and `next_run_at`.
5. Records sanitized audit events.
6. Handles one connector failure without stopping the remaining due connectors.

## Audit Events

Schedule actions are audited:

- `connector_schedule_enabled`
- `connector_schedule_disabled`
- `connector_schedule_updated`
- `scheduled_connector_run_started`
- `scheduled_connector_run_completed`
- `scheduled_connector_run_failed`

Audit details contain scheduling metadata only and are sanitized by the shared
secret sanitizer.

## Health Integration

Deep health connector inventory includes:

- total configured connectors
- scheduled connectors
- due connectors
- failed scheduled connectors
- next scheduled run time

Health does not require Celery worker liveness.

## Recommended Intervals

- Secureworks alerts: 15 minutes
- Generic REST alerts/logs: 15-60 minutes
- OpenVAS vulnerabilities: 24 hours
- CTI collection remains separate from connector schedules

Schedules are not enabled automatically.

## Known Limitations

- Celery Beat/worker must be started separately in the deployment environment.
- No distributed lock is implemented yet; avoid running multiple scheduler
  workers until a lock or lease is added.
- Failed connectors are rescheduled after their interval unless disabled.
- Schedule policy is metadata-driven; per-endpoint schedules can be refined
  later.
