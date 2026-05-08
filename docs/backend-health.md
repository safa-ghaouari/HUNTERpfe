# HUNTER Backend Health and Preflight

Phase 18 adds safe health checks for local development and platform
operations. Health checks do not start Docker, run migrations, load heavy AI
models, or require optional SOC services to be online at startup.

## Routes

- `GET /health`
  - Public liveness check.
  - Does not touch PostgreSQL or external services.
  - Returns `{"status": "ok", "service": "hunter-backend"}`.

- `GET /health/deep`
  - Public structured dependency check.
  - Checks core configuration, database reachability, migration metadata when
    available, Redis TCP reachability, MinIO, Vault, Elasticsearch, CTI/SOC
    integrations, AI/NLP status, connector inventory, VPN inventory, report
    inventory, and disk space.
  - Optional services return `disabled`, `degraded`, `misconfigured`, or
    `unavailable` without crashing the backend.

- `GET /admin/platform/health`
  - Admin/SOC-only detailed platform health.
  - Returns the new structured format and a legacy `services` list for older
    UI compatibility.

Existing platform status routes remain:

- `GET /admin/platform/status`
- `GET /client/platform/status`

## Status Values

- `ok`: component is healthy or configured.
- `degraded`: optional component failed or returned a warning condition.
- `unavailable`: required check failed or configured service is unreachable.
- `disabled`: optional integration is disabled by configuration.
- `misconfigured`: required names for that component are missing.
- `unknown`: check could not be completed safely.

Overall status is:

- `ok` when required/core checks pass and optional checks do not fail.
- `degraded` when required/core checks pass but optional checks fail.
- `unavailable` when required/core checks fail.

## Core vs Optional

Core checks:

- Backend request handler
- Core configuration
- PostgreSQL reachability when a session is available
- Migration files and database revision when safe
- Disk space

Optional/degraded checks:

- Redis/Celery configuration and reachability
- MinIO/report storage
- Vault
- Elasticsearch/Kibana/Logstash
- MISP/OpenCTI
- TheHive/Cortex/Shuffle
- Prometheus/Grafana
- Ollama/NLP status
- Connector, VPN, and report inventories
- Retention policy state

Connector inventory includes scheduled connectors, due connectors, failed
scheduled connectors, and the next scheduled connector run time. Health does
not require Celery worker liveness.

Hunt runtime preflight reuses these health components to decide whether a hunt
can run normally, can run in degraded mode, or is blocked by required runtime
configuration. See `docs/backend-hunt-runtime.md` for the profile mapping and
degraded-mode policy.

Retention health reports whether cleanup is enabled, confirms dry-run support,
and lists the configured retention windows. Health checks never execute
retention cleanup.

## Secret Safety

Health details are sanitized through the shared Phase 16 secret sanitizer.
Responses do not include raw passwords, tokens, API keys, Vault tokens, private
keys, preshared keys, authorization headers, or connection strings with
embedded credentials.

## Preflight

Run from the project root:

```bash
python3 scripts/preflight.py
```

The script is read-only. It checks:

- `.env` presence without printing values
- required variable names such as database and JWT secret configuration
- migration directory presence
- backend entrypoint/config files
- optional integration variable names

It exits non-zero only for missing critical core settings or missing required
backend structure. Optional integrations are warnings.

## Known Limitations

- Deep health performs lightweight reachability checks only. It does not prove
  credentials are valid for every vendor API.
- Celery worker liveness is not verified unless a later worker heartbeat check
  is added.
- Migration status is best-effort. It does not run migrations.
- NLP health deliberately avoids loading large models.

See `docs/backend-runbook.md` for the controlled validation sequence and
`docs/backend-hunt-runtime.md` for hunt-specific preflight behavior.
