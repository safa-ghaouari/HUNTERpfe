# Backend Runbook

This runbook lists operator commands for later use. Do not run every profile by
default on a weak VM. Start only the core stack or the profile required by the
workflow you are testing.

## Minimal Development Startup

Starts the lightweight default stack: PostgreSQL, Redis, MinIO, Vault, backend,
and frontend.

```bash
docker compose up
```

## Backend With Workers

Use when testing background hunts, scheduled connectors, or Celery tasks.

```bash
docker compose --profile worker up
```

## Search Demo

Use for local Elasticsearch/Logstash/Kibana and Sigma execution tests.

```bash
docker compose --profile search up
```

## CTI Demo

Use for local MISP/OpenCTI workflows. This profile is resource-heavy.

```bash
docker compose --profile cti up
```

## SOC Demo

Use for TheHive, Cortex, Cassandra, and Shuffle workflows. This profile is
resource-heavy.

```bash
docker compose --profile soc up
```

## AI Demo

Use only when testing local Ollama-backed behavior.

```bash
docker compose --profile ai up
```

## Monitoring

Use for Prometheus, Grafana, and exporters.

```bash
docker compose --profile monitoring up
```

## VPN

Use for WireGuard/API-via-VPN connector testing.

```bash
docker compose --profile vpn up
```

## Controlled Backend Validation

Run these later in a controlled environment with the required services
available. Do not run migrations or full tests on a production database.

```bash
alembic upgrade head
```

```bash
python3 -m pytest backend/tests
```

```bash
python3 scripts/preflight.py
```

```bash
curl http://localhost:8000/health
curl http://localhost:8000/health/deep
curl -H "Authorization: Bearer <ADMIN_JWT>" http://localhost:8000/admin/platform/health
```

For lightweight unit tests that avoid the PostgreSQL fixture:

```bash
python3 -m pytest --noconftest backend/tests/test_phase23_backend_unit.py backend/tests/test_hunt_runtime.py
```

## Safe Full Hunt Execution

The backend does not run Docker Compose. Use the host-side helper only when a
developer/operator explicitly decides to start required profiles.

Plan only:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <HUNT_ID> --token "$HUNTER_TOKEN" --plan-only
```

Start required profiles and run:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <HUNT_ID> --token "$HUNTER_TOKEN" --auto-up --run
```

Start required profiles, run, then stop optional services:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <HUNT_ID> --token "$HUNTER_TOKEN" --auto-up --run --auto-down
```

The script must never run `docker compose down -v` and must never remove
volumes.

## What Not To Do

- Do not run the full SOC/CTI/search/AI lab by default.
- Do not run `docker compose down -v` unless you intentionally want to delete
  volumes and data.
- Do not put new secrets in PostgreSQL.
- Do not give FastAPI access to the Docker socket.
- Do not expose admin tools publicly without network controls.
- Do not expose client data across tenants.
- Do not publish reports automatically without SOC review.
- Do not run retention cleanup without dry-run review and `APPLY_RETENTION`
  confirmation.
