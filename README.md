# HUNTER

HUNTER is a Dockerized threat-hunting platform for MSSP/SOC workflows. It combines a FastAPI backend, a React operations portal, PostgreSQL, Redis/Celery, Elasticsearch/Logstash/Kibana, MISP/OpenCTI/TheHive/Cortex integrations, MinIO PDF storage, Prometheus/Grafana monitoring, MITRE ATT&CK Navigator, and optional Shuffle SOAR/WireGuard profiles.

## Project Layout

```text
backend/                 FastAPI API, models, tasks, integrations, reports
frontend/                Production React SPA
monitoring/prometheus/   Prometheus scrape configuration
monitoring/grafana/      Provisioned Grafana datasource and dashboards
nginx/                   Reverse proxy and ModSecurity config
scripts/                 Bootstrap, smoke-test, and maintenance scripts
sigma_rules/             Sigma rules used by scheduled scans
shuffle/                 Local app/file mounts for optional Shuffle SOAR
vault/                   Vault container bootstrap
docker-compose.yml       Main local stack
```

`frontend/` is the only supported frontend. The legacy `HUNTERFRONTEND/` prototype has been removed.

## Quick Start

1. Create local environment values:

```powershell
Copy-Item .env.example .env
```

2. Start the core platform:

```powershell
docker compose up -d --build
```

3. Open the UI:

```text
Frontend: http://localhost:3002
Reverse proxy: http://localhost
API docs: http://localhost:8000/docs
Grafana: http://localhost:3001
MITRE Navigator: http://localhost:8082
```

4. Login with the `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` or `BOOTSTRAP_CLIENT_EMAIL` / `BOOTSTRAP_CLIENT_PASSWORD` values from `.env`.

## Default Sources

On backend startup, HUNTER seeds real public intelligence sources when `SEED_DEFAULT_SOURCES=true`:

- CERT-FR RSS
- SANS Internet Storm Center RSS
- BleepingComputer RSS
- The Hacker News RSS
- CIRCL public MISP feed
- AlienVault OTX, disabled until `OTX_API_KEY` is set
- Abuse.ch URLhaus, disabled until `ABUSE_CH_AUTH_KEY` is set

You can reseed idempotently:

```powershell
docker exec hunter-backend python scripts/seed_sources.py
```

## Optional Profiles

Shuffle SOAR is intentionally behind a Docker Compose profile because it adds OpenSearch and worker containers:

```powershell
docker compose --profile soar up -d
```

WireGuard is also profile-gated because it requires host networking capabilities:

```powershell
docker compose --profile vpn up -d wireguard
```

## Validation

Useful checks:

```powershell
docker compose config --quiet
docker compose ps
cd frontend; npm test -- --runInBand; npm run build
pytest -q
```

Backend tests require a PostgreSQL test database reachable through `TEST_DATABASE_URL` or `DATABASE_URL` with matching credentials.
