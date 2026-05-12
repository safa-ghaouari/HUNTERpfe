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

Use for Prometheus, Grafana, and core exporters (postgres, redis, cadvisor,
node). Elasticsearch exporter is intentionally excluded from this profile to
avoid crash-loops when Elasticsearch is not running.

```bash
docker compose --profile monitoring up
```

## Monitoring With Elasticsearch Exporter

Use only when the `search`, `cti`, or `soc` profile is also active so
Elasticsearch is reachable at `elasticsearch:9200`. The exporter is gated
behind the `monitoring-search` profile to prevent crash-loops.

```bash
docker compose --profile monitoring --profile search --profile monitoring-search up
```

## VPN

Use for WireGuard/API-via-VPN connector testing.

```bash
docker compose --profile vpn up
```

## Nginx Reverse Proxy (Optional)

Nginx is intentionally kept under the `proxy` profile for lightweight local
testing. The platform is reachable directly without it:

- Frontend: `http://localhost:3002`
- Backend API: `http://localhost:8000`

To test the full reverse-proxy path (port 80/443):

```bash
docker compose --profile proxy up -d
```

## Backend Container Rebuild (After Healthcheck Was Added)

The backend `Dockerfile` already contains a `HEALTHCHECK` instruction.
However, any container built before that instruction was added will report
`"Health": null` at runtime. Docker Compose stores health state on the
container object, not the image, so a running stale container must be
explicitly rebuilt and recreated.

Run once after pulling changes that add or modify the backend `HEALTHCHECK`:

```bash
cd ~/Projectnew/platform
docker compose build backend
docker compose up -d --force-recreate backend
docker inspect -f '{{json .State.Health}}' hunter-backend
```

After recreation the inspect output should contain `"Status":"starting"` and
then `"Status":"healthy"` within 90 seconds.

Once backend is healthy, start the worker profile:

```bash
docker compose --profile worker up -d
docker compose ps
```

**Warning:** Never run `docker compose down -v` unless you intend to delete all
persistent volumes and data.

## Deferred Healthchecks (Not Fixed in This Run)

The following services lack healthchecks and have dependency race conditions.
They will be fixed when the corresponding profiles are tested:

- `opencti` — no healthcheck; `connector-misp` starts before OpenCTI is ready.
  Fix: add `GET /health?healthKey=${OPENCTI_HEALTH_ACCESS_KEY}` healthcheck.
- `shuffle-opensearch` — no healthcheck; `shuffle-backend` starts before
  OpenSearch is ready. Fix: add OpenSearch cluster health API check.
- `thehive`, `cortex`, `misp` — no healthchecks; nothing depends on them with
  `service_healthy`, so not blocking, but improvement is recommended.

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

---

## Client Onboarding — First-Time Setup

This section covers how to bring a new client onto the platform so their logs
flow into HUNTER automatically.

### 1. Create the client record

```bash
curl -X POST http://localhost:8000/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme Corp","email":"it@acmecorp.example","password":"Temp!2026"}'
```

Save the returned `client_id` UUID — you will need it in every subsequent step.

### 2. Provision a WireGuard VPN peer (if using on-premise log forwarding)

```bash
# Start the VPN profile if not already running
docker compose --profile vpn up -d

curl -X POST http://localhost:8000/admin/vpn/clients/<CLIENT_ID>/provision-peer \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Download the peer config and send it to the client IT team.

### 3. Retrieve the agent configuration package

```bash
curl http://localhost:8000/admin/clients/<CLIENT_ID>/agent-config \
  -H "Authorization: Bearer $ADMIN_TOKEN" | python3 -m json.tool
```

The response contains:
- `filebeat_yaml` — paste into `/etc/filebeat/filebeat.yml` on Linux endpoints
- `winlogbeat_yaml` — paste into `C:\ProgramData\winlogbeat\winlogbeat.yml` on Windows
- `http_push_curl` — test HTTP log push without an agent
- `syslog_instructions` — for firewalls and network devices

Send `filebeat_yaml` / `winlogbeat_yaml` + the VPN peer config to the client IT team.

### 4. Firewall rules on the HUNTER server

Allow log traffic from the VPN subnet to reach Logstash:

```bash
ufw allow from 10.13.13.0/24 to any port 5044 proto tcp   # Beats
ufw allow from 10.13.13.0/24 to any port 5514 proto tcp   # Syslog TCP
ufw allow from 10.13.13.0/24 to any port 5514 proto udp   # Syslog UDP
ufw allow from 10.13.13.0/24 to any port 8088 proto tcp   # HTTP push
```

### 5. Verify data is arriving in Elasticsearch

```bash
curl -u elastic:${ELASTIC_PASSWORD} \
  "http://localhost:9200/_cat/indices?v&index=hunter-client-logs-*"
```

You should see an index named `hunter-client-logs-<CLIENT_ID>` with a growing
document count. Allow 1–2 minutes for the first Filebeat flush.

### 6. Configure connectors (Secureworks, OpenVAS)

```bash
curl -X POST http://localhost:8000/admin/connectors \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"secureworks","client_id":"<CLIENT_ID>","name":"Acme Secureworks","config":{"client_id":"<SW_CLIENT_ID>","client_secret":"<SW_SECRET>","tenant_id":"<SW_TENANT>"}}'
```

Set a polling schedule:

```bash
curl -X PATCH http://localhost:8000/admin/connectors/<CONNECTOR_ID>/schedule \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interval_minutes":60}'
```

### 7. Run the first full hunt

```bash
curl -X POST http://localhost:8000/admin/hunts \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"job_type":"full_hunt","client_id":"<CLIENT_ID>","params":{"theme":"initial threat hunt"}}'
```

The hunt runs collection → NLP → correlation (ES + NormalizedEvent) → Sigma scan
→ report generation. The resulting PDF is stored in MinIO and linked to the
hunt record.

### Ongoing automated pipeline

Once set up, the platform runs continuously without manual intervention:

| Task | Schedule | Code path |
|---|---|---|
| CTI source collection | Every 60 s | `celery_app.py` beat schedule |
| Sigma rule scan | Every 15 min | `tasks/sigma_scan.py` |
| Secureworks sync | Hourly | `tasks/celery_app.py` |
| Scheduled correlation | Every 30 min | `tasks/correlation_tasks.py` |
| CISA KEV update | Daily | `tasks/celery_app.py` |

Sigma alerts generated during a full hunt are now linked to the hunt job and
appear in hunt-scoped reports (fixed 2026-05-11).
