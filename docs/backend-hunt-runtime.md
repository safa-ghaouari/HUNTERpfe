# Backend Hunt Runtime

HUNTER full hunts do not require every optional SOC service to be running.
Most hunts can run with the lightweight core stack plus only the profiles that
match the selected features and connectors.

The backend does not run Docker Compose directly. It exposes planning and
preflight APIs so the frontend or an operator can decide which Compose profiles
to start. A separate host-side script can run Docker Compose only when the
developer explicitly executes it.

## Core Stack

The lightweight default stack is:

- PostgreSQL
- Redis
- MinIO
- Vault
- backend
- frontend

This is enough for basic API access, configuration, connector metadata,
manual ingestion, report metadata, and most frontend development.

## Optional Profiles

| Profile | Weight | Typical services | When needed |
| --- | --- | --- | --- |
| `worker` | light | `celery-worker`, `celery-beat` | Running hunts, scheduled connectors, background tasks |
| `search` | heavy | Elasticsearch, Logstash, Kibana | Sigma/search execution, local log pipeline |
| `cti` | very heavy | MISP, OpenCTI, connector-misp, RabbitMQ | Local CTI platform usage |
| `soc` | very heavy | TheHive, Cortex, Cassandra, Shuffle services | SOAR/case/analyzer workflows |
| `ai` | very heavy | Ollama | Local AI/Ollama summaries |
| `monitoring` | medium | Prometheus, Grafana, node/container/exporter services | Operational monitoring |
| `vpn` | light | WireGuard | API via VPN connectors |
| `proxy` | light | Reverse proxy | Optional local proxy demos |

If a hunt needs multiple heavy or very-heavy profiles, the API returns a warning
because weak VMs may become unstable.

## Connector Profile Rules

- Secureworks Taegis XDR: external connector; no local Docker profile.
- OpenVAS / Greenbone: external connector by default. If a local OpenVAS URL is
  detected, the plan warns because HUNTER does not currently define an OpenVAS
  Compose profile.
- Generic REST API: no local Docker profile.
- JSON Upload: no local Docker profile.
- Webhook: no local Docker profile.
- Syslog: no local profile unless a local Logstash pipeline is requested.
- `API_VIA_VPN` or `VPN`: requires the `vpn` profile if using local WireGuard.
- Sigma/search: requires the `search` profile.
- Local MISP/OpenCTI: requires the `cti` profile.
- TheHive/Cortex/Shuffle: requires the `soc` profile.
- Ollama summaries: require the `ai` profile.

## Execution Plan API

`GET /admin/hunts/{hunt_id}/execution-plan`

Compatibility alias:

`GET /admin/hunting/{job_id}/execution-plan`

The response includes:

- `required_profiles`
- `required_services`
- `optional_profiles`
- `external_connectors`
- `local_tools`
- `can_run_with_core_only`
- `estimated_weight`
- `warnings`
- `reasons`
- `selected_connectors`

Example:

```json
{
  "required_profiles": ["worker", "search"],
  "required_services": ["celery-worker", "celery-beat", "elasticsearch", "kibana", "logstash"],
  "estimated_weight": "heavy",
  "warnings": ["Search profile is memory-heavy."]
}
```

## Preflight API

`POST /admin/hunts/{hunt_id}/preflight`

Compatibility alias:

`POST /admin/hunting/{job_id}/preflight`

Preflight checks:

- selected connector status
- selected connector credential metadata
- Celery/Redis configuration for background hunts
- existing health components for optional profiles
- VPN/profile availability when relevant

Preflight can return:

- `ok`: no blocking issues or warnings.
- `degraded`: the hunt can run, but optional features may be skipped.
- `blocked`: required runtime pieces are missing.

Optional integrations such as CTI, AI, Sigma, and enrichment degrade cleanly.
HUNTER does not fake results when a provider or service is unavailable.

## Degraded Mode

In degraded mode:

- optional CTI is skipped if unavailable.
- AI summary is skipped if Ollama is disabled or unavailable.
- Sigma is skipped if the search backend is unavailable.
- enrichment providers return `not_configured` or `unavailable` if API keys or
  services are missing.
- correlation can still run on normalized data already stored in PostgreSQL.

Required connector credentials can block explicitly selected connectors. If a
connector is auto-discovered and misconfigured, preflight warns instead of
blocking the whole hunt.

## Host-Side Orchestrator Script

Script:

`scripts/run_hunt_profiles.py`

This script may run Docker Compose only when explicitly run by a developer on
the host. It is not imported or executed by FastAPI.

Plan only:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <hunt-id> --token "$HUNTER_TOKEN" --plan-only
```

Start required profiles and run:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <hunt-id> --token "$HUNTER_TOKEN" --auto-up --run
```

Start, run, then stop required profile services:

```bash
python3 scripts/run_hunt_profiles.py --hunt-id <hunt-id> --token "$HUNTER_TOKEN" --auto-up --run --auto-down
```

The script never runs `docker compose down -v` and never removes volumes.
`--auto-down` uses `docker compose stop <required services>` to avoid deleting
data.

For the broader operator command list, see `docs/backend-runbook.md`.

## Why FastAPI Does Not Run Docker

The backend must not receive Docker socket access. Giving an API service direct
control over Docker would create a large privilege boundary issue. HUNTER keeps
Docker orchestration in a local operator script and exposes only safe planning
and preflight APIs.

## Known Limitations

- Phase 22B does not rewrite the hunt runner itself.
- Execution planning is metadata-based; it does not prove Docker profiles are
  already running.
- Local OpenVAS is documented as manual review because no dedicated OpenVAS
  Compose profile is registered yet.
- Syslog/webhook runtime listeners remain separate ingestion/orchestration work.
- A future orchestrator can add staged hunt execution, but should still avoid
  giving FastAPI direct Docker socket access.
