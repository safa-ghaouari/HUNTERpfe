# HUNTER Backend Overview

HUNTER is an automated threat hunting backend for MSSP/SOC operations. It is
designed to collect external CTI, ingest client security data, normalize it,
correlate indicators with client telemetry, produce explainable findings, and
turn reviewed results into client-safe reports.

## Roles

- **SOC admin / SOC analyst**: manages clients, environments, connectors, VPN,
  hunts, correlations, alerts, MITRE mappings, Sigma rules, enrichment,
  reports, audit logs, health checks, scheduling, and retention.
- **Client user**: sees only their own safe data: published reports, client
  alerts, client-scoped correlations, assets, and recommendations.

Client users must not see connector configuration, Vault paths, VPN metadata,
SOC notes, false-positive reasons, internal feedback, raw provider secrets, or
unpublished/archived reports.

## Backend Data Flow

1. External CTI sources collect indicators and threat context.
2. SOC admins create clients, environments, and connector configurations.
3. Connectors collect logs, alerts, assets, and vulnerabilities.
4. Ingestion normalizes collected data into universal internal schemas.
5. Correlation matches CTI IoCs and CVEs against normalized client data.
6. Risk scoring produces deterministic scores, severity, confidence, and
   explainable reasons.
7. Alert triage lets analysts investigate, classify, escalate, and close alerts.
8. MITRE, Sigma, and enrichment services add context when configured.
9. Reports are generated, reviewed by SOC, then explicitly published to clients.
10. Audit logs, health checks, scheduling, deduplication, retention, and Vault
    secret handling support operations around that core flow.

## Core Services

The lightweight development stack is expected to run:

- PostgreSQL
- Redis
- MinIO
- Vault
- backend
- frontend

This core is enough for most backend/frontend development, configuration work,
manual ingestion, route testing, report metadata, and lightweight unit tests.

## Optional Profiles And Tools

Heavy SOC services should be started only when a specific hunt or demo needs
them.

| Profile | Weight | Typical services | Purpose |
| --- | --- | --- | --- |
| `worker` | light | Celery worker/beat | Background hunts and scheduled connectors |
| `search` | heavy | Elasticsearch, Logstash, Kibana | Local log search and Sigma execution |
| `cti` | very heavy | MISP, OpenCTI, RabbitMQ, connectors | Local CTI platform workflows |
| `soc` | very heavy | TheHive, Cortex, Cassandra, Shuffle | SOAR/case/analyzer workflows |
| `ai` | very heavy | Ollama | Local AI summaries |
| `monitoring` | medium | Prometheus, Grafana, exporters | Platform monitoring |
| `vpn` | light | WireGuard | API via VPN connectors |
| `proxy` | light | reverse proxy | Optional local proxy layer |

The backend does not run Docker. It exposes execution-plan and preflight APIs
so operators or the host-side script can decide which profiles to start.

## Ready For Controlled Testing

The backend is ready for controlled migration/testing and frontend integration
of the main workflows:

- client/environment/connector setup
- connector auth profile, endpoint, mapping, run, health, and scheduling views
- universal ingestion status
- correlation and risk review
- alert triage
- MITRE/Sigma/enrichment context
- report review/publish
- admin health, audit, retention, and runbook workflows

## Not Production-Ready Yet

Before production, complete controlled validation:

- run Alembic migrations in a reviewed environment
- run the full backend test suite with PostgreSQL/Redis
- configure Vault secrets and validate each live connector
- validate optional CTI/SOC/search/AI services only where needed
- review Docker resource profile behavior on the deployment host
- review legacy WireGuard config download policy
- expand PDF templates to render every structured report section if required

## Manual Review Items

See `docs/backend-manual-review.md` for the current full manual review list.
