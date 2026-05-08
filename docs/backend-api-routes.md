# Backend API Routes

This route inventory is intended for frontend integration. It lists the
canonical routes added during the backend hardening phases and the legacy
compatibility routes that remain available.

For a role-aware frontend API map with purpose and safety notes, see
`docs/backend-api-index.md`.

## Auth

- `POST /auth/login`
- `POST /auth/refresh`

## Admin Clients

- `GET /admin/clients`
- `POST /admin/clients`
- `GET /admin/clients/{client_id}`
- `PATCH /admin/clients/{client_id}`
- `DELETE /admin/clients/{client_id}`
- `GET /admin/clients/{client_id}/users`
- `POST /admin/clients/{client_id}/users`

## Environments

- `GET /admin/clients/{client_id}/environments`
- `POST /admin/clients/{client_id}/environments`
- `GET /admin/environments/{environment_id}`
- `PATCH /admin/environments/{environment_id}`

## Connector Templates

- `GET /admin/connector-templates`
- `POST /admin/connector-templates`

## Connectors

- `GET /admin/environments/{environment_id}/connectors`
- `POST /admin/environments/{environment_id}/connectors`
- `GET /admin/connectors/{connector_id}`
- `PATCH /admin/connectors/{connector_id}`
- `POST /admin/connectors/{connector_id}/test`
- `POST /admin/connectors/{connector_id}/run`
- `GET /admin/connectors/{connector_id}/health`

## Connector Auth Profiles

- `GET /admin/connectors/{connector_id}/auth-profile`
- `POST /admin/connectors/{connector_id}/auth-profile`
- `PATCH /admin/connectors/{connector_id}/auth-profile`

Auth profile responses do not include `secret_values`. Header configuration is
sanitized before it is returned.

## Connector Endpoints

- `GET /admin/connectors/{connector_id}/endpoints`
- `POST /admin/connectors/{connector_id}/endpoints`
- `PATCH /admin/connectors/{connector_id}/endpoints/{endpoint_id}`
- `DELETE /admin/connectors/{connector_id}/endpoints/{endpoint_id}`

Endpoint `DELETE` is implemented as a soft disable by setting `enabled=false`.

## Connector Mappings

- `GET /admin/connectors/{connector_id}/mappings`
- `POST /admin/connectors/{connector_id}/mappings`
- `PATCH /admin/connectors/{connector_id}/mappings/{mapping_id}`
- `DELETE /admin/connectors/{connector_id}/mappings/{mapping_id}`

Mappings do not currently have an `enabled` field, so mapping `DELETE` removes
the mapping row after connector ownership validation.

## Connector Runs And Scheduling

- `GET /admin/connectors/{connector_id}/runs`
- `PATCH /admin/connectors/{connector_id}/schedule`
- `POST /admin/connectors/{connector_id}/schedule/enable`
- `POST /admin/connectors/{connector_id}/schedule/disable`
- `GET /admin/connectors/scheduled`
- `GET /admin/connectors/due`

Connector run history is read-only and returns sanitized error messages.

## VPN

- `GET /admin/clients/{client_id}/vpn-connections`
- `POST /admin/clients/{client_id}/vpn-connections`
- `GET /admin/vpn-connections/{vpn_connection_id}`
- `PATCH /admin/vpn-connections/{vpn_connection_id}`
- `POST /admin/vpn-connections/{vpn_connection_id}/revoke`
- `POST /admin/vpn-connections/{vpn_connection_id}/health-check`
- `GET /admin/vpn-connections/{vpn_connection_id}/health`

Legacy VPN routes are preserved:

- `POST /admin/vpn/{client_id}/provision`
- `DELETE /admin/vpn/{client_id}/peer`
- `GET /admin/vpn/{client_id}/config`
- `GET /admin/vpn/{client_id}/status`

## Ingestion

- `POST /admin/clients/{client_id}/ingest/logs`
- `POST /admin/clients/{client_id}/ingest/alerts`
- `POST /admin/clients/{client_id}/ingest/assets`
- `POST /admin/clients/{client_id}/ingest/vulnerabilities`

Legacy client log routes are preserved:

- `POST /admin/clients/{client_id}/logs/ingest`
- `POST /admin/clients/{client_id}/logs/collect`
- `GET /admin/clients/{client_id}/logs/recent`

## Hunts / Hunting Jobs

Canonical legacy route group:

- `GET /admin/hunting`
- `POST /admin/hunting`
- `GET /admin/hunting/{job_id}`
- `PATCH /admin/hunting/{job_id}`

Frontend-friendly compatibility aliases:

- `GET /admin/hunts`
- `POST /admin/hunts`
- `GET /admin/hunts/{hunt_id}`
- `GET /admin/hunts/{hunt_id}/execution-plan`
- `POST /admin/hunts/{hunt_id}/preflight`
- `POST /admin/hunts/{hunt_id}/run`

`POST /admin/hunts/{hunt_id}/run` dispatches an existing pending, failed, or
cancelled hunt through the same Celery task path used by `/admin/hunting`.
Completed hunts are not rerun; create a new hunt instead.

Runtime planning aliases are also available under the legacy route group:

- `GET /admin/hunting/{job_id}/execution-plan`
- `POST /admin/hunting/{job_id}/preflight`

## IoCs

- `GET /admin/iocs`
- `GET /admin/iocs/{ioc_id}`
- `POST /admin/iocs/{ioc_id}/enrich`
- `GET /client/iocs`

## CTI Sources And Collections

- `GET /admin/sources`
- `POST /admin/sources`
- `GET /admin/sources/{source_id}`
- `PATCH /admin/sources/{source_id}`
- `GET /admin/collections`
- `POST /admin/collections`
- `GET /admin/collections/{job_id}`
- `GET /source-health`

## Correlations

- `POST /admin/hunts/{hunt_id}/correlate`
- `POST /admin/correlations/run/{client_id}`
- `GET /admin/correlations`
- `GET /admin/correlations/{finding_id}`
- `GET /client/correlations`

Legacy compatibility routes are preserved:

- `POST /correlation/run/{client_id}`
- `GET /correlation/findings`
- `GET /correlation/findings/{finding_id}`

## Alerts / Triage

- `GET /admin/alerts`
- `GET /admin/alerts/{alert_id}`
- `PATCH /admin/alerts/{alert_id}`
- `PATCH /admin/alerts/{alert_id}/triage`
- `POST /admin/alerts/{alert_id}/notes`
- `POST /admin/alerts/{alert_id}/escalate`
- `POST /admin/alerts/{alert_id}/close`
- `GET /admin/alerts/{alert_id}/feedback`
- `POST /admin/alerts/{alert_id}/feedback`
- `GET /admin/alerts/{alert_id}/suggestion`
- `GET /client/alerts`
- `GET /client/alerts/{alert_id}`

Client alert schemas exclude SOC-only notes, false-positive reasons, and
internal feedback.

## MITRE

- `GET /admin/mitre/techniques`
- `POST /admin/mitre/techniques`
- `GET /admin/alerts/{alert_id}/mitre`
- `POST /admin/alerts/{alert_id}/mitre`
- `POST /admin/alerts/{alert_id}/mitre/auto-map`
- `GET /admin/correlations/{correlation_id}/mitre`
- `POST /admin/correlations/{correlation_id}/mitre`
- `POST /admin/correlations/{correlation_id}/mitre/auto-map`
- `GET /admin/attack-navigator/layer`
- `GET /admin/attack-navigator/layer/download`

## Sigma

- `POST /admin/sigma/rules/import`
- `GET /admin/sigma/rules`
- `GET /admin/sigma/rules/{rule_id}`
- `PATCH /admin/sigma/rules/{rule_id}`
- `POST /admin/sigma/rules/{rule_id}/enable`
- `POST /admin/sigma/rules/{rule_id}/disable`
- `POST /admin/sigma/rules/{rule_id}/run`
- `GET /admin/sigma/executions`
- `GET /admin/sigma/executions/{execution_id}`
- `GET /admin/sigma/results`

## Enrichment

- `GET /admin/enrichment/providers`
- `POST /admin/enrichment/providers`
- `PATCH /admin/enrichment/providers/{provider_id}`
- `POST /admin/enrichment/run`
- `GET /admin/enrichment/results`
- `GET /admin/enrichment/results/{result_id}`
- `GET /admin/alerts/{alert_id}/enrichment`
- `POST /admin/alerts/{alert_id}/enrichment/run`
- `GET /admin/correlations/{correlation_id}/enrichment`
- `POST /admin/correlations/{correlation_id}/enrichment/run`

## Reports

- `GET /admin/reports`
- `GET /admin/reports/{report_id}`
- `POST /admin/reports/{report_id}/generate`
- `PATCH /admin/reports/{report_id}/review`
- `POST /admin/reports/{report_id}/publish`
- `POST /admin/reports/{report_id}/archive`
- `GET /admin/reports/{report_id}/download`
- `GET /client/reports`
- `GET /client/reports/{report_id}`
- `GET /client/reports/{report_id}/download`

Client report routes return only published, non-archived reports owned by the
authenticated client.

## Audit

- `GET /admin/audit-logs`

Legacy compatibility route:

- `GET /audit-logs`

## Health

- `GET /health`
- `GET /health/deep`
- `GET /admin/platform/health`
- `GET /admin/platform/status`
- `GET /admin/platform/observability`
- `GET /client/platform/status`

## Retention

- `GET /admin/retention/policy`
- `POST /admin/retention/dry-run`
- `POST /admin/retention/run`

Retention run requires explicit confirmation when `dry_run=false`.

## Client-Facing Routes

- `GET /client/platform/status`
- `GET /client/alerts`
- `GET /client/alerts/{alert_id}`
- `GET /client/correlations`
- `GET /client/reports`
- `GET /client/reports/{report_id}`
- `GET /client/reports/{report_id}/download`
- `GET /client/iocs`
- `GET /client/assets`
- `GET /dashboard/client`
- `GET /notifications`
- `GET /notifications/unread-count`
- `POST /notifications/{notification_id}/read`
- `POST /notifications/read-all`

Client routes are scoped to the authenticated user's `client_id` and should be
used by the client portal instead of admin routes.

## Dashboards And Defensive Recommendations

- `GET /dashboard/soc`
- `GET /dashboard/client`
- `GET /redirection/recommendations`
- `POST /redirection/recommendations/{recommendation_id}/approve`
- `POST /redirection/recommendations/{recommendation_id}/reject`

## Known Frontend Gaps

- Full hunt runtime orchestration is resource-aware, but FastAPI does not run
  Docker Compose. Use `scripts/run_hunt_profiles.py` from the host when explicit
  profile startup is needed.
- Reports are generated from existing report/hunt records. A standalone
  `POST /admin/reports` creation endpoint was not added in this pass because
  report ownership, hunt linkage, and PDF generation side effects need a
  separate review.
- Generic syslog/webhook receivers are represented in connector configuration
  and ingestion APIs, but real listener/orchestrator behavior remains a later
  backend task.

## Security Notes

- Admin routes require the `admin_soc` RBAC dependency.
- Client routes are client-scoped and must not be used for admin workflows.
- Connector auth profile responses never return raw secret values.
- Connector endpoint read responses sanitize secret-looking keys in endpoint
  configuration payloads.
- VPN private key material and connector provider secrets remain Vault-backed
  and are not returned by these routes.
