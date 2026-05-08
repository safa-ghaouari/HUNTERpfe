# Backend API Index

This index is the frontend-facing map of backend routes. It is grouped by
workflow, names the intended role, and calls out safety notes. It complements
the raw route inventory in `docs/backend-api-routes.md`.

## Auth

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| POST | `/auth/login` | Issue JWT for valid credentials | public |
| POST | `/auth/refresh` | Refresh JWT when supported by backend config | authenticated |

## Clients

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/clients` | List clients | SOC admin |
| POST | `/admin/clients` | Create client | SOC admin |
| GET | `/admin/clients/{client_id}` | Read client | SOC admin |
| PATCH | `/admin/clients/{client_id}` | Update client | SOC admin |
| DELETE | `/admin/clients/{client_id}` | Deactivate/delete through existing behavior | SOC admin |
| GET | `/admin/clients/{client_id}/users` | List client users | SOC admin |
| POST | `/admin/clients/{client_id}/users` | Create client user | SOC admin |

## Environments

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/clients/{client_id}/environments` | List client environments | SOC admin |
| POST | `/admin/clients/{client_id}/environments` | Create environment | SOC admin |
| GET | `/admin/environments/{environment_id}` | Read environment | SOC admin |
| PATCH | `/admin/environments/{environment_id}` | Update environment | SOC admin |

Environment routes validate client ownership when a client route is used.

## Connector Templates

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/connector-templates` | List built-in/custom connector definitions | SOC admin |
| POST | `/admin/connector-templates` | Create connector template | SOC admin |

Secureworks and OpenVAS are built-in templates, not forced connectors for every
client.

## Connectors

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/environments/{environment_id}/connectors` | List environment connectors | SOC admin |
| POST | `/admin/environments/{environment_id}/connectors` | Create connector | SOC admin |
| GET | `/admin/connectors/{connector_id}` | Read connector metadata | SOC admin |
| PATCH | `/admin/connectors/{connector_id}` | Update connector metadata | SOC admin |
| POST | `/admin/connectors/{connector_id}/test` | Test connector connection | SOC admin |
| POST | `/admin/connectors/{connector_id}/run` | Manually run connector | SOC admin |
| GET | `/admin/connectors/{connector_id}/health` | Read connector health | SOC admin |

Connector routes do not return raw credentials. `API_VIA_VPN` connectors can
reference a VPN connection from the same environment.

## Connector Auth Profiles

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/connectors/{connector_id}/auth-profile` | Read safe auth metadata | SOC admin |
| POST | `/admin/connectors/{connector_id}/auth-profile` | Create auth profile and optionally write secret values to Vault | SOC admin |
| PATCH | `/admin/connectors/{connector_id}/auth-profile` | Update auth profile and optionally rotate Vault values | SOC admin |

Responses omit `secret_values`. Header configs are sanitized; raw secret-like
headers are rejected unless represented as Vault references such as
`secret:bearer_token`.

## Connector Endpoints

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/connectors/{connector_id}/endpoints` | List endpoint definitions | SOC admin |
| POST | `/admin/connectors/{connector_id}/endpoints` | Create endpoint | SOC admin |
| PATCH | `/admin/connectors/{connector_id}/endpoints/{endpoint_id}` | Update endpoint | SOC admin |
| DELETE | `/admin/connectors/{connector_id}/endpoints/{endpoint_id}` | Soft-disable endpoint | SOC admin |

Endpoint payloads are sanitized on read.

## Connector Mappings

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/connectors/{connector_id}/mappings` | List field mappings | SOC admin |
| POST | `/admin/connectors/{connector_id}/mappings` | Create field mapping | SOC admin |
| PATCH | `/admin/connectors/{connector_id}/mappings/{mapping_id}` | Update field mapping | SOC admin |
| DELETE | `/admin/connectors/{connector_id}/mappings/{mapping_id}` | Delete mapping after ownership validation | SOC admin |

Mappings currently do not have an `enabled` field, so frontend delete actions
should use a confirmation dialog.

## Connector Runs And Scheduling

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/connectors/{connector_id}/runs` | Connector run history | SOC admin |
| PATCH | `/admin/connectors/{connector_id}/schedule` | Update schedule metadata | SOC admin |
| POST | `/admin/connectors/{connector_id}/schedule/enable` | Enable schedule | SOC admin |
| POST | `/admin/connectors/{connector_id}/schedule/disable` | Disable schedule | SOC admin |
| GET | `/admin/connectors/scheduled` | List scheduled connectors | SOC admin |
| GET | `/admin/connectors/due` | List due connectors | SOC admin |

Scheduling does not run connectors immediately and does not require Celery to be
running at configuration time.

## VPN

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/clients/{client_id}/vpn-connections` | List client VPN connections | SOC admin |
| POST | `/admin/clients/{client_id}/vpn-connections` | Create VPN metadata/provision WireGuard peer | SOC admin |
| GET | `/admin/vpn-connections/{vpn_connection_id}` | Read VPN metadata | SOC admin |
| PATCH | `/admin/vpn-connections/{vpn_connection_id}` | Update VPN metadata | SOC admin |
| POST | `/admin/vpn-connections/{vpn_connection_id}/revoke` | Revoke/disable VPN | SOC admin |
| POST | `/admin/vpn-connections/{vpn_connection_id}/health-check` | Record health check | SOC admin |
| GET | `/admin/vpn-connections/{vpn_connection_id}/health` | VPN health history | SOC admin |

Legacy routes remain for compatibility: `/admin/vpn/{client_id}/provision`,
`/admin/vpn/{client_id}/config`, `/admin/vpn/{client_id}/status`, and
`DELETE /admin/vpn/{client_id}/peer`.

## Ingestion

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| POST | `/admin/clients/{client_id}/ingest/logs` | Ingest normalized log/event records | SOC admin |
| POST | `/admin/clients/{client_id}/ingest/alerts` | Ingest alert records | SOC admin |
| POST | `/admin/clients/{client_id}/ingest/assets` | Ingest assets | SOC admin |
| POST | `/admin/clients/{client_id}/ingest/vulnerabilities` | Ingest vulnerabilities | SOC admin |

Legacy client-log routes under `/admin/clients/{client_id}/logs/*` remain for
compatibility.

## Hunts / Hunting

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/hunting` | List hunting jobs | SOC admin |
| POST | `/admin/hunting` | Create hunting job | SOC admin |
| GET | `/admin/hunting/{job_id}` | Read hunting job | SOC admin |
| PATCH | `/admin/hunting/{job_id}` | Update hunting job | SOC admin |
| GET | `/admin/hunts` | Frontend alias for hunting list | SOC admin |
| POST | `/admin/hunts` | Frontend alias for hunting create | SOC admin |
| GET | `/admin/hunts/{hunt_id}` | Frontend alias for hunting read | SOC admin |
| POST | `/admin/hunts/{hunt_id}/run` | Dispatch existing hunt through the existing task path | SOC admin |

## Hunt Runtime

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/hunts/{hunt_id}/execution-plan` | Calculate required profiles/services and weight | SOC admin |
| POST | `/admin/hunts/{hunt_id}/preflight` | Check required config and optional degraded-mode status | SOC admin |
| GET | `/admin/hunting/{job_id}/execution-plan` | Legacy alias | SOC admin |
| POST | `/admin/hunting/{job_id}/preflight` | Legacy alias | SOC admin |

The backend never runs Docker. Use the host-side runbook script when profiles
need to be started explicitly.

## IoCs

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/iocs` | List IoCs | SOC admin |
| GET | `/admin/iocs/{ioc_id}` | Read IoC | SOC admin |
| POST | `/admin/iocs/{ioc_id}/enrich` | Enrich IoC through existing path | SOC admin |
| GET | `/client/iocs` | Client-safe IoC list | client |

## CTI Sources And Collection Runs

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/sources` | List CTI/source definitions | SOC admin |
| POST | `/admin/sources` | Create source definition | SOC admin |
| GET | `/admin/sources/{source_id}` | Read source definition | SOC admin |
| PATCH | `/admin/sources/{source_id}` | Update source definition | SOC admin |
| GET | `/admin/collections` | List collection runs | SOC admin |
| POST | `/admin/collections` | Start collection run | SOC admin |
| GET | `/admin/collections/{job_id}` | Read collection run | SOC admin |
| GET | `/source-health` | Legacy source health view | SOC admin |

These routes predate the connector model and remain useful for external CTI
collection and source status.

## Correlations

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| POST | `/admin/hunts/{hunt_id}/correlate` | Correlate one hunt | SOC admin |
| POST | `/admin/correlations/run/{client_id}` | Correlate one client | SOC admin |
| GET | `/admin/correlations` | List findings with admin evidence | SOC admin |
| GET | `/admin/correlations/{finding_id}` | Read finding | SOC admin |
| GET | `/client/correlations` | Client-safe findings | client |

Legacy `/correlation/*` routes remain and are documented in
`docs/backend-api-routes.md`.

## Alerts And Triage

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/alerts` | List alerts with SOC fields | SOC admin |
| GET | `/admin/alerts/{alert_id}` | Read alert with SOC fields | SOC admin |
| PATCH | `/admin/alerts/{alert_id}` | Backward-compatible update | SOC admin |
| PATCH | `/admin/alerts/{alert_id}/triage` | Triage update | SOC admin |
| POST | `/admin/alerts/{alert_id}/notes` | Add SOC note | SOC admin |
| POST | `/admin/alerts/{alert_id}/escalate` | Escalate alert | SOC admin |
| POST | `/admin/alerts/{alert_id}/close` | Close alert | SOC admin |
| GET | `/admin/alerts/{alert_id}/feedback` | List internal feedback | SOC admin |
| POST | `/admin/alerts/{alert_id}/feedback` | Create internal feedback | SOC admin |
| GET | `/admin/alerts/{alert_id}/suggestion` | Get verdict suggestion | SOC admin |
| GET | `/client/alerts` | Client-safe alert list | client |
| GET | `/client/alerts/{alert_id}` | Client-safe alert detail | client |

Client alert responses exclude analyst notes, false-positive reasons, and
feedback.

## MITRE

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/mitre/techniques` | List techniques | SOC admin |
| POST | `/admin/mitre/techniques` | Create technique | SOC admin |
| GET | `/admin/alerts/{alert_id}/mitre` | Alert mappings | SOC admin |
| POST | `/admin/alerts/{alert_id}/mitre` | Create alert mapping | SOC admin |
| POST | `/admin/alerts/{alert_id}/mitre/auto-map` | Run automatic alert mapping | SOC admin |
| GET | `/admin/correlations/{correlation_id}/mitre` | Correlation mappings | SOC admin |
| POST | `/admin/correlations/{correlation_id}/mitre` | Create correlation mapping | SOC admin |
| POST | `/admin/correlations/{correlation_id}/mitre/auto-map` | Run automatic correlation mapping | SOC admin |
| GET | `/admin/attack-navigator/layer` | ATT&CK Navigator layer | SOC admin |
| GET | `/admin/attack-navigator/layer/download` | Download Navigator layer | SOC admin |

## Sigma

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| POST | `/admin/sigma/rules/import` | Import one Sigma rule | SOC admin |
| GET | `/admin/sigma/rules` | List rules | SOC admin |
| GET | `/admin/sigma/rules/{rule_id}` | Read rule | SOC admin |
| PATCH | `/admin/sigma/rules/{rule_id}` | Update rule metadata | SOC admin |
| POST | `/admin/sigma/rules/{rule_id}/enable` | Enable rule | SOC admin |
| POST | `/admin/sigma/rules/{rule_id}/disable` | Disable rule | SOC admin |
| POST | `/admin/sigma/rules/{rule_id}/run` | Execute if backend is configured | SOC admin |
| GET | `/admin/sigma/executions` | List executions | SOC admin |
| GET | `/admin/sigma/executions/{execution_id}` | Read execution | SOC admin |
| GET | `/admin/sigma/results` | List stored matches | SOC admin |

If pySigma or Elasticsearch is unavailable, execution records a clean
unavailable/failed status instead of fake matches.

## Enrichment

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/enrichment/providers` | List/register default providers | SOC admin |
| POST | `/admin/enrichment/providers` | Create provider metadata and optional Vault key | SOC admin |
| PATCH | `/admin/enrichment/providers/{provider_id}` | Update provider metadata/key | SOC admin |
| POST | `/admin/enrichment/run` | Run manual observable enrichment | SOC admin |
| GET | `/admin/enrichment/results` | List enrichment results | SOC admin |
| GET | `/admin/enrichment/results/{result_id}` | Read result | SOC admin |
| GET | `/admin/alerts/{alert_id}/enrichment` | Alert enrichment results | SOC admin |
| POST | `/admin/alerts/{alert_id}/enrichment/run` | Enrich alert observable | SOC admin |
| GET | `/admin/correlations/{correlation_id}/enrichment` | Correlation enrichment results | SOC admin |
| POST | `/admin/correlations/{correlation_id}/enrichment/run` | Enrich correlation observable | SOC admin |

Provider keys are stored in Vault when supplied. Raw provider responses are
sanitized before returning.

## Reports

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/reports` | List all reports | SOC admin |
| GET | `/admin/reports/{report_id}` | Read report with review metadata | SOC admin |
| POST | `/admin/reports/{report_id}/generate` | Rebuild sections / optionally regenerate PDF | SOC admin |
| PATCH | `/admin/reports/{report_id}/review` | SOC review update | SOC admin |
| POST | `/admin/reports/{report_id}/publish` | Publish to client | SOC admin |
| POST | `/admin/reports/{report_id}/archive` | Archive report | SOC admin |
| GET | `/admin/reports/{report_id}/download` | Download report after admin checks | SOC admin |
| GET | `/client/reports` | List own published reports | client |
| GET | `/client/reports/{report_id}` | Read own published report | client |
| GET | `/client/reports/{report_id}/download` | Download own published report | client |

Client report routes hide unpublished and archived reports.

## Audit

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/audit-logs` | Search sanitized audit logs | SOC admin |
| GET | `/audit-logs` | Legacy compatibility route | SOC admin |

## Health

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/health` | Lightweight liveness | public |
| GET | `/health/deep` | Sanitized component health | public/admin review recommended |
| GET | `/admin/platform/health` | Detailed platform health | SOC admin |
| GET | `/admin/platform/status` | Legacy admin platform status | SOC admin |
| GET | `/admin/platform/observability` | Observability metadata | SOC admin |
| GET | `/client/platform/status` | Client-safe platform status | client |

## Retention

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/admin/retention/policy` | Read retention policy | SOC admin |
| POST | `/admin/retention/dry-run` | Count cleanup candidates | SOC admin |
| POST | `/admin/retention/run` | Apply cleanup only with explicit confirmation and enabled policy | SOC admin |

## Client Routes

Client-safe routes include:

- `/client/platform/status`
- `/client/alerts`
- `/client/correlations`
- `/client/reports`
- `/client/iocs`
- `/client/assets`
- `/dashboard/client`
- `/notifications`

Client routes must be scoped to the authenticated user's `client_id`. They
must not expose Vault paths, connector configuration, VPN metadata, SOC notes,
internal feedback, or unpublished reports.

## Dashboards, Notifications, And Defensive Recommendations

| Method | Route | Purpose | Role |
| --- | --- | --- | --- |
| GET | `/dashboard/soc` | SOC dashboard metrics | SOC admin |
| GET | `/dashboard/client` | Client-scoped dashboard metrics | client or SOC admin aggregate |
| GET | `/notifications` | User notifications | authenticated |
| GET | `/notifications/unread-count` | User unread count | authenticated |
| POST | `/notifications/{notification_id}/read` | Mark one notification read | authenticated |
| POST | `/notifications/read-all` | Mark all notifications read | authenticated |
| GET | `/redirection/recommendations` | Defensive recommendation proposals | SOC admin |
| POST | `/redirection/recommendations/{recommendation_id}/approve` | Approve defensive action | SOC admin |
| POST | `/redirection/recommendations/{recommendation_id}/reject` | Reject defensive action | SOC admin |

Recommendation routes do not take offensive action automatically; analyst
approval is required.

## Legacy Compatibility Routes

Legacy route groups intentionally preserved:

- `/admin/hunting` alongside `/admin/hunts`
- `/correlation/*`
- `/admin/vpn/{client_id}/*`
- `/admin/secureworks/*`
- `/openvas/*` routes
- `/admin/clients/{client_id}/logs/*`
- `/audit-logs`
- `/dashboard/*`

Do not remove these until frontend migration and API deprecation are planned.
