# HUNTER Backend Security

Phase 15 hardens RBAC and tenant isolation across the backend without changing
the existing JWT format or role names.

## Roles

HUNTER currently uses two backend roles:

- `admin_soc`: SOC/MSSP administrator. Can use `/admin/*` routes.
- `client`: Tenant user. Can use `/client/*` routes for their own `client_id`.

JWTs keep carrying:

- `sub`
- `role`
- `client_id`
- `iat`
- `exp`

## Admin-Only Routes

Admin routes are protected by `require_admin_soc` or
`get_current_user_with_rbac("admin_soc")`.

Admin-only groups include:

- `/admin/clients`
- `/admin/connector-templates`
- `/admin/environments`
- `/admin/connectors`
- `/admin/vpn-connections`
- `/admin/hunting`
- `/admin/correlations`
- `/admin/alerts`
- `/admin/mitre`
- `/admin/sigma`
- `/admin/enrichment`
- `/admin/reports`
- `/admin/audit-logs`
- `/admin/platform/health`

Client users receive `403` from RBAC dependencies before admin route logic runs.

## Client Routes

Client routes must always scope queries to `current_user.client_id`.

Current client-facing groups:

- `/client/alerts`
- `/client/assets`
- `/client/correlations`
- `/client/reports`
- `/client/platform/status`

Client users cannot access admin connector configuration, VPN metadata,
auth profiles, provider setup, audit logs, or platform deep health.

## Object Ownership Helpers

Reusable helpers live in `backend/api/security.py`:

- `ensure_client_access(user, client_id)`
- `ensure_client_scope(user)`
- `ensure_alert_belongs_to_client(session, alert_id, client_id)`
- `ensure_report_belongs_to_client(session, report_id, client_id, require_published=True)`
- `ensure_correlation_belongs_to_client(session, correlation_id, client_id)`
- `ensure_environment_belongs_to_client(session, environment_id, client_id)`
- `ensure_connector_belongs_to_environment(session, connector_id, environment_id)`
- `ensure_vpn_belongs_to_client(session, vpn_connection_id, client_id)`

These helpers return `404` for cross-tenant object access so object existence is
not disclosed.

## Secret Handling

Secrets must not be returned by API responses.

PostgreSQL may store:

- Vault paths
- connector IDs
- environment IDs
- public endpoint metadata
- status/health metadata

Vault stores:

- API keys
- tokens
- passwords
- client secrets
- VPN private keys
- preshared keys
- certificates

Admin schemas may expose `vault_path` where operationally needed. Client
schemas must not expose `vault_path`, raw auth headers, provider API keys, VPN
private keys, preshared keys, or storage object keys.

`ConnectorAuthProfileRead` excludes `secret_values`. Header config values are
masked by connector routes and schemas. Enrichment result routes and schemas
sanitize raw provider responses before returning them. The shared sanitizer is
documented in `docs/backend-secrets.md`.

## Audit Logging

Sensitive backend actions are recorded in `audit_logs` through the centralized
audit service. Audit details are sanitized with the same Phase 16 secret
sanitizer before persistence.

Admin-only audit routes:

- `/admin/audit-logs`
- `/audit-logs` legacy compatibility alias

See `docs/backend-audit.md` for audited actions, filters, and known
limitations.

## Health and Preflight

Operational health endpoints avoid exposing secrets and do not make optional
SOC integrations mandatory at startup.

- `/health` is a lightweight public liveness check.
- `/health/deep` returns sanitized structured component status.
- `/admin/platform/health` is admin-only and includes detailed platform status.

The read-only `scripts/preflight.py` checks required variable names and local
backend structure without printing secret values, starting Docker, or running
migrations. See `docs/backend-health.md`.

## Report Visibility

Admin users can see all report lifecycle states.

Client users can only see reports that:

- belong to their `client_id`
- have `published_to_client=true`
- are not `review_status=archived`

Client report routes exclude:

- `review_notes`
- `reviewed_by`
- `published_by`
- `minio_object_key`
- storage credentials

Download routes repeat the same ownership and publication checks before
streaming the PDF.

## Alert Triage Visibility

Admin alert schemas include SOC triage fields:

- `analyst_note`
- `false_positive_reason`
- feedback routes
- assignment/escalation fields

Client alert schemas exclude SOC-internal notes, false-positive rationale, and
feedback. Client evidence summaries are sanitized for secret-looking keys.

## Correlation Visibility

`/client/correlations` returns a client-safe finding view. Legacy
`/correlation/findings` now also returns the client-safe view when called by a
client user. Full evidence remains admin-only.

## Connector And VPN Security

Connector and VPN configuration routes are admin-only.

Clients cannot:

- list connector templates
- read or modify connector configs
- read connector auth profiles
- test or run connectors
- read VPN metadata
- download VPN configs
- revoke VPN peers

API-via-VPN links validate environment and connector ownership before linking a
VPN connection.

## Known Limitations

1. Some legacy non-`/admin` routes such as `/dashboard/soc` and
   `/correlation/*` predate the admin prefix. Phase 15 hardens their behavior,
   but future route cleanup should add explicit `/admin` aliases and deprecate
   legacy paths gradually.
2. Admin schemas can still expose Vault paths where operationally needed. This
   is intentional for SOC operations, but production deployments should treat
   Vault paths as sensitive metadata in logs and screenshots.
3. The legacy WireGuard config download route intentionally reconstructs a
   client config for admins from Vault. This is preserved for compatibility and
   should be reviewed before allowing broader operator roles.

## Final Documentation References

- `docs/backend-api-index.md` lists frontend-facing routes and role boundaries.
- `docs/backend-secrets.md` documents Vault-first secret handling.
- `docs/backend-audit.md` documents sanitized audit logging.
- `docs/backend-manual-review.md` tracks remaining production-readiness items.
