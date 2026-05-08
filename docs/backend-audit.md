# HUNTER Backend Audit Logging

Phase 17 adds a centralized audit service for security-relevant backend
actions.

## Model

Audit entries are stored in `audit_logs`.

New fields are additive and keep legacy columns compatible:

- `actor_user_id`
- `actor_role`
- `action`
- `resource_type`
- `resource_id`
- `client_id`
- `ip_address`
- `user_agent`
- `details`
- `created_at`

Legacy `user_id`, `object_type`, and `object_id` remain populated so older
readers do not break.

## Service

Audit helpers live in `backend/services/audit/service.py`:

- `audit_event`
- `audit_admin_action`
- `audit_client_action`
- `audit_security_event`
- `log_action` legacy wrapper

All `details` payloads are sanitized through the Phase 16 secret sanitizer
before they are attached to the ORM object.

## Audited Actions

Implemented integrations include:

- `login_success`
- `login_failure`
- `token_refresh`
- `client_created`
- `client_updated`
- `environment_created`
- `environment_updated`
- `connector_template_created`
- `connector_created`
- `connector_updated`
- `connector_tested`
- `connector_run_completed`
- `connector_schedule_enabled`
- `connector_schedule_disabled`
- `connector_schedule_updated`
- `scheduled_connector_run_started`
- `scheduled_connector_run_completed`
- `scheduled_connector_run_failed`
- `connector_auth_profile_updated`
- `connector_endpoint_created`
- `connector_mapping_created`
- `source_created`
- `source_updated`
- `vpn_connection_created`
- `vpn_connection_updated`
- `vpn_peer_generated`
- `vpn_connection_revoked`
- `vpn_health_checked`
- `alert_triaged`
- `alert_note_added`
- `alert_escalated`
- `alert_closed`
- `alert_feedback_added`
- `report_generated`
- `report_reviewed`
- `report_published`
- `report_archived`
- `report_downloaded`
- `retention_dry_run`
- `retention_run_started`
- `retention_run_completed`
- `retention_run_failed`

Existing legacy Secureworks audit calls continue through the compatibility
wrapper.

## Secret Safety

Audit details must never contain raw secrets. The sanitizer redacts keys such
as:

- `secret`
- `password`
- `token`
- `api_key`
- `authorization`
- `private_key`
- `preshared_key`
- `client_secret`
- `credential`
- `certificate`
- `vault_path`

Routes log metadata such as `secret_write_requested=true` rather than secret
values. Vault paths are also redacted in `details`.

## Routes

Admin-only routes:

- `GET /admin/audit-logs`
- `GET /audit-logs` legacy compatibility alias

Supported filters:

- `actor_user_id`
- `client_id`
- `action`
- `resource_type`
- `resource_id`
- `date_from`
- `date_to`
- `limit`
- `offset`

Client users cannot access audit logs.

## Failure Behavior

Audit rows are written using the same database session as the business action.
This keeps audit records transactionally aligned with the change. If an
operation rolls back, its audit row rolls back too.

## Known Limitations

- Full unauthorized/forbidden route-attempt auditing is not implemented yet.
  That should be added carefully in auth/RBAC middleware to avoid noisy logs.
- Some older routes still use the legacy `log_action` wrapper. It now writes
  both legacy and new audit fields, but newer code should prefer
  `audit_admin_action`, `audit_client_action`, or `audit_security_event`.
- Audit logging does not replace external SIEM forwarding. A later phase can
  stream sanitized audit events to Elasticsearch/SIEM when enabled.
- High-frequency health liveness checks are intentionally not audited.
  Admin-only platform health access can be audited later if operational policy
  requires it.
