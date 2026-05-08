# Backend Connectors

HUNTER now has a generic connector framework under `backend/connectors`.

Secureworks Taegis XDR and OpenVAS / Greenbone are built-in connector
implementations. They can be run through `ClientConnector` /
`ClientEnvironment` records and the generic connector runner:

- `POST /admin/connectors/{connector_id}/test`
- `POST /admin/connectors/{connector_id}/run`
- `GET /admin/connectors/{connector_id}/health`

Connector credentials should be stored in Vault and referenced by
`client_connectors.vault_path` or `connector_auth_profiles.vault_path`.
New Secureworks secrets must not be stored in PostgreSQL.

The old `secureworks_configs.secureworks_client_id` and
`secureworks_configs.secureworks_client_secret` columns are still read only as
a deprecated compatibility fallback. Existing deployments should migrate those
values into Vault and clear the database columns later through a reviewed,
non-destructive migration plan.

Demo data is not used by the built-in connector framework. Missing credentials,
missing `python-gvm`, or unreachable external systems return explicit connector
errors rather than fake results.

Connector configuration is managed through admin-only routes:

- `GET /admin/connector-templates`
- `POST /admin/connector-templates`
- `GET /admin/clients/{client_id}/environments`
- `POST /admin/clients/{client_id}/environments`
- `GET /admin/environments/{environment_id}`
- `PATCH /admin/environments/{environment_id}`
- `GET /admin/environments/{environment_id}/connectors`
- `POST /admin/environments/{environment_id}/connectors`
- `GET /admin/connectors/{connector_id}`
- `PATCH /admin/connectors/{connector_id}`
- `GET /admin/connectors/{connector_id}/endpoints`
- `POST /admin/connectors/{connector_id}/endpoints`
- `GET /admin/connectors/{connector_id}/mappings`
- `POST /admin/connectors/{connector_id}/mappings`
- `POST /admin/connectors/{connector_id}/auth-profile`
- `PATCH /admin/connectors/{connector_id}/auth-profile`

Auth profile routes never return secret values. Optional `secret_values` payload
fields are written to Vault only and are not stored in PostgreSQL.
Raw `headers_config` secrets are rejected unless the value is a Vault reference
such as `secret:bearer_token`; read responses mask any legacy raw values.

Connector create/update, auth profile changes, endpoint/mapping creation,
connection tests, and manual runs create sanitized audit records.

Connector schedules are managed through admin-only routes:

- `PATCH /admin/connectors/{connector_id}/schedule`
- `POST /admin/connectors/{connector_id}/schedule/enable`
- `POST /admin/connectors/{connector_id}/schedule/disable`
- `GET /admin/connectors/scheduled`
- `GET /admin/connectors/due`

Scheduled execution is handled by the Celery task
`backend.tasks.dispatch_due_connector_runs` when a worker/beat is running.
Manual runs still use `POST /admin/connectors/{connector_id}/run`. See
`docs/backend-connector-scheduling.md`.

Connector normalization now reports dedup counters: created, updated, skipped,
and failed records. `ConnectorRun` rows are still created even when a run only
sees duplicate records. See `docs/backend-deduplication.md`.

For private/internal APIs, set `connection_mode` to `API_VIA_VPN` and attach a
`vpn_connection_id` from the same client environment. VPN private material is
stored in Vault; connector responses expose only the VPN connection metadata
identifier. See `docs/backend-vpn.md` for the WireGuard/VPN model and routes.
