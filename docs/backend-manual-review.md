# Backend Manual Review

These items should be completed manually before production use. They are not
performed automatically by application startup or tests.

## Database And Tests

- Run `alembic upgrade head` in a controlled environment.
- Run the full backend test suite with PostgreSQL/Redis test services.
- Review migration results before using the upgraded database for real tenants.
- Keep destructive cleanup disabled until retention dry-runs are reviewed.

## Vault And Secrets

- Configure Vault for connector, VPN, enrichment, and external integration
  secrets.
- Migrate legacy `secureworks_configs` DB secrets into Vault.
- Clear old DB-stored Secureworks secret values only after backup and
  verification.
- Review any legacy environment variable secret fallbacks and move operational
  values to Vault where practical.

## Environment Cleanup

- Clean `SECUREWORKS_MODE=demo` and `OPENVAS_MODE=demo` values from local env
  files later if they still exist. Runtime production mode blocks demo, but
  clear env names reduce confusion.
- Decide which optional integrations should default disabled for fresh
  deployments.
- Validate required core configuration for database, JWT, Redis/Celery, MinIO,
  and Vault.

## Connector Validation

- Validate Secureworks credentials with a real client connector.
- Validate OpenVAS/Greenbone credentials and `python-gvm` availability where
  live scanner integration is needed.
- Validate generic REST endpoint paths, pagination, auth profile, and field
  mappings per client tool.
- Decide whether local OpenVAS needs its own Docker Compose profile later.
- Decide how syslog/webhook listeners should be orchestrated for production.

## Health And Runtime

- Decide whether `/health/deep` should remain public or become admin-only in
  the deployment environment.
- Validate optional service health for search, CTI, SOC, AI, monitoring, and
  VPN profiles only where those profiles are used.
- Validate Docker Compose profiles on the target host before running full hunt
  demos.
- Review weak-VM resource limits before starting multiple heavy profiles.

## VPN

- Review the legacy WireGuard config download policy. It is admin-only and
  preserved for compatibility, but strict deployments may require one-time
  delivery instead.
- Confirm VPN private keys and preshared keys are present only in Vault.

## Reports

- Expand PDF templates if every structured report section must render in the
  generated PDF.
- Validate MinIO bucket permissions and report download authorization.
- Confirm reports are not visible to clients until published and are hidden
  after archive.

## Docker And Deployment

- Split the backend Dockerfile into lightweight API and heavier AI/NLP worker
  images later if image size or build time remains a problem.
- Keep heavy services behind Compose profiles.
- Avoid exposing admin consoles publicly; bind to localhost or protect with
  network controls.

## Frontend Integration

- Build frontend workflows against `docs/backend-api-index.md`.
- Use client-safe schemas for client routes.
- Never display raw secrets, Vault paths, SOC notes, false-positive reasons, or
  unpublished reports in the client portal.
- Connector templates with `category` in `["File Upload", "Webhook", "Syslog"]`
  are push-based. Do not show a "Run connector" button for these types; direct
  the user to the ingestion API instead. See `docs/backend-connectors.md`.

---

## Production Hardening Checklist

The following items are **required before any production exposure**. They are not
enforced automatically and must be reviewed manually.

### Elasticsearch Security

- `xpack.security.enabled` is set to `"false"` in `docker-compose.yml` for the
  Elasticsearch service.
- This means any container on `hunter_net` can query Elasticsearch without
  credentials.
- **Before production:** set `xpack.security.enabled: "true"`, configure a
  built-in user password (`elastic`), and update `ELASTICSEARCH_URL` to include
  credentials or use a dedicated service account with minimal privileges.

### Vault Dev Mode

- The default Compose configuration runs Vault in development mode
  (`VAULT_DEV_ROOT_TOKEN_ID`). Dev-mode Vault stores all secrets in memory and
  loses them on container restart. It has no unsealing, ACL policies, or audit
  backend.
- **Before production:** replace the dev-mode Vault with a production Vault
  cluster. Configure AppRole or Kubernetes auth instead of the root token.
  Define ACL policies that grant the backend only the paths it needs. Enable the
  Vault audit log.

### Authentication Rate Limiting

- The `/login` and `/refresh` endpoints have no brute-force protection.
- **Before public exposure:** add a rate-limiting middleware (e.g., `slowapi`)
  to the FastAPI application, or configure rate limiting at the reverse-proxy
  layer (Nginx, Traefik).

### Bootstrap and Demo Environment Variables

- The following env vars, if present in `.env`, cause the application to create
  real database accounts on every startup:
  `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`,
  `BOOTSTRAP_CLIENT_NAME`, `BOOTSTRAP_CLIENT_EMAIL`, `BOOTSTRAP_CLIENT_PASSWORD`,
  `ADMIN_DEMO_USERNAME`, `ADMIN_DEMO_PASSWORD`,
  `SOC_DEMO_USERNAME`, `SOC_DEMO_PASSWORD`,
  `CLIENT_DEMO_USERNAME`, `CLIENT_DEMO_PASSWORD`.
- **Before production:** remove or blank all of the above from `.env`. Accounts
  should be created through the normal admin API, not startup hooks.
