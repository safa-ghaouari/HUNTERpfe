# Backend Data Retention

Phase 21 adds a safe retention layer for old operational data. It is disabled
by default and supports dry-runs so SOC administrators can see what would be
cleaned before anything is deleted.

## Policy

Retention settings are read from backend configuration with safe defaults. Do
not edit `.env` automatically; add these variables manually only when needed.

| Variable | Default | Purpose |
| --- | ---: | --- |
| `RETENTION_ENABLED` | `false` | Allows real cleanup when explicitly enabled. |
| `RAW_LOG_RETENTION_DAYS` | `90` | Retention window for normalized observables/raw-log-derived records. |
| `NORMALIZED_EVENT_RETENTION_DAYS` | `90` | Retention window for normalized events and vulnerabilities. |
| `CONNECTOR_RUN_RETENTION_DAYS` | `90` | Retention window for connector run history. |
| `CONNECTOR_HEALTH_RETENTION_DAYS` | `90` | Reserved for connector health history. Current health rows are not deleted. |
| `AUDIT_LOG_RETENTION_DAYS` | `365` | Retention window for audit logs. |
| `REPORT_RETENTION_DAYS` | `1095` | Report review window. Reports are counted only in this phase. |
| `ENRICHMENT_RETENTION_DAYS` | `180` | Retention window for unlinked enrichment results. |
| `SIGMA_EXECUTION_RETENTION_DAYS` | `180` | Retention window for Sigma executions and matches. |
| `HEALTH_CHECK_RETENTION_DAYS` | `90` | Reserved for future platform health history. |
| `VPN_HEALTH_RETENTION_DAYS` | `90` | Retention window for VPN health checks. |
| `REPORT_FILE_AUTO_DELETE_ENABLED` | `false` | Documents future report file cleanup policy. MinIO objects are not deleted now. |

## API

Admin-only routes:

- `GET /admin/retention/policy`
- `POST /admin/retention/dry-run`
- `POST /admin/retention/run`

`/run` defaults to dry-run. A real cleanup requires:

```json
{
  "dry_run": false,
  "confirm": "APPLY_RETENTION"
}
```

If `RETENTION_ENABLED=false`, the backend returns a disabled summary and does
not delete records even with the confirmation token.

## Cleanup Candidates

Dry-run and guarded cleanup cover:

- normalized observables
- normalized events
- vulnerabilities
- connector runs
- audit logs
- unlinked enrichment results
- Sigma matches and executions
- VPN health checks

Reports are counted only when archived and older than the configured report
retention period. Reports and MinIO objects are not automatically deleted in
this phase.

## Never Cleaned Automatically

The retention service does not delete:

- clients
- users
- connector configurations
- connector auth profiles
- VPN connections or peers
- active alerts
- correlation findings
- published reports
- MITRE techniques
- Sigma rules
- enrichment providers
- Vault secrets

## Audit And Health

Retention actions create sanitized audit events:

- `retention_dry_run`
- `retention_run_started`
- `retention_run_completed`
- `retention_run_failed`

Health checks expose only the retention policy state and never execute cleanup.

## Known Limitations

- Connector health is currently a current-state table, not a history table, so
  it is not deleted by retention.
- Linked enrichment results are counted for manual review and preserved.
- Report and MinIO object deletion require a future explicit storage lifecycle
  design.
- The Celery task exists but is not scheduled by default.

See `docs/backend-runbook.md` before running retention in a controlled
environment. Real cleanup should follow a reviewed dry-run summary and should
use disposable test data first.
