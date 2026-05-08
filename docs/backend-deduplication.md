# HUNTER Backend Deduplication

Phase 20 hardens deduplication with centralized fingerprint helpers and
application-level upsert behavior. It avoids risky new unique constraints
because existing deployments may already contain duplicate historical rows.

## Strategy

Deduplication is handled in application code first:

- normalize values before fingerprinting
- calculate deterministic SHA-256 fingerprints
- look up existing records by fingerprint or stable fallback keys
- update existing records where safe
- preserve existing triage/review state
- record connector runs even if all collected records are duplicates

Database changes are additive only:

- nullable `fingerprint` columns for alerts, enrichment results, and Sigma
  matches
- non-unique indexes for lookup speed

## Fingerprint Formulas

IoCs:

```text
sha256(ioc_type + normalized_value + source)
```

Normalized events:

```text
sha256(client_id + connector_id + external_event_id)
```

Fallback:

```text
sha256(client_id + connector_id + event_time + hostname + source_ip + destination_ip + domain + url + file_hash)
```

Vulnerabilities:

```text
sha256(client_id + asset_id + cve_id + port + service + connector_id)
```

Assets:

```text
sha256(client_id + hostname_or_ip + asset_type)
```

Correlation findings:

```text
sha256(client_id + matched_value + asset_id + match_type + date_bucket)
```

Alerts:

```text
sha256(client_id + correlation_finding_id_or_matched_value + severity + date_bucket)
```

Enrichment results:

```text
sha256(provider + observable_type + observable_value + date_bucket)
```

Sigma matches:

```text
sha256(client_id + rule_id + event_id + asset_id + matched_at_date_bucket)
```

## Normalization Rules

- domains are refanged and lowercased
- hashes are lowercased
- CVEs are uppercased
- URLs are stripped and `hxxp/hxxps` is refanged
- secret-looking values are not included in audit details

## Ingestion Behavior

Universal ingestion now returns compatibility fields plus dedup counters:

- `records_received`
- `records_normalized`
- `records_created`
- `records_updated`
- `records_skipped`
- `records_failed`

Events are deduped by fingerprint and by
`client_id + connector_id + external_event_id` when available. Assets are
deduped by fingerprint with hostname/IP fallback. Vulnerabilities are deduped
by fingerprint with CVE/asset/port/service fallback.

## Connector Behavior

The generic connector runner propagates created, updated, skipped, and failed
counts from normalized ingestion. `ConnectorRun` records are still created for
every run, even when all records were duplicates.

Secureworks, OpenVAS, and generic REST connectors benefit from the normalized
event/vulnerability upsert paths when their output reaches normalized storage.

## Correlation and Alert Behavior

Correlation findings already use fingerprint-based upsert. Re-running
correlation updates existing findings with refreshed frequency, timestamps,
evidence, risk score, severity, and recommendations.

Alerts created from correlation now receive an application-level fingerprint.
Existing alerts are looked up by fingerprint first and then by legacy title
fallback. Existing triage fields are not reset when a duplicate finding is
seen.

## Enrichment Behavior

Enrichment results use provider + observable + date bucket fingerprints. A
fresh same-day result is reused unless `force_refresh=true` is supplied.
Provider calls are not faked, and missing/unavailable providers still produce
explicit unavailable/not-configured result rows.

## Sigma Behavior

Sigma matches use rule/client/event/asset/date-bucket fingerprints. Duplicate
matches are skipped when the same rule/backend hit is already present.

## Database Policy

Only non-unique indexes were added in Phase 20. Unique constraints for
alerts/enrichment/Sigma fingerprints are left as a manual review item until
existing production data can be audited and cleaned.

## Known Limitations

- Legacy IoC insertion paths still dedupe within a collection batch; full
  cross-job IoC upsert should be added later after deciding how source
  attribution should merge.
- Some older Secureworks/OpenVAS legacy tables have their own vendor-specific
  upsert behavior and are not fully migrated to the central helper yet.
- Fingerprints are deterministic but do not replace analyst review for data
  quality issues.
