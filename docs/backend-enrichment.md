# HUNTER Backend Enrichment

Phase 13 adds a safe enrichment backend for observables found in alerts,
correlation findings, and manual analyst requests.

## Model Structure

`EnrichmentProvider` stores provider metadata only:

- `name`
- `provider_type`
- `enabled`
- `requires_api_key`
- `vault_path`
- `base_url`

API keys, tokens, Cortex keys, and other provider secrets are not stored in
PostgreSQL. New provider keys are written to Vault when `api_key` is supplied
with a `vault_path`.

`EnrichmentResult` stores each enrichment attempt:

- `client_id`
- `alert_id`
- `correlation_finding_id`
- `observable_type`
- `observable_value`
- `provider`
- `status`
- `score`
- `malicious`
- `confidence`
- `summary`
- sanitized `result`
- sanitized `raw_response`
- `error_message`

Supported result statuses:

- `success`
- `unavailable`
- `failed`
- `not_configured`
- `rate_limited`
- `unsupported`

## Observable Types

Supported observable types:

- `ip`
- `domain`
- `url`
- `hash`
- `cve`
- `email`

Hash aliases such as `md5`, `sha1`, `sha256`, and `file_hash` normalize to
`hash`.

## Providers

The backend registers these provider definitions idempotently:

- VirusTotal
- AbuseIPDB
- Shodan
- URLhaus
- AlienVault OTX
- PassiveTotal
- Cortex

Missing keys are explicit. A provider that requires an API key returns
`not_configured` when neither Vault nor a legacy environment fallback provides
one. The backend does not fake successful enrichment.

## Vault And Secrets

Provider API keys are handled as follows:

1. If `vault_path` is configured, HUNTER reads `api_key`, `key`, or `token`
   from Vault.
2. Legacy environment variables remain as compatibility fallbacks for existing
   installations.
3. If an API key is sent to provider create/update routes, it is written to
   Vault only. It is never returned by the API and never stored in PostgreSQL.
4. Provider responses are sanitized before storage and again before API output.
5. If Vault is unavailable during a provider key write, the route returns a
   clean error and does not store the key in PostgreSQL.

Legacy environment fallbacks currently supported:

- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`
- `SHODAN_API_KEY`
- `OTX_API_KEY`
- Cortex currently uses the existing Cortex URL plus the legacy TheHive key
  fallback until a dedicated Cortex secret path is configured.

## API Routes

Admin-only routes:

| Method | Path |
|--------|------|
| GET | `/admin/enrichment/providers` |
| POST | `/admin/enrichment/providers` |
| PATCH | `/admin/enrichment/providers/{provider_id}` |
| POST | `/admin/enrichment/run` |
| GET | `/admin/enrichment/results` |
| GET | `/admin/enrichment/results/{result_id}` |
| GET | `/admin/alerts/{alert_id}/enrichment` |
| POST | `/admin/alerts/{alert_id}/enrichment/run` |
| GET | `/admin/correlations/{correlation_id}/enrichment` |
| POST | `/admin/correlations/{correlation_id}/enrichment/run` |

Generic enrichment request:

```json
{
  "observable_type": "ip",
  "observable_value": "185.220.101.10",
  "providers": ["AbuseIPDB", "VirusTotal"]
}
```

Missing provider key response is persisted and returned as:

```json
{
  "provider": "AbuseIPDB",
  "status": "not_configured",
  "summary": "Provider API key is not configured."
}
```

## Correlation Integration

Correlation findings can be enriched through:

`POST /admin/correlations/{correlation_id}/enrichment/run`

If the request omits an observable, HUNTER derives it from the finding evidence
or from `match_type` and `matched_value`. Enrichment results link back to the
finding through `correlation_finding_id`.

Identity-compromise correlations use a local `HUNTER Identity Analytics`
enrichment instead of sending usernames to reputation providers. The stored
result summarizes correlated identity signals, observed sign-in IPs, risk
score, confidence, and the recommended containment action. The correlation
engine keeps this local result current as identity alerts change.

## Alert Integration

Alerts can be enriched through:

`POST /admin/alerts/{alert_id}/enrichment/run`

If the request omits an observable, HUNTER derives it from `evidence_summary`
or the first linked IoC. Enrichment results link back to the alert through
`alert_id`.

## Risk Scoring Integration

`enrichment_results_to_risk_context()` converts stored enrichment rows into the
existing risk scoring shape used by `services/risk_scoring.py`. VirusTotal and
AbuseIPDB results contribute to the existing enrichment score while preserving
deterministic scoring.

## Deduplication

Enrichment results use provider + observable + date-bucket fingerprints. A
fresh same-day result is reused unless `force_refresh=true` is supplied in the
run request. This prevents unnecessary duplicate provider calls while still
allowing analysts to refresh stale context intentionally. See
`docs/backend-deduplication.md`.

## Report Integration

Phase 14 reports include enrichment summaries for linked alerts, linked
correlation findings, and direct client-scoped enrichment results. Client
report responses include provider, observable, status, malicious flag, score,
confidence, and summary only. Raw provider responses are excluded.

## Known Limitations

1. Provider calls are synchronous HTTP calls executed off the event loop. This
   is acceptable for manual enrichment, but scheduled bulk enrichment should use
   a Celery task later.
2. PassiveTotal and Cortex are safe placeholders until analyzer selection and
   provider-specific secret paths are configured.
3. URLhaus supports URL/domain lookup only.
4. Client-facing enrichment routes are not added in Phase 13. Client-safe
   views should expose summaries only, not raw provider responses.
