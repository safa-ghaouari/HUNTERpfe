# HUNTER — Sigma Rule Backend

## Overview

Phase 12 adds database-backed Sigma rule storage, validation, safe execution
records, and match storage. It does not require Elasticsearch, sigma-cli, or
pySigma to be available at startup.

New tables:

- `sigma_rules`
- `sigma_executions`
- `sigma_matches`

The legacy file-based Sigma runner and Celery task are preserved. The new API
provides a safer admin-controlled path for importing, listing, and attempting
rule execution.

## Rule Import

Admin route:

- `POST /admin/sigma/rules/import`

Accepted input:

- `yaml_text`: one Sigma YAML rule
- `rule`: one parsed JSON object

Required fields:

- `title`
- `detection`
- `detection.condition`

Optional fields:

- `id`
- `description`
- `status`
- `author`
- `logsource`
- `level`
- `tags`

If `id` is missing, HUNTER generates a stable internal `rule_id` from the rule
content. Secret-like keys in imported raw rule data are redacted before storage.

## MITRE Tag Extraction

Tags such as `attack.t1059.001` are normalized into ATT&CK technique IDs:

```text
attack.t1059.001 -> T1059.001
```

Extracted IDs are stored in `sigma_rules.mitre_techniques`. The Sigma service
also ensures the Phase 11 default MITRE technique set is available when Sigma
executions succeed.

## Execution

Admin route:

- `POST /admin/sigma/rules/{rule_id}/run`

Execution flow:

```text
SigmaRule
  -> pySigma conversion to Elasticsearch/Lucene query, if available
  -> Elasticsearch query against the client log index, if configured
  -> SigmaExecution row
  -> SigmaMatch rows for real backend hits only
```

No fake detections are created. If the backend is unavailable, HUNTER records a
`SigmaExecution` with:

```json
{
  "status": "unavailable",
  "message": "Sigma execution backend is not configured."
}
```

Execution statuses:

- `success`
- `failed`
- `unavailable`
- `disabled`
- `running`

## Routes

Admin-only routes:

- `POST /admin/sigma/rules/import`
- `GET /admin/sigma/rules`
- `GET /admin/sigma/rules/{rule_id}`
- `PATCH /admin/sigma/rules/{rule_id}`
- `POST /admin/sigma/rules/{rule_id}/run`
- `POST /admin/sigma/rules/{rule_id}/enable`
- `POST /admin/sigma/rules/{rule_id}/disable`
- `GET /admin/sigma/executions`
- `GET /admin/sigma/executions/{execution_id}`
- `GET /admin/sigma/results`

## Correlation Hook

`backend/correlation/matchers/sigma_vs_logs.py` now checks stored
`SigmaMatch` rows first. If no stored matches exist, it preserves the legacy
file-based runner fallback. Any missing backend or dependency is handled as an
empty result, never as a fake match.

## Deduplication

Sigma matches use deterministic fingerprints based on client, rule, backend
event ID, asset, and date bucket. Duplicate matches are skipped when the same
backend hit is already stored. See `docs/backend-deduplication.md`.

## Known Limitations

- Full Sigma rule pack management is not implemented.
- The execution backend currently targets Elasticsearch/Lucene only.
- If pySigma or Elasticsearch is unavailable, execution is recorded as
  `unavailable`.
- Sigma matches are stored as detection evidence. Automatic alert creation from
  Sigma matches remains intentionally minimal and is not expanded in Phase 12.
