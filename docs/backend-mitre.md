# HUNTER — MITRE ATT&CK Mapping Backend

## Overview

Phase 11 adds first-class ATT&CK mapping support for alerts and correlation
findings while preserving the legacy `alerts.mitre_technique_id` field used by
the ATT&CK Navigator export.

New tables:

- `mitre_techniques`
- `alert_mitre_mappings`
- `correlation_mitre_mappings`

Private data and secrets are not part of MITRE mappings. Mapping evidence is
sanitized before storage so secret-like keys such as `token`, `password`,
`private_key`, and `vault_path` are redacted.

## Default Techniques

HUNTER idempotently registers a small built-in set at startup and when the
technique list route is called:

| Technique | Name | Tactic |
|-----------|------|--------|
| T1059.001 | PowerShell | Execution |
| T1053.005 | Scheduled Task | Persistence |
| T1071.001 | Web Protocols | Command and Control |
| T1190 | Exploit Public-Facing Application | Initial Access |
| T1566.002 | Spearphishing Link | Initial Access |
| T1204.002 | Malicious File | Execution |
| T1003.001 | LSASS Memory | Credential Access |
| T1078 | Valid Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access |

The backend does not download MITRE data or require internet access.

## Automatic Mapping Rules

Automatic mappings are explainable suggestions with confidence values. They do
not assert confirmed attacker intent.

| Evidence | Technique |
|----------|-----------|
| Malicious domain/URL or DNS/proxy/web log activity | T1071.001 Web Protocols |
| Phishing URL, phishing category, credential-harvest context | T1566.002 Spearphishing Link |
| CVE/vulnerability finding, OpenVAS context, public-facing exposure terms | T1190 Exploit Public-Facing Application |
| PowerShell, `pwsh`, encoded command, `Invoke-Expression` | T1059.001 PowerShell |
| `schtasks`, scheduled task, task scheduler behavior | T1053.005 Scheduled Task |
| File hash, malware, malicious file execution context | T1204.002 Malicious File |
| LSASS, Mimikatz, credential dumping terms | T1003.001 LSASS Memory |
| Identity compromise, account takeover, anomalous valid-account activity | T1078 Valid Accounts |

## Alert Mapping

Admin routes:

- `GET /admin/alerts/{alert_id}/mitre`
- `POST /admin/alerts/{alert_id}/mitre`
- `POST /admin/alerts/{alert_id}/mitre/auto-map`

Manual mappings use `source=analyst` by default. Automatic mappings use
`source=automatic`. When an alert receives its first mapping, the legacy
`alerts.mitre_technique_id` field is also populated so existing Navigator
exports continue to work.

## Correlation Mapping

Admin routes:

- `GET /admin/correlations/{correlation_id}/mitre`
- `POST /admin/correlations/{correlation_id}/mitre`
- `POST /admin/correlations/{correlation_id}/mitre/auto-map`

The correlation engine runs best-effort automatic mapping when it creates a new
`CorrelationFinding`. Mapping failures are logged but do not block correlation
or alert creation.

## Technique Management

Admin routes:

- `GET /admin/mitre/techniques`
- `POST /admin/mitre/techniques`

Technique IDs are normalized to uppercase ATT&CK format, for example
`attack.t1059.001` becomes `T1059.001`.

## Client-Safe Visibility

Phase 11 adds a client-safe MITRE schema containing only:

- `technique_id`
- `name`
- `tactic`
- `confidence`

Admin mapping routes include evidence because they are SOC-only. Future
client-facing routes should use the client-safe schema and avoid raw internal
evidence unless it has gone through a review/publish workflow.

## Known Limitations

- The backend seeds only a curated minimal technique set, not the full MITRE
  ATT&CK catalog.
- Automatic rules are heuristic and should be analyst-reviewed.
- Existing ATT&CK Navigator export still aggregates the legacy primary
  technique field on alerts. Multi-technique Navigator export can be expanded
  later using `alert_mitre_mappings`.
- Sigma-driven mappings use extracted Sigma tags such as `attack.t1071.001`
  when Sigma matches become correlation evidence. Real Sigma detections still
  require an available Sigma execution backend.
- Phase 14 reports include MITRE technique IDs, names, tactics, confidence,
  source, and sanitized evidence summaries after SOC publication.
