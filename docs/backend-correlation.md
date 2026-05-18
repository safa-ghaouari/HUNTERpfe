# HUNTER — Backend Correlation Engine

## Overview

The correlation engine matches external Cyber Threat Intelligence (IoCs) against
normalized internal client data to produce structured `CorrelationFinding` records.

All correlation logic is centralized under `backend/correlation/`.
The legacy shim at `backend/services/correlation_engine.py` delegates to the new engine.

---

## Package Structure

```
backend/correlation/
  __init__.py
  engine.py          — main orchestrator (correlate_for_client)
  scoring.py         — re-exports from services/risk_scoring.py
  evidence.py        — structured evidence builder
  dedup.py           — fingerprint computation and DB dedup helpers
  recommendations.py — re-exports from services/risk_scoring.py

  matchers/
    __init__.py              — shared MatchResult dataclass
    ioc_vs_events.py         — IoC vs NormalizedEvent (universal)
    cve_vs_vulnerabilities.py — CVE vs Vulnerability + OpenVASFinding
    sigma_vs_logs.py         — SigmaMatch reader with safe legacy runner fallback
```

---

## Data Sources Matched

| Source | Model | Match Types |
|--------|-------|-------------|
| NormalizedEvent (universal) | `normalized_events` | ip, domain, url, hash, email |
| SecureworksAlert (legacy) | `secureworks_alerts` | ip, domain, hash |
| InternalTelemetryEvent (legacy) | `internal_telemetry_events` | ip, domain, hash |
| Vulnerability (universal) | `vulnerabilities` | cve |
| OpenVASFinding (legacy) | `openvas_findings` | cve |
| Sigma rules (optional) | Elasticsearch | sigma detections |

---

## Normalized Event Schema

Fields used during correlation matching:

| Field | IoC Type | Description |
|-------|----------|-------------|
| `source_ip` | ip | Source IP address (INET) |
| `destination_ip` | ip | Destination IP address (INET) |
| `domain` | domain | Domain name |
| `url` | url | Full URL (partial match) |
| `file_hash` | md5/sha1/sha256 | File hash |
| `user_name` | email | Username/email |
| `asset_id` | — | FK to Asset for criticality lookup |
| `hostname` | — | Hostname (used for asset grouping) |

---

## Correlation Flow

```
correlate_for_client(client_id, hunting_job_id?)
  │
  ├─ Load active IoCs (CTI sources)
  ├─ Load CISA KEV set
  ├─ Load legacy data (SecureworksAlerts, InternalTelemetryEvents)
  │
  ├─ For each IoC:
  │    ├─ match_ioc_vs_events()      → NormalizedEvent matches
  │    ├─ Legacy matchers            → SecureworksAlert / telemetry matches
  │    └─ match_cve_vs_vulnerabilities() (CVE IoCs only)
  │
  ├─ match_sigma_vs_logs()           → Stored SigmaMatch rows, or safe legacy fallback
  │
  ├─ For each MatchResult:
  │    ├─ compute_fingerprint()
  │    ├─ find_existing_finding()    → dedup check
  │    ├─ calculate_risk_score()     → explainable score 0-100
  │    ├─ build_evidence()           → structured JSONB evidence
  │    ├─ create / update CorrelationFinding
  │    └─ auto-map MITRE ATT&CK technique(s), best effort
  │
  └─ For high/critical findings:
       └─ _create_minimal_alert()   → Alert row (status=OPEN) + MITRE auto-map
```

---

## Risk Scoring Formula

Score is 0–100, composed of additive contributions:

| Factor | Max Points | Condition |
|--------|-----------|-----------|
| IoC confidence | 30 | `ioc_confidence × 0.30` |
| Source reliability | 20 | Weight from SOURCE_RELIABILITY dict |
| Enrichment (VT/AbuseIPDB) | 25 | Malicious ratio or abuse score |
| Secureworks alert severity | 30 | low=5, medium=10, high=20, critical=30 |
| OpenVAS CVE match | 25 | critical=25, high=15, other=5 |
| CISA KEV bonus | 30 | IoC is in CISA KEV catalog |
| Asset criticality | 30 | critical=30, high=20, medium=10, low=5 |
| Multiple CTI sources | 15 | ≥3 sources=15, 2 sources=10 |
| Recent activity (24 h) | 10 | Event within last 24 hours |
| Repeated matches | 15 | min(15, count × 5) |
| Investigation linked | 15 | Secureworks investigation present |
| Sigma detection | 15 | Matched by Sigma rule |

### Severity Thresholds

| Score | Severity |
|-------|----------|
| 81–100 | critical |
| 61–80 | high |
| 31–60 | medium |
| 0–30 | low |

### Source Reliability Weights (sample)

| Source | Weight |
|--------|--------|
| cisa_kev | 95 |
| misp, secureworks | 90 |
| nvd, abuse_ch, urlhaus, malwarebazaar | 85 |
| circl | 85 |
| otx | 75 |
| manual | 60 |
| rss, newspaper | 50 |
| (default) | 50 |

---

## Deduplication

Fingerprint formula:
```
sha256(client_id:matched_value:asset_id:match_type:date_bucket)[:64]
```

Where `date_bucket = YYYY-MM-DD` (UTC today).

**Behavior:**
- Same IoC + same asset + same day → existing finding is updated (frequency incremented).
- Same IoC + same asset + new day → new finding is created.
- DB UniqueConstraint `(client_id, ioc_id, match_type, matched_value, source_internal)` provides
  a secondary dedup guard for legacy paths where source_internal is a stable identifier.

---

## Evidence Structure

Each `CorrelationFinding.evidence` contains:

```json
{
  "ioc": {
    "id": "...",
    "type": "ip",
    "value": "185.220.101.10",
    "source": "abuse_ch",
    "confidence": 85
  },
  "match": {
    "type": "ip",
    "value": "185.220.101.10",
    "source_internal": "normalized:ip:asset-uuid",
    "frequency": 18,
    "first_seen": "2026-05-01T08:00:00Z",
    "last_seen": "2026-05-06T14:30:00Z",
    "is_recent": true,
    "event_ids": ["uuid1", "uuid2", "..."]
  },
  "asset": {
    "id": "asset-uuid",
    "criticality": "critical"
  },
  "context": {
    "is_cisa_kev": false,
    "investigation_linked": false,
    "connector_id": "...",
    "source_type": "firewall"
  },
  "scoring": {
    "risk_score": 87,
    "severity": "critical",
    "breakdown": {
      "ioc_confidence": 25,
      "source_reliability": 17,
      "asset_criticality": 30,
      "recent_activity_bonus": 10,
      "repeated_matches_bonus": 5
    },
    "reasons": [
      "Asset criticality: +30",
      "IoC confidence: +25",
      "Source reliability: +17",
      "Recent activity (within 24 h): +10",
      "Repeated matches on same asset: +5"
    ]
  }
}
```

---

## Alert Generation

Alerts are created automatically for findings with `severity in ("high", "critical")`.

Rules:
- If a non-false-positive Alert already exists for the same client + matched value + asset, no duplicate is created.
- Alert starts with `status=OPEN` (Phase 10 triage fields are separate).
- Full triage workflow (verdict, confidence_score, analyst_note, etc.) is Phase 10.

MITRE mappings are added on a best-effort basis for new findings and alerts.
Mapping failures are logged and do not block correlation output. See
`docs/backend-mitre.md`.

---

## API Routes

### Admin (SOC only)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/admin/hunts/{hunt_id}/correlate` | Run correlation for a hunt |
| POST | `/admin/correlations/run/{client_id}` | Run correlation for a client |
| GET | `/admin/correlations` | List findings (filterable by client, severity, match_type, hunt) |
| GET | `/admin/correlations/{id}` | Get single finding with full evidence |

### Client (limited view)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/client/correlations` | List own findings (no internal source references, no evidence) |

### Legacy (backward compat)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/correlation/run/{client_id}` | Same as `/admin/correlations/run/{client_id}` |
| GET | `/correlation/findings` | Same as `/admin/correlations` |
| GET | `/correlation/findings/{id}` | Same as `/admin/correlations/{id}` |

---

## Sigma Correlation

The `sigma_vs_logs.py` matcher is a safe Sigma evidence hook:
- Reads stored `SigmaMatch` rows from the Phase 12 Sigma backend.
- Preserves the legacy file-based Sigma runner fallback when no stored matches exist.
- Returns empty list if `SIGMA_ENABLED=false`.
- Returns empty list if `sigma-cli` / `pySigma` is not installed.
- Returns empty list if Elasticsearch is unreachable.
- Never fakes detections.

See `docs/backend-sigma.md`.

---

## Report Integration

Phase 14 reports include correlation findings as structured client-scoped
sections with matched values, risk scores, severity, frequency, evidence
summaries, and recommendations. Reports are only visible to clients after SOC
review and publication.

## Deduplication

Correlation findings use deterministic fingerprints and legacy compatibility
lookups. Re-running correlation updates an existing finding's frequency,
timestamps, evidence, risk score, severity, and recommendation instead of
creating duplicate findings. Alerts created from findings now also receive an
application-level fingerprint and existing triage state is preserved. See
`docs/backend-deduplication.md`.

---

## Known Limitations

1. **No Elasticsearch path in new engine.** The old `services/correlation.py` used Elasticsearch
   for raw log search. The new engine uses `NormalizedEvent` (PostgreSQL). If you have events
   indexed in ES but not yet normalized, they will not be correlated until ingested via the
   ingestion API (`POST /admin/clients/{id}/ingest/logs`).

2. **Sigma execution is backend-dependent.** Phase 12 stores rules and execution attempts,
   but real matches require pySigma and an available Elasticsearch backend.

3. **Enrichment is explicit.** Phase 13 adds admin enrichment routes for alerts,
   correlations, and manual observables. The correlation engine still does not
   silently call external providers during every run; analysts trigger
   enrichment when needed and the stored `EnrichmentResult` rows can be used as
   risk/evidence context.

4. **Migration 0012 must be run** before using new fields (event_ids, evidence, fingerprint, etc.).
   Run `alembic -c backend/alembic.ini upgrade head` when ready. Until then, old CorrelationFinding records remain intact.

5. **`services/correlation.py` is not removed.** It handles the Elasticsearch alert creation path
   used by the original hunt runner. It can be unified with Phase 8 in a follow-up once the
   Elasticsearch dependency is reviewed.

For frontend route wiring, use the correlation entries in
`docs/backend-api-index.md`.
