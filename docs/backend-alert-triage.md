# HUNTER — Alert Triage Backend (Phase 10)

## Overview

The alert triage system gives SOC analysts a structured workflow to investigate,
classify, escalate, and close correlated alerts. It extends the `alerts` table
with triage lifecycle fields and introduces an `AlertFeedback` audit log.

---

## Alert Lifecycle

```
OPEN → INVESTIGATING → SUSPICIOUS → TRUE_POSITIVE → ESCALATED → RESOLVED → CLOSED
                    ↘ FALSE_POSITIVE → CLOSED
```

Full transition table:

| From            | Allowed Next States                                                         |
|-----------------|-----------------------------------------------------------------------------|
| OPEN            | investigating, suspicious, closed                                           |
| INVESTIGATING   | suspicious, true_positive, false_positive, escalated, resolved, closed      |
| SUSPICIOUS      | investigating, true_positive, false_positive, escalated, closed             |
| TRUE_POSITIVE   | escalated, resolved, closed                                                 |
| FALSE_POSITIVE  | closed                                                                      |
| ESCALATED       | resolved, closed                                                            |
| RESOLVED        | closed                                                                      |
| CLOSED          | (terminal — no further transitions)                                         |

Invalid transitions return HTTP 422.

---

## New Fields on `alerts` Table (migration 0013)

| Column                 | Type          | Description |
|------------------------|---------------|-------------|
| `verdict`              | ENUM          | Analyst verdict: true_positive / false_positive / suspicious / undetermined |
| `confidence_score`     | INTEGER       | 0–100 analyst confidence in the verdict |
| `false_positive_reason`| TEXT          | Why the alert was dismissed |
| `analyst_note`         | TEXT          | SOC-internal note — **never exposed to client** |
| `recommended_action`   | TEXT          | Action item visible to client |
| `assigned_to`          | UUID FK users | SOC analyst assigned for triage |
| `triage_started_at`    | TIMESTAMPTZ   | When the first triage action was taken |
| `triage_closed_at`     | TIMESTAMPTZ   | When the alert was closed |
| `escalated_to_case_id` | VARCHAR(255)  | External case ID (TheHive, JIRA, etc.) |
| `evidence_summary`     | JSONB         | Structured evidence from correlation engine |

---

## AlertFeedback Table

Each analyst feedback submission is appended as an immutable record
(the latest feedback drives the alert's current `verdict`).

| Column       | Type     | Description |
|--------------|----------|-------------|
| `id`         | UUID PK  |             |
| `alert_id`   | UUID FK  | alert → CASCADE |
| `analyst_id` | UUID FK  | user → SET NULL |
| `verdict`    | ENUM     | AlertVerdict value |
| `reason`     | TEXT     | Justification |
| `confidence` | INTEGER  | 0–100 |
| `notes`      | TEXT     | Additional SOC notes |
| `created_at` | TIMESTAMPTZ | Auto-set |

---

## API Routes

### Admin — Triage (SOC only)

| Method | Path | Description |
|--------|------|-------------|
| PATCH  | `/admin/alerts/{id}/triage`    | Update status, verdict, assignment, note |
| POST   | `/admin/alerts/{id}/notes`     | Add/replace SOC note (auto-moves OPEN → INVESTIGATING) |
| POST   | `/admin/alerts/{id}/escalate`  | Escalate with external case ID |
| POST   | `/admin/alerts/{id}/close`     | Force-close alert with optional reason |
| GET    | `/admin/alerts/{id}/feedback`  | List analyst feedback records |
| POST   | `/admin/alerts/{id}/feedback`  | Submit analyst feedback (mirrors verdict to alert) |
| GET    | `/admin/alerts/{id}/suggestion`| Auto-generated verdict suggestion |
| GET    | `/admin/alerts/{id}/mitre`     | List ATT&CK mappings for the alert |
| POST   | `/admin/alerts/{id}/mitre`     | Add analyst-confirmed ATT&CK mapping |
| POST   | `/admin/alerts/{id}/mitre/auto-map` | Generate automatic ATT&CK mapping suggestions |

### Existing alert routes (updated response schemas)

| Method | Path | Schema |
|--------|------|--------|
| GET    | `/admin/alerts`        | `AlertAdminRead` (full triage fields) |
| GET    | `/admin/alerts/{id}`   | `AlertAdminRead` |
| PATCH  | `/admin/alerts/{id}`   | Simple status update (legacy) |
| GET    | `/client/alerts`       | `AlertClientRead` (no SOC-internal fields) |
| GET    | `/client/alerts/{id}`  | `AlertClientRead` |

---

## RBAC & Data Isolation

### Admin view (`AlertAdminRead`)

Includes all triage fields:
- `analyst_note` — SOC-internal text
- `false_positive_reason`
- `escalated_to_case_id`
- `raw_log_ref` — Elasticsearch document reference
- `confidence_score`, `assigned_to`, `validated_by`

### Client view (`AlertClientRead`)

Exposes only client-safe fields:
- `recommended_action` — what the client should do
- `evidence_summary` — structured threat context
- `verdict`, `triage_started_at`, `triage_closed_at`
- **Excludes**: analyst_note, raw_log_ref, false_positive_reason, escalated_to_case_id, hunting_job_id

MITRE mappings are SOC-managed context. Client-facing MITRE output should use
the client-safe schema from Phase 11 and should not expose raw mapping evidence
unless reviewed for publication.

---

## Verdict Suggestion Logic

`GET /admin/alerts/{id}/suggestion` calls `suggest_verdict()` which reads
the alert's `evidence_summary` JSONB (populated by the correlation engine)
and applies these heuristics:

| Condition | Suggested Verdict | Confidence |
|-----------|------------------|-----------|
| IoC in CISA KEV | true_positive | ≥90 |
| risk_score ≥ 81 | true_positive | ≥85 |
| risk_score 61–80 | suspicious | ≥75 |
| risk_score 31–60 | suspicious | ≥60 |
| risk_score ≤ 30 | undetermined | 50 |

Confidence modifiers:
- Asset criticality critical/high: +10
- Frequency ≥ 5 matches: +5

---

## Triage PATCH Request Example

```json
PATCH /admin/alerts/550e8400-e29b-41d4-a716-446655440000/triage
{
  "status": "investigating",
  "verdict": "suspicious",
  "confidence_score": 70,
  "analyst_note": "Matches Tor exit node pattern — further enrichment needed",
  "assigned_to": "analyst-uuid-here"
}
```

Response: full `AlertAdminRead` with all triage fields populated.

---

## Feedback Submission Example

```json
POST /admin/alerts/{id}/feedback
{
  "verdict": "true_positive",
  "reason": "IoC confirmed in Mandiant threat report for APT41",
  "confidence": 95,
  "notes": "Escalate to IR — client's DC server is affected"
}
```

Creates an `AlertFeedback` row and mirrors `verdict=true_positive`,
`confidence_score=95` onto the parent alert.

---

## Enrichment Context

Phase 13 adds admin-only alert enrichment routes:

- `GET /admin/alerts/{id}/enrichment`
- `POST /admin/alerts/{id}/enrichment/run`

Enrichment results can support triage decisions, but client-safe alert schemas
do not expose raw provider responses or SOC-internal enrichment evidence.

---

## Report Integration

Phase 14 report sections include alert status, verdict, confidence, and
recommended action. SOC-internal analyst notes remain admin-only and are not
included in client report responses.

---

## Client Visibility

Client alert responses exclude `analyst_note`, `false_positive_reason`, and
internal feedback records. Client evidence summaries are sanitized for
secret-looking keys before serialization.

Triage updates, notes, escalations, closures, and feedback submissions create
sanitized audit records.

Correlation-created alerts now use application-level fingerprints for
deduplication. Re-running correlation does not reset analyst triage fields on
existing alerts. See `docs/backend-deduplication.md`.

---

## Migration

Migration `20260507_0013_alert_triage` handles:
1. `ALTER TYPE alert_status_enum ADD VALUE` for new status values
2. `CREATE TYPE alert_verdict_enum`
3. `ALTER TABLE alerts ADD COLUMN` for each triage field (all nullable, idempotent)
4. `CREATE TABLE alert_feedback`
5. Index on `alerts.assigned_to` for workload queries

Requires **PostgreSQL 12+** for `ALTER TYPE … ADD VALUE` inside a transaction.

Run: `alembic -c backend/alembic.ini upgrade head`

---

## Files Added / Modified

| File | Change |
|------|--------|
| `models/enums.py` | Added `AlertStatus` values + `AlertVerdict` enum |
| `models/alert.py` | Added 10 triage fields + `assigned_to_user` / `feedback` relationships |
| `models/alert_feedback.py` | **New** — AlertFeedback ORM model |
| `models/__init__.py` | Registered `AlertFeedback`, `AlertVerdict` |
| `services/alert_triage.py` | **New** — triage service (transitions, feedback, suggestion) |
| `schemas/alert_triage.py` | **New** — `AlertAdminRead`, `AlertClientRead`, request/response schemas |
| `api/routes/alert_triage.py` | **New** — 7 triage routes |
| `api/routes/alerts.py` | Updated to use split `AlertAdminRead` / `AlertClientRead` schemas |
| `main.py` | Registered `alert_triage_router` |
| `db/migrations/versions/20260507_0013_alert_triage.py` | **New** — migration |
| `tests/test_alert_triage.py` | **New** — 37 tests |
| `docs/backend-alert-triage.md` | **New** — this document |
