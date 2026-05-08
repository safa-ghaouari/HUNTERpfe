# HUNTER Backend Reports

Phase 14 adds SOC review and client publishing controls to the existing PDF
report pipeline. Existing PDF generation through WeasyPrint and MinIO remains
intact.

## Lifecycle

Report generation and SOC/client publication are separate:

| Layer | Field | Values |
|-------|-------|--------|
| PDF generation | `status` | `generating`, `ready`, `failed` |
| SOC review | `review_status` | `draft`, `generated`, `reviewed_by_soc`, `published_to_client`, `archived` |
| Client visibility | `published_to_client` | `true`, `false` |

Reports are not visible to client routes until `published_to_client=true`.

## Review And Publish Workflow

1. A report is created by the existing hunt/report generation flow.
2. PDF generation uploads the file to MinIO and sets `status=ready`.
3. HUNTER builds structured report sections and sets `review_status=generated`.
4. A SOC analyst reviews the report through:
   - `PATCH /admin/reports/{report_id}/review`
5. A SOC analyst publishes the report through:
   - `POST /admin/reports/{report_id}/publish`
6. Clients can list, view, and download only published reports.
7. A SOC analyst can archive a report through:
   - `POST /admin/reports/{report_id}/archive`

Publishing requires a ready PDF object. If the PDF file is not ready, the API
returns a clean conflict response instead of exposing a draft.

## Admin Routes

| Method | Path |
|--------|------|
| GET | `/admin/reports` |
| GET | `/admin/reports/{report_id}` |
| POST | `/admin/reports/{report_id}/generate` |
| PATCH | `/admin/reports/{report_id}/review` |
| POST | `/admin/reports/{report_id}/publish` |
| POST | `/admin/reports/{report_id}/archive` |
| GET | `/admin/reports/{report_id}/download` |

Admin schemas include review metadata such as `review_notes`, `reviewed_by`,
`published_by`, `minio_object_key`, and structured sections.

## Client Routes

| Method | Path |
|--------|------|
| GET | `/client/reports` |
| GET | `/client/reports/{report_id}` |
| GET | `/client/reports/{report_id}/download` |

Client routes always filter by authenticated `client_id` and
`published_to_client=true`; archived reports are also hidden. A client receives
`404 Report not found` for another tenant's report or any unpublished report.

Client schemas exclude:

- SOC review notes
- `reviewed_by`
- `published_by`
- MinIO object keys
- raw provider responses
- storage credentials

## Structured Report Sections

The backend stores structured `report_sections` in PostgreSQL JSONB. The report
builder produces:

1. Executive summary
2. Hunt scope
3. Threat summary
4. IoCs detected
5. Correlation results
6. Impacted assets
7. Risk score breakdown
8. Alert triage
9. MITRE ATT&CK mapping
10. Sigma evidence
11. Enrichment summary
12. Recommendations
13. Appendix

Missing optional data creates an empty section. The builder does not fake
findings, Sigma matches, enrichment verdicts, or MITRE mappings.

## Integrations

Reports are client-scoped and can include:

- Correlation findings with risk scores, severity, frequency, and
  recommendations.
- Alert triage status, verdict, confidence, and recommended action.
- MITRE ATT&CK mappings for alerts and correlation findings.
- Sigma matches if Phase 12 execution produced stored `SigmaMatch` rows.
- Enrichment summaries from Phase 13 without raw provider responses.
- Impacted assets and linked vulnerability findings.

Private analyst notes are not included in client report responses.

## PDF And MinIO

Existing WeasyPrint and MinIO behavior is preserved:

- PDFs are rendered by `backend/tasks/report_gen.py`.
- PDFs are uploaded to MinIO under the existing object key pattern.
- Download routes stream bytes through the backend after RBAC/tenant checks.
- MinIO credentials are never returned in API responses.
- If MinIO is unavailable, download/generation returns a clean backend error.

The new structured sections are stored as metadata. The existing HTML template
still controls the PDF layout. Updating the template to render every new
section can be done later without changing the review/publish workflow.

## RBAC Rules

- SOC admin can list and view all report lifecycle states.
- Client users can only list, view, or download their own published reports.
- Archived reports are removed from client visibility.
- Download checks both ownership and publication state.
- Report generation queries only the report's `client_id`.
- Generate, review, publish, archive, and download actions create sanitized
  audit records.
- Retention dry-runs may count old archived reports, but reports and MinIO
  objects are not deleted automatically by the Phase 21 retention service.

## Known Limitations

1. The current PDF template does not yet render every Phase 14 structured
   section, although the metadata is stored and returned through APIs.
2. `POST /admin/reports/{id}/generate` can rebuild sections without regenerating
   the PDF. PDF regeneration remains optional because it depends on WeasyPrint
   and MinIO availability.
3. Client-facing report editing is intentionally not implemented.

See `docs/backend-api-index.md` for frontend route wiring and
`docs/backend-manual-review.md` for PDF/template follow-up items.
