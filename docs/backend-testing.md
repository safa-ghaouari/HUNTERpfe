# Backend Testing

HUNTER backend tests are split into lightweight unit tests and controlled
integration tests. The default `backend/tests/conftest.py` prepares a real
PostgreSQL test database, so pure unit tests that must not touch services
should be run with `--noconftest`.

## Current Inventory

| Area | Existing coverage | Notes |
| --- | --- | --- |
| Auth | `test_api.py`, `test_phase23_backend_unit.py` | API tests use the DB fixture; Phase 23 schema checks are pure unit tests. |
| RBAC / multi-tenant | `test_rbac_multitenant_security.py` | Uses mocks and route inspection where possible. Full route behavior still needs controlled API tests. |
| Connector CRUD | `test_connector_crud.py` | Requires database-backed route tests. |
| Connector auth / Vault safety | `test_secret_management.py`, `test_phase23_backend_unit.py` | Phase 23 adds response and connector auth sanitization checks without Vault. |
| Generic REST connector | `test_phase23_backend_unit.py` | Mocked HTTP; no provider/network calls. |
| Field mapping | `test_phase23_backend_unit.py` | Pure tests for nested extraction, transforms, and required fields. |
| Normalization / ingestion | `test_client_log_collection.py`, `test_deduplication.py` | DB-backed ingestion paths require controlled database tests. |
| Secureworks | `test_secureworks_mapping.py`, `test_secureworks_route_errors.py`, `test_phase23_backend_unit.py` | Mapping and credential failure modes are tested without real Secureworks. |
| OpenVAS | `test_phase23_backend_unit.py`, `test_vpn_connections.py` indirectly | Live OpenVAS/GVM must be integration-tested later with a scanner. |
| VPN | `test_vpn_connections.py`, `test_phase23_backend_unit.py` | Route tests need DB; schema secret-exclusion is pure unit. |
| Correlation | `test_correlation_engine.py` | Pure correlation and risk behavior already covered. |
| Risk scoring | `test_risk_scoring.py` | Pure deterministic scoring tests. |
| Alert triage | `test_alert_triage.py`, `test_phase23_backend_unit.py` | Service workflow plus client-safe schema checks. |
| MITRE | `test_mitre_mapping.py` | Automatic mapping and schema behavior. |
| Sigma | `test_sigma_backend.py` | Safe unavailable behavior and tag extraction; no Elasticsearch required. |
| Enrichment | `test_enrichment_backend.py`, `test_phase23_backend_unit.py` | Provider unavailable/not-configured behavior is mocked. |
| Reports | `test_report_workflow.py`, `test_phase23_backend_unit.py` | Review/publish logic and client-safe schema checks. |
| Audit | `test_audit_logging.py` | Sanitization and legacy wrapper behavior. |
| Health / preflight | `test_health_checks.py` | Lightweight component status aggregation. |
| Connector scheduling | `test_connector_scheduler.py` | Pure scheduling helpers and due-connector policy. |
| Deduplication | `test_deduplication.py` | Fingerprints and normalization rules. |
| Retention | `test_retention.py`, `test_phase23_backend_unit.py` | Dry-run/confirmation behavior. |
| Hunt runtime orchestration | `test_hunt_runtime.py` | Profile mapping, weight calculation, and orchestrator script import. |
| Backup / collection scheduler / NLP / source collection / TheHive / websockets | Existing targeted files | Some tests are integration-style and may require DB or configured optional dependencies. |

## Safe Lightweight Commands

Run pure unit checks without loading the PostgreSQL fixture:

```bash
python3 -m pytest --noconftest backend/tests/test_phase23_backend_unit.py backend/tests/test_hunt_runtime.py
```

Run Python syntax checks for changed backend test files:

```bash
python3 -m py_compile backend/tests/test_phase23_backend_unit.py backend/tests/test_hunt_runtime.py
```

Run a backend import or route-registration smoke check only when the local
Python environment already has the project dependencies installed. Do not use
these smoke checks as a substitute for controlled database tests.

## Controlled Integration Tests Later

The full backend suite should be run in a controlled environment with a test
PostgreSQL database and any required service mocks configured:

```bash
TEST_DATABASE_URL=postgresql+asyncpg://<USER>:<PASSWORD>@127.0.0.1:5433/hunter_test \
python3 -m pytest backend/tests
```

This command is intentionally not part of lightweight local validation because
the project-wide fixture creates and drops a PostgreSQL test database.

## External Service Strategy

External providers should be mocked in unit tests:

- Secureworks: mock credentials/client responses; never use demo fallback.
- OpenVAS: mock `python-gvm` availability and parsed findings.
- Vault: mock read/write calls and verify clean unavailable errors.
- MinIO/WeasyPrint: mock storage/PDF boundaries.
- Elasticsearch/Sigma: assert unavailable behavior when backends are missing.
- MISP/OpenCTI/TheHive/Cortex/Ollama: assert disabled/unavailable behavior unless running a controlled profile-specific integration test.

## Secret Safety

Tests should assert that API responses, errors, audit details, and provider
payloads redact keys such as `secret`, `password`, `token`, `api_key`,
`authorization`, `private_key`, `preshared`, `client_secret`, `credential`, and
`certificate`.

Never print real `.env` values in test output. Use dummy values that are clearly
non-secret, and prefer the Phase 16 sanitizer for assertions.

## Known Limitations

- Full route behavior cannot be proven without the controlled database fixture.
- Connector live runs require real credentials in Vault and should be tested per
  connector in an isolated environment.
- Docker Compose profiles, optional CTI/SOC/AI tools, and service health should
  be validated separately from lightweight unit tests.
- Retention destructive cleanup must remain dry-run first and should be tested
  against disposable data only.

See `docs/backend-runbook.md` for the controlled validation sequence and
`docs/backend-manual-review.md` for the production-readiness checklist.
