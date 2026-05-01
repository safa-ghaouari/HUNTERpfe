# HUNTER Architecture

## Purpose

HUNTER is an automated threat-hunting platform for SOC and MSSP operations. It collects threat intelligence, extracts indicators, correlates them with client telemetry, promotes detections to alerts/cases, and produces client-ready PDF reports.

## Runtime Layers

1. Collection
   - RSS feeds through Feedparser and article extraction.
   - CIRCL public MISP feed.
   - AlienVault OTX and Abuse.ch URLhaus when API keys are configured.
   - Secureworks/OpenVAS/client log collection through client-scoped sources.

2. Analysis
   - IoC extraction.
   - NLP classification/entity extraction.
   - Clustering and summarization.
   - Optional local LLM/RAG through Ollama.

3. Storage and Correlation
   - PostgreSQL for platform state.
   - Elasticsearch for indexed client logs and searchable telemetry.
   - MinIO for reports.
   - Redis/Celery for async orchestration.

4. Response and Case Management
   - TheHive case creation.
   - Cortex enrichment client support.
   - Optional Shuffle SOAR profile for playbook automation.

5. Presentation and Operations
   - React frontend in `frontend/`.
   - FastAPI REST/WebSocket API in `backend/`.
   - Nginx reverse proxy and ModSecurity.
   - Prometheus and provisioned Grafana dashboards.
   - MITRE ATT&CK Navigator container.
   - Optional WireGuard profile for client VPN access.

## Docker Services

Core services start with:

```powershell
docker compose up -d --build
```

Optional services:

```powershell
docker compose --profile soar up -d
docker compose --profile vpn up -d wireguard
```

## Supported Frontend

`frontend/` is the production React SPA. It contains:

- Admin portal
- Client portal
- Source, client, hunt, alert, IoC, report, and platform views
- Live backend authentication
- Platform health based on `/admin/platform/health`

The previous `HUNTERFRONTEND/` prototype has been removed to avoid duplicate UI ownership.

## Operational Notes

- Set `SEED_DEFAULT_SOURCES=true` to auto-create real public feeds.
- Set `OTX_API_KEY` and `ABUSE_CH_AUTH_KEY` to activate the authenticated feeds.
- Run a full hunt with a selected client to generate a PDF report.
- Configure real MISP/OpenCTI/TheHive keys before using production intelligence sync and case workflows.
