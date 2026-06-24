# HUNTER

## Overview

**HUNTER** is a Managed Security Service Provider (**MSSP**) platform that automates the threat-hunting workflow a SOC analyst would otherwise run manually across many tools and clients. It collects global cyber-threat intelligence from the open internet, extracts and classifies indicators of compromise with NLP, connects to each client's security stack, and correlates external threats against activity inside the client's environment.

The result is a set of explainable, prioritized findings that can be packaged into reviewable PDF reports.

The platform is multi-tenant by design:

- **SOC operators** manage every client, environment, connector, and hunt.
- **Client users** see only their own published reports, alerts, and recommendations—never connector secrets, internal notes, or unpublished data.

## Key Features

- **CTI / OSINT collection** — Automated ingestion from RSS/Atom feeds, Abuse.ch, AlienVault OTX, CIRCL CVE feed, CISA KEV, and MISP, scheduled with Celery Beat.
- **NLP-driven IoC extraction** — Extracts IPs, domains, URLs, file hashes, and CVE IDs from unstructured threat reports, then classifies and clusters them with spaCy NER, transformer classification, and K-means.
- **Universal connector framework** — A pluggable Adapter/Factory architecture for client security tools, normalized into a common internal schema.
- **Correlation engine** — Matches collected IoCs against client telemetry and known-exploited CVEs against client assets, producing deterministic risk scores with explainable reasons.
- **Alert triage** — Enables analysts to investigate, classify, escalate, and close alerts with a complete audit trail.
- **MITRE ATT&CK + Sigma** — Provides technique mapping and a bundled Sigma rule pack executed against the search backend.
- **RAG-backed SOC assistant** — An in-app chat assistant grounded in platform data using pgvector, sentence-transformer embeddings, and a Groq / Llama 3.3 backend.
- **Report lifecycle** — Supports generation, SOC review, and explicit publishing, with client-safe rendering and WeasyPrint PDF output.
- **Secrets & audit** — Protects connector credentials with HashiCorp Vault and supports Casbin RBAC with full operational audit logging.

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | FastAPI, SQLAlchemy 2.0 (async), Celery, Redis, Casbin RBAC |
| **Datastores** | PostgreSQL + pgvector, Elasticsearch, MinIO, HashiCorp Vault |
| **AI / NLP** | spaCy, transformers, sentence-transformers, RAG (Groq / Llama 3.3) |
| **Detection** | pySigma, MITRE ATT&CK mapping |
| **Frontend** | React 18, MUI, Recharts |
| **Infrastructure** | Docker Compose, Nginx |
