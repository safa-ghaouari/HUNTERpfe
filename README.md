Overview

HUNTER is a Managed Security Service Provider (MSSP) platform that automates the threat-hunting workflow a SOC analyst would otherwise run by hand across many tools and many clients. It pulls global cyber threat intelligence from the open internet, extracts and classifies indicators of compromise with NLP, connects to each client's security stack, and correlates external threats against what is actually happening inside the client's environment — surfacing explainable, prioritized findings and packaging them into reviewable PDF reports.

The platform is multi-tenant by design: SOC operators manage every client, environment, connector, and hunt, while each client user sees only their own published reports, alerts, and recommendations — never connector secrets, internal notes, or unpublished data.


Key Features


CTI / OSINT collection — automated ingestion from RSS/Atom feeds, Abuse.ch, AlienVault OTX, CIRCL CVE feed, CISA KEV, and MISP, scheduled via Celery beat.
NLP-driven IoC extraction — pulls IPs, domains, URLs, file hashes, and CVE IDs from unstructured threat reports, then classifies and clusters them (spaCy NER, transformer classification, K-means).
Universal connector framework — a pluggable Adapter/Factory architecture for client security tools with normalization into a common internal schema.
Correlation engine — matches collected IoCs against client telemetry, and known-exploited CVEs against client assets, producing deterministic risk scores with explainable reasons.
Alert triage — analysts investigate, classify, escalate, and close alerts with a full audit trail.
MITRE ATT&CK + Sigma — technique mapping and a bundled Sigma rule pack executed against the search backend.
RAG-backed SOC assistant — an in-app chat assistant grounded in platform data (pgvector + sentence-transformers embeddings, Groq / Llama 3.3 backend).
Report lifecycle — generate → SOC review → explicit publish, with client-safe rendering and WeasyPrint PDF output.
Secrets & audit — HashiCorp Vault for connector credentials, Casbin RBAC, and full operational audit logging.



Tech Stack

LayerTechnologiesBackendFastAPI, SQLAlchemy 2.0 (async), Celery + Redis, Casbin RBACDatastoresPostgreSQL + pgvector, Elasticsearch, MinIO, HashiCorp VaultAI / NLPspaCy, transformers, sentence-transformers, RAG (Groq / Llama 3.3)DetectionpySigma, MITRE ATT&CK mappingFrontendReact 18, MUI, RechartsInfraDocker Compose, Nginx
