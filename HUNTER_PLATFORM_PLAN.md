# HUNTER Platform — Full Architecture & Component Plan

---

## 1. What This Platform Does (Big Picture)

HUNTER is an MSSP (Managed Security Service Provider) platform. The job is:

1. **Collect** cyber threat intelligence from the internet (feeds, CVEs, malware reports)
2. **Extract & classify** indicators of compromise (IoCs) from that data using NLP
3. **Integrate** each client's security platform (Secureworks, Wazuh, Fortinet, etc.) via API
4. **Pull** that client's alerts and logs
5. **Correlate** — match global threat intel against what's happening in the client's environment
6. **Hunt** — launch targeted searches inside the client's environment for specific threats
7. **Report** — produce a PDF report with findings, matched IoCs, MITRE techniques, and recommendations

---

## 2. Full Data Flow

```
INTERNET FEEDS                    CLIENT ENVIRONMENT
─────────────                    ──────────────────
RSS/Atom articles      ──┐       Secureworks Taegis XDR ──┐
Abuse.ch (malware)     ──┤       Wazuh SIEM              ──┤
OTX (AlienVault)       ──┤       Fortinet firewall        ──┤
CIRCL CVE feed         ──┤       OpenVAS scanner          ──┤
CISA KEV               ──┤       Generic (REST/Syslog/CSV)──┘
MISP events            ──┘                |
         |                               |
         ▼                               ▼
  [COLLECTION]                    [CONNECTOR PULL]
  source_collection.py            connectors/builtin/
  Celery beat every 60s           collect_alerts / collect_logs
         |                               |
         ▼                               ▼
  [EXTRACTION]                    [NORMALIZATION]
  ioc_extraction.py               connectors/normalization.py
  Extract: IPs, domains,          Normalize to common schema
  URLs, hashes, CVE IDs           (NormalizedEvent, Asset, Vuln)
         |                               |
         ▼                               |
  [NLP CLASSIFICATION]                   |
  nlp_ner.py      → spaCy NER           |
  nlp_classifier.py → SecBERT           |
  nlp_clustering.py → K-means           |
  Stored in: threats table              |
         |                               |
         └──────────────┬────────────────┘
                        ▼
                 [CORRELATION ENGINE]
                 correlation/engine.py
                 
                 Matcher 1: IoC vs Client Events
                 → Does client have traffic to known bad IP?
                 → Did client download a known malware hash?
                 
                 Matcher 2: CVE vs Client Assets
                 → Is client running software with active exploit?
                 
                 Matcher 3: Sigma rules vs Client Logs
                 → Did client logs match LSASS dump / lateral movement?
                 
                        |
                        ▼
                  [THREAT HUNTING]
                  hunting_runner.py (6-phase pipeline)
                  Phase 1: Collect from selected sources
                  Phase 2: Extract IoCs
                  Phase 3: Run NLP
                  Phase 4: Correlate vs client
                  Phase 5: Score risk
                  Phase 6: Generate report
                        |
                        ▼
                  [ENRICHMENT]
                  enrichment_service.py
                  → VirusTotal: file/IP/URL reputation
                  → Shodan: open ports, banners
                  → AbuseIPDB: IP abuse score
                        |
                        ▼
                  [REPORT GENERATION]
                  report_builder.py
                  Jinja2 template → WeasyPrint → PDF
                  Stored in MinIO (object storage)
```

---

## 3. Docker Services — What Each One Does & Whether You Need It

### CORE (always running — never remove these)

| Service | Image | Purpose | Can Remove? |
|---|---|---|---|
| **postgres** | postgres:15 | Main database: all clients, users, IoCs, hunts, alerts, reports | NO |
| **redis** | redis:7 | Message broker for Celery tasks + caching | NO |
| **minio** | minio/minio | Object storage for PDF reports, backups | NO |
| **vault** | custom | Stores API keys and client secrets securely | NO |
| **backend** | custom FastAPI | The entire backend API (20 route files) | NO |
| **frontend** | custom React | Admin portal + client portal | NO |
| **postgres-backup** | postgres-backup-local | Daily automatic DB backups | NO (data safety) |

---

### PROFILE: worker (need for production async tasks)

| Service | Purpose | Can Remove? |
|---|---|---|
| **celery-worker** | Runs all background jobs: hunt execution, collection, report generation, Sigma scans | NO for production — without this, hunts and collection don't run |
| **celery-beat** | Cron scheduler: triggers collection every 60s, daily scans, retention cleanup | NO for production |

> Without `--profile worker`, all hunting and collection must be triggered manually via API.

---

### PROFILE: search (log ingestion pipeline)

| Service | Purpose | Can Remove? |
|---|---|---|
| **elasticsearch** | Stores client logs. Sigma rules run queries against it. | NEEDED if you want Sigma rule detection |
| **logstash** | Receives logs from clients via Beats (port 5044), Syslog (5514), HTTP push (8088). Parses + sends to Elasticsearch | NEEDED for log ingestion |
| **kibana** | Visual log explorer UI | YES — optional, only for analysts. Elasticsearch + Logstash still work without it. Saves ~512MB RAM |

---

### PROFILE: cti (threat intelligence platform — HEAVY)

| Service | Purpose | Can Remove? |
|---|---|---|
| **misp_db** (MariaDB) | MISP's database | YES — if you remove MISP |
| **misp** | Community threat sharing platform. Structured threat events and IoCs | YES — Hunter already collects IoCs from OTX, Abuse.ch, CIRCL directly. MISP adds quality but is heavy (~300MB) |
| **rabbitmq** | Message queue — only used by OpenCTI | YES — if you remove OpenCTI |
| **opencti** | STIX2 threat intelligence graph. Aggregates MISP events, visualizes threat actor TTPs | YES — very heavy (needs ES + Redis + RabbitMQ + MinIO). Hunter has its own IoC/threat database already |
| **connector-misp** | Syncs MISP events into OpenCTI | YES — if you remove either MISP or OpenCTI |

> Removing the entire `cti` profile saves ~2-3GB RAM.

---

### PROFILE: soc (case management + SOAR — VERY HEAVY)

| Service | Purpose | Can Remove? |
|---|---|---|
| **cassandra** | TheHive's database | YES — if you remove TheHive |
| **thehive** | Case/incident management. When Hunter creates an alert, TheHive opens a case | YES — Community Edition only supports 1 org (1 client), which is useless for MSSP. **Remove until you buy Pro license** |
| **cortex** | IoC analyzer. Runs VirusTotal, Shodan, AbuseIPDB analyzers as Docker jobs | **YES — REMOVE IT.** See Section 4 |
| **docker-socket-proxy** | Gives Cortex and Shuffle safe Docker access to spawn analyzer containers | YES — if you remove both Cortex and Shuffle |
| **mitre-navigator** | Visual MITRE ATT&CK matrix UI | YES — Hunter's backend already maps techniques. MITRE navigator is also free online |
| **shuffle-opensearch** | OpenSearch database used by Shuffle SOAR | YES — if you remove Shuffle |
| **shuffle-backend** | Shuffle SOAR engine: runs playbooks | YES — see Shuffle note below |
| **shuffle-orborus** | Shuffle worker orchestrator | YES — if removing Shuffle |
| **shuffle-frontend** | Shuffle UI for building playbooks | YES — if removing Shuffle |

> **Shuffle note**: Shuffle provides visual automation playbooks (alert → enrich → notify). All of this can also be done in Celery tasks directly. Shuffle is 4 containers (~1.5GB). Remove if you want a lighter stack.

---

### PROFILE: ai (local LLM)

| Service | Purpose | Can Remove? |
|---|---|---|
| **ollama** | Local LLM (llama3.2). Used by `llm_rag.py` for natural language threat queries | YES — the backend gracefully handles Ollama being unavailable. Heavy (4-8GB for model). Keep only if you have GPU |

---

### PROFILE: monitoring

| Service | Purpose | Can Remove? |
|---|---|---|
| **prometheus** | Scrapes metrics from all services | YES — optional observability |
| **grafana** | Dashboards for platform metrics | YES — optional |
| **postgres-exporter** | Exposes PostgreSQL metrics to Prometheus | YES |
| **redis-exporter** | Exposes Redis metrics | YES |
| **elasticsearch-exporter** | Exposes ES metrics | YES |
| **cadvisor** | Container resource metrics | YES |
| **node-exporter** | Host OS metrics | YES |

---

### PROFILE: vpn

| Service | Purpose | Can Remove? |
|---|---|---|
| **wireguard** | VPN server for clients who connect their on-prem environment via VPN | YES — only needed if clients use VPN access method for their connectors |

---

### PROFILE: proxy

| Service | Purpose | Can Remove? |
|---|---|---|
| **nginx** | Reverse proxy with ModSecurity WAF. Terminates TLS. Exposes port 80/443 | NEEDED for production |

---

## 4. Cortex — Why Remove It

**What Cortex does:**
- Cortex is an analysis platform that runs "analyzers" as Docker containers.
- Configured analyzers: `VirusTotal_GetReport_3_1`, `Shodan_Host_1_0`, `AbuseIPDB_2_0`
- Hunter submits an IoC (IP, hash, domain) to Cortex, Cortex spawns a Docker container, runs the analyzer, returns results.

**Why you don't need it:**
Hunter already calls those same APIs **directly** in:
- `backend/services/enrichment_service.py` — calls VirusTotal, Shodan, AbuseIPDB directly via HTTP
- `backend/api/routes/enrichment.py` — API endpoint for enrichment

Cortex just adds:
- 1 extra container (~512MB RAM)
- Docker socket proxy container
- Job queue overhead
- Analyzer Docker images pulled on demand

**What you lose by removing it:**
- The `cortex_enabled` flag in config becomes unused
- TheHive loses its analyzer integration (but TheHive is also being removed)
- `backend/integrations/cortex_client.py` becomes dead code

**How to remove it:**
1. Set `CORTEX_ENABLED=false` in `.env` (already the default)
2. Remove `cortex` and `docker-socket-proxy` services from `docker-compose.yml` (if Shuffle is also removed)
3. Delete `cortex/application.conf` and `scripts/setup_cortex.py`
4. Remove `cortex_url` and `cortex_enabled` from `config.py`
5. Delete `backend/integrations/cortex_client.py`

---

## 5. External APIs Integrated

### Threat Intelligence (global feeds)

| API | What it provides | Used in |
|---|---|---|
| **OTX (AlienVault)** | IoC pulses: IPs, domains, hashes, CVEs linked to threat actors | `source_collection.py` |
| **Abuse.ch** (MalwareBazaar, URLhaus, ThreatFox) | Active malware samples, C2 URLs, botnet IPs | `source_collection.py` |
| **CIRCL CVE** | CVE vulnerability data feed | `source_collection.py` |
| **CISA KEV** | CISA's Known Exploited Vulnerabilities list | `backend/services/cisa_kev.py` |
| **RSS/Atom feeds** | Security blog articles, vendor advisories, news | `source_collection.py` |

### Enrichment APIs (IoC reputation)

| API | What it provides | Used in |
|---|---|---|
| **VirusTotal** | File/URL/IP/domain reputation, detections | `enrichment_service.py` |
| **Shodan** | Open ports, banners, technologies for IPs | `enrichment_service.py` |
| **AbuseIPDB** | IP abuse confidence score | `enrichment_service.py` |

### Client Platform APIs (one per client)

| Platform | Protocol | What Hunter pulls | Used in |
|---|---|---|---|
| **Secureworks Taegis XDR** | GraphQL over HTTPS | Alerts, investigations, asset entities | `connectors/builtin/secureworks.py` |
| **OpenVAS / Greenbone** | GVM XML protocol | Vulnerability scan results | `connectors/builtin/openvas.py` |
| **Wazuh SIEM** | REST API | SIEM alerts | `connectors/builtin/wazuh.py` |
| **Fortinet FortiGate** | REST API | Firewall logs, UTM events | `connectors/builtin/fortinet.py` |
| **Generic REST API** | Configurable REST | Any JSON endpoint | `connectors/generic/rest_api.py` |
| **Syslog** | UDP/TCP 514 | Raw syslog events | `connectors/generic/syslog.py` |
| **Webhook** | HTTP POST | Any webhook payload | `connectors/generic/webhook.py` |
| **CSV/JSON upload** | File upload | Bulk log/alert import | `connectors/generic/csv_upload.py` |

### Internal Platform APIs (your own services)

| Service | API type | Used for |
|---|---|---|
| **MISP** | REST | Read structured threat events + IoCs |
| **OpenCTI** | GraphQL (STIX2) | Read threat actors, TTPs, relationships |
| **TheHive** | REST | Create cases when correlation finds a hit |
| **Cortex** | REST | Submit IoC for analysis (to be removed) |
| **Shuffle** | REST | Trigger SOAR playbooks |
| **Elasticsearch** | REST | Store + search client logs; run Sigma queries |
| **Vault** | REST | Read/write client API credentials securely |
| **MinIO** | S3-compatible REST | Store + retrieve PDF reports |
| **Ollama** | REST | LLM inference for threat summarization |

---

## 6. Backend Route Files (what each API endpoint covers)

| Route file | Prefix | Purpose |
|---|---|---|
| `auth.py` | `/auth` | Login, token refresh, password change |
| `clients.py` | `/admin/clients` | Create/manage clients, TheHive provisioning |
| `client_integrations.py` | `/admin/clients/{id}/integrations` | Manage client connectors |
| `client_assets.py` | `/admin/clients/{id}/assets` | Client asset inventory |
| `client_logs.py` | `/admin/clients/{id}/logs` | View normalized logs |
| `connectors.py` | `/admin/connectors` | Connector templates + instances |
| `hunting.py` | `/admin/hunting` | Create + manage hunt jobs |
| `collections.py` | `/admin/collections` | Threat intel collection runs |
| `sources.py` | `/admin/sources` | Feed source management |
| `iocs.py` | `/admin/iocs` | IoC database |
| `mitre.py` | `/admin/mitre` | MITRE technique mapping |
| `correlation.py` | `/admin/correlation` | Correlation run results |
| `enrichment.py` | `/admin/enrichment` | IoC enrichment requests |
| `alerts.py` | `/admin/alerts` | Alert management |
| `alert_triage.py` | `/admin/triage` | Alert triage workflow |
| `reports.py` | `/admin/reports` | Report CRUD + PDF download |
| `platform.py` | `/admin/platform` | Platform-wide settings |
| `health.py` | `/health` | Service health checks |
| `secureworks.py` | `/admin/secureworks` | Secureworks-specific operations |
| `openvas.py` | `/admin/openvas` | OpenVAS scan management |
| `sigma.py` | `/admin/sigma` | Sigma rule management + execution |
| `dashboards.py` | `/admin/dashboards` | Dashboard metrics |
| `audit_logs.py` | `/admin/audit` | Audit trail |
| `notifications.py` | `/admin/notifications` | Alert notifications |
| `retention.py` | `/admin/retention` | Data retention policies |
| `ingestion.py` | `/ingestion` | Log push endpoint |
| `vpn.py` | `/admin/vpn` | WireGuard VPN management |
| `redirection.py` | `/admin/redirection` | Threat redirection/blocking |
| `attack_navigator.py` | `/admin/attack-navigator` | MITRE navigator data |
| `agent_config.py` | `/admin/agent` | Client agent configuration |

---

## 7. Minimum Viable Stack (Recommended Lean Setup)

If you want to run HUNTER with minimum resource usage but full hunting capability:

```bash
# Always on
docker compose up -d

# Add worker for background jobs (hunting, collection)
docker compose --profile worker up -d

# Add log ingestion + Sigma detection
docker compose --profile search up -d

# Add reverse proxy for production
docker compose --profile proxy up -d
```

**What this runs (~8 containers, ~3GB RAM):**
- postgres, redis, minio, vault, backend, frontend, postgres-backup
- celery-worker, celery-beat
- elasticsearch, logstash
- nginx

**Full capability maintained:**
- Threat intel collection ✅
- IoC extraction + NLP ✅
- Client connectors (Secureworks, Wazuh, Fortinet, OpenVAS) ✅
- Sigma rule detection ✅
- Correlation engine ✅
- Enrichment (VirusTotal, Shodan, AbuseIPDB) ✅
- Hunting jobs ✅
- PDF reports ✅

**What you skip:**
- Cortex (redundant — enrichment already done directly) ✅ REMOVE
- TheHive (blocked by license anyway) ✅ REMOVE
- Cassandra (needed only for TheHive) ✅ REMOVE
- OpenCTI + RabbitMQ (heavy, duplicates your IoC DB) ✅ REMOVE or keep for CTI analysts
- MISP (keep if you want structured threat sharing with partners; remove if not)
- Shuffle (keep if you want visual SOAR playbooks; otherwise Celery handles automation)
- Ollama (keep only if GPU available)
- Kibana (keep for log analysts, remove to save RAM)
- Monitoring stack (keep for production ops visibility)
- MITRE Navigator (nice UI but not required)

---

## 8. What Is Actually Missing (Gaps vs Your Vision)

### Gap 1 — Hypothesis-First Hunting
Currently a hunt is started with free text (`seed_text`, `theme`).
Your vision: define a structured hypothesis — "I suspect FTP brute force (T1110) on client X" — and the platform finds evidence.
**Not yet built:** `HuntHypothesis` model linking attack name + MITRE technique + observable type.

### Gap 2 — Alert → Auto-Hunt Trigger
When Secureworks sends an alert about AnyDesk or FTP, nothing automatically launches a hunt.
**Not yet built:** alert triage rule engine — "if alert title contains X → dispatch hunt for X".

### Gap 3 — Multi-Platform Query Translator
Your clearest requirement: each platform has its own query syntax. When you hunt for FTP on a Secureworks client, generate a Secureworks GraphQL query. For a Wazuh client, generate a different syntax.
**Partially built:** Sigma → Lucene exists. Secureworks uses hardcoded GraphQL templates.
**Not yet built:** `build_hunt_query(hypothesis, platform)` → platform-native query string for each connector.

---

## 9. Services to Remove (Summary)

| Service | Reason | RAM saved |
|---|---|---|
| **Cortex** | Enrichment already done directly via VT/Shodan/AbuseIPDB APIs | ~512MB |
| **TheHive + Cassandra** | Community Edition = 1 org only, useless for MSSP | ~1GB |
| **OpenCTI + RabbitMQ** | Hunter has its own IoC DB; OpenCTI duplicates it at high cost | ~1.5GB |
| **MISP + MISP_DB** | IoCs collected directly from OTX/Abuse.ch/CIRCL already | ~500MB |
| **Shuffle (4 containers)** | Automation can be Celery tasks; 4 containers is heavy | ~1.5GB |
| **Ollama** | Only useful with GPU; falls back gracefully | ~4-8GB |
| **Kibana** | Optional analyst tool, not needed for hunting pipeline | ~512MB |
| **MITRE Navigator** | Available online; Hunter backend maps techniques already | ~50MB |

**Total potential saving: ~10GB RAM** (Ollama alone is 4-8GB, skip if no GPU)
