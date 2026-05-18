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
