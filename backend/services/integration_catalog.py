"""Platform integration catalog — defines every supported third-party platform.

Each entry describes what the client must supply to connect their tool:
  - config_fields  → non-secret settings stored in the integration JSONB column
  - secret_fields  → credentials stored in Vault only, never returned by API
"""

from __future__ import annotations

PLATFORM_CATALOG: dict[str, dict] = {
    "secureworks": {
        "display_name": "Secureworks Taegis XDR",
        "category": "xdr",
        "description": "Secureworks Taegis XDR — extended detection and response with managed threat hunting.",
        "config_fields": [
            {"key": "region", "label": "Region", "type": "select",
             "options": ["US1", "US2", "US3", "EU1", "EU2"], "required": False,
             "help_text": "Optional — leave blank and Hunter will auto-detect on Test Connection by trying each region."},
            {"key": "tenant_id", "label": "Tenant ID", "type": "text", "required": True,
             "placeholder": "e.g. 12345",
             "help_text": "Numeric Taegis tenant ID — required to scope GraphQL queries to the right customer."},
            {"key": "api_base_url", "label": "Custom API URL", "type": "url", "required": False,
             "placeholder": "Leave blank unless on-prem / private cloud Taegis",
             "help_text": "Leave EMPTY for normal Taegis tenants — the region picker sets the right URL automatically."},
        ],
        "secret_fields": [
            {"key": "client_id", "label": "Client ID", "type": "text", "required": True},
            {"key": "client_secret", "label": "Client Secret", "type": "password", "required": True},
        ],
    },
    "openvas": {
        "display_name": "OpenVAS / Greenbone",
        "category": "vulnerability_scanner",
        "description": "Greenbone OpenVAS vulnerability scanner — continuous network and host vulnerability assessment.",
        "config_fields": [
            {"key": "url", "label": "Scanner URL", "type": "text", "required": True,
             "placeholder": "https://openvas.internal:9390"},
        ],
        "secret_fields": [
            {"key": "username", "label": "Username", "type": "text", "required": True},
            {"key": "password", "label": "Password", "type": "password", "required": True},
        ],
    },
    "wazuh": {
        "display_name": "Wazuh SIEM",
        "category": "siem",
        "description": "Wazuh open-source security monitoring — SIEM, XDR, and compliance in one platform.",
        "config_fields": [
            {"key": "url", "label": "Manager API URL", "type": "text", "required": True,
             "placeholder": "https://wazuh.internal:55000",
             "help_text": "Wazuh management API (port 55000) — used for agents/assets."},
            {"key": "indexer_url", "label": "Indexer URL", "type": "text", "required": True,
             "placeholder": "https://wazuh.internal:9200",
             "help_text": "Wazuh Indexer / OpenSearch (port 9200) — this is where alerts live and where hunts read them."},
            {"key": "verify_tls", "label": "Verify TLS Certificate", "type": "boolean",
             "required": False, "default": True,
             "help_text": "Disable only if your server uses a self-signed certificate."},
        ],
        "secret_fields": [
            {"key": "username", "label": "API Username", "type": "text", "required": True,
             "help_text": "Wazuh management API user (e.g. wazuh-wui)."},
            {"key": "password", "label": "API Password", "type": "password", "required": True},
            {"key": "indexer_username", "label": "Indexer Username", "type": "text", "required": False,
             "help_text": "Wazuh Indexer / OpenSearch user (e.g. admin). Defaults to the API username if left blank."},
            {"key": "indexer_password", "label": "Indexer Password", "type": "password", "required": False},
        ],
    },
    "fortinet": {
        "display_name": "Fortinet FortiGate",
        "category": "firewall",
        "description": "Fortinet FortiGate next-generation firewall — Hunter collects traffic logs and security events for correlation and hunting.",
        "config_fields": [
            {"key": "url", "label": "FortiGate URL", "type": "text", "required": True,
             "placeholder": "https://fortigate.client.local"},
            {"key": "verify_tls", "label": "Verify TLS Certificate", "type": "boolean",
             "required": False, "default": True,
             "help_text": "Disable only if your server uses a self-signed certificate."},
        ],
        "secret_fields": [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True},
        ],
    },
    "elastic": {
        "display_name": "Elastic SIEM",
        "category": "siem",
        "description": "Elastic Security — log analytics, threat detection, and SIEM built on Elasticsearch.",
        "config_fields": [
            {"key": "url", "label": "Elasticsearch URL", "type": "text", "required": True,
             "placeholder": "https://elastic.internal:9200"},
            {"key": "index_pattern", "label": "Index Pattern", "type": "text", "required": False,
             "placeholder": "logs-*"},
            {"key": "verify_ssl", "label": "Verify TLS", "type": "boolean", "required": False},
        ],
        "secret_fields": [
            {"key": "api_key", "label": "API Key", "type": "password", "required": False},
            {"key": "username", "label": "Username (basic auth)", "type": "text", "required": False},
            {"key": "password", "label": "Password (basic auth)", "type": "password", "required": False},
        ],
    },
    "splunk": {
        "display_name": "Splunk",
        "category": "siem",
        "description": "Splunk Security — data platform for security operations, threat intelligence, and compliance.",
        "config_fields": [
            {"key": "url", "label": "Splunk URL", "type": "text", "required": True,
             "placeholder": "https://splunk.internal:8089"},
            {"key": "verify_ssl", "label": "Verify TLS", "type": "boolean", "required": False},
        ],
        "secret_fields": [
            {"key": "api_token", "label": "API Token", "type": "password", "required": False},
            {"key": "username", "label": "Username", "type": "text", "required": False},
            {"key": "password", "label": "Password", "type": "password", "required": False},
        ],
    },
    "microsoft_sentinel": {
        "display_name": "Microsoft Sentinel",
        "category": "siem",
        "description": "Microsoft Azure Sentinel — cloud-native SIEM and SOAR with AI-driven threat intelligence.",
        "config_fields": [
            {"key": "workspace_id", "label": "Workspace ID", "type": "text", "required": True},
            {"key": "subscription_id", "label": "Subscription ID", "type": "text", "required": True},
            {"key": "resource_group", "label": "Resource Group", "type": "text", "required": True},
            {"key": "tenant_id", "label": "Tenant ID", "type": "text", "required": True},
        ],
        "secret_fields": [
            {"key": "client_id", "label": "App Client ID", "type": "text", "required": True},
            {"key": "client_secret", "label": "App Client Secret", "type": "password", "required": True},
        ],
    },
    "crowdstrike": {
        "display_name": "CrowdStrike Falcon",
        "category": "edr",
        "description": "CrowdStrike Falcon — AI-powered endpoint protection, detection, and response platform.",
        "config_fields": [
            {"key": "cloud_region", "label": "Cloud Region", "type": "select",
             "options": ["us-1", "us-2", "eu-1", "us-gov-1"], "required": False},
        ],
        "secret_fields": [
            {"key": "client_id", "label": "API Client ID", "type": "text", "required": True},
            {"key": "client_secret", "label": "API Client Secret", "type": "password", "required": True},
        ],
    },
    "sentinelone": {
        "display_name": "SentinelOne",
        "category": "edr",
        "description": "SentinelOne Singularity — autonomous endpoint protection and threat hunting platform.",
        "config_fields": [
            {"key": "base_url", "label": "Console URL", "type": "text", "required": True,
             "placeholder": "https://yourinstance.sentinelone.net"},
            {"key": "account_id", "label": "Account ID", "type": "text", "required": False},
        ],
        "secret_fields": [
            {"key": "api_token", "label": "API Token", "type": "password", "required": True},
        ],
    },
}


def get_platform(platform: str) -> dict | None:
    return PLATFORM_CATALOG.get(platform)


def list_platforms() -> list[dict]:
    return [{"platform": k, **v} for k, v in PLATFORM_CATALOG.items()]
