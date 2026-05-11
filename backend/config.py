from functools import cached_property
from urllib.parse import urlparse

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_SECUREWORKS_REGIONS = {
    "US1": "https://api.ctpx.secureworks.com",
    "US2": "https://api.delta.taegis.secureworks.com",
    "US3": "https://api.foxtrot.taegis.secureworks.com",
    "EU1": "https://api.echo.taegis.secureworks.com",
    "EU2": "https://api.golf.taegis.secureworks.com",
}


class Settings(BaseSettings):
    database_url: str = Field(alias="DATABASE_URL")
    secret_key: str = Field(alias="SECRET_KEY")
    access_token_expire_minutes: int = Field(alias="ACCESS_TOKEN_EXPIRE_MINUTES")

    vault_addr: str = Field(alias="VAULT_ADDR")
    vault_token: str = Field(alias="VAULT_TOKEN")

    minio_endpoint: str = Field(alias="MINIO_ENDPOINT")
    minio_access_key: str | None = Field(default=None, alias="MINIO_ACCESS_KEY")
    minio_secret_key: str | None = Field(default=None, alias="MINIO_SECRET_KEY")
    minio_root_user: str | None = Field(default=None, alias="MINIO_ROOT_USER")
    minio_root_password: str | None = Field(default=None, alias="MINIO_ROOT_PASSWORD")
    minio_bucket: str = Field(alias="MINIO_BUCKET")

    redis_url: str = Field(alias="REDIS_URL")
    elasticsearch_url: str = Field(alias="ELASTICSEARCH_URL")
    elasticsearch_username: str | None = Field(default=None, alias="ELASTICSEARCH_USERNAME")
    elastic_password: str | None = Field(default=None, alias="ELASTIC_PASSWORD")
    celery_broker_url: str | None = Field(default=None, alias="CELERY_BROKER_URL")
    celery_result_backend: str | None = Field(default=None, alias="CELERY_RESULT_BACKEND")
    collection_scheduler_interval_seconds: int = Field(
        default=60, alias="COLLECTION_SCHEDULER_INTERVAL_SECONDS",
    )
    allowed_origins: str = Field(
        default="http://localhost,http://localhost:3002,https://localhost",
        alias="ALLOWED_ORIGINS",
    )

    misp_url: str = Field(alias="MISP_URL")
    misp_key: str = Field(alias="MISP_KEY")
    misp_admin_email: str | None = Field(default=None, alias="MISP_ADMIN_EMAIL")
    misp_admin_password: str | None = Field(default=None, alias="MISP_ADMIN_PASSWORD")

    opencti_url: str = Field(alias="OPENCTI_URL")
    opencti_token: str = Field(alias="OPENCTI_TOKEN")

    thehive_url: str = Field(alias="THEHIVE_URL")
    thehive_api_key: str | None = Field(default=None, alias="THEHIVE_API_KEY")
    thehive_admin_login: str | None = Field(default=None, alias="THEHIVE_ADMIN_LOGIN")
    thehive_admin_password: str | None = Field(default=None, alias="THEHIVE_ADMIN_PASSWORD")
    thehive_organisation: str | None = Field(default=None, alias="THEHIVE_ORGANISATION")

    bootstrap_admin_email: str | None = Field(default=None, alias="BOOTSTRAP_ADMIN_EMAIL")
    bootstrap_admin_password: str | None = Field(default=None, alias="BOOTSTRAP_ADMIN_PASSWORD")
    bootstrap_client_name: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_NAME")
    bootstrap_client_email: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_EMAIL")
    bootstrap_client_password: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_PASSWORD")
    bootstrap_client_vpn_ip: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_VPN_IP")
    bootstrap_client_api_key: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_API_KEY")
    seed_default_sources: bool = Field(default=True, alias="SEED_DEFAULT_SOURCES")

    ollama_url: str = Field(default="http://ollama:11434", alias="OLLAMA_URL")
    logstash_url: str = Field(default="http://logstash:9600", alias="LOGSTASH_URL")
    kibana_url: str = Field(default="http://kibana:5601", alias="KIBANA_URL")
    grafana_url: str = Field(default="http://grafana:3000", alias="GRAFANA_URL")
    prometheus_url: str = Field(default="http://prometheus:9090", alias="PROMETHEUS_URL")
    rabbitmq_url: str = Field(default="http://rabbitmq:15672", alias="RABBITMQ_URL")
    cortex_url: str = Field(default="http://cortex:9001", alias="CORTEX_URL")
    shuffle_url: str | None = Field(default=None, alias="SHUFFLE_URL")
    shuffle_api_key: str | None = Field(default=None, alias="SHUFFLE_API_KEY")
    mitre_navigator_url: str = Field(default="http://mitre-navigator:4200", alias="MITRE_NAVIGATOR_URL")

    virustotal_api_key: str | None = Field(default=None, alias="VIRUSTOTAL_API_KEY")
    shodan_api_key: str | None = Field(default=None, alias="SHODAN_API_KEY")
    abuseipdb_api_key: str | None = Field(default=None, alias="ABUSEIPDB_API_KEY")
    otx_api_key: str | None = Field(default=None, alias="OTX_API_KEY")
    abuse_ch_url: str | None = Field(default=None, alias="ABUSE_CH_URL")
    abuse_ch_auth_key: str | None = Field(default=None, alias="ABUSE_CH_AUTH_KEY")
    circl_feed_url: str | None = Field(default=None, alias="CIRCL_FEED_URL")

    # ── Connector engine defaults ────────────────────────────────────────
    connector_mode: str = Field(default="production", alias="CONNECTOR_MODE")
    connector_timeout_seconds: int = Field(default=30, alias="CONNECTOR_TIMEOUT_SECONDS")
    connector_max_retries: int = Field(default=3, alias="CONNECTOR_MAX_RETRIES")
    connector_default_page_size: int = Field(default=100, alias="CONNECTOR_DEFAULT_PAGE_SIZE")

    # ── Secureworks feature flags ────────────────────────────────────────
    secureworks_enabled: bool = Field(default=True, alias="SECUREWORKS_ENABLED")
    secureworks_mode: str = Field(default="production", alias="SECUREWORKS_MODE")
    secureworks_region: str = Field(default="US1", alias="SECUREWORKS_REGION")
    secureworks_api_base_url: str | None = Field(default=None, alias="SECUREWORKS_API_BASE_URL")
    secureworks_client_id: str | None = Field(default=None, alias="SECUREWORKS_CLIENT_ID")
    secureworks_client_secret: str | None = Field(default=None, alias="SECUREWORKS_CLIENT_SECRET")
    secureworks_tenant_id: str | None = Field(default=None, alias="SECUREWORKS_TENANT_ID")
    secureworks_verify_ssl: bool = Field(default=True, alias="SECUREWORKS_VERIFY_SSL")
    secureworks_timeout: int = Field(default=30, alias="SECUREWORKS_TIMEOUT")
    secureworks_page_size: int = Field(default=100, alias="SECUREWORKS_PAGE_SIZE")
    secureworks_demo_data_path: str = Field(
        default="./dev/demo/demo_data/secureworks", alias="SECUREWORKS_DEMO_DATA_PATH"
    )

    # ── OpenVAS feature flags ────────────────────────────────────────────
    openvas_enabled: bool = Field(default=True, alias="OPENVAS_ENABLED")
    openvas_mode: str = Field(default="production", alias="OPENVAS_MODE")
    openvas_demo_data_path: str = Field(
        default="./dev/demo/demo_data/openvas", alias="OPENVAS_DEMO_DATA_PATH"
    )

    # ── Log pipeline feature flags ───────────────────────────────────────
    logstash_enabled: bool = Field(default=True, alias="LOGSTASH_ENABLED")
    elasticsearch_enabled: bool = Field(default=True, alias="ELASTICSEARCH_ENABLED")
    sigma_enabled: bool = Field(default=True, alias="SIGMA_ENABLED")

    # ── Optional integration feature flags ──────────────────────────────
    thehive_enabled: bool = Field(default=False, alias="THEHIVE_ENABLED")
    cortex_enabled: bool = Field(default=False, alias="CORTEX_ENABLED")
    shuffle_enabled: bool = Field(default=False, alias="SHUFFLE_ENABLED")

    # ── WireGuard VPN feature flags ──────────────────────────────────────
    wireguard_enabled: bool = Field(default=False, alias="WIREGUARD_ENABLED")
    wireguard_config_dir: str | None = Field(default=None, alias="WIREGUARD_CONFIG_DIR")
    wireguard_server_url: str = Field(default="localhost", alias="WIREGUARD_SERVER_URL")
    wireguard_server_port: int = Field(default=51820, alias="WIREGUARD_SERVER_PORT")
    wireguard_server_public_key: str | None = Field(default=None, alias="WIREGUARD_SERVER_PUBLIC_KEY")
    wireguard_internal_subnet: str = Field(default="10.13.13.0/24", alias="WIREGUARD_INTERNAL_SUBNET")
    wireguard_allowed_ips: str = Field(default="0.0.0.0/0", alias="WIREGUARD_ALLOWED_IPS")

    # ── Defensive redirection feature flags ─────────────────────────────
    redirection_enabled: bool = Field(default=False, alias="REDIRECTION_ENABLED")
    redirection_mode: str = Field(default="recommendation_only", alias="REDIRECTION_MODE")
    redirection_require_approval: bool = Field(default=True, alias="REDIRECTION_REQUIRE_APPROVAL")

    # ── Data retention policy ───────────────────────────────────────────
    retention_enabled: bool = Field(default=False, alias="RETENTION_ENABLED")
    raw_log_retention_days: int = Field(default=90, alias="RAW_LOG_RETENTION_DAYS")
    normalized_event_retention_days: int = Field(default=90, alias="NORMALIZED_EVENT_RETENTION_DAYS")
    connector_run_retention_days: int = Field(default=90, alias="CONNECTOR_RUN_RETENTION_DAYS")
    connector_health_retention_days: int = Field(default=90, alias="CONNECTOR_HEALTH_RETENTION_DAYS")
    audit_log_retention_days: int = Field(default=365, alias="AUDIT_LOG_RETENTION_DAYS")
    report_retention_days: int = Field(default=1095, alias="REPORT_RETENTION_DAYS")
    enrichment_retention_days: int = Field(default=180, alias="ENRICHMENT_RETENTION_DAYS")
    sigma_execution_retention_days: int = Field(default=180, alias="SIGMA_EXECUTION_RETENTION_DAYS")
    health_check_retention_days: int = Field(default=90, alias="HEALTH_CHECK_RETENTION_DAYS")
    vpn_health_retention_days: int = Field(default=90, alias="VPN_HEALTH_RETENTION_DAYS")
    report_file_auto_delete_enabled: bool = Field(default=False, alias="REPORT_FILE_AUTO_DELETE_ENABLED")

    # ── Demo user credentials ────────────────────────────────────────────
    admin_demo_username: str | None = Field(default=None, alias="ADMIN_DEMO_USERNAME")
    admin_demo_password: str | None = Field(default=None, alias="ADMIN_DEMO_PASSWORD")
    soc_demo_username: str | None = Field(default=None, alias="SOC_DEMO_USERNAME")
    soc_demo_password: str | None = Field(default=None, alias="SOC_DEMO_PASSWORD")
    client_demo_username: str | None = Field(default=None, alias="CLIENT_DEMO_USERNAME")
    client_demo_password: str | None = Field(default=None, alias="CLIENT_DEMO_PASSWORD")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_ignore_empty=True,
        extra="ignore",
        case_sensitive=False,
    )

    @cached_property
    def minio_parsed_endpoint(self):
        endpoint = self.minio_endpoint
        if "://" not in endpoint:
            endpoint = f"http://{endpoint}"
        return urlparse(endpoint)

    @property
    def minio_host(self) -> str:
        return self.minio_parsed_endpoint.netloc or self.minio_parsed_endpoint.path

    @property
    def minio_secure(self) -> bool:
        return self.minio_parsed_endpoint.scheme == "https"

    @property
    def resolved_minio_access_key(self) -> str:
        return (self.minio_access_key or self.minio_root_user or "").strip()

    @property
    def resolved_minio_secret_key(self) -> str:
        return (self.minio_secret_key or self.minio_root_password or "").strip()

    @property
    def resolved_celery_broker_url(self) -> str:
        return self.celery_broker_url or self.redis_url

    @property
    def resolved_celery_result_backend(self) -> str:
        return self.celery_result_backend or self.redis_url

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def connector_demo_enabled(self) -> bool:
        return self.connector_mode.strip().lower() in {"demo", "development", "dev", "test", "testing"}

    def resolved_secureworks_base_url(self, region: str | None = None) -> str:
        r = (region or self.secureworks_region).upper()
        return self.secureworks_api_base_url or _SECUREWORKS_REGIONS.get(r, _SECUREWORKS_REGIONS["US1"])


settings = Settings()
