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
    # SQLAlchemy async pool tuning. Defaults: 8 processes (backend + 4 prefork
    # celery children + enrichment + beat + headroom) × (5+5) = 80 connections,
    # fits inside Postgres max_connections=100 minus reserved slots.
    db_pool_size: int = Field(default=5, alias="DB_POOL_SIZE")
    db_max_overflow: int = Field(default=5, alias="DB_MAX_OVERFLOW")
    db_pool_recycle_seconds: int = Field(default=300, alias="DB_POOL_RECYCLE_SECONDS")
    # Server-side guard: any session sitting BEGIN'd with no work for this many
    # ms gets killed by Postgres, so a forgotten commit can't pin a slot forever.
    db_idle_in_transaction_timeout_ms: int = Field(
        default=60_000, alias="DB_IDLE_IN_TRANSACTION_TIMEOUT_MS"
    )
    db_statement_timeout_ms: int = Field(default=120_000, alias="DB_STATEMENT_TIMEOUT_MS")
    create_all_on_startup: bool = Field(default=False, alias="HUNTER_CREATE_ALL_ON_STARTUP")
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
    elasticsearch_ca_certs: str | None = Field(default=None, alias="ELASTICSEARCH_CA_CERTS")
    celery_broker_url: str | None = Field(default=None, alias="CELERY_BROKER_URL")
    celery_result_backend: str | None = Field(default=None, alias="CELERY_RESULT_BACKEND")
    collection_scheduler_interval_seconds: int = Field(
        default=60, alias="COLLECTION_SCHEDULER_INTERVAL_SECONDS",
    )
    allowed_origins: str = Field(
        default="http://localhost,http://localhost:3002,https://localhost",
        alias="ALLOWED_ORIGINS",
    )

    bootstrap_admin_email: str | None = Field(default=None, alias="BOOTSTRAP_ADMIN_EMAIL")
    bootstrap_admin_password: str | None = Field(default=None, alias="BOOTSTRAP_ADMIN_PASSWORD")
    bootstrap_client_name: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_NAME")
    bootstrap_client_email: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_EMAIL")
    bootstrap_client_password: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_PASSWORD")
    bootstrap_client_api_key: str | None = Field(default=None, alias="BOOTSTRAP_CLIENT_API_KEY")
    seed_default_sources: bool = Field(default=True, alias="SEED_DEFAULT_SOURCES")

    ollama_url: str = Field(default="http://ollama:11434", alias="OLLAMA_URL")
    logstash_url: str = Field(default="http://logstash:9600", alias="LOGSTASH_URL")
    logstash_host: str = Field(default="10.13.13.1", alias="LOGSTASH_HOST")
    logstash_http_user: str = Field(default="logstash", alias="LOGSTASH_HTTP_USER")
    logstash_http_password: str | None = Field(default=None, alias="LOGSTASH_HTTP_PASSWORD")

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
        default="./demo_data/secureworks", alias="SECUREWORKS_DEMO_DATA_PATH"
    )

    # ── OpenVAS feature flags ────────────────────────────────────────────
    openvas_enabled: bool = Field(default=True, alias="OPENVAS_ENABLED")
    openvas_mode: str = Field(default="production", alias="OPENVAS_MODE")
    openvas_demo_data_path: str = Field(
        default="./demo_data/openvas", alias="OPENVAS_DEMO_DATA_PATH"
    )

    # ── Log pipeline feature flags ───────────────────────────────────────
    logstash_enabled: bool = Field(default=True, alias="LOGSTASH_ENABLED")
    elasticsearch_enabled: bool = Field(default=True, alias="ELASTICSEARCH_ENABLED")
    sigma_enabled: bool = Field(default=True, alias="SIGMA_ENABLED")

    # ── HUNTER Assistant (Groq + Llama 3.3 70B) ─────────────────────────
    # Separate SOC chat assistant. Ollama is unaffected and not used as a
    # fallback. When Groq is unreachable or misconfigured, the chat endpoint
    # returns a controlled error to the analyst.
    groq_enabled: bool = Field(default=False, alias="GROQ_ENABLED")
    groq_api_key: str | None = Field(default=None, alias="GROQ_API_KEY")
    groq_api_base_url: str = Field(
        default="https://api.groq.com/openai/v1", alias="GROQ_API_BASE_URL"
    )
    groq_model: str = Field(default="llama-3.3-70b-versatile", alias="GROQ_MODEL")
    groq_timeout_seconds: int = Field(default=60, alias="GROQ_TIMEOUT_SECONDS")
    groq_max_tokens: int = Field(default=1024, alias="GROQ_MAX_TOKENS")
    groq_temperature: float = Field(default=0.2, alias="GROQ_TEMPERATURE")

    # ── SMTP / email notifications ─────────────────────────────────────────
    # Master kill-switch: set EMAIL_ENABLED=false to silence ALL outbound email
    # (and the per-alert "SMTP not configured" log spam) without touching SMTP
    # credentials. Flip back to true to re-enable.
    email_enabled: bool = Field(default=True, alias="EMAIL_ENABLED")
    smtp_host: str | None = Field(default=None, alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_username: str | None = Field(default=None, alias="SMTP_USERNAME")
    smtp_password: str | None = Field(default=None, alias="SMTP_PASSWORD")
    smtp_from_email: str | None = Field(default=None, alias="SMTP_FROM_EMAIL")
    smtp_from_name: str = Field(default="HUNTER SOC", alias="SMTP_FROM_NAME")
    smtp_use_tls: bool = Field(default=True, alias="SMTP_USE_TLS")
    alert_notification_email: str | None = Field(
        default=None, alias="ALERT_NOTIFICATION_EMAIL"
    )
    hunter_public_url: str | None = Field(default=None, alias="HUNTER_PUBLIC_URL")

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
