from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from backend.api.routes.alerts import router as alerts_router
from backend.api.routes.alert_triage import router as alert_triage_router
from backend.api.routes.triage_rules import router as triage_rules_router
from backend.api.routes.audit_logs import router as audit_logs_router
from backend.api.routes.auth import router as auth_router
from backend.api.routes.correlation import router as correlation_router
from backend.api.routes.correlation import legacy_router as correlation_legacy_router
from backend.api.routes.dashboards import router as dashboards_router
from backend.api.routes.enrichment import router as enrichment_router
from backend.api.routes.health import router as health_router
from backend.api.routes.iocs import router as iocs_router
from backend.api.routes.ingestion import router as ingestion_router
from backend.api.routes.mitre import router as mitre_router
from backend.api.routes.client_logs import router as client_logs_router
from backend.api.routes.clients import router as clients_router
from backend.api.routes.collections import router as collections_router
from backend.api.routes.connectors import router as connectors_router
from backend.api.routes.hunting import hunts_router, router as hunting_router
from backend.api.routes.hypothesis import router as hypothesis_router, hunt_hypotheses_router
from backend.api.routes.notifications import router as notifications_router
from backend.api.routes.openvas import router as openvas_router
from backend.api.routes.platform import client_router as client_platform_router
from backend.api.routes.platform import router as platform_router
from backend.api.routes.redirection import router as redirection_router
from backend.api.routes.vpn import router as vpn_router
from backend.api.routes.attack_navigator import router as attack_navigator_router
from backend.api.routes.client_assets import router as client_assets_router
from backend.api.routes.reports import router as reports_router
from backend.api.routes.retention import router as retention_router
from backend.api.routes.agent_config import router as agent_config_router
from backend.api.routes.client_integrations import router as client_integrations_router
from backend.api.routes.secureworks import router as secureworks_router
from backend.api.routes.sigma import router as sigma_router
from backend.api.routes.source_health import router as source_health_router
from backend.api.routes.sources import router as sources_router
from backend.api.routes.websockets import router as ws_router
from backend.auth.password import get_password_hash, verify_password
from backend.config import settings
from backend.db.database import AsyncSessionLocal, engine
from backend.integrations.vault_client import write_secret
from backend.models import Base
from backend.models.client import Client
from backend.models.source import Source
from backend.models.user import User, UserRole
from backend.services.default_sources import DEFAULT_INTELLIGENCE_SOURCES, build_source_from_default
from backend.services.connector_templates import ensure_builtin_connector_templates
from backend.services.enrichment_service import ensure_default_enrichment_providers
from backend.services.mitre_mapping import ensure_default_mitre_techniques
from backend.services.hypothesis_library import ensure_builtins as ensure_builtin_hypotheses
from backend.storage.minio_client import init_bucket


async def _ensure_bootstrap_admin() -> None:
    if not settings.bootstrap_admin_email or not settings.bootstrap_admin_password:
        return

    async with AsyncSessionLocal() as session:
        statement = select(User).where(User.email == settings.bootstrap_admin_email.lower())
        existing_user = (await session.execute(statement)).scalar_one_or_none()
        if existing_user is not None:
            changed = False
            if existing_user.role != UserRole.ADMIN_SOC:
                existing_user.role = UserRole.ADMIN_SOC
                changed = True
            if existing_user.client_id is not None:
                existing_user.client_id = None
                changed = True
            if not existing_user.is_active:
                existing_user.is_active = True
                changed = True
            if not verify_password(settings.bootstrap_admin_password, existing_user.hashed_password):
                existing_user.hashed_password = get_password_hash(settings.bootstrap_admin_password)
                changed = True
            if changed:
                await session.commit()
            return

        session.add(
            User(
                email=settings.bootstrap_admin_email.lower(),
                hashed_password=get_password_hash(settings.bootstrap_admin_password),
                role=UserRole.ADMIN_SOC,
            )
        )
        await session.commit()


async def _ensure_bootstrap_client_user() -> None:
    if (
        not settings.bootstrap_client_name
        or not settings.bootstrap_client_email
        or not settings.bootstrap_client_password
    ):
        return

    normalized_email = settings.bootstrap_client_email.lower()
    client_name = settings.bootstrap_client_name.strip()
    client_vpn_ip = settings.bootstrap_client_vpn_ip
    bootstrap_api_key = settings.bootstrap_client_api_key

    async with AsyncSessionLocal() as session:
        user_statement = select(User).where(User.email == normalized_email)
        existing_user = (await session.execute(user_statement)).scalar_one_or_none()

        client = None
        if existing_user is not None and existing_user.client_id is not None:
            client = await session.get(Client, existing_user.client_id)

        if client is None:
            client_statement = select(Client).where(Client.name == client_name)
            client = (await session.execute(client_statement)).scalar_one_or_none()

        if client is None:
            client = Client(
                name=client_name,
                vpn_ip=client_vpn_ip,
                api_key_vault_path="secret/clients/bootstrap-client-access",
                is_active=True,
            )
            session.add(client)
            await session.flush()
        else:
            client.is_active = True
            if client_vpn_ip is not None:
                client.vpn_ip = client_vpn_ip

        if bootstrap_api_key:
            try:
                write_secret(client.api_key_vault_path, {"api_key": bootstrap_api_key})
            except Exception:
                pass

        if existing_user is None:
            session.add(
                User(
                    email=normalized_email,
                    hashed_password=get_password_hash(settings.bootstrap_client_password),
                    role=UserRole.CLIENT,
                    client_id=client.id,
                    is_active=True,
                )
            )
        else:
            existing_user.role = UserRole.CLIENT
            existing_user.client_id = client.id
            existing_user.is_active = True
            if not verify_password(settings.bootstrap_client_password, existing_user.hashed_password):
                existing_user.hashed_password = get_password_hash(settings.bootstrap_client_password)

        await session.commit()


async def _ensure_default_sources() -> None:
    if not settings.seed_default_sources:
        return

    async with AsyncSessionLocal() as session:
        statement = select(Source.name)
        existing_names = set((await session.execute(statement)).scalars().all())
        created = False

        for definition in DEFAULT_INTELLIGENCE_SOURCES:
            if definition.name in existing_names:
                continue
            session.add(build_source_from_default(definition))
            created = True

        if created:
            await session.commit()


async def _ensure_builtin_connector_templates() -> None:
    async with AsyncSessionLocal() as session:
        await ensure_builtin_connector_templates(session)


async def _ensure_default_mitre_techniques() -> None:
    async with AsyncSessionLocal() as session:
        created = await ensure_default_mitre_techniques(session)
        if created:
            await session.commit()


async def _ensure_default_enrichment_providers() -> None:
    async with AsyncSessionLocal() as session:
        created = await ensure_default_enrichment_providers(session)
        if created:
            await session.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    try:
        init_bucket(settings.minio_bucket)
    except Exception:
        pass

    await _ensure_bootstrap_admin()
    await _ensure_bootstrap_client_user()
    await _ensure_default_sources()
    await _ensure_builtin_connector_templates()
    await _ensure_default_mitre_techniques()
    await _ensure_default_enrichment_providers()
    async with AsyncSessionLocal() as session:
        await ensure_builtin_hypotheses(session)
    yield


app = FastAPI(title="HUNTER API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "Origin", "X-Requested-With"],
)

# ── Existing routes ────────────────────────────────────────────────────────
app.include_router(auth_router)
app.include_router(health_router)
app.include_router(clients_router)
app.include_router(client_logs_router)
app.include_router(sources_router)
app.include_router(collections_router)
app.include_router(connectors_router)
app.include_router(hunting_router)
app.include_router(hunts_router)
app.include_router(hypothesis_router)
app.include_router(hunt_hypotheses_router)
app.include_router(platform_router)
app.include_router(client_platform_router)
app.include_router(alerts_router)
app.include_router(alert_triage_router)
app.include_router(triage_rules_router)
app.include_router(iocs_router)
app.include_router(ingestion_router)
app.include_router(reports_router)
app.include_router(ws_router)

# ── New routes added in Phase 2+ ──────────────────────────────────────────
app.include_router(secureworks_router)
app.include_router(openvas_router)
app.include_router(correlation_router)
app.include_router(correlation_legacy_router)
app.include_router(mitre_router)
app.include_router(sigma_router)
app.include_router(enrichment_router)
app.include_router(dashboards_router)
app.include_router(source_health_router)
app.include_router(notifications_router)
app.include_router(audit_logs_router)
app.include_router(redirection_router)
app.include_router(vpn_router)
app.include_router(attack_navigator_router)
app.include_router(client_assets_router)
app.include_router(retention_router)
app.include_router(client_integrations_router)
app.include_router(agent_config_router)
