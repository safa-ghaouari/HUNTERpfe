"""Source health API — real-time status of all data sources."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import get_current_user
from backend.auth.rbac import require_admin_soc
from backend.config import settings
from backend.db.database import get_session
from backend.models.secureworks import SecureworksConfig
from backend.models.source import Source
from backend.models.user import User
from backend.services.secrets import sanitize_error_message

router = APIRouter(prefix="/source-health", tags=["source-health"])


@router.get("")
async def get_source_health(
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_admin_soc),
):
    sources_stmt = select(Source).where(Source.is_active == True)
    sources = (await session.execute(sources_stmt)).scalars().all()

    sw_configs_stmt = select(SecureworksConfig)
    sw_configs = (await session.execute(sw_configs_stmt)).scalars().all()

    result = []

    # CTI sources
    for source in sources:
        has_errors = source.consecutive_failures > 0
        result.append({
            "source_name": source.name,
            "source_type": source.type.value,
            "client_id": str(source.client_id) if source.client_id else None,
            "status": "error" if has_errors else ("ok" if source.last_polled_at else "unknown"),
            "last_success_at": source.last_polled_at.isoformat() if source.last_polled_at else None,
            "last_error": sanitize_error_message(source.last_error_message or "") if source.last_error_message else None,
            "consecutive_failures": source.consecutive_failures,
        })

    # Secureworks per-client
    for sw in sw_configs:
        result.append({
            "source_name": f"Secureworks ({sw.region})",
            "source_type": "secureworks",
            "client_id": str(sw.client_id),
            "status": sw.status,
            "last_success_at": sw.last_success_at.isoformat() if sw.last_success_at else None,
            "last_error": sanitize_error_message(sw.last_error or "") if sw.last_error else None,
            "mode": sw.mode,
        })

    # System service status (based on config)
    system_services = [
        {"source_name": "Elasticsearch", "source_type": "elasticsearch", "status": "enabled" if settings.elasticsearch_enabled else "disabled"},
        {"source_name": "Logstash", "source_type": "logstash", "status": "enabled" if settings.logstash_enabled else "disabled"},
        {"source_name": "Sigma Rules", "source_type": "sigma", "status": "enabled" if settings.sigma_enabled else "disabled"},
        {"source_name": "TheHive", "source_type": "thehive", "status": "enabled" if settings.thehive_enabled else "disabled"},
        {"source_name": "Cortex", "source_type": "cortex", "status": "enabled" if settings.cortex_enabled else "disabled"},
        {"source_name": "Shuffle SOAR", "source_type": "shuffle", "status": "enabled" if settings.shuffle_enabled else "disabled"},
        {"source_name": "MinIO", "source_type": "minio", "status": "enabled"},
        {"source_name": "OpenVAS", "source_type": "openvas", "status": "enabled" if settings.openvas_enabled else "disabled"},
    ]
    result.extend(system_services)

    return result
