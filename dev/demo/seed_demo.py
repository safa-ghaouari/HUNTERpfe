"""Demo seed script — creates all demo data for HUNTER platform.

Usage:
    cd /path/to/platform
    python dev/demo/seed_demo.py

Creates:
  - admin user (admin / admin)
  - SOC user (soc / soc)
  - client user (client / client)
  - Company A client
  - Secureworks demo config
  - CTI IoCs from demo_data/cti/iocs.json
  - Secureworks demo alerts/investigations/entities
  - OpenVAS demo findings
  - Assets
  - InternalTelemetryEvents
  - CorrelationFindings
  - HunterAlerts
  - Notifications
  - AuditLogs
  - HuntSchedule

CHANGE DEMO PASSWORDS IN PRODUCTION.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# Project root on sys.path
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

DEMO_DATA_ROOT = _PROJECT_ROOT / "dev" / "demo" / "demo_data"


async def seed():
    from sqlalchemy import select

    from backend.auth.password import get_password_hash
    from backend.db.database import AsyncSessionLocal, engine
    from backend.models import Base
    from backend.models.alert import Alert
    from backend.models.asset import Asset
    from backend.models.audit_log import AuditLog
    from backend.models.client import Client
    from backend.models.correlation import CorrelationFinding
    from backend.models.enums import AlertStatus, AssetCriticality, AssetType, IocType, Severity
    from backend.models.hunt_schedule import HuntSchedule
    from backend.models.hunting_job import HuntingJob
    from backend.models.ioc import IoC
    from backend.models.notification import Notification
    from backend.models.openvas import OpenVASFinding
    from backend.models.secureworks import (
        InternalTelemetryEvent,
        SecureworksAlert,
        SecureworksConfig,
        SecureworksEntity,
        SecureworksInvestigation,
    )
    from backend.models.user import User, UserRole
    from backend.services.openvas_import import import_openvas_findings

    # Ensure tables exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        # ── Users ──────────────────────────────────────────────────────────
        logger.info("Creating demo users...")

        async def ensure_user(email, password, role, client_id=None):
            stmt = select(User).where(User.email == email)
            user = (await session.execute(stmt)).scalar_one_or_none()
            if user:
                logger.info("  User %s already exists", email)
                return user
            user = User(
                email=email,
                hashed_password=get_password_hash(password),
                role=role,
                client_id=client_id,
                is_active=True,
            )
            session.add(user)
            await session.flush()
            logger.info("  Created user: %s", email)
            return user

        admin_user = await ensure_user("admin@hunter.local", "admin", UserRole.ADMIN_SOC)
        soc_user = await ensure_user("soc@hunter.local", "soc", UserRole.ADMIN_SOC)

        # ── Client ─────────────────────────────────────────────────────────
        logger.info("Creating demo client: Company A...")
        stmt = select(Client).where(Client.name == "Company A")
        client = (await session.execute(stmt)).scalar_one_or_none()
        if not client:
            client = Client(
                name="Company A",
                vpn_ip="10.10.10.1",
                api_key_vault_path="secret/clients/company-a",
                is_active=True,
            )
            session.add(client)
            await session.flush()
            logger.info("  Created client: Company A (id=%s)", client.id)
        else:
            logger.info("  Client Company A already exists")

        client_user = await ensure_user(
            "client@hunter.local", "client", UserRole.CLIENT, client.id
        )

        # ── Secureworks config ─────────────────────────────────────────────
        logger.info("Creating Secureworks demo config...")
        stmt = select(SecureworksConfig).where(SecureworksConfig.client_id == client.id)
        sw_config = (await session.execute(stmt)).scalar_one_or_none()
        if not sw_config:
            sw_config = SecureworksConfig(
                client_id=client.id,
                enabled=True,
                mode="demo",
                region="US1",
                verify_ssl=True,
                timeout=30,
                status="ok",
                last_success_at=datetime.now(timezone.utc),
            )
            session.add(sw_config)
            await session.flush()
            logger.info("  Created Secureworks demo config")

        # ── CTI IoCs ───────────────────────────────────────────────────────
        logger.info("Loading CTI IoCs from demo data...")
        ioc_file = DEMO_DATA_ROOT / "cti" / "iocs.json"
        iocs_by_value: dict[str, IoC] = {}
        if ioc_file.exists():
            raw_iocs = json.loads(ioc_file.read_text())
            for raw in raw_iocs:
                ioc_type_map = {
                    "ip": IocType.IP, "domain": IocType.DOMAIN, "url": IocType.URL,
                    "md5": IocType.MD5, "sha1": IocType.SHA1, "sha256": IocType.SHA256,
                    "email": IocType.EMAIL, "cve": IocType.CVE,
                }
                ioc_type = ioc_type_map.get(raw["type"], IocType.OTHER)
                value = raw["value"]
                stmt = select(IoC).where(IoC.value_normalized == value)
                existing_ioc = (await session.execute(stmt)).scalar_one_or_none()
                if existing_ioc:
                    iocs_by_value[value] = existing_ioc
                    continue
                severity_map = {
                    "critical": Severity.CRITICAL, "high": Severity.HIGH,
                    "medium": Severity.MEDIUM, "low": Severity.LOW,
                }
                ioc = IoC(
                    type=ioc_type,
                    value=value,
                    value_normalized=value.lower(),
                    severity=severity_map.get(raw.get("severity", "medium"), Severity.MEDIUM),
                    confidence=raw.get("confidence", 70),
                    source_type=raw.get("source", "manual"),
                    description=raw.get("description"),
                    is_active=True,
                )
                session.add(ioc)
                await session.flush()
                iocs_by_value[value] = ioc
            logger.info("  Loaded %d IoCs", len(raw_iocs))
        else:
            logger.warning("  CTI IoC file not found: %s", ioc_file)

        # ── Secureworks Alerts ─────────────────────────────────────────────
        logger.info("Loading Secureworks demo alerts...")
        sw_alert_file = DEMO_DATA_ROOT / "secureworks" / "alerts.json"
        sw_alerts_db: list[SecureworksAlert] = []
        if sw_alert_file.exists():
            from backend.services.secureworks.service import upsert_secureworks_alert
            raw_sw_alerts = json.loads(sw_alert_file.read_text())
            for raw in raw_sw_alerts:
                alert = await upsert_secureworks_alert(session, client_id=client.id, raw=raw)
                sw_alerts_db.append(alert)
            logger.info("  Loaded %d Secureworks alerts", len(raw_sw_alerts))

        # ── Secureworks Investigations ─────────────────────────────────────
        logger.info("Loading Secureworks demo investigations...")
        sw_inv_file = DEMO_DATA_ROOT / "secureworks" / "investigations.json"
        if sw_inv_file.exists():
            from backend.services.secureworks.service import upsert_secureworks_investigation
            raw_sw_invs = json.loads(sw_inv_file.read_text())
            for raw in raw_sw_invs:
                await upsert_secureworks_investigation(session, client_id=client.id, raw=raw)
            logger.info("  Loaded %d Secureworks investigations", len(raw_sw_invs))

        # ── Secureworks Entities ───────────────────────────────────────────
        logger.info("Loading Secureworks demo entities...")
        sw_ent_file = DEMO_DATA_ROOT / "secureworks" / "entities.json"
        if sw_ent_file.exists():
            from backend.services.secureworks.service import upsert_secureworks_entity
            raw_sw_ents = json.loads(sw_ent_file.read_text())
            for raw in raw_sw_ents:
                await upsert_secureworks_entity(session, client_id=client.id, raw=raw)
            logger.info("  Loaded %d Secureworks entities", len(raw_sw_ents))

        # ── OpenVAS Findings ───────────────────────────────────────────────
        logger.info("Loading OpenVAS demo findings...")
        count = await import_openvas_findings(
            session,
            client_id=client.id,
            mode="demo",
            demo_data_path=str(DEMO_DATA_ROOT / "openvas"),
        )
        logger.info("  Loaded %d OpenVAS findings", count)

        # ── Run correlation ────────────────────────────────────────────────
        await session.commit()
        logger.info("Running correlation engine...")
        from backend.services.correlation_engine import correlate_for_client
        result = await correlate_for_client(session, client_id=client.id)
        await session.commit()
        logger.info("  Correlation: %d findings, %d alerts created", result["findings"], result["alerts"])

        # ── Hunt schedule ──────────────────────────────────────────────────
        stmt = select(HuntSchedule).where(HuntSchedule.client_id == client.id)
        existing_schedule = (await session.execute(stmt)).scalar_one_or_none()
        if not existing_schedule:
            schedule = HuntSchedule(
                client_id=client.id,
                name="Weekly threat hunt",
                frequency="weekly",
                enabled=True,
                created_by=admin_user.id,
                next_run_at=datetime.now(timezone.utc) + timedelta(days=7),
            )
            session.add(schedule)
            logger.info("  Created weekly hunt schedule")

        # ── Notifications ──────────────────────────────────────────────────
        logger.info("Creating demo notifications...")
        for user in [admin_user, soc_user]:
            stmt = select(Notification).where(Notification.user_id == user.id)
            if (await session.execute(stmt)).scalar_one_or_none():
                continue
            session.add(Notification(
                user_id=user.id,
                client_id=client.id,
                title="HUNTER Demo Ready",
                message="Demo data has been loaded. Company A has active alerts. Review the SOC dashboard.",
                type="info",
                severity="medium",
            ))
        session.add(Notification(
            user_id=client_user.id,
            client_id=client.id,
            title="Security Alert Detected",
            message="A critical security finding has been identified in your environment. Please review your alerts.",
            type="warning",
            severity="high",
        ))

        # ── Audit logs ─────────────────────────────────────────────────────
        logger.info("Creating demo audit logs...")
        from backend.services.audit.service import log_action
        await log_action(
            session, action="demo_seed_completed", user_id=admin_user.id,
            details={"message": "Demo data seeded successfully"},
        )

        await session.commit()
        logger.info("Demo seed complete!")
        logger.info("=" * 60)
        logger.info("Login credentials (CHANGE IN PRODUCTION):")
        logger.info("  Admin:  admin@hunter.local / admin")
        logger.info("  SOC:    soc@hunter.local / soc")
        logger.info("  Client: client@hunter.local / client")
        logger.info("=" * 60)


if __name__ == "__main__":
    asyncio.run(seed())
