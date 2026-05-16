"""Connector execution runner."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.connectors.errors import ConnectorError
from backend.connectors.health import update_connector_health
from backend.connectors.registry import connector_key, get_connector_class
from backend.integrations.vault_client import read_secret
from backend.models.connectors import (
    ClientConnector,
    ConnectorAuthProfile,
    ConnectorEndpoint,
    ConnectorFieldMapping,
    ConnectorRun,
)
from backend.services.access_methods.access_method_service import AccessMethodService
from backend.services.normalized_ingestion import store_connector_records
from backend.services.secrets import sanitize_error_message

# Maps connector template names (lowercased) to integration catalog keys
_TEMPLATE_TO_INTEGRATION_KEY: dict[str, str] = {
    "openvas / greenbone": "openvas",
    "wazuh": "wazuh",
    "wazuh siem": "wazuh",
    "secureworks taegis xdr": "secureworks",
    "fortinet fortigate": "fortinet",
    "elastic siem": "elastic",
    "splunk": "splunk",
    "microsoft sentinel": "microsoft_sentinel",
    "crowdstrike falcon": "crowdstrike",
    "sentinelone": "sentinelone",
}


class ConnectorRunner:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def test_connection(self, connector_id: UUID) -> dict[str, Any]:
        connector, auth_profile, endpoints, mappings, legacy_config, integration_secret = await self._load_connector_parts(connector_id)

        # Step 1: check network access
        access_result = await AccessMethodService(self.session).check_connector_access(connector)
        if not access_result.get("success"):
            connector.last_tested_at = datetime.now(timezone.utc)
            connector.last_error = access_result.get("message")
            await self.session.commit()
            return {
                "status": "error",
                "step": "network_access",
                "message": access_result.get("message"),
            }

        # Step 2: test API authentication
        implementation = self._build(connector, auth_profile, endpoints, mappings, legacy_config, integration_secret)
        started = datetime.now(timezone.utc)
        try:
            result = implementation.test_connection()
            status = "connected" if result.get("status") == "ok" else "failed"
            await update_connector_health(
                self.session,
                connector,
                status=status,
                error=result.get("message") if status != "connected" else None,
                latency_ms=int((datetime.now(timezone.utc) - started).total_seconds() * 1000),
            )
            connector.last_tested_at = datetime.now(timezone.utc)
            if status == "connected":
                connector.last_success_at = connector.last_tested_at
                connector.last_error = None
                connector.status = "active"
            else:
                connector.last_error = result.get("message")
                connector.status = "error"
            await self.session.commit()
            return result
        except ConnectorError as exc:
            safe_error = sanitize_error_message(exc)
            await update_connector_health(self.session, connector, status="failed", error=safe_error)
            connector.last_tested_at = datetime.now(timezone.utc)
            connector.last_error = safe_error
            connector.status = "error"
            await self.session.commit()
            return {"status": "error", "message": safe_error}

    async def run(
        self,
        connector_id: UUID,
        *,
        data_types: list[str] | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        created_by: UUID | None = None,
    ) -> dict[str, Any]:
        connector, auth_profile, endpoints, mappings, legacy_config, integration_secret = await self._load_connector_parts(connector_id)

        # Check network access before starting a full run
        access_result = await AccessMethodService(self.session).check_connector_access(connector)
        if not access_result.get("success"):
            return {
                "status": "failed",
                "connector_id": str(connector_id),
                "connector_run_id": "",
                "records_collected": 0,
                "records_normalized": 0,
                "records_created": 0,
                "records_updated": 0,
                "records_skipped": 0,
                "records_failed": 0,
                "error_message": access_result.get("message"),
            }

        implementation = self._build(connector, auth_profile, endpoints, mappings, legacy_config, integration_secret)
        run = ConnectorRun(connector_id=connector.id, status="running", created_by=created_by)
        self.session.add(run)
        await self.session.flush()

        selected_data_types = data_types or sorted({endpoint.data_type for endpoint in endpoints if endpoint.enabled})
        if not selected_data_types:
            selected_data_types = implementation.default_data_types()
        records_collected = 0
        records_normalized = 0
        records_created = 0
        records_updated = 0
        records_skipped = 0
        records_failed = 0
        try:
            for data_type in selected_data_types:
                raw_records = implementation.collect_data(data_type, start_time=start_time, end_time=end_time)
                records_collected += len(raw_records)
                effective_mappings = [] if implementation.records_are_mapped else mappings
                result = await store_connector_records(
                    self.session,
                    connector=connector,
                    data_type=data_type,
                    raw_records=raw_records,
                    mappings=effective_mappings,
                )
                records_normalized += result["records_normalized"]
                records_created += result.get("records_created", 0)
                records_updated += result.get("records_updated", 0)
                records_skipped += result.get("records_skipped", 0)
                records_failed += result["records_failed"]

            run.status = "success"
            await update_connector_health(self.session, connector, status="connected")
        except Exception as exc:
            safe_error = sanitize_error_message(exc)
            run.status = "failed"
            run.error_message = safe_error
            records_failed += 1
            await update_connector_health(self.session, connector, status="failed", error=safe_error)
        finally:
            run.finished_at = datetime.now(timezone.utc)
            run.records_collected = records_collected
            run.records_normalized = records_normalized
            run.records_failed = records_failed
            connector.last_run_at = run.finished_at
            await self.session.commit()

        return {
            "status": run.status,
            "connector_id": str(connector.id),
            "connector_run_id": str(run.id),
            "records_collected": records_collected,
            "records_normalized": records_normalized,
            "records_created": records_created,
            "records_updated": records_updated,
            "records_skipped": records_skipped,
            "records_failed": records_failed,
            "error_message": run.error_message,
        }

    async def _load_connector_parts(
        self,
        connector_id: UUID,
    ) -> tuple[
        ClientConnector,
        ConnectorAuthProfile | None,
        list[ConnectorEndpoint],
        list[ConnectorFieldMapping],
        object | None,
        dict,
    ]:
        connector = await self.session.get(ClientConnector, connector_id)
        if connector is None:
            raise ConnectorError("Connector not found")
        auth_profile = (
            await self.session.execute(
                select(ConnectorAuthProfile).where(ConnectorAuthProfile.connector_id == connector_id)
            )
        ).scalar_one_or_none()
        endpoints = list((
            await self.session.execute(
                select(ConnectorEndpoint).where(ConnectorEndpoint.connector_id == connector_id)
            )
        ).scalars().all())
        mappings = list((
            await self.session.execute(
                select(ConnectorFieldMapping).where(ConnectorFieldMapping.connector_id == connector_id)
            )
        ).scalars().all())
        legacy_config = await self._load_legacy_config(connector)
        integration_secret = self._load_integration_secret(connector)
        return connector, auth_profile, endpoints, mappings, legacy_config, integration_secret

    async def _load_legacy_config(self, connector: ClientConnector) -> object | None:
        keys = {
            connector_key(getattr(connector.template, "name", None)),
            connector_key(getattr(connector.template, "vendor", None)),
            connector_key(getattr(connector.template, "category", None)),
        }
        if not {"secureworks", "secureworks_taegis_xdr"} & keys:
            return None
        from backend.models.secureworks import SecureworksConfig

        statement = select(SecureworksConfig).where(
            SecureworksConfig.client_id == connector.environment.client_id,
            SecureworksConfig.enabled == True,  # noqa: E712
        )
        return (await self.session.execute(statement)).scalar_one_or_none()

    def _build(
        self,
        connector: ClientConnector,
        auth_profile: ConnectorAuthProfile | None,
        endpoints: list[ConnectorEndpoint],
        mappings: list[ConnectorFieldMapping],
        legacy_config: object | None,
        fallback_secret: dict | None = None,
    ):
        connector_cls = get_connector_class(connector.template)
        return connector_cls(
            connector=connector,
            template=connector.template,
            auth_profile=auth_profile,
            endpoints=endpoints,
            mappings=mappings,
            legacy_config=legacy_config,
            fallback_secret=fallback_secret or {},
            timeout=settings.connector_timeout_seconds,
            max_retries=settings.connector_max_retries,
        )

    def _load_integration_secret(self, connector: ClientConnector) -> dict:
        """Load credentials the client saved via their integration portal as a fallback."""
        try:
            client_id = connector.environment.client_id
            template_name = (getattr(connector.template, "name", None) or "").lower()
            integration_key = _TEMPLATE_TO_INTEGRATION_KEY.get(template_name)
            if not integration_key or not client_id:
                return {}
            vault_path = f"secret/integrations/{client_id}/{integration_key}"
            return read_secret(vault_path) or {}
        except Exception:
            return {}
