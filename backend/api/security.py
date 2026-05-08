"""Reusable API security and tenant-ownership helpers."""

from __future__ import annotations

from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.alert import Alert
from backend.models.connectors import ClientConnector, ClientEnvironment
from backend.models.correlation import CorrelationFinding
from backend.models.report import Report
from backend.models.user import User, UserRole
from backend.models.vpn import VPNConnection


def ensure_client_access(user: User, client_id: UUID) -> UUID:
    """Allow SOC admins or the matching client user for a client-scoped object."""
    if user.role == UserRole.ADMIN_SOC:
        return client_id
    if user.role != UserRole.CLIENT or user.client_id is None or user.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    return client_id


def ensure_client_scope(user: User) -> UUID:
    if user.role != UserRole.CLIENT or user.client_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated client user is not linked to a client scope.",
        )
    return user.client_id


async def ensure_alert_belongs_to_client(session: AsyncSession, alert_id: UUID, client_id: UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None or alert.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return alert


async def ensure_report_belongs_to_client(
    session: AsyncSession,
    report_id: UUID,
    client_id: UUID,
    *,
    require_published: bool = False,
) -> Report:
    report = await session.get(Report, report_id)
    if report is None or report.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    if require_published and (not report.published_to_client or report.review_status == "archived"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return report


async def ensure_correlation_belongs_to_client(
    session: AsyncSession,
    correlation_id: UUID,
    client_id: UUID,
) -> CorrelationFinding:
    finding = await session.get(CorrelationFinding, correlation_id)
    if finding is None or finding.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Correlation finding not found.")
    return finding


async def ensure_environment_belongs_to_client(
    session: AsyncSession,
    environment_id: UUID,
    client_id: UUID,
) -> ClientEnvironment:
    environment = await session.get(ClientEnvironment, environment_id)
    if environment is None or environment.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Environment not found.")
    return environment


async def ensure_connector_belongs_to_environment(
    session: AsyncSession,
    connector_id: UUID,
    environment_id: UUID,
) -> ClientConnector:
    connector = await session.get(ClientConnector, connector_id)
    if connector is None or connector.environment_id != environment_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    return connector


async def ensure_vpn_belongs_to_client(
    session: AsyncSession,
    vpn_connection_id: UUID,
    client_id: UUID,
) -> VPNConnection:
    vpn_connection = await session.get(VPNConnection, vpn_connection_id)
    if vpn_connection is None or vpn_connection.client_id != client_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="VPN connection not found.")
    return vpn_connection
