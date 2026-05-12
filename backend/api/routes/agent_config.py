"""GET /admin/clients/{client_id}/agent-config

Returns a ready-to-use agent setup package (Filebeat YAML, Winlogbeat YAML,
HTTP push curl command) so a client's IT team can start shipping logs without
manual configuration.
"""

from __future__ import annotations

import textwrap
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.config import settings
from backend.db.database import get_db_session
from backend.models.client import Client
from backend.models.user import User

router = APIRouter(prefix="/admin/clients", tags=["agent-config"])


@router.get(
    "/{client_id}/agent-config",
    summary="Get agent configuration for a client",
)
async def get_agent_config(
    client_id: UUID,
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    client = await session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found")

    host = settings.logstash_host
    client_uuid = str(client_id)

    filebeat_yaml = textwrap.dedent(f"""\
        filebeat.inputs:
          - type: log
            enabled: true
            paths:
              - /var/log/*.log
              - /var/log/syslog
              - /var/log/auth.log
            fields:
              client_id: "{client_uuid}"
            fields_under_root: false

        output.logstash:
          hosts: ["{host}:5044"]
          ssl.enabled: false

        # Optional: tag events with the asset hostname
        processors:
          - add_host_metadata: ~
    """)

    winlogbeat_yaml = textwrap.dedent(f"""\
        winlogbeat.event_logs:
          - name: Application
          - name: System
          - name: Security
          - name: Microsoft-Windows-Sysmon/Operational
            ignore_older: 72h

        fields:
          client_id: "{client_uuid}"
        fields_under_root: false

        output.logstash:
          hosts: ["{host}:5044"]
          ssl.enabled: false

        processors:
          - add_host_metadata: ~
    """)

    http_creds = f"{settings.logstash_http_user}:{settings.logstash_http_password or '<LOGSTASH_HTTP_PASSWORD>'}"
    http_push_curl = (
        f"curl -u {http_creds}"
        f" -X POST http://{host}:8088"
        f" -H 'Content-Type: application/json'"
        f" -d '{{\"client_id\":\"{client_uuid}\",\"message\":\"test event\",\"@timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}'"
    )

    syslog_instructions = textwrap.dedent(f"""\
        Configure your firewall / network device to forward syslog to:
          UDP: {host}:5514
          TCP: {host}:5514

        Ensure logs include a 'client_id={client_uuid}' field or contact the SOC
        team to add a static mapping in the Logstash pipeline.
    """)

    return {
        "client_id": client_uuid,
        "client_name": client.name,
        "logstash_host": host,
        "logstash_beats_port": 5044,
        "logstash_syslog_port": 5514,
        "logstash_http_port": 8088,
        "filebeat_yaml": filebeat_yaml,
        "winlogbeat_yaml": winlogbeat_yaml,
        "http_push_curl": http_push_curl,
        "syslog_instructions": syslog_instructions,
    }
