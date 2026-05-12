"""Connector implementation registry."""

from __future__ import annotations

import re
from typing import Type

from backend.connectors.base import BaseConnector
from backend.connectors.builtin.fortinet import FortinetConnector
from backend.connectors.builtin.openvas import OpenVASConnector
from backend.connectors.builtin.secureworks import SecureworksConnector
from backend.connectors.builtin.wazuh import WazuhConnector
from backend.connectors.errors import ConnectorConfigurationError
from backend.connectors.generic.csv_upload import CsvUploadConnector
from backend.connectors.generic.json_upload import JsonUploadConnector
from backend.connectors.generic.rest_api import GenericRestConnector
from backend.connectors.generic.syslog import SyslogConnector
from backend.connectors.generic.webhook import WebhookConnector


CONNECTORS: dict[str, Type[BaseConnector]] = {
    # SIEM
    "wazuh": WazuhConnector,
    # EDR/XDR
    "secureworks": SecureworksConnector,
    "secureworks_taegis_xdr": SecureworksConnector,
    # Vulnerability Scanner
    "openvas": OpenVASConnector,
    "greenbone": OpenVASConnector,
    "openvas_greenbone": OpenVASConnector,
    # Firewall / Network Security
    "fortinet": FortinetConnector,
    "fortigate": FortinetConnector,
    # Generic REST
    "generic_rest": GenericRestConnector,
    "generic_rest_api": GenericRestConnector,
    "rest_api": GenericRestConnector,
    # Push-based
    "json_upload": JsonUploadConnector,
    "generic_json_upload": JsonUploadConnector,
    "webhook": WebhookConnector,
    "generic_webhook": WebhookConnector,
    "syslog": SyslogConnector,
    "generic_syslog": SyslogConnector,
    "csv_upload": CsvUploadConnector,
    "generic_csv_upload": CsvUploadConnector,
}


def connector_key(value: str | None) -> str:
    text = (value or "").strip().lower()
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")


def get_connector_class(template: object | None, explicit_key: str | None = None) -> Type[BaseConnector]:
    keys = [connector_key(explicit_key)]
    if template is not None:
        keys.extend([
            connector_key(getattr(template, "name", None)),
            connector_key(getattr(template, "vendor", None)),
            connector_key(getattr(template, "category", None)),
        ])
    for key in keys:
        if key and key in CONNECTORS:
            return CONNECTORS[key]
    raise ConnectorConfigurationError(
        "Connector implementation is not registered. Configure the template as Generic REST API "
        "to use the generic REST connector."
    )
