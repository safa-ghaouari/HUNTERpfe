"""Syslog connector placeholder for later listener integration."""

from backend.connectors.base import BaseConnector


class SyslogConnector(BaseConnector):
    connector_key = "syslog"
