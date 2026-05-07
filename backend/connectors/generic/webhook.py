"""Webhook connector placeholder for push-based ingestion."""

from backend.connectors.base import BaseConnector


class WebhookConnector(BaseConnector):
    connector_key = "webhook"
