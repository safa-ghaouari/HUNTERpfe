"""JSON upload connector placeholder.

JSON upload ingestion is handled by the universal ingestion API. This class
exists so connector templates can resolve cleanly through the registry.
"""

from backend.connectors.base import BaseConnector


class JsonUploadConnector(BaseConnector):
    connector_key = "json_upload"
