"""CSV upload connector placeholder.

CSV payload parsing is supported by the universal ingestion API.
"""

from backend.connectors.base import BaseConnector


class CsvUploadConnector(BaseConnector):
    connector_key = "csv_upload"
