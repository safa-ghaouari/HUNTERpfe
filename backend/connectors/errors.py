"""Connector engine exceptions."""


class ConnectorError(RuntimeError):
    """Base class for connector failures safe to expose in API summaries."""


class ConnectorConfigurationError(ConnectorError):
    """Connector metadata is incomplete or invalid."""


class ConnectorAuthError(ConnectorError):
    """Connector credentials are missing, invalid, or expired."""


class ConnectorSecretError(ConnectorAuthError):
    """Connector secrets could not be loaded safely."""


class ConnectorConnectionError(ConnectorError):
    """Connector endpoint could not be reached."""


class ConnectorRateLimitError(ConnectorError):
    """Connector endpoint returned a rate-limit response."""


class ConnectorMappingError(ConnectorError):
    """Raw records could not be mapped into normalized fields."""
