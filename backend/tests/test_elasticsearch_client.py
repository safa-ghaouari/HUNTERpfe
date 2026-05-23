from uuid import UUID
from unittest.mock import MagicMock, patch

from backend.integrations.elasticsearch_client import (
    client_logs_index_name,
    delete_client_logs_index,
)


def test_delete_client_logs_index_deletes_existing_index():
    client_id = UUID("a5aa0c0c-64a1-48eb-89e3-6342b9d2ac04")
    es_client = MagicMock()
    es_client.indices.exists.return_value = True

    with patch(
        "backend.integrations.elasticsearch_client.get_elasticsearch_client",
        return_value=es_client,
    ):
        index_name, deleted = delete_client_logs_index(client_id)

    assert index_name == client_logs_index_name(client_id)
    assert deleted is True
    es_client.indices.delete.assert_called_once_with(index=index_name)


def test_delete_client_logs_index_is_noop_when_missing():
    client_id = UUID("a5aa0c0c-64a1-48eb-89e3-6342b9d2ac04")
    es_client = MagicMock()
    es_client.indices.exists.return_value = False

    with patch(
        "backend.integrations.elasticsearch_client.get_elasticsearch_client",
        return_value=es_client,
    ):
        index_name, deleted = delete_client_logs_index(client_id)

    assert index_name == client_logs_index_name(client_id)
    assert deleted is False
    es_client.indices.delete.assert_not_called()
