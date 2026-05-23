from functools import lru_cache
from uuid import UUID

from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk

from backend.config import settings
from backend.models.enums import IocType

_IOC_FIELD_MAP = {
    IocType.IP: "observed_ips",
    IocType.DOMAIN: "observed_domains",
    IocType.URL: "observed_urls",
    IocType.MD5: "observed_hashes",
    IocType.SHA1: "observed_hashes",
    IocType.SHA256: "observed_hashes",
    IocType.EMAIL: "observed_emails",
    IocType.CVE: "observed_cves",
}


def client_logs_index_name(client_id: UUID) -> str:
    return f"hunter-client-logs-{str(client_id).replace('-', '')}"


@lru_cache(maxsize=1)
def get_elasticsearch_client() -> Elasticsearch:
    kwargs: dict = {"request_timeout": 30}
    if settings.elasticsearch_username and settings.elastic_password:
        kwargs["basic_auth"] = (settings.elasticsearch_username, settings.elastic_password)
    if settings.elasticsearch_ca_certs:
        kwargs["ca_certs"] = settings.elasticsearch_ca_certs
    return Elasticsearch(settings.elasticsearch_url, **kwargs)


def ensure_client_logs_index(client_id: UUID) -> str:
    client = get_elasticsearch_client()
    index_name = client_logs_index_name(client_id)

    if client.indices.exists(index=index_name):
        return index_name

    client.indices.create(
        index=index_name,
        settings={
            "number_of_shards": 1,
            "number_of_replicas": 0,
        },
        mappings={
            "dynamic": True,
            "properties": {
                "@timestamp": {"type": "date"},
                "message": {"type": "text"},
                "source": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "external_id": {"type": "keyword"},
                "hostname": {"type": "keyword"},
                "ip_address": {"type": "ip"},
                "username": {"type": "keyword"},
                "asset_type": {"type": "keyword"},
                "os": {"type": "keyword"},
                "indicator_values": {"type": "keyword", "ignore_above": 2048},
                "observed_ips": {"type": "ip"},
                "observed_domains": {"type": "keyword"},
                "observed_urls": {"type": "keyword", "ignore_above": 2048},
                "observed_hashes": {"type": "keyword"},
                "observed_emails": {"type": "keyword"},
                "observed_cves": {"type": "keyword"},
                "raw_event": {"type": "object", "enabled": False},
            },
        },
    )
    return index_name


def delete_client_logs_index(client_id: UUID) -> tuple[str, bool]:
    """Delete the per-client log index used by hunts and Sigma.

    Returns ``(index_name, deleted)``. Missing indices are treated as a clean
    no-op so reset scripts can be safely re-run.
    """
    client = get_elasticsearch_client()
    index_name = client_logs_index_name(client_id)
    if not client.indices.exists(index=index_name):
        return index_name, False
    client.indices.delete(index=index_name)
    return index_name, True


def bulk_index_client_logs(client_id: UUID, documents: list[dict]) -> tuple[str, int]:
    client = get_elasticsearch_client()
    index_name = ensure_client_logs_index(client_id)

    actions = []
    for document in documents:
        action = {
            "_index": index_name,
            "_source": document,
        }
        external_id = document.get("external_id")
        if external_id:
            action["_id"] = external_id
        actions.append(action)

    success_count, errors = bulk(client, actions, refresh="wait_for", stats_only=False)
    if errors:
        raise RuntimeError(f"Failed to index {len(errors)} log documents into Elasticsearch.")

    return index_name, success_count


def fetch_recent_client_logs(client_id: UUID, limit: int = 20) -> list[dict]:
    client = get_elasticsearch_client()
    index_name = ensure_client_logs_index(client_id)
    response = client.search(
        index=index_name,
        size=limit,
        query={"match_all": {}},
        sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
    )
    return response["hits"]["hits"]


def search_client_logs_by_ioc(
    client_id: UUID,
    *,
    ioc_type: IocType,
    value: str,
    limit: int = 50,
) -> list[dict]:
    field_name = _IOC_FIELD_MAP.get(ioc_type)
    if field_name is None:
        return []

    client = get_elasticsearch_client()
    index_name = ensure_client_logs_index(client_id)
    response = client.search(
        index=index_name,
        size=limit,
        query={"term": {field_name: {"value": value}}},
        sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
    )
    return response["hits"]["hits"]


def search_client_logs_by_keywords(
    client_id: UUID,
    *,
    keywords: list[str],
    period_days: int | None = None,
    limit: int = 50,
) -> list[dict]:
    """Return client-log events whose message matches ANY of the keywords.

    This executes a hunt hypothesis's `CONTAINS_ANY(keywords)` intent against
    the logs already ingested for the client. Matching is a phrase match on the
    analyzed `message` field so multi-word keywords ("failed login") match as a
    unit. When `period_days` is given, results are bounded to the last N days.
    Returns an empty list when no usable keywords are supplied.
    """
    cleaned = [str(k).strip() for k in (keywords or []) if str(k).strip()]
    if not cleaned:
        return []

    client = get_elasticsearch_client()
    index_name = ensure_client_logs_index(client_id)
    bool_query: dict = {
        "should": [{"match_phrase": {"message": kw}} for kw in cleaned],
        "minimum_should_match": 1,
    }
    if period_days:
        try:
            days = int(period_days)
        except (TypeError, ValueError):
            days = 0
        if days >= 1:
            bool_query["filter"] = [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}]

    response = client.search(
        index=index_name,
        size=limit,
        query={"bool": bool_query},
        sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
    )
    return response["hits"]["hits"]


def search_client_logs_by_iocs(
    client_id: UUID,
    *,
    values_by_field: dict[str, set[str]],
    limit: int = 1000,
) -> list[dict]:
    """Bulk IoC correlation — match MANY IoCs against client logs in ONE query.

    `values_by_field` maps an observed-field name (observed_ips, observed_domains,
    …) to the set of IoC values to look for in it. A single ES `terms` query per
    field (combined with should/minimum_should_match=1) replaces the previous
    per-IoC loop, so correlating thousands of IoCs is one round-trip instead of
    thousands — which is what kept the DB transaction idle past the
    idle-in-transaction timeout and crashed large hunts.

    Returns the matching log hits; the caller maps each hit back to the IoCs that
    matched by intersecting the hit's observed-* arrays with the queried values.
    """
    cleaned = {
        field: [v for v in values if v]
        for field, values in (values_by_field or {}).items()
        if values
    }
    cleaned = {field: vals for field, vals in cleaned.items() if vals}
    if not cleaned:
        return []

    client = get_elasticsearch_client()
    index_name = ensure_client_logs_index(client_id)
    should = [{"terms": {field: vals}} for field, vals in cleaned.items()]
    response = client.search(
        index=index_name,
        size=limit,
        query={"bool": {"should": should, "minimum_should_match": 1}},
        sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
    )
    return response["hits"]["hits"]
