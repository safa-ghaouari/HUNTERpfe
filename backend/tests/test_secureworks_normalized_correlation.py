from __future__ import annotations

import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select

from backend.models.associations import hunt_ioc_links
from backend.models.alert import Alert
from backend.models.client import Client
from backend.models.enums import IocType, JobStatus, JobType, Severity, TlpLevel
from backend.models.hunting_job import HuntingJob
from backend.models.ioc import IoC
from backend.models.normalized import NormalizedEvent, NormalizedObservable
from backend.services.secureworks.mapper import extract_secureworks_observables, map_alert
from backend.services.secureworks.service import upsert_secureworks_normalized_record


def _secureworks_alert() -> dict:
    return {
        "id": "sw-alert-1",
        "headline": "Suspicious PowerShell callback",
        "description": "Callback to 8.8.8.8 using CVE-2025-12345 and T1059.",
        "severity": {"value": "high"},
        "status": {"value": "OPEN"},
        "confidence": {"value": 80},
        "createdAt": "2026-05-20T10:00:00Z",
        "events": [
            {
                "entities": [
                    {
                        "__typename": "AlertEntityEndpoint",
                        "hostname": "DESKTOP-1",
                        "username": "alice@example.com",
                        "ipAddresses": ["10.0.0.5", "10.0.0.6"],
                    },
                    {"__typename": "AlertEntityDomain", "name": "evil.com"},
                    {"__typename": "AlertEntityUrl", "url": "https://www.evil.com/login"},
                    {
                        "__typename": "AlertEntityFile",
                        "sha256": "a" * 64,
                        "md5": "b" * 32,
                    },
                    {
                        "__typename": "AlertEntityProcess",
                        "name": "powershell.exe",
                        "commandLine": "powershell.exe -enc T1059",
                    },
                ]
            }
        ],
    }


def test_secureworks_mapper_extracts_many_observables():
    raw = _secureworks_alert()
    mapped = map_alert(raw)
    observables = extract_secureworks_observables(raw, mapped=mapped)
    pairs = {(item["observable_type"], item["observable_value"]) for item in observables}

    assert ("ip", "10.0.0.5") in pairs
    assert ("ip", "10.0.0.6") in pairs
    assert ("ip", "8.8.8.8") in pairs
    assert ("domain", "evil.com") in pairs
    assert ("domain", "www.evil.com") in pairs
    assert ("url", "https://www.evil.com/login") in pairs
    assert ("hash", "a" * 64) in pairs
    assert ("hash", "b" * 32) in pairs
    assert ("email", "alice@example.com") in pairs
    assert ("hostname", "desktop-1") in pairs
    assert ("process", "powershell.exe") in pairs
    assert ("cve", "CVE-2025-12345") in pairs
    assert ("mitre", "T1059") in pairs


def test_secureworks_mapper_does_not_type_users_or_filenames_as_domains():
    raw = {
        "id": "sw-alert-pollution",
        "headline": "Unseen IP Address 41.188.100.47 From User Login (mohamed.tah)",
        "description": (
            "A registry event referenced C:\\Program Files\\Vk9 Security\\real-program.exe "
            "and malware.exe before contacting evil.com."
        ),
        "severity": {"value": "low"},
        "status": {"value": "OPEN"},
        "createdAt": "2026-05-20T10:00:00Z",
        "events": [],
    }

    mapped = map_alert(raw)
    observables = extract_secureworks_observables(raw, mapped=mapped)
    pairs = {(item["observable_type"], item["observable_value"]) for item in observables}

    assert ("domain", "evil.com") in pairs
    assert ("domain", "mohamed.tah") not in pairs
    assert ("domain", "real-program.exe") not in pairs
    assert ("domain", "malware.exe") not in pairs


def test_secureworks_mapper_extracts_secureworks_text_hints():
    raw = {
        "id": "sw-alert-text-hints",
        "headline": "Detected suspected impossible travel for user Djemila.Moctar",
        "description": (
            "Unseen IP Address 41.188.101.72 From User Login (Kaedi)\n\n"
            "Example:\n"
            "> Get-Service -Name redcloak\n"
            "> Service Name: AnyDesk"
        ),
        "severity": {"value": "low"},
        "status": {"value": "OPEN"},
        "createdAt": "2026-05-20T10:00:00Z",
        "attack_technique_ids": ["T1078"],
        "events": [],
    }

    mapped = map_alert(raw)
    observables = extract_secureworks_observables(raw, mapped=mapped)
    pairs = {(item["observable_type"], item["observable_value"]) for item in observables}

    assert ("user", "djemila.moctar") in pairs
    assert ("user", "kaedi") in pairs
    assert ("process", "Get-Service -Name redcloak") in pairs
    assert ("process", "AnyDesk") in pairs
    assert ("ip", "41.188.101.72") in pairs
    assert ("mitre", "T1078") in pairs


@pytest.mark.asyncio
async def test_secureworks_upsert_creates_normalized_event_and_observables(db_session):
    client = Client(name="Secureworks Normalized Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    raw = _secureworks_alert()
    mapped = map_alert(raw)
    await upsert_secureworks_normalized_record(
        db_session,
        client_id=client.id,
        record={
            "external_event_id": mapped["secureworks_alert_id"],
            "event_id": mapped["secureworks_alert_id"],
            "event_time": mapped["event_time"],
            "hostname": mapped["hostname"],
            "user_name": mapped["username"],
            "source_ip": mapped["src_ip"],
            "destination_ip": mapped["dst_ip"],
            "domain": mapped["domain"],
            "url": mapped["url"],
            "file_hash": mapped["file_hash"],
            "process_name": mapped["process_name"],
            "command_line": mapped["command_line"],
            "event_category": "secureworks_alert",
            "event_action": mapped["status"],
            "severity": mapped["severity_normalized"],
            "raw_event": raw,
        },
        data_type="alert",
    )
    await db_session.flush()

    events = list(
        (
            await db_session.execute(
                select(NormalizedEvent).where(
                    NormalizedEvent.client_id == client.id,
                    NormalizedEvent.source_type == "secureworks",
                )
            )
        ).scalars().all()
    )
    assert len(events) == 1
    assert events[0].external_event_id == "sw-alert-1"
    assert events[0].event_category == "secureworks_alert"

    rows = list(
        (
            await db_session.execute(
                select(NormalizedObservable).where(NormalizedObservable.client_id == client.id)
            )
        ).scalars().all()
    )
    pairs = {(row.observable_type, row.observable_value) for row in rows}
    assert ("ip", "10.0.0.5") in pairs
    assert ("ip", "10.0.0.6") in pairs
    assert ("domain", "www.evil.com") in pairs
    assert ("url", "https://www.evil.com/login") in pairs
    assert ("hash", "a" * 64) in pairs
    assert ("cve", "CVE-2025-12345") in pairs


@pytest.mark.asyncio
async def test_secureworks_upsert_enriches_event_fields_from_text_observables(db_session):
    client = Client(name="Secureworks Text Enrichment Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    raw = {
        "id": "sw-alert-text-enrichment",
        "headline": "Detected suspected impossible travel for user Djemila.Moctar",
        "description": (
            "Unseen IP Address 41.188.101.72 From User Login (Kaedi)\n\n"
            "Example:\n"
            "> Get-Service -Name redcloak"
        ),
        "severity": {"value": "low"},
        "status": {"value": "OPEN"},
        "createdAt": "2026-05-20T10:00:00Z",
        "attack_technique_ids": ["T1078"],
        "events": [],
    }
    mapped = map_alert(raw)

    await upsert_secureworks_normalized_record(
        db_session,
        client_id=client.id,
        record={
            "external_event_id": mapped["secureworks_alert_id"],
            "event_id": mapped["secureworks_alert_id"],
            "event_time": mapped["event_time"],
            "event_category": "secureworks_alert",
            "event_action": mapped["status"],
            "severity": mapped["severity_normalized"],
            "title": mapped["title"],
            "description": mapped["description"],
            "raw_event": raw,
        },
        data_type="alert",
    )
    await db_session.flush()

    event = (
        await db_session.execute(
            select(NormalizedEvent).where(
                NormalizedEvent.client_id == client.id,
                NormalizedEvent.source_type == "secureworks",
            )
        )
    ).scalar_one()

    assert event.user_name == "djemila.moctar"
    assert str(event.source_ip) == "41.188.101.72"
    assert event.command_line == "Get-Service -Name redcloak"

    rows = list(
        (
            await db_session.execute(
                select(NormalizedObservable).where(NormalizedObservable.client_id == client.id)
            )
        ).scalars().all()
    )
    pairs = {(row.observable_type, row.observable_value) for row in rows}
    assert ("user", "djemila.moctar") in pairs
    assert ("user", "kaedi") in pairs
    assert ("process", "Get-Service -Name redcloak") in pairs
    assert ("mitre", "T1078") in pairs


@pytest.mark.asyncio
async def test_domain_ioc_matches_url_host_observable(db_session):
    from backend.correlation.matchers.ioc_vs_events import match_ioc_vs_events

    client = Client(name="Observable Match Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    event = NormalizedEvent(
        client_id=client.id,
        source_type="secureworks",
        external_event_id="evt-1",
        event_time=datetime.now(timezone.utc),
        event_category="secureworks_alert",
        url="https://www.evil.com/login",
        raw_event={},
        fingerprint="event-" + uuid.uuid4().hex,
    )
    db_session.add(event)
    await db_session.flush()
    db_session.add(
        NormalizedObservable(
            client_id=client.id,
            event_id=event.id,
            observable_type="url",
            observable_value="https://www.evil.com/login",
            source_field="raw.events[0].entities[0].url",
            fingerprint="observable-" + uuid.uuid4().hex,
        )
    )
    await db_session.flush()

    ioc = IoC(
        type=IocType.DOMAIN,
        value="evil.com",
        value_normalized="evil.com",
        severity=Severity.HIGH,
        confidence=80,
        tlp=TlpLevel.AMBER,
        source_type="test",
    )

    results = await match_ioc_vs_events(db_session, client_id=client.id, ioc=ioc)

    assert len(results) == 1
    assert results[0].match_type == "domain"
    assert results[0].matched_value == "evil.com"
    assert results[0].extra["observable_match"] is True


@pytest.mark.asyncio
async def test_url_ioc_matches_parent_domain_observable(db_session):
    from backend.correlation.matchers.ioc_vs_events import match_ioc_vs_events

    client = Client(name="URL Parent Domain Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    event = NormalizedEvent(
        client_id=client.id,
        source_type="secureworks",
        external_event_id="evt-url-parent",
        event_time=datetime.now(timezone.utc),
        event_category="secureworks_alert",
        raw_event={},
        fingerprint="event-" + uuid.uuid4().hex,
    )
    db_session.add(event)
    await db_session.flush()
    db_session.add(
        NormalizedObservable(
            client_id=client.id,
            event_id=event.id,
            observable_type="domain",
            observable_value="evil.com",
            source_field="raw.events[0].entities[0].url.host",
            fingerprint="observable-" + uuid.uuid4().hex,
        )
    )
    await db_session.flush()

    ioc = IoC(
        type=IocType.URL,
        value="https://www.evil.com/login",
        value_normalized="https://www.evil.com/login",
        severity=Severity.HIGH,
        confidence=80,
        tlp=TlpLevel.AMBER,
        source_type="test",
    )

    results = await match_ioc_vs_events(db_session, client_id=client.id, ioc=ioc)

    assert len(results) == 1
    assert results[0].match_type == "url"
    assert results[0].matched_value == "https://www.evil.com/login"
    assert results[0].extra["observable_match"] is True


@pytest.mark.asyncio
async def test_hunt_scoped_ioc_loader_uses_link_table(db_session, admin_user):
    from backend.correlation.engine import _load_active_iocs

    client = Client(name="Hunt Link Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    hunt = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={},
    )
    linked_ioc = IoC(
        type=IocType.DOMAIN,
        value="reused.example",
        value_normalized="reused.example",
        severity=Severity.MEDIUM,
        confidence=75,
        tlp=TlpLevel.AMBER,
        source_type="test",
    )
    unrelated_ioc = IoC(
        type=IocType.DOMAIN,
        value="other.example",
        value_normalized="other.example",
        severity=Severity.MEDIUM,
        confidence=75,
        tlp=TlpLevel.AMBER,
        source_type="test",
    )
    db_session.add_all([hunt, linked_ioc, unrelated_ioc])
    await db_session.flush()
    await db_session.execute(
        hunt_ioc_links.insert().values(
            hunting_job_id=hunt.id,
            ioc_id=linked_ioc.id,
        )
    )
    await db_session.flush()

    rows = await _load_active_iocs(db_session, hunting_job_id=hunt.id)

    assert [row.id for row in rows] == [linked_ioc.id]


@pytest.mark.asyncio
async def test_correlation_engine_uses_passed_iocs_without_loading_all_active():
    from backend.correlation.engine import correlate_for_client

    client_id = uuid.uuid4()
    ioc = MagicMock()
    ioc.id = uuid.uuid4()
    ioc.type.value = "domain"
    ioc.value_normalized = "evil.com"
    ioc.confidence = 80
    ioc.source_type = "test"
    ioc.enrichment = {}
    ioc.is_active = True

    mock_session = AsyncMock()

    with (
        patch("backend.correlation.engine._load_active_iocs", new_callable=AsyncMock) as load_iocs,
        patch("backend.correlation.engine.get_cisa_kev_set", new_callable=AsyncMock, return_value=set()),
        patch("backend.correlation.engine._load_sw_alerts", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine._load_sw_investigations", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine._load_telemetry", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine.match_ioc_vs_events", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine.match_cve_vs_vulnerabilities", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine._correlate_mitre_techniques", new_callable=AsyncMock, return_value=0),
        patch("backend.correlation.engine._create_alerts_for_high_findings", new_callable=AsyncMock, return_value=0),
        patch("backend.correlation.engine._correlate_identity_alerts", new_callable=AsyncMock, return_value=0),
    ):
        result = await correlate_for_client(
            mock_session,
            client_id=client_id,
            hunting_job_id=uuid.uuid4(),
            iocs=[ioc],
            include_sigma=False,
        )

    load_iocs.assert_not_called()
    assert result["iocs_correlated"] == 1


@pytest.mark.asyncio
async def test_mitre_correlation_promotes_high_finding_to_alert(db_session, admin_user):
    from backend.correlation.engine import correlate_for_client

    client = Client(name="MITRE Alert Client", api_key_vault_path="secret/test")
    db_session.add(client)
    await db_session.flush()

    hunt = HuntingJob(
        type=JobType.FULL_HUNT,
        status=JobStatus.RUNNING,
        client_id=client.id,
        initiated_by=admin_user.id,
        params={
            "hypothesis_mitre_techniques": ["T1059.001"],
            "hypothesis_severity_hint": "critical",
        },
    )
    db_session.add(hunt)
    await db_session.flush()

    db_session.add(
        NormalizedObservable(
            client_id=client.id,
            observable_type="mitre",
            observable_value="T1059.001",
            source_field="secureworks.attack_technique_ids",
            fingerprint="observable-" + uuid.uuid4().hex,
        )
    )

    ioc = IoC(
        id=uuid.uuid4(),
        type=IocType.DOMAIN,
        value="unused.example",
        value_normalized="unused.example",
        severity=Severity.LOW,
        confidence=50,
        tlp=TlpLevel.AMBER,
        source_type="test",
        is_active=True,
    )

    with (
        patch("backend.correlation.engine.get_cisa_kev_set", new_callable=AsyncMock, return_value=set()),
        patch("backend.correlation.engine.match_ioc_vs_events", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine.match_cve_vs_vulnerabilities", new_callable=AsyncMock, return_value=[]),
        patch("backend.correlation.engine.notify_alert_created", new_callable=AsyncMock),
        patch("backend.correlation.engine._try_auto_map_alert", new_callable=AsyncMock),
    ):
        result = await correlate_for_client(
            db_session,
            client_id=client.id,
            hunting_job_id=hunt.id,
            iocs=[ioc],
            include_sigma=False,
        )

    alerts = list(
        (
            await db_session.execute(
                select(Alert).where(
                    Alert.client_id == client.id,
                    Alert.hunting_job_id == hunt.id,
                )
            )
        ).scalars().all()
    )

    assert result["mitre_findings"] == 1
    assert result["alerts_created"] == 1
    assert len(alerts) == 1
    assert alerts[0].mitre_technique_id == "T1059.001"
    assert alerts[0].title == "MITRE T1059.001 activity correlated in client environment"
