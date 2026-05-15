from __future__ import annotations

import os
import uuid
import logging
from dataclasses import dataclass

from backend.integrations.vault_client import write_secret
from backend.models.enums import SourceType
from backend.models.source import Source

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DefaultSource:
    name: str
    type: SourceType
    url: str
    polling_interval_minutes: int
    description: str
    api_key_env: str | None = None
    requires_api_key: bool = False


DEFAULT_INTELLIGENCE_SOURCES: tuple[DefaultSource, ...] = (
    DefaultSource(
        name="CERT-FR",
        type=SourceType.RSS,
        url="https://www.cert.ssi.gouv.fr/feed/",
        polling_interval_minutes=60,
        description="French national CERT advisories, alerts, and IOC bulletins.",
    ),
    DefaultSource(
        name="SANS Internet Storm Center",
        type=SourceType.RSS,
        url="https://isc.sans.edu/rssfeed_full.xml",
        polling_interval_minutes=60,
        description="SANS ISC daily threat reports and handler diaries.",
    ),
    DefaultSource(
        name="BleepingComputer",
        type=SourceType.RSS,
        url="https://www.bleepingcomputer.com/feed/",
        polling_interval_minutes=60,
        description="Ransomware, malware, breach, and vulnerability reporting.",
    ),
    DefaultSource(
        name="The Hacker News",
        type=SourceType.RSS,
        url="https://feeds.feedburner.com/TheHackersNews",
        polling_interval_minutes=60,
        description="CVE disclosures, APT activity, and breach analysis.",
    ),
    DefaultSource(
        name="CIRCL OSINT Feed",
        type=SourceType.CIRCL,
        url=os.environ.get(
            "CIRCL_FEED_URL",
            "https://www.circl.lu/doc/misp/feed-osint/manifest.json",
        ),
        polling_interval_minutes=240,
        description="CIRCL public OSINT feed manifest.",
    ),
    DefaultSource(
        name="AlienVault OTX",
        type=SourceType.OTX,
        url="https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20",
        polling_interval_minutes=120,
        description="AlienVault OTX subscribed pulses. Requires OTX_API_KEY.",
        api_key_env="OTX_API_KEY",
        requires_api_key=True,
    ),
    DefaultSource(
        name="NIST NVD CVE Feed",
        type=SourceType.NVD,
        url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        polling_interval_minutes=360,
        description="NIST National Vulnerability Database — structured CVE feed with CVSS scores and affected products.",
        api_key_env="NVD_API_KEY",
        requires_api_key=False,  # public access available; key increases rate limits
    ),
    DefaultSource(
        name="Abuse.ch URLhaus",
        type=SourceType.ABUSE_CH,
        # Use the authenticated export URL when an auth key is available; fall back
        # to the public no-auth CSV feed so the source works out-of-the-box.
        url=os.environ.get(
            "ABUSE_CH_URL",
            "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
            if os.environ.get("ABUSE_CH_AUTH_KEY", "").strip()
            else "https://urlhaus.abuse.ch/downloads/csv_recent/",
        ),
        polling_interval_minutes=120,
        description="Abuse.ch URLhaus malware URL dataset. Uses public feed if no ABUSE_CH_AUTH_KEY is set.",
        api_key_env="ABUSE_CH_AUTH_KEY",
        requires_api_key=False,  # public feed is available without credentials
    ),
)


def build_source_from_default(definition: DefaultSource) -> Source:
    source_id = uuid.uuid4()
    api_key_vault_path = None
    is_active = True

    if definition.api_key_env:
        api_key_value = os.environ.get(definition.api_key_env, "").strip()
        if api_key_value:
            api_key_vault_path = f"secret/sources/{source_id}"
            try:
                write_secret(api_key_vault_path, {"api_key": api_key_value})
            except Exception:
                logger.warning(
                    "Default source %s has an API key env var but Vault write failed; "
                    "creating it inactive without storing the key.",
                    definition.name,
                )
                api_key_vault_path = None
                is_active = False
        elif definition.requires_api_key:
            is_active = False

    return Source(
        id=source_id,
        name=definition.name,
        type=definition.type,
        url=definition.url,
        polling_interval_minutes=definition.polling_interval_minutes,
        is_active=is_active,
        api_key_vault_path=api_key_vault_path,
    )
