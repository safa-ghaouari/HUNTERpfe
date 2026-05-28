"""Model registry — import order matters for SQLAlchemy mapper configuration.

Rules:
  1. Base first (no dependencies).
  2. Enums and association tables before the models that reference them.
  3. Models with no FK dependencies before models that reference them.
  4. All models must be imported here so that Base.metadata is complete
     when Alembic generates / runs migrations.
"""

# Core
from backend.models.base import Base

# Shared enumerations (Python-side; map to PostgreSQL ENUMs in the migration)
from backend.models.enums import (
    AlertStatus,
    AlertVerdict,
    AssetCriticality,
    AssetType,
    IocType,
    JobStatus,
    JobType,
    ReportStatus,
    ReportType,
    Severity,
    SourceType,
    ThreatType,
    TlpLevel,
)

# Association tables (must be registered with Base.metadata before the
# ORM classes that reference them via `secondary=`)
from backend.models.associations import alert_iocs, ioc_tags, threat_iocs

# ── Group 1: Identity & Access ─────────────────────────────────────────────
from backend.models.client import Client
from backend.models.user import User, UserRole

# ── Group 2: Pipeline (no FK to IoC / Alert yet) ──────────────────────────
from backend.models.source import Source
from backend.models.source_data import SourceData
from backend.models.hunt_hypothesis import HuntHypothesis
from backend.models.hunting_job import HuntingJob

# ── Group 3: Threat Intelligence ──────────────────────────────────────────
from backend.models.tag import Tag
from backend.models.ioc import IoC
from backend.models.threat import Threat
# Collected-article knowledge base (FKs sources + hunting_jobs from Group 2)
from backend.models.article import Article, ArticleHuntLink
from backend.models.article_chunk import ArticleChunk

# ── Group 4: Client Environment ───────────────────────────────────────────
from backend.models.asset import Asset
from backend.models.connectors import (
    ClientConnector,
    ClientEnvironment,
    ConnectorAuthProfile,
    ConnectorEndpoint,
    ConnectorFieldMapping,
    ConnectorHealth,
    ConnectorRun,
    ConnectorTemplate,
    ConnectorTemplateEndpoint,
    ConnectorTemplateMapping,
)
from backend.models.normalized import NormalizedEvent, NormalizedObservable, Vulnerability

# ── Group 5: Correlation & Detection ──────────────────────────────────────
from backend.models.alert import Alert
from backend.models.alert_feedback import AlertFeedback
from backend.models.enrichment import EnrichmentProvider, EnrichmentResult
from backend.models.mitre import AlertMitreMapping, CorrelationMitreMapping, MitreTechnique
from backend.models.sigma import SigmaExecution, SigmaMatch, SigmaRule

# ── Group 6: Reporting ────────────────────────────────────────────────────
from backend.models.report import Report

# ── Group 7: Secureworks Integration ──────────────────────────────────────
from backend.models.secureworks import (
    SecureworksConfig,
    SecureworksAlert,
    SecureworksInvestigation,
    SecureworksEntity,
    InternalTelemetryEvent,
)

# ── Group 8: OpenVAS Integration ──────────────────────────────────────────
from backend.models.openvas import OpenVASFinding

# ── Group 9: Correlation Engine Output ────────────────────────────────────
from backend.models.correlation import CorrelationFinding

# ── Group 10: Audit & Notifications ───────────────────────────────────────
from backend.models.audit_log import AuditLog
from backend.models.notification import Notification

# ── Group 11: Scheduling ──────────────────────────────────────────────────
from backend.models.hunt_schedule import HuntSchedule

# ── Group 12: Client self-service integrations ─────────────────────────────
from backend.models.client_integration import ClientIntegration

# ── Group 13: Alert auto-hunt trigger ──────────────────────────────────────
from backend.models.alert_triage_rule import AlertTriageRule

# ── Group 14: HUNTER Assistant chat (Groq + Llama 3.3 70B) ────────────────
from backend.models.hunter_chat import (
    ChatConversation,
    ChatFeedbackRating,
    ChatMessage,
    ChatMessageFeedback,
    ChatRole,
)

__all__ = [
    # Base
    "Base",
    # Enums
    "AlertStatus",
    "AlertVerdict",
    "AssetCriticality",
    "AssetType",
    "IocType",
    "JobStatus",
    "JobType",
    "ReportStatus",
    "ReportType",
    "Severity",
    "SourceType",
    "ThreatType",
    "TlpLevel",
    "UserRole",
    # Association tables
    "alert_iocs",
    "ioc_tags",
    "threat_iocs",
    # Models
    "Alert",
    "AlertFeedback",
    "AlertMitreMapping",
    "Article",
    "ArticleChunk",
    "ArticleHuntLink",
    "Asset",
    "AuditLog",
    "Client",
    "ClientConnector",
    "ClientEnvironment",
    "ConnectorAuthProfile",
    "ConnectorEndpoint",
    "ConnectorFieldMapping",
    "ConnectorHealth",
    "ConnectorRun",
    "ConnectorTemplate",
    "ConnectorTemplateEndpoint",
    "ConnectorTemplateMapping",
    "CorrelationFinding",
    "CorrelationMitreMapping",
    "EnrichmentProvider",
    "EnrichmentResult",
    "HuntHypothesis",
    "HuntingJob",
    "ClientIntegration",
    "HuntSchedule",
    "InternalTelemetryEvent",
    "IoC",
    "MitreTechnique",
    "NormalizedEvent",
    "NormalizedObservable",
    "Notification",
    "OpenVASFinding",
    "Report",
    "SigmaExecution",
    "SigmaMatch",
    "SigmaRule",
    "SecureworksAlert",
    "SecureworksConfig",
    "SecureworksEntity",
    "SecureworksInvestigation",
    "Source",
    "SourceData",
    "Tag",
    "Threat",
    "User",
    "Vulnerability",
    "AlertTriageRule",
    # HUNTER Assistant chat
    "ChatConversation",
    "ChatFeedbackRating",
    "ChatMessage",
    "ChatMessageFeedback",
    "ChatRole",
]
