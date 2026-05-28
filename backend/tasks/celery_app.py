from celery import Celery
from celery.schedules import crontab

from backend.config import settings

celery_app = Celery(
    "hunter",
    broker=settings.resolved_celery_broker_url,
    backend=settings.resolved_celery_result_backend,
    include=[
        "backend.tasks.collection",
        "backend.tasks.scheduler",
        "backend.tasks.connector_scheduler_tasks",
        "backend.tasks.nlp_pipeline",
        "backend.tasks.backup",
        "backend.tasks.sigma_scan",
        "backend.tasks.secureworks_tasks",
        "backend.tasks.correlation_tasks",
        "backend.tasks.openvas_tasks",
        "backend.tasks.report_gen",
        "backend.tasks.cisa_kev_tasks",
        "backend.tasks.mitre_sync_tasks",
        "backend.tasks.vt_enrichment_tasks",
        "backend.tasks.triage_rule_tasks",
    ],
)

celery_app.conf.update(
    accept_content=["json"],
    task_serializer="json",
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    broker_connection_retry_on_startup=True,
    task_routes={
        # VT enrichment is best-effort and rate-limited — keep it out of the
        # main queue so it can never starve collection or hunting jobs.
        "backend.tasks.enrich_ioc_vt": {"queue": "enrichment"},
    },
    beat_schedule={
        # Source collection scheduler (polling-interval based).
        "dispatch-due-connector-runs": {
            "task": "backend.tasks.dispatch_due_connector_runs",
            "schedule": settings.collection_scheduler_interval_seconds,
        },
        # Midnight refresh: force one collection pass daily for all active
        # sources so source_data/search/vectorization are refreshed even when
        # source polling intervals are large.
        "dispatch-midnight-collection-runs": {
            "task": "backend.tasks.dispatch_midnight_collection_jobs",
            "schedule": crontab(hour=0, minute=0),
        },
        "daily-postgres-backup": {
            "task": "backend.tasks.run_backup",
            "schedule": crontab(hour=2, minute=0),
        },
        "sigma-rule-scan": {
            "task": "backend.tasks.run_sigma_scan",
            "schedule": crontab(minute="*/15"),
        },
        "secureworks-recent-sync-all-clients": {
            "task": "backend.tasks.secureworks_sync_all_clients",
            "schedule": crontab(minute=0),  # every hour
        },
        "run-scheduled-hunts": {
            "task": "backend.tasks.run_scheduled_hunts",
            "schedule": crontab(minute="*/30"),  # honours per-user HuntSchedule rows
        },
        "refresh-cisa-kev-cache": {
            "task": "backend.tasks.refresh_cisa_kev_cache",
            "schedule": crontab(hour=3, minute=0),  # daily at 03:00 UTC
        },
        "sync-mitre-attack": {
            "task": "backend.tasks.sync_mitre_attack",
            "schedule": crontab(hour=4, minute=0, day_of_week=1),  # weekly Monday 04:00 UTC
        },
        "evaluate-alert-triage-rules": {
            "task": "backend.tasks.evaluate_alert_triage_rules",
            "schedule": crontab(minute="*/2"),  # every 2 minutes
        },
    },
)
