from backend.services.sources.scheduler import dispatch_due_collection_jobs
from backend.tasks.celery_app import celery_app
from backend.tasks.loop_runner import run_async


@celery_app.task(name="backend.tasks.dispatch_due_collection_jobs", bind=True)
def dispatch_due_collection_jobs_task(self) -> dict[str, object]:
    summary = run_async(dispatch_due_collection_jobs())
    summary["celery_task_id"] = self.request.id
    return summary


@celery_app.task(name="backend.tasks.dispatch_midnight_collection_jobs", bind=True)
def dispatch_midnight_collection_jobs_task(self) -> dict[str, object]:
    summary = run_async(
        dispatch_due_collection_jobs(force_run=True, trigger="midnight_daily")
    )
    summary["celery_task_id"] = self.request.id
    return summary
