"""HuntStack (Threat Hunt's step-by-step AI investigation, api/hunt/agent.py) as a background job on the interactive
worker, with its live status (steps, elapsed time and estimated time left) in the task's progress for the page; the
short check that brings in the rows of its searches still running in Splunk when it answered (api/hunt/late_jobs.py);
and a re-assessment of a saved hunt's answer once those rows are in (api/hunt/reassess.py)."""
from __future__ import annotations

import asyncio

from api.core.tasks import celery_app

# Imported after api.core.tasks_workers, which sets task_routes: a person is waiting on these too
celery_app.conf.task_routes = {**(celery_app.conf.task_routes or {}),
                               **{n: {"queue": "interactive"} for n in ("api.core.tasks.hunt_stack", "api.core.tasks.hunt_late",
                                                                       "api.core.tasks.hunt_reassess")}}


@celery_app.task(name="api.core.tasks.hunt_stack", bind=True, time_limit=600, soft_time_limit=570)
def hunt_stack(self, question: str, time_range: str, sources: list[str] | None = None, owner: str | None = None) -> dict:
    def progress(meta: dict):
        self.update_state(state="PROGRESS", meta=meta)
    return asyncio.run(_run(question, time_range, progress, sources, self.request.id, owner))


async def _run(question: str, time_range: str, progress, sources: list[str] | None = None,
               task_id: str | None = None, owner: str | None = None) -> dict:
    from api.core.db import session_scope
    from api.hunt.agent import investigate
    async with session_scope() as db:
        return await investigate(db, question, time_range, progress, sources, task_id=task_id, owner=owner)


@celery_app.task(name="api.core.tasks.hunt_late", ignore_result=True, time_limit=180, soft_time_limit=170)
def hunt_late(task_id: str, owner: str) -> None:
    """One look at a finished hunt's searches still running in Splunk; again in CHECK_EVERY seconds while any are left."""
    from api.hunt import late_jobs
    if asyncio.run(late_jobs.check(task_id, owner)):
        hunt_late.apply_async((task_id, owner), countdown=late_jobs.CHECK_EVERY)


@celery_app.task(name="api.core.tasks.hunt_reassess", ignore_result=True, time_limit=240, soft_time_limit=225)
def hunt_reassess(saved_id: str, owner: str) -> None:
    from api.hunt import reassess
    asyncio.run(reassess.run(saved_id, owner))
