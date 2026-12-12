"""HuntStack (Threat Hunt's step-by-step AI investigation, api/hunt/agent.py) as a background job on the interactive
worker, with its live status (steps, elapsed time and estimated time left) in the task's progress for the page."""
from __future__ import annotations

import asyncio

from api.core.tasks import celery_app

# Imported after api.core.tasks_workers, which sets task_routes: a person is waiting on this one too
celery_app.conf.task_routes = {**(celery_app.conf.task_routes or {}), "api.core.tasks.hunt_stack": {"queue": "interactive"}}


@celery_app.task(name="api.core.tasks.hunt_stack", bind=True, time_limit=600, soft_time_limit=570)
def hunt_stack(self, question: str, time_range: str, sources: list[str] | None = None) -> dict:
    def progress(meta: dict):
        self.update_state(state="PROGRESS", meta=meta)
    return asyncio.run(_run(question, time_range, progress, sources))


async def _run(question: str, time_range: str, progress, sources: list[str] | None = None) -> dict:
    from api.core.db import session_scope
    from api.hunt.agent import investigate
    async with session_scope() as db:
        return await investigate(db, question, time_range, progress, sources)
