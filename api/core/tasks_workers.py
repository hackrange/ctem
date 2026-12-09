"""Which worker runs what, and the saved slot counts (api/core/worker_slots.py) applied when a worker starts."""
from __future__ import annotations

import asyncio

from celery.signals import worker_ready

from api.core.tasks import celery_app

# What a person clicked and is waiting on runs on its own worker (worker-interactive in docker-compose.yml), so a
# long sync or rescore on the main worker never leaves them watching a spinner. Set here, imported by api.core.tasks,
# so the app and every worker route the same way
celery_app.conf.task_routes = {name: {"queue": "interactive"} for name in (
    "api.core.tasks.hunt_profile", "api.core.tasks.hunt_investigate", "api.core.tasks.hunt_run_search",
    "api.core.tasks.analyze_threat_alerts")}


async def _saved() -> dict:
    from api.core import worker_slots
    from api.core.db import session_scope
    async with session_scope() as db:
        return await worker_slots.load(db)


@celery_app.task(name="api.core.tasks.apply_worker_slots", ignore_result=True)
def apply_worker_slots(node: str | None = None):
    from api.core import worker_slots
    worker_slots.apply(celery_app, asyncio.run(_saved()), [node] if node else None)


@worker_ready.connect
def _on_ready(sender=None, **kwargs):
    # Runs in the worker's main process: the pool does the database read. Sent to the starting worker's own queue,
    # which is idle at start, so the count is set within seconds
    node = getattr(sender, "hostname", None)
    if node:
        from api.core.worker_slots import QUEUE, kind_of
        apply_worker_slots.apply_async((node,), queue=QUEUE[kind_of(node)], countdown=3)
