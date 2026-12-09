"""The Priority Calculator's Code, Web apps and Cloud inputs (api/core/priority_refresh.py): after each sync's pipeline
(api/core/tasks.py) and at a set time each day. It also fills the new columns the first time after an upgrade, in
batches, without locking findings. A cloud account classification updates its resources itself, at once."""
from __future__ import annotations

import asyncio
import logging

from celery.schedules import crontab

from api.core.tasks import celery_app

log = logging.getLogger("open-ctem.tasks")

# a set time each day (a timer would restart with every deploy)
celery_app.conf.beat_schedule["priority-inputs"] = {"task": "api.core.tasks.refresh_priority_inputs",
                                                    "schedule": crontab(hour=4, minute=45), "options": {"expires": 3600}}
# the Infrastructure facet snapshot (api/core/infra_facets.py): every 10 minutes, on the regular worker
celery_app.conf.beat_schedule["infra-facets"] = {"task": "api.core.tasks.refresh_infra_facets",
                                                 "schedule": crontab(minute="*/10"), "options": {"expires": 540}}


async def run() -> dict | None:
    """After each sync's pipeline: the derived inputs, then the Infrastructure facet snapshot."""
    from api.core.db import session_scope
    from api.core.priority_refresh import refresh
    got = None
    try:
        async with session_scope() as db:
            got = await refresh(db)
    except Exception:  # noqa: BLE001 -- the next run tries again; the calculator falls back to the asset's exposure
        log.exception("priority inputs refresh failed")
    await run_infra_facets()
    return got


async def run_infra_facets() -> dict | None:
    from api.core import infra_facets
    from api.core.db import session_scope
    try:
        async with session_scope() as db:
            return await infra_facets.refresh(db)
    except Exception:  # noqa: BLE001 -- readers keep the last snapshot; the next run tries again
        log.exception("infrastructure facet snapshot failed")
        return None


@celery_app.task(name="api.core.tasks.refresh_priority_inputs", ignore_result=True, time_limit=3600, soft_time_limit=3300)
def refresh_priority_inputs():
    asyncio.run(run())


@celery_app.task(name="api.core.tasks.refresh_infra_facets", ignore_result=True, time_limit=1200, soft_time_limit=1100)
def refresh_infra_facets():
    asyncio.run(run_infra_facets())
