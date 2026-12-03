"""The SLA Report's common views built ahead (api/routes/sla_report.py warm), so opening the page answers from the
shared cache, every 15 minutes."""
from __future__ import annotations

import asyncio
import logging

from api.core.tasks import celery_app

log = logging.getLogger("open-ctem.tasks")
# Every 15 minutes; a build takes a minute or two on a large install and is kept 20 minutes, so there's no gap
celery_app.conf.beat_schedule["warm-sla-report"] = {"task": "api.core.tasks.warm_sla_report", "schedule": 900.0}


@celery_app.task(name="api.core.tasks.warm_sla_report", ignore_result=True, time_limit=540, soft_time_limit=500)
def warm_sla_report():
    asyncio.run(_warm())


async def _warm():
    from api.core.db import get_session
    from api.routes.sla_report import warm
    async for db in get_session():
        n = await warm(db)
        log.info("SLA report: %d common views built ahead", n)
        break
