"""Asset Management jobs: carrier tracking for shipped assets, and dropping expired undo snapshots."""
from __future__ import annotations

import asyncio
import logging

from celery.schedules import crontab

from api.core.tasks import celery_app

log = logging.getLogger("open-ctem.tasks")

celery_app.conf.beat_schedule["asset-tracking"] = {"task": "api.core.tasks_assets.track_shipments", "schedule": 1800.0,
                                                   "options": {"expires": 1700}}
celery_app.conf.beat_schedule["asset-snapshot-prune"] = {"task": "api.core.tasks_assets.prune_snapshots",
                                                         "schedule": crontab(minute=40, hour=5), "options": {"expires": 3600}}


async def _track() -> int:
    from api.core.asset_tracking import refresh_due
    from api.core.db import get_session
    async for db in get_session():
        return await refresh_due(db)
    return 0


async def _prune() -> int:
    from api.core.asset_snapshot import prune
    from api.core.db import get_session
    async for db in get_session():
        n = await prune(db)
        await db.commit()
        return n
    return 0


@celery_app.task(name="api.core.tasks_assets.track_shipments", ignore_result=True, time_limit=1500, soft_time_limit=1400)
def track_shipments() -> None:
    n = asyncio.run(_track())
    if n:
        log.info("asset tracking: checked %d shipments", n)


@celery_app.task(name="api.core.tasks_assets.prune_snapshots", ignore_result=True, time_limit=600)
def prune_snapshots() -> None:
    asyncio.run(_prune())
