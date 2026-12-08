"""Asset Management jobs: carrier tracking for shipped assets, dropping expired undo snapshots, and folding a
hand-entered device into the one a tool reports with its serial (api/core/asset_adopt.py)."""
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

celery_app.conf.beat_schedule["asset-adopt"] = {"task": "api.core.tasks_assets.adopt_devices", "schedule": 900.0,
                                                "options": {"expires": 800}}


async def _track() -> int:
    from api.core.asset_tracking import refresh_due
    from api.core.db import session_scope
    async with session_scope() as db:
        return await refresh_due(db)
    return 0


async def _prune() -> int:
    from api.core.asset_snapshot import prune
    from api.core.db import session_scope
    async with session_scope() as db:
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


async def _adopt() -> dict:
    from api.core.asset_adopt import adopt
    from api.core.db import session_scope
    from api.core.tasks_merge import _locks
    busy = await _locks()
    if busy is None or busy:   # a sync may be holding the device a merge would change
        return {"skipped": "syncs running"}
    async with session_scope() as db:
        return await adopt(db)
    return {}


@celery_app.task(name="api.core.tasks_assets.adopt_devices", ignore_result=True, time_limit=600)
def adopt_devices() -> None:
    out = asyncio.run(_adopt())
    if out.get("adopted"):
        log.info("asset adopt: %d hand-entered devices joined the device a tool reports", out["adopted"])
