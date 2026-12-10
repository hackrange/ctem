"""Once per install: fold duplicate devices that overlapping syncs made before 1.33.3, and (v2) hosts split across
a disjoint DNS namespace, and (v3) short-name rows an endpoint tool made for machines it said were in domain "none",
and (v4) rows a cloud sync kept adding for one instance and hosts a scanner knows under two unrelated DNS names
(api/maintenance/merge_devices.py).

Syncing is paused while it runs, because a sync still holding a device it's about to delete would fail. It waits
at most 20 minutes for running syncs and shipper uploads already being applied to finish (else it resumes syncing and tries again in an hour), merges, rescores
only the merged devices, and resumes. Marked done in app_settings, so it never runs twice."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone

from celery.schedules import crontab

from api.core.tasks import celery_app

log = logging.getLogger("open-ctem.tasks")

DONE_KEY = "maintenance.device_merge_v4"   # v1: overlapping syncs (1.33.4); v2: disjoint namespace (1.35.1); v4: 1.60.1
ACTOR = "open-ctem upgrade (merging duplicate devices)"
WAIT_SECONDS = 20 * 60
PAUSE_MINUTES = 120   # an ended worker can't leave syncing paused for longer than this

celery_app.conf.beat_schedule["merge-duplicate-devices"] = {"task": "api.core.tasks_merge.merge_once", "schedule": crontab(minute=45),
                                                            "options": {"expires": 3000}}


async def _locks() -> list[str] | None:
    """Running syncs and shipper uploads being applied (api/core/ingest_inflight.py); None when Redis can't say."""
    from api.core import ingest_inflight
    try:
        r = ingest_inflight._redis()
        try:
            return [k async for k in r.scan_iter("sync_lock:*")] + [k async for k in r.scan_iter(ingest_inflight.PREFIX + "*")]
        finally:
            await r.aclose()
    except Exception:  # noqa: BLE001 -- can't tell what's running: don't merge
        log.warning("device merge: sync locks unreadable (Redis down?); trying again later")
        return None


async def run_once(sleep=asyncio.sleep, wait_seconds: int = WAIT_SECONDS, db=None) -> dict:
    if db is not None:
        return await _run(db, sleep, wait_seconds)
    from api.core.db import session_scope
    async with session_scope() as db:
        return await _run(db, sleep, wait_seconds)
    return {"skipped": "no database"}


async def _run(db, sleep, wait_seconds: int) -> dict:
    from sqlalchemy import select

    from api.core import sync_pause
    from api.maintenance import merge_devices
    from api.models.settings import AppSetting
    if (await db.execute(select(AppSetting.id).where(AppSetting.key == DONE_KEY))).first():
        return {"skipped": "done"}
    if await sync_pause.paused(db):
        return {"skipped": "syncing paused by someone else"}   # their maintenance; never resumed by us
    await sync_pause.set_pause(db, ACTOR, PAUSE_MINUTES)
    await db.commit()
    try:
        start = time.monotonic()
        while (busy := await _locks()) is None or busy:
            if time.monotonic() - start >= wait_seconds:
                return {"skipped": "syncs still running"}
            await sleep(15)
        out = await merge_devices.run(db, apply=True, rescore_all=False)
        db.add(AppSetting(key=DONE_KEY, is_sensitive=False,
                          value=json.dumps({"at": datetime.now(timezone.utc).isoformat(), **{k: out[k] for k in ("groups", "rows_removed", "skipped")}})))
        from api.models.settings import AuditLog
        db.add(AuditLog(actor_username="system", action="maintenance.device_merge", resource_type="device",
                        detail=f"merged {out['groups']} hosts, removed {out['rows_removed']} duplicate rows; "
                               f"{out['skipped']} names in more than one domain left alone"))
        await db.commit()
        log.info("device merge: %d hosts merged, %d duplicate rows removed", out["groups"], out["rows_removed"])
        return out
    finally:
        await db.rollback()
        st = await sync_pause.state(db)
        if st is not None and st["by"] == ACTOR:   # only our own pause, never an admin's
            await sync_pause.resume(db)
            await db.commit()


@celery_app.task(name="api.core.tasks_merge.merge_once", ignore_result=True, time_limit=3 * 3600, soft_time_limit=3 * 3600 - 300)
def merge_once():
    began = datetime.now(timezone.utc).isoformat()
    out = asyncio.run(run_once())
    if out.get("groups"):
        from api.core.tasks import post_sync_pipeline
        post_sync_pipeline.delay(began)   # rescores what the merge marked (not the whole fleet) and refreshes dashboards
