"""Cyber Threats AI triage (api/core/threat_triage_ai.py) every 15 minutes; it does nothing unless Admin > AI usage
turns alert triage on. Also clears suppressions whose alert is gone."""
from __future__ import annotations

import asyncio

from celery.schedules import crontab

from api.core.tasks import celery_app

celery_app.conf.beat_schedule["alert-triage"] = {"task": "api.core.tasks_triage.alert_triage",
                                                 "schedule": crontab(minute="3,18,33,48"), "options": {"expires": 840}}


@celery_app.task(name="api.core.tasks_triage.alert_triage", ignore_result=True, time_limit=600, soft_time_limit=540)
def alert_triage():
    import redis
    from api.core.config import get_settings
    try:   # one run at a time, so two runs never pay for the same rows
        lock = redis.from_url(get_settings().redis_url).lock("alert_triage_lock", timeout=600, blocking=False)
        if not lock.acquire():
            return
    except redis.RedisError:
        return
    try:
        asyncio.run(_run())
    finally:
        try:
            lock.release()
        except redis.RedisError:
            pass


async def _run():
    from sqlalchemy import delete, select
    from api.core.db import session_scope
    from api.core.threat_triage_ai import run
    from api.models.alert_suppress import AlertSuppress
    from api.models.settings import AppSetting, AuditLog
    async with session_scope() as db:
        from api.core.alert_investigation import prune
        await prune(db)   # investigations name people: kept 30 days
        keys = list((await db.execute(select(AlertSuppress.alert_key))).scalars())
        alive = set()
        for i in range(0, len(keys), 1000):
            part = {k.split("#", 1)[0] for k in keys[i:i + 1000]}
            alive |= set((await db.execute(select(AppSetting.key).where(AppSetting.key.in_(part)))).scalars())
        gone = [k for k in keys if k.split("#", 1)[0] not in alive]
        if gone:
            for i in range(0, len(gone), 1000):
                await db.execute(delete(AlertSuppress).where(AlertSuppress.alert_key.in_(gone[i:i + 1000])))
            db.add(AuditLog(actor_user_id=None, actor_username="system", action="threat.alert_unsuppress", resource_type="alert",
                            resource_id=gone[0], detail=f"Removed {len(gone)} suppression(s) whose alert no longer exists"))
            await db.commit()
        return await run(db)


@celery_app.task(name="api.core.tasks_triage.alert_investigate", ignore_result=True, time_limit=300, soft_time_limit=270)
def alert_investigate(alert_id: str):
    asyncio.run(_investigate(alert_id))


async def _investigate(alert_id: str):
    from api.core import alert_investigation as store
    from api.core.db import session_scope
    async with session_scope() as db:
        await store.run_and_save(db, alert_id)
