"""Scheduled Splunk rules (api/hunt/splunk_notables.py) once an hour, and the daily prune of old Splunk alerts."""
from __future__ import annotations

import asyncio

from celery.schedules import crontab

from api.core.tasks import celery_app

celery_app.conf.beat_schedule["splunk-notables"] = {"task": "api.core.tasks_notables.splunk_notables",
                                                    "schedule": crontab(minute=7), "options": {"expires": 3000}}
celery_app.conf.beat_schedule["splunk-alert-prune"] = {"task": "api.core.tasks_notables.splunk_alert_prune",
                                                       "schedule": crontab(hour=3, minute=50), "options": {"expires": 3600}}


@celery_app.task(name="api.core.tasks_notables.splunk_notables", ignore_result=True, time_limit=3000, soft_time_limit=2900)
def splunk_notables():
    import redis
    from api.core.config import get_settings
    try:   # one run at a time: a second beat or a manual run would search Splunk twice and clash on the same alerts
        lock = redis.from_url(get_settings().redis_url).lock("splunk_notables_lock", timeout=3000, blocking=False)
        if not lock.acquire():
            return
    except redis.RedisError:
        return   # fail closed: no lock, no run; the next hour tries again
    try:
        asyncio.run(_notables())
    finally:
        try:
            lock.release()
        except redis.RedisError:
            pass


async def _notables():
    from api.core.db import session_scope
    from api.hunt.splunk_notables import run_due
    async with session_scope() as db:
        return await run_due(db)


@celery_app.task(name="api.core.tasks_notables.splunk_alert_prune", ignore_result=True, time_limit=900)
def splunk_alert_prune():
    asyncio.run(_prune())


async def _prune():
    from api.core.db import session_scope
    from api.hunt.splunk_notables import prune
    async with session_scope() as db:
        return await prune(db)
