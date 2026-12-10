"""Every 15 minutes: investigate the recent shadow copy alerts that look like an install (api/core/threat_expected.py)
and have no investigation yet, a few at a time, so the evidence that settles them (the downloads and endpoint events in
that window, read-only Splunk searches) is there when the list is ranked. One run at a time."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from celery.schedules import crontab

from api.core.tasks import celery_app

PER_RUN = 5
DAYS = 14   # as far back as Needs attention looks

celery_app.conf.beat_schedule["expected-evidence"] = {"task": "api.core.tasks_expected.gather",
                                                      "schedule": crontab(minute="10,25,40,55"), "options": {"expires": 840}}


@celery_app.task(name="api.core.tasks_expected.gather", ignore_result=True, time_limit=900, soft_time_limit=840)
def gather():
    import redis
    from api.core.config import get_settings
    try:
        lock = redis.from_url(get_settings().redis_url).lock("expected_evidence_lock", timeout=900, blocking=False)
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


async def candidates(db) -> list[str]:
    """Recent install-like shadow copy alerts with no investigation, newest first."""
    from api.core import alert_investigation as ai
    from api.core import threat_expected as te
    from api.routes.threat import _alerts, _detail
    since = (datetime.now(timezone.utc) - timedelta(days=DAYS)).isoformat()
    out = []
    for a in sorted((a for a in await _alerts(db) if te.is_vss(a) and a.get("has_detail") and (a.get("detected_at") or "") >= since),
                    key=lambda a: a.get("detected_at") or "", reverse=True):
        if await ai.load(db, a["id"]) is None and te.shape(a, await _detail(db, a["id"].partition("#")[0])):
            out.append(a["id"])
        if len(out) >= PER_RUN:
            break
    return out


async def _run():
    from api.core import alert_investigation as ai
    from api.core.db import session_scope
    async with session_scope() as db:
        for alert_id in await candidates(db):
            await ai.run_and_save(db, alert_id)
            await db.commit()
