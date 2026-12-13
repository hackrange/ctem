"""External Attack Surface, once a day: who each public address's network block is registered to (RDAP,
api/enrichment/rdap.py), for the addresses on the list that no fresh lookup covers yet. Off with the other public
feeds (threat_feeds_enabled)."""
from __future__ import annotations

import asyncio

from celery.schedules import crontab

from api.core.tasks import celery_app

celery_app.conf.beat_schedule["surface-registrations"] = {"task": "api.core.tasks_surface.registrations",
                                                          "schedule": crontab(hour=2, minute=20), "options": {"expires": 7200}}


@celery_app.task(name="api.core.tasks_surface.registrations", ignore_result=True, time_limit=3600, soft_time_limit=3300)
def registrations():
    asyncio.run(_run())


async def _run():
    from api.core import attack_surface as surf
    from api.core.config import get_settings
    from api.core.db import session_scope
    from api.enrichment import rdap
    if not get_settings().threat_feeds_enabled:
        return None
    async with session_scope() as db:
        items = await surf.build(db)
        addresses = list(dict.fromkeys(surf.first_address(i["address"]) for i in items if i["ours"] and i["address"]))
        return await rdap.enrich(db, [a for a in addresses if a])
