"""CISA's SSVC ratings for the CVEs behind open findings (api/enrichment/ssvc.py), once a day: the Priority
Calculator's Exploitation, Automatable and Technical impact come from them. Off with the other public threat feeds."""
from __future__ import annotations

import asyncio

from celery.schedules import crontab

from api.core.tasks import celery_app

# a set time each day (a timer would restart with every deploy), after the threat feeds at 01:30
celery_app.conf.beat_schedule["enrich-ssvc"] = {"task": "api.core.tasks.enrich_ssvc", "schedule": crontab(hour=1, minute=50)}


@celery_app.task(name="api.core.tasks.enrich_ssvc", ignore_result=True, time_limit=3600, soft_time_limit=3300)
def enrich_ssvc():
    asyncio.run(_run())


async def _run():
    from api.core.config import get_settings
    from api.core.db import session_scope
    from api.enrichment.ssvc import enrich
    if not get_settings().threat_feeds_enabled:
        return None
    async with session_scope() as db:
        return await enrich(db)
