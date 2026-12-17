"""External Attack Surface jobs: once a day, who each public address's network block is registered to (RDAP,
api/enrichment/rdap.py; off with the other public feeds); once an hour, the shared client ISP addresses Zscaler logs
in Splunk (api/core/surface_sources.py)."""
from __future__ import annotations

import asyncio
import logging

from celery.schedules import crontab

from api.core.tasks import celery_app

log = logging.getLogger("open-ctem.surface")

celery_app.conf.beat_schedule["surface-registrations"] = {"task": "api.core.tasks_surface.registrations",
                                                          "schedule": crontab(hour=2, minute=20), "options": {"expires": 7200}}


# Shared egress beyond the EDR (Zscaler's client ISP address, from Splunk), hourly: offices are current, not history
celery_app.conf.beat_schedule["surface-shared-egress"] = {"task": "api.core.tasks_surface.shared_egress",
                                                          "schedule": crontab(minute=35), "options": {"expires": 3000}}


@celery_app.task(name="api.core.tasks_surface.shared_egress", ignore_result=True, time_limit=900, soft_time_limit=840)
def shared_egress():
    asyncio.run(_egress())


async def _egress():
    from api.core import surface_sources
    from api.core.db import session_scope
    async with session_scope() as db:
        return await surface_sources.zscaler(db)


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


# The outside check (api/core/outside_check.py): daily, only while an admin has it on; "Run now" queues it with force
celery_app.conf.beat_schedule["surface-outside-check"] = {"task": "api.core.tasks_surface.outside_check",
                                                          "schedule": crontab(hour=4, minute=10), "options": {"expires": 7200}}


@celery_app.task(name="api.core.tasks_surface.outside_check", ignore_result=True, time_limit=3600, soft_time_limit=3300)
def outside_check(force: bool = False):
    asyncio.run(_outside(bool(force)))


async def _outside(force: bool):
    from api.core import outside_check as oc
    from api.core.db import session_scope
    async with session_scope() as db:
        return await oc.run(db, force=force)


# History of our public addresses (api/core/surface_history.py), hourly: what was ours stays known after it moves on;
# then the NodeZero syncs whose timers (set by an admin) are due this hour (api/core/nodezero_sync.py)
celery_app.conf.beat_schedule["surface-history"] = {"task": "api.core.tasks_surface.history",
                                                    "schedule": crontab(minute=50), "options": {"expires": 3000}}


@celery_app.task(name="api.core.tasks_surface.history", ignore_result=True, time_limit=900, soft_time_limit=840)
def history():
    asyncio.run(_history())


async def _history():
    from datetime import datetime, timezone

    from api.core import nodezero_sync, surface_history
    from api.core.db import session_scope
    async with session_scope() as db:
        from api.core import surface_websites
        try:   # the listed web sites' addresses, before the list is recorded
            await surface_websites.refresh(db)
            await db.commit()
        except Exception as e:   # noqa: BLE001 -- a DNS problem must not stop the history
            await db.rollback()
            log.warning("Web site lookups skipped: %s", type(e).__name__)
        n = await surface_history.record(db)
        await db.commit()
        await nodezero_sync.scheduled(db, datetime.now(timezone.utc).hour)   # each NodeZero sync whose timer is due
        return n


@celery_app.task(name="api.core.tasks_surface.nodezero_groups_now", ignore_result=True, time_limit=1200, soft_time_limit=1140)
def nodezero_groups_now(by: str, user_id: str | None = None):
    """External IP Addresses > Preview and sync now: CTEM's NodeZero groups, off the web request (it can take minutes)."""
    asyncio.run(_groups_now(str(by)[:128], user_id))


async def _groups_now(by: str, user_id: str | None):
    from api.core import nodezero_queue
    from api.core.db import session_scope
    async with session_scope() as db:
        await nodezero_queue.run_managed(db, by, user_id)
