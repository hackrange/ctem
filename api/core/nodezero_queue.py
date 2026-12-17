"""CTEM's NodeZero group sync run from the page: queued for a worker (it can take longer than the proxy waits for a
web request), one at a time, with a failure kept next to the last good sync (api/core/nodezero_sync.py does the work)."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from api.core import nodezero_sync as nz

log = logging.getLogger(__name__)

QUEUED, RUN_FOR = "nodezero_managed_queued", 900   # a queued sync counts as running for 15 minutes at most


async def managed_running(db: AsyncSession) -> bool:
    q = (await nz._get(db, QUEUED)).get("at")
    try:
        return bool(q) and (datetime.now(timezone.utc) - datetime.fromisoformat(q)).total_seconds() < RUN_FOR
    except ValueError:
        return False


async def queue_managed(db: AsyncSession) -> bool:
    """Mark a sync queued; False when one already is."""
    if await managed_running(db):
        return False
    await nz._put(db, QUEUED, {"at": datetime.now(timezone.utc).isoformat()})
    return True


async def run_managed(db: AsyncSession, by: str, user_id: str | None) -> None:
    """The queued sync (api/core/tasks_surface.py): a failure is kept as the last sync's result, never raised."""
    try:
        await nz.managed_sync(db, by, user_id)
        await db.commit()
    except Exception as e:
        await db.rollback()
        log.warning("NodeZero group sync failed: %s", type(e).__name__)
        await nz._put(db, nz.LAST_MANAGED, {**await nz.managed_last(db), "error": str(e)[:200] if isinstance(e, nz.SyncError) else nz._why(e),
                                      "error_at": datetime.now(timezone.utc).isoformat(), "error_by": by})
    await nz._put(db, QUEUED, {})
    await db.commit()
