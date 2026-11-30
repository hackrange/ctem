"""Shipper uploads being applied right now, so maintenance that pauses syncing (api/core/tasks_merge.py) also waits
for an upload that was already past the pause check. Each upload holds a short-lived Redis key while it's applied;
the key expires on its own if the worker dies. The key is set before the pause check, so either the upload sees the
pause or the maintenance sees the key."""
from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

log = logging.getLogger("open-ctem.ingest")

PREFIX = "ingest_inflight:"
TTL_SECONDS = 15 * 60


def _redis():
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    return aioredis.from_url(get_settings().redis_url, decode_responses=True)


@asynccontextmanager
async def holding(integration_id: str):
    """Mark one upload as in flight for the length of the block. Redis down: the upload goes ahead unmarked."""
    key, r = f"{PREFIX}{integration_id}:{uuid.uuid4().hex}", None
    try:
        r = _redis()
        await r.set(key, "1", ex=TTL_SECONDS)
    except Exception:  # noqa: BLE001 -- never block an upload on the marker
        log.warning("in-flight upload marker not set (Redis down?)")
        r = None
    try:
        yield
    finally:
        if r is not None:
            try:
                await r.delete(key)
                await r.aclose()
            except Exception:  # noqa: BLE001 -- the key expires on its own
                log.warning("in-flight upload marker not cleared; it expires in %d minutes", TTL_SECONDS // 60)
