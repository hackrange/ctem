"""The Cyber Threats list reads every stored alert, decodes and normalizes each one and names cloud hosts on every
load, sort and page. That work is the same until an alert changes, so the result is kept here, per process: reused
while the alerts' count and newest update time are unchanged, and for at most TTL seconds (cloud host names come from
device data, which this stamp doesn't see). Each caller gets its own copies, since the list marks alerts as it goes."""
from __future__ import annotations

import asyncio
import time

TTL = 60.0
_cache: dict = {"stamp": None, "at": 0.0, "alerts": None}
_lock = asyncio.Lock()


async def stamp(db):
    from sqlalchemy import func, select

    from api.models.settings import AppSetting
    row = (await db.execute(select(func.count(AppSetting.id), func.max(AppSetting.updated_at))
                            .where(AppSetting.key.like("threat\\_alert\\_%", escape="\\")))).one()
    return (int(row[0] or 0), row[1].isoformat() if row[1] else None)


async def every(db, load) -> list[dict]:
    """Every alert, normalized: from the cache when nothing changed, else from load(db)."""
    now_stamp = await stamp(db)
    async with _lock:   # one load at a time per process; the rest wait and reuse it
        if _cache["alerts"] is None or _cache["stamp"] != now_stamp or time.monotonic() - _cache["at"] > TTL:
            _cache.update(alerts=await load(db), stamp=now_stamp, at=time.monotonic())
        return [dict(a) for a in _cache["alerts"]]


def clear() -> None:
    _cache.update(stamp=None, at=0.0, alerts=None)
