"""Rescoring many devices side by side. Each host's rescore spends most of its time waiting on the database (its
findings, then its writes), so a full pass of tens of thousands of hosts one at a time took hours; four lanes, each
with its own session, went 2.6x faster on a large fleet. One host is still one transaction (api/scoring/engine.py
_rescore_one), and two lanes never take the same host, so lanes never wait on each other's rows."""
from __future__ import annotations

import asyncio

from sqlalchemy.ext.asyncio import AsyncSession

LANES = 4        # hosts rescored at the same time on Postgres
MIN_SPLIT = 50   # fewer hosts than this: one lane, in the caller's session
_EXPUNGE = 500   # a lane forgets the rows it loaded every this many hosts, so a long pass doesn't grow


async def rescore(ids: list[str], db: AsyncSession, one) -> None:
    """Rescore these devices with one(device_id, session). Side by side on Postgres, one by one elsewhere (SQLite
    allows a single writer) or for a short list."""
    if not ids:
        return
    if LANES <= 1 or len(ids) < MIN_SPLIT or (await db.connection()).dialect.name != "postgresql":
        for i, did in enumerate(ids, 1):
            await one(did, db)
            if i % _EXPUNGE == 0:
                db.expunge_all()
        db.expunge_all()
        return
    await db.commit()   # the caller's read transaction ends here: an hour-long idle one would hold back vacuum
    from api.core.db import session_scope
    todo = iter(ids)   # shared by the lanes; next() never awaits, so no host is handed out twice

    async def lane():
        async with session_scope() as s:
            for i, did in enumerate(todo, 1):
                await one(did, s)
                if i % _EXPUNGE == 0:
                    s.expunge_all()
    await asyncio.gather(*(lane() for _ in range(LANES)))
