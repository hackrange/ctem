"""History of our public addresses (api/models/attack_surface.py SurfaceSeen): each hour, every address the External
Attack Surface lists as ours is recorded with when it was first and last seen. An address that drops off keeps its
row, so "was this ever ours?" has an answer after it moves on (a DHCP, LTE or Starlink address, a closed office).
Kept two years."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash
from api.models.attack_surface import SurfaceSeen

KEEP = timedelta(days=730)


async def record(db: AsyncSession, items: list[dict] | None = None, now: datetime | None = None) -> int:
    from api.core import attack_surface as surf
    now = now or datetime.now(timezone.utc)
    items = items if items is not None else await surf.build(db)
    cur: dict[str, dict] = {}
    for i in items:
        if i.get("ours") and i.get("address"):
            cur.setdefault(search_hash(str(i["address"])), i)
    have = {r.ip_hash: r for r in (await db.execute(select(SurfaceSeen).where(SurfaceSeen.ip_hash.in_(list(cur))))).scalars()} if cur else {}
    for h, i in cur.items():
        r = have.get(h)
        if r is None:
            db.add(SurfaceSeen(ip=str(i["address"]), ip_hash=h, source=str(i.get("source") or "")[:12],
                               name=(i.get("name") or None), first_seen=now, last_seen=now))
        else:
            r.last_seen, r.source, r.name = now, str(i.get("source") or "")[:12], (i.get("name") or r.name)
    await db.execute(delete(SurfaceSeen).where(SurfaceSeen.last_seen < now - KEEP))
    return len(cur)


async def seen(db: AsyncSession) -> list[SurfaceSeen]:
    return list((await db.execute(select(SurfaceSeen))).scalars())
