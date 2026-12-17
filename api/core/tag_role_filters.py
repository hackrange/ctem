"""The owner filter dropdowns (Admin > Tag mapping roles marked as a filter), faceted: each dropdown lists only the
values found on the devices that match what's picked in the other dropdowns (and the device type), so picking an
executive owner leaves only that owner's applications, environments and technical owners. A dropdown is never
narrowed by its own pick, so another value can still be chosen. Only devices the viewer may see are counted."""
from __future__ import annotations

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import tag_roles as tr

MAX_PICKS = 10


def _all(*conds):
    conds = [c for c in conds if c is not None]
    return and_(*conds) if conds else None


async def faceted(db: AsyncSession, roles: list, base, picks: list[str], device_type: str | None) -> dict:
    """{"options": {role key: [{"tag", "value"}]}, "device_types": [...] or None}. base: the tab's and the viewer's
    device condition (or None). picks: tag filter values ("a" or "a|b" alternatives)."""
    from api.core.owner_filters import typed
    from api.models.device import Device
    from api.routes.device_query import tag_alternatives, tag_cond
    picks = [p for p in picks if tag_alternatives(p)][:MAX_PICKS]
    owner = {}
    for p in picks:
        m = tr.match(tag_alternatives(p)[0], roles)
        owner[p] = m[0] if m else None
    shown = [r for r in roles if r.show_filter]
    by_others: dict[tuple, list] = {}
    for r in shown:   # roles whose "other picks" are the same share one query
        by_others.setdefault(tuple(p for p in picks if owner[p] != r.key), []).append(r)
    options: dict[str, list[dict]] = {}
    for others, group in by_others.items():
        cond = _all(typed(base, device_type), tag_cond(list(others)))
        got = await tr.options(db, roles, cond)
        for r in group:
            options[r.key] = got.get(r.key, [])
    types = None
    if picks:   # the device types left once every pick applies (the type dropdown isn't narrowed by itself)
        cond = _all(base, tag_cond(picks))
        stmt = select(Device.device_type).distinct()
        types = sorted(t.name for t in (await db.execute(stmt.where(cond) if cond is not None else stmt)).scalars() if t)
    return {"options": options, "device_types": types}
