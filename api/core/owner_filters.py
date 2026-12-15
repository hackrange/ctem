"""The owner filter row on the Vulnerabilities page and the Vulnerability Dashboard: owner, application and
environment tags (Admin > Tag mapping) and a device type. Both only ever narrow what the viewer may already see."""
from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import and_, select

from api.models.device import Device, DeviceType


def typed(scope, device_type: str | None):
    """A viewer's device scope narrowed to one device type; an unknown type is refused."""
    if not device_type:
        return scope
    if device_type not in DeviceType.__members__:
        raise HTTPException(422, detail="unknown device type")
    cond = Device.device_type == DeviceType[device_type]
    return cond if scope is None else and_(scope, cond)


async def known_tags(db, tags: list[str] | None) -> list[str]:
    """Tag filters ("a" or "a|b" alternatives) whose every name is a real tag, in a stable order; anything else is
    refused, so a made-up name never builds and caches a view of its own."""
    from api.models.tag import Tag
    from api.routes.device_query import tag_alternatives
    wanted = [alts for alts in (tag_alternatives(t) for t in (tags or [])[:10]) if alts]
    names = sorted({n for alts in wanted for n in alts})
    if not names:
        return []
    have = set((await db.execute(select(Tag.name).where(Tag.name.in_(names)))).scalars())
    if have != set(names):
        raise HTTPException(422, detail="unknown tag")
    return sorted({"|".join(sorted(alts)) for alts in wanted})
