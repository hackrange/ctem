"""Who may except a posture check where, and the requests waiting on a device (api/models/posture_request.py).

Someone who sees every device may target any device or tag. Anyone else is held to the devices they can see and the
tags their access gives them, and never gets a device type or everywhere."""
from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.posture_request import PostureExceptionRequest


async def tags_allowed(db: AsyncSession, user) -> set[str] | None:
    """The tags this person's access gives them; None when they see every device."""
    from api.auth.rbac import get_accessible_device_tag_ids
    got = await get_accessible_device_tag_ids(user, db)
    return None if got is None else {str(t) for t in got}


async def in_scope(db: AsyncSession, user, scope: str, device_id: str | None, tag_id: str | None) -> bool:
    """May this person act on a posture exception with this target?"""
    allowed = await tags_allowed(db, user)
    if allowed is None:
        return True
    if scope == "tag":
        return bool(tag_id) and str(tag_id) in allowed
    if scope != "device" or not device_id:
        return False
    from sqlalchemy.orm import selectinload

    from api.auth.rbac import can_access_device
    from api.models.device import Device
    d = (await db.execute(select(Device).options(selectinload(Device.tags)).where(Device.id == str(device_id)))).scalar_one_or_none()
    return d is not None and await can_access_device(user, d, db)


async def waiting_on(db: AsyncSession, device) -> list[PostureExceptionRequest]:
    """Requests not yet decided that would cover this device: its own and its tags'."""
    who = [PostureExceptionRequest.device_id == str(device.id)]
    tags = [str(t.tag_id) for t in (getattr(device, "tags", None) or [])]
    if tags:
        who.append(PostureExceptionRequest.tag_id.in_(tags))
    return list((await db.execute(select(PostureExceptionRequest).where(
        PostureExceptionRequest.status == "pending", or_(*who)))).scalars())


def mark(view: dict, reqs: list[PostureExceptionRequest], me, tags: dict[str, str] | None = None) -> dict:
    """Show each failing check that has a request waiting, and whether it is the viewer's own."""
    by_check: dict[str, PostureExceptionRequest] = {}
    for r in sorted(reqs, key=lambda r: (r.requested_by_id != str(me.id), r.scope != "device")):
        by_check.setdefault(r.check.strip().lower(), r)
    for s in view.get("signals") or []:
        r = by_check.get(str(s.get("name") or "").strip().lower())
        if r is not None and not s.get("excepted"):
            s["requested"] = {"id": str(r.id), "by": r.requested_by, "mine": r.requested_by_id == str(me.id),
                              "scope": "This device" if r.scope == "device" else f"Tag: {(tags or {}).get(r.tag_id, 'a tag')}"}
    return view


async def choices(db: AsyncSession, user, tags: dict[str, str]) -> list[dict]:
    """This device's tags the person may name in a request or an exception."""
    allowed = await tags_allowed(db, user)
    return [{"id": k, "name": v} for k, v in sorted(tags.items(), key=lambda x: x[1].lower()) if allowed is None or k in allowed]


async def powers(db: AsyncSession, user, tags: dict[str, str]) -> dict:
    """What the viewer may do about a failing check on this device, for the page: except it, or only ask."""
    from api.auth.role_grants import can
    accepts = can(user, "posture.exceptions")
    return {"can_except": accepts, "can_request": not accepts and can(user, "posture.request"),
            "wide": await tags_allowed(db, user) is None, "tags": await choices(db, user, tags)}
