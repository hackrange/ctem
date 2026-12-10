"""Software > a title > Get more info (api/core/software_info.py): read the saved profile, or ask the AI for it. For
people who may read Software, and only about a title on assets they may see (the same 404 as an absent one). Asking
is limited per person per hour and audited; the AI is given the title, vendor and versions only."""
from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import device_scope
from api.auth.rbac import require
from api.core import software_info as si
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.software import SoftwareInstall, SoftwareTitle
from api.models.user import User
from api.routes.software import _live, _scoped, _vkey

router = APIRouter(prefix="/api/v1/software", tags=["software"])
PER_USER_HOUR = 20
_local_counts: dict[str, list[float]] = {}


async def _within_limit(u: User) -> bool:
    from api.auth import local
    key = f"software_info_ai:{u.id}"
    try:
        r = local._redis()
        try:
            n = await r.incr(key)
            if n == 1:
                await r.expire(key, 3600)
        finally:
            await r.aclose()
        return n <= PER_USER_HOUR
    except Exception:  # noqa: BLE001 -- Redis down: count in this process instead of letting it run free
        now = time.monotonic()
        seen = [t for t in _local_counts.get(key, []) if now - t < 3600] + [now]
        _local_counts[key] = seen
        return len(seen) <= PER_USER_HOUR


async def _title(db, u: User, title_id: uuid.UUID) -> tuple[SoftwareTitle, list[str]]:
    """The title and its version strings, when the viewer may see it on at least one asset."""
    t = await db.get(SoftwareTitle, str(title_id))
    if t is None:
        raise HTTPException(404)
    scope = await device_scope(u, db)
    vers = [v for (v,) in (await db.execute(select(SoftwareInstall.version).where(
        SoftwareInstall.title_id == t.id, _live(), *_scoped(scope)).group_by(SoftwareInstall.version)
        .order_by(func.count().desc()).limit(50))).all()]
    if scope is not None and not vers:
        raise HTTPException(404)
    return t, sorted((v for v in vers if v), key=_vkey, reverse=True)


async def _ai_on(db) -> bool:
    from api.hunt.ai import get_ai
    return await get_ai(db) is not None


@router.get("/{title_id}/info")
async def get_info(title_id: uuid.UUID, u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    t, _ = await _title(db, u, title_id)
    if not await _ai_on(db):
        return {"available": False}
    return {"available": True, "info": await si.cached(db, t.title, t.vendor or "")}


@router.post("/{title_id}/info")
async def ask_info(title_id: uuid.UUID, u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    t, vers = await _title(db, u, title_id)
    if not await _ai_on(db):
        return {"available": False}
    if not await _within_limit(u):
        return {"available": True, "error": f"You've asked for {PER_USER_HOUR} software profiles this hour. Try again later."}
    out = await si.ask(db, t.title, t.vendor, vers)
    if out.get("info"):
        db.add(AuditLog(actor_user_id=str(u.id), actor_username=u.username, action="software.info_ai",
                        resource_type="software_title", resource_id=str(t.id),
                        detail=f"Asked the AI for a profile of '{t.title}' ({t.vendor or 'unknown vendor'})"[:500]))
    await db.commit()
    return out
