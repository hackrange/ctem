"""The AI inventory (the AI page): every AI agent, app, browser extension and installed AI tool, for cyber and admin
(api/core/ai_inventory.py)."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


@router.get("/inventory")
async def ai_inventory(_: User = Depends(require("identity.view")), db: AsyncSession = Depends(get_session)):
    from api.core.ai_inventory import inventory
    return await inventory(db)


@router.get("/running/devices")
async def running_devices(name: str = Query(..., min_length=1, max_length=120), offset: int = Query(0, ge=0, le=100_000),
                          limit: int = Query(200, ge=1, le=500), u: User = Depends(require("identity.view")),
                          db: AsyncSession = Depends(get_session)):
    """Every endpoint running one AI process (the Running tab's "more"), only those the caller may see."""
    from api.auth.device_scope import device_scope
    from api.integrations import tanium_processes as tp
    from api.models.device import Device
    ids = await tp.device_ids(db, name)
    if ids is None:   # before the first sync that keeps full lists: the ones the summary has
        s = await tp.summary(db) or {}
        hit = next((p for p in s.get("processes") or [] if str(p.get("name", "")).lower() == name.lower()), None)
        if hit is None:
            raise HTTPException(404)
        ids = [d.get("id") for d in hit.get("devices") or []]
    uuids = []
    for i in ids:
        try:
            uuids.append(str(uuid.UUID(str(i))))
        except ValueError:
            continue
    q = select(Device.id, Device.hostname).where(Device.id.in_(uuids or [str(uuid.uuid4())]))
    scope = await device_scope(u, db)
    if scope is not None:
        q = q.where(scope)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    rows = (await db.execute(q.order_by(Device.hostname, Device.id).offset(offset).limit(limit))).all()
    return {"total": total, "devices": [{"id": str(i), "hostname": h} for i, h in rows]}
