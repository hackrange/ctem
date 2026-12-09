"""Admin > Utilization: CPU, memory and disk now and over time, where the storage goes, and the background workers' slots. Admin only."""
from __future__ import annotations

import asyncio
import json
import logging

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import utilization as ut
from api.core import worker_slots as ws
from api.core.db import get_session
from api.models.settings import AppSetting, AuditLog
from api.models.user import User

log = logging.getLogger("open-ctem.utilization")
WAIT = 15.0   # seconds to wait for the interactive worker
router = APIRouter(prefix="/api/v1/admin/utilization", tags=["admin"])


@router.get("/live")
async def live(_: User = Depends(require("admin.maintenance"))):
    return await asyncio.to_thread(ut.sample, 0.5)


@router.get("/storage")
async def storage(_: User = Depends(require("admin.maintenance")), db: AsyncSession = Depends(get_session)):
    return await ut.storage(db)


@router.get("/history")
async def history(_: User = Depends(require("admin.maintenance")), db: AsyncSession = Depends(get_session),
                  range: str = Query("24h", pattern="^(1h|24h|7d|30d|365d)$")):  # noqa: A002
    return await ut.history(db, range)


class Slots(BaseModel):
    model_config = ConfigDict(extra="forbid")
    background: StrictInt = Field(ge=ws.LOW, le=ws.HIGH)
    interactive: StrictInt = Field(ge=ws.LOW, le=ws.HIGH)


async def _workers(db: AsyncSession, apply_first: bool = False) -> dict:
    """Asks the interactive worker (api.core.tasks_workers.worker_status); the web app never broadcasts itself."""
    from api.core.tasks_workers import worker_status
    slots = await ws.load(db)
    down = {"slots": slots, "defaults": ws.DEFAULTS, "low": ws.LOW, "high": ws.HIGH,
            "error": "The workers did not answer. A saved change applies when each worker next starts."}
    try:
        r = worker_status.apply_async((apply_first,), queue=ws.QUEUE["interactive"], expires=WAIT)
        for _ in range(int(WAIT / 0.25)):
            if await asyncio.to_thread(r.ready):
                out = await asyncio.to_thread(r.get, timeout=1, propagate=False)
                await asyncio.to_thread(r.forget)
                return out if isinstance(out, dict) else down
            await asyncio.sleep(0.25)
        await asyncio.to_thread(r.forget)
    except Exception:
        log.exception("could not read the workers")
    return down


@router.get("/workers")
async def workers(_: User = Depends(require("admin.maintenance")), db: AsyncSession = Depends(get_session)):
    """Each worker's slots, what it runs and what waits."""
    return await _workers(db)


@router.put("/workers")
async def set_workers(body: Slots, admin: User = Depends(require("admin.maintenance")),
                      db: AsyncSession = Depends(get_session)):
    """Save how many jobs each worker runs at once, and apply it now (audited)."""
    before, after = await ws.load(db), body.model_dump()
    row = (await db.execute(select(AppSetting).where(AppSetting.key == ws.KEY))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=ws.KEY, value=json.dumps(after), is_sensitive=False))
    else:
        row.value = json.dumps(after)
    detail = "; ".join(f"{k} {before[k]}->{after[k]}" for k in ws.KINDS if before[k] != after[k]) or "saved, no change"
    db.add(AuditLog(actor_user_id=str(admin.id), actor_username=admin.username, action="workers.slots_changed",
                    resource_type="setting", resource_id=ws.KEY, detail=detail))
    await db.commit()
    return await _workers(db, apply_first=True)   # saved either way: each worker also takes it when it next starts
