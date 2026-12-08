"""Asset Management truncate and undo. Truncate clears every inventory record (assignments, statuses, shipments) and
never a device; it needs assets.truncate, a typed phrase and a fresh step-up, and is snapshotted for 14 days so a
restore can put it all back. Restores need the same step-up."""
from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import step_up
from api.auth.rbac import require
from api.core import asset_snapshot
from api.core.db import get_session
from api.models.asset import AssetSnapshot
from api.models.device import DeviceAssignment
from api.models.user import User
from api.routes.assets import audit, inventory

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])
PHRASE = "CLEAR ASSET RECORDS"


def _truncater(user: User = Depends(inventory), _: User = Depends(require("assets.truncate"))) -> User:
    return user


class TruncateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal["CLEAR ASSET RECORDS"]


class RestoreBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]


@router.post("/truncate")
async def truncate(body: TruncateBody, request: Request, current_user: User = Depends(_truncater),
                   db: AsyncSession = Depends(get_session)):
    step_up.require(request, current_user)
    n = (await db.execute(select(func.count()).select_from(DeviceAssignment))).scalar() or 0
    if not n:
        return {"ok": True, "cleared": 0, "snapshot": None}
    snap = await asset_snapshot.take(db, "truncate", current_user.username, None)
    await db.execute(delete(DeviceAssignment))   # inventory records only: the devices stay
    audit(db, current_user, "asset.truncate", snap.id, f"{n} records cleared; undo snapshot {snap.id}")
    await db.commit()
    return {"ok": True, "cleared": n, "snapshot": snap.id}


@router.get("/snapshots")
async def snapshots(current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    from datetime import datetime, timezone
    rows = (await db.execute(select(AssetSnapshot.id, AssetSnapshot.reason, AssetSnapshot.created_by,
                                    AssetSnapshot.created_at, AssetSnapshot.row_count, AssetSnapshot.expires_at,
                                    AssetSnapshot.restored_at, AssetSnapshot.restored_by)
                             .where(AssetSnapshot.expires_at > datetime.now(timezone.utc))
                             .order_by(AssetSnapshot.created_at.desc()))).all()
    return {"snapshots": [{"id": r.id, "reason": r.reason, "by": r.created_by, "at": r.created_at.isoformat() + "Z",
                           "records": r.row_count, "expires_at": r.expires_at.isoformat(),
                           "restored_at": r.restored_at.isoformat() if r.restored_at else None,
                           "restored_by": r.restored_by} for r in rows]}


@router.post("/snapshots/{snap_id}/restore")
async def restore(snap_id: uuid.UUID, body: RestoreBody, request: Request, current_user: User = Depends(inventory),
                  db: AsyncSession = Depends(get_session)):
    """Put the records a truncate or an import changed back. Anything but an import also needs assets.truncate."""
    from datetime import datetime, timezone

    from api.auth.role_grants import can
    step_up.require(request, current_user)
    snap = (await db.execute(select(AssetSnapshot).where(AssetSnapshot.id == str(snap_id))
                             .with_for_update())).scalar_one_or_none()
    if snap is None:
        raise HTTPException(404, detail="Snapshot not found")
    exp = snap.expires_at if snap.expires_at.tzinfo else snap.expires_at.replace(tzinfo=timezone.utc)
    if exp <= datetime.now(timezone.utc) or snap.restored_at is not None:
        raise HTTPException(404, detail="Snapshot not found")
    # only an import's snapshot is undone with import rights; a truncate's, or a restore's (which can clear as much), needs truncate
    if snap.reason != "import" and not can(current_user, "assets.truncate"):
        raise HTTPException(404, detail="Snapshot not found")
    scope = list((snap.rows or {}).get("scope") or [])
    await asset_snapshot.take(db, "restore", current_user.username, scope)   # so the restore itself can be undone
    n = await asset_snapshot.restore(db, snap, current_user.username)
    audit(db, current_user, "asset.restore", snap.id, f"{snap.reason} snapshot from {snap.created_by}: {n} records back")
    await db.commit()
    return {"ok": True, "restored": n}


class StepUpBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str | None = Field(None, max_length=1024)
    code: str | None = Field(None, max_length=16)


@router.post("/step-up")
async def confirm_identity(body: StepUpBody, request: Request, current_user: User = Depends(inventory),
                           db: AsyncSession = Depends(get_session)):
    """The same check as Admin > Maintenance (rate limited there), for truncate and restore."""
    step_up.browser_only(request)
    try:
        until = await step_up.verify(request, current_user, body.password, body.code)
    except HTTPException as exc:
        if exc.status_code in (401, 429):
            audit(db, current_user, "asset.step_up_failed", "step-up", None)
            await db.commit()
        raise
    audit(db, current_user, "asset.step_up", "step-up", "confirmed identity for Asset Management")
    await db.commit()
    return {"until": until}
