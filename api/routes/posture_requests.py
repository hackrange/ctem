"""Requests to except a failing posture check, for people who may not accept one themselves: on a device they can see
or a tag their access gives them, with a reason and an end date. Nothing changes until someone who may accept posture
checks approves it; approving creates the exception. Every step is audited. The same 404 for "absent" and "not yours"."""
from __future__ import annotations

import uuid
from datetime import date, datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.middleware import get_current_user
from api.auth.rbac import require
from api.auth.role_grants import can
from api.core import posture_requests as pr
from api.core.db import get_session
from api.models.posture_exception import PostureException
from api.models.posture_request import PostureExceptionRequest as Req
from api.models.user import User
from api.routes.alert_allow import _until
from api.routes.posture_exceptions import Reason, _tags

router = APIRouter(prefix="/api/v1/posture-exception-requests", tags=["devices"])
MAX_WAITING = 50   # undecided requests per person
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500, pattern=r"^[^\x00-\x08\x0b-\x1f<>]*$")]


class RequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200, pattern=r"^[^\x00-\x1f<>]+$")]
    scope: Literal["device", "tag"]
    device_id: uuid.UUID | None = None
    tag_id: uuid.UUID | None = None
    reason: Reason
    expires_on: date


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: Note = ""


def _reader(u: User = Depends(get_current_user)) -> User:
    if not (can(u, "posture.request") or can(u, "posture.exceptions")):
        raise HTTPException(403, detail="Not allowed.")
    return u


def _view(r: Req, tags: dict[str, str], hosts: dict[str, str], me: User) -> dict:
    return {"id": str(r.id), "check": r.check, "scope": r.scope, "device_id": r.device_id, "tag_id": r.tag_id,
            "where": hosts.get(r.device_id, "A device") if r.scope == "device" else f"Tag: {tags.get(r.tag_id, 'a tag')}",
            "reason": r.reason, "expires_at": r.expires_at.isoformat(), "requested_by": r.requested_by,
            "mine": r.requested_by_id == str(me.id), "status": r.status, "decided_by": r.decided_by,
            "decided_at": r.decided_at.isoformat() if r.decided_at else None, "note": r.note,
            "created_at": r.created_at.isoformat() if r.created_at else None}


async def _views(db: AsyncSession, rows: list[Req], me: User) -> list[dict]:
    from api.models.device import Device
    ids = {r.device_id for r in rows if r.device_id}
    hosts = dict((await db.execute(select(Device.id, Device.hostname).where(Device.id.in_(ids)))).all()) if ids else {}
    tags = await _tags(db, (r.tag_id for r in rows))
    return [_view(r, tags, hosts, me) for r in rows]


async def _audit(me: User, action: str, r: Req, detail: str, db: AsyncSession) -> None:
    from api.routes.admin import _audit as audit
    await audit(me, action, "posture_exception_request", str(r.id), detail[:500], db)


@router.get("")
async def list_requests(me: User = Depends(_reader), db: AsyncSession = Depends(get_session)):
    """Deciders get every request they may act on; everyone else gets their own."""
    decides = can(me, "posture.exceptions")
    stmt = select(Req).order_by(Req.status != "pending", Req.created_at.desc()).limit(300)
    if not decides:
        stmt = stmt.where(Req.requested_by_id == str(me.id))
    rows = list((await db.execute(stmt)).scalars())
    if decides and await pr.tags_allowed(db, me) is not None:   # a decider who doesn't see every device
        rows = [r for r in rows if r.requested_by_id == str(me.id) or await pr.in_scope(db, me, r.scope, r.device_id, r.tag_id)]
    out = await _views(db, rows, me)
    return {"requests": out, "can_decide": decides, "waiting": sum(1 for r in out if r["status"] == "pending")}


@router.post("", status_code=201)
async def ask(body: RequestBody, me: User = Depends(require("posture.request")), db: AsyncSession = Depends(get_session)):
    target = str(body.device_id) if body.scope == "device" and body.device_id else str(body.tag_id) if body.scope == "tag" and body.tag_id else None
    if target is None:
        raise HTTPException(422, detail="Pick the device or the tag.")
    dev, tag = (target, None) if body.scope == "device" else (None, target)
    if not await pr.in_scope(db, me, body.scope, dev, tag):
        raise HTTPException(404)
    if body.scope == "tag":
        from api.models.tag import Tag
        if await db.get(Tag, tag) is None:
            raise HTTPException(404)
    else:
        from api.models.device import Device
        if await db.get(Device, dev) is None:
            raise HTTPException(404)
    mine = Req.requested_by_id == str(me.id)
    if (await db.execute(select(func.count()).select_from(Req).where(mine, Req.status == "pending"))).scalar_one() >= MAX_WAITING:
        raise HTTPException(409, detail=f"You have {MAX_WAITING} requests waiting. Withdraw some or wait for a decision.")
    same = select(Req.id).where(mine, Req.status == "pending", func.lower(Req.check) == body.check.lower(), Req.scope == body.scope,
                                Req.device_id == dev if dev else Req.tag_id == tag)
    if (await db.execute(same)).first():
        raise HTTPException(409, detail="You already asked for this; it is waiting for a decision.")
    r = Req(check=body.check, scope=body.scope, device_id=dev, tag_id=tag, reason=body.reason, expires_at=_until(body.expires_on),
            requested_by_id=str(me.id), requested_by=me.username[:128], status="pending")
    db.add(r)
    await db.flush()
    await _audit(me, "posture_exception_request.create", r, f"Asked to except posture check '{r.check}' on "
                 f"{'device ' + dev if dev else 'tag ' + tag} until {body.expires_on}: {r.reason}", db)
    return (await _views(db, [r], me))[0]


async def _open(db: AsyncSession, req_id: uuid.UUID, me: User) -> Req:
    """A waiting request this decider may act on."""
    r = await db.get(Req, str(req_id), with_for_update=True)
    if r is None or r.status != "pending" or not await pr.in_scope(db, me, r.scope, r.device_id, r.tag_id):
        raise HTTPException(404)
    return r


@router.post("/{req_id}/approve")
async def approve(req_id: uuid.UUID, body: Decision, me: User = Depends(require("posture.exceptions")),
                  db: AsyncSession = Depends(get_session)):
    r = await _open(db, req_id, me)
    if r.requested_by_id == str(me.id):
        raise HTTPException(409, detail="Someone else has to decide your own request.")
    now = datetime.now(timezone.utc)
    if (r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)) <= now:
        raise HTTPException(409, detail="The end date asked for has passed. Reject it and ask again.")
    e = PostureException(check=r.check, scope=r.scope, device_id=r.device_id, tag_id=r.tag_id, reason=r.reason,
                         expires_at=r.expires_at, enabled=True, created_by=r.requested_by)
    db.add(e)
    await db.flush()
    r.status, r.decided_by, r.decided_at, r.note, r.exception_id = "approved", me.username[:128], now, body.note or None, str(e.id)
    await _audit(me, "posture_exception_request.approve", r, f"Approved {r.requested_by}'s request to except posture check "
                 f"'{r.check}' (exception {e.id})" + (f": {body.note}" if body.note else ""), db)
    return (await _views(db, [r], me))[0]


@router.post("/{req_id}/reject")
async def reject(req_id: uuid.UUID, body: Decision, me: User = Depends(require("posture.exceptions")),
                 db: AsyncSession = Depends(get_session)):
    r = await _open(db, req_id, me)
    r.status, r.decided_by, r.decided_at, r.note = "rejected", me.username[:128], datetime.now(timezone.utc), body.note or None
    await _audit(me, "posture_exception_request.reject", r, f"Rejected {r.requested_by}'s request to except posture check "
                 f"'{r.check}'" + (f": {body.note}" if body.note else ""), db)
    return (await _views(db, [r], me))[0]


@router.delete("/{req_id}")
async def withdraw(req_id: uuid.UUID, me: User = Depends(require("posture.request")), db: AsyncSession = Depends(get_session)):
    r = await db.get(Req, str(req_id), with_for_update=True)
    if r is None or r.requested_by_id != str(me.id) or r.status != "pending":
        raise HTTPException(404)
    r.status = "withdrawn"
    await _audit(me, "posture_exception_request.withdraw", r, f"Withdrew the request to except posture check '{r.check}'", db)
    return {"ok": True}
