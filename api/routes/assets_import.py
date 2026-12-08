"""Asset Management import: upload a CSV or XLSX in parts, see exactly what it would change, then apply it.
Nothing is written until apply, apply snapshots every record it touches first (undo for 14 days), and the plan
lives 30 minutes in Redis, sealed and bound to the person who uploaded it."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import asset_import as ai
from api.core.asset_file import MAX_BYTES, FileError, read
from api.core.db import get_session
from api.models.device import DeviceAssignment
from api.models.user import User
from api.routes.assets import audit, inventory

log = logging.getLogger("open-ctem.assets_import")
router = APIRouter(prefix="/api/v1/assets/import", tags=["assets"])
PART = 768 * 1024           # proxies often refuse bodies over 1 MB
PLAN_TTL = 1800
MAX_UPLOADS = 2
_ID = re.compile(r"^[A-Za-z0-9_-]{16,40}$")


def _redis():
    try:
        import redis.asyncio as aioredis

        from api.core.config import get_settings
        return aioredis.from_url(get_settings().redis_url, socket_connect_timeout=1, socket_timeout=5)
    except Exception:  # noqa: BLE001
        return None


def _seal(uid: str, plan: dict) -> str:
    from api.core.encryption import encrypt
    return encrypt(json.dumps(plan), context=f"assetplan:{uid}")


def _unseal(uid: str, blob) -> dict | None:
    """Only a plan this server sealed for this person; anything else planted in Redis reads as expired."""
    from api.core.encryption import decrypt
    try:
        raw = decrypt(blob.decode() if isinstance(blob, bytes) else blob, context=f"assetplan:{uid}")
        plan = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    return plan if isinstance(plan, dict) and isinstance(plan.get("rows"), list) else None


async def _plan(uid: str, plan_id: str) -> dict:
    if not _ID.fullmatch(plan_id):
        raise HTTPException(404, detail="That import has expired; upload the file again.")
    r = _redis()
    if r is None:
        raise HTTPException(503, detail="Imports need Redis.")
    try:
        blob = await r.get(f"assetplan:{uid}:{plan_id}")
    finally:
        await r.aclose()
    plan = _unseal(uid, blob) if blob else None
    if not plan:
        raise HTTPException(404, detail="That import has expired; upload the file again.")
    return plan


async def _records(db: AsyncSession, ids: list[str]) -> dict[str, DeviceAssignment]:
    out = {}
    for i in range(0, len(ids), 5000):
        for a in (await db.execute(select(DeviceAssignment).where(DeviceAssignment.device_id.in_(ids[i:i + 5000])))).scalars():
            out[str(a.device_id)] = a
    return out


async def _evaluate(db: AsyncSession, plan: dict) -> list[dict]:
    """Each row with what it would change right now, and why anything is skipped or kept."""
    recs = await _records(db, [r["device_id"] for r in plan["rows"] if r["device_id"]])
    now = datetime.now(timezone.utc)
    out = []
    for r in plan["rows"]:
        rec = recs.get(r["device_id"]) if r["device_id"] else None
        ch, kept = ai.changes(rec, r["want"], now) if r["device_id"] else ({}, [])
        kind = "skip" if not r["device_id"] else "create" if rec is None and ch else "update" if ch else "same"
        out.append({**r, "kind": kind, "changes": ch, "kept": kept})
    return out


def _summary(rows: list[dict], columns: dict) -> dict:
    count = {k: 0 for k in ("create", "update", "same", "skip")}
    who: dict[str, int] = {}
    for r in rows:
        count[r["kind"]] += 1
        who[r["who"]] = who.get(r["who"], 0) + 1
    fields: dict[str, int] = {}
    for r in rows:
        for f in r["changes"]:
            fields[f] = fields.get(f, 0) + 1
    return {"rows": len(rows), **count, "people": who, "fields": fields, "columns": columns,
            "with_issues": sum(1 for r in rows if r["issues"]), "kept": sum(1 for r in rows if r["kept"])}


def _view(r: dict, people: dict) -> dict:
    ch = {f: [people.get(o, o) if f == "user_id" else o, people.get(n, n) if f == "user_id" else n]
          for f, (o, n) in r["changes"].items()}
    return {"row": r["row"], "host": r["host"], "kind": r["kind"], "person": r.get("person"), "who": r["who"],
            "changes": ch, "issues": r["issues"], "kept": r["kept"], "device_id": r["device_id"]}


async def _labels(db: AsyncSession, rows: list[dict]) -> dict[str, str]:
    ids = {v for r in rows for f, pair in r["changes"].items() if f == "user_id" for v in pair if v}
    if not ids:
        return {}
    got = (await db.execute(select(User.id, User.username, User.display_name).where(User.id.in_(list(ids))))).all()
    return {str(i): (d or u) for i, u, d in got}


@router.put("/part")
async def upload_part(request: Request, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session),
                      upload: str = Query(..., max_length=40), n: int = Query(..., ge=0),
                      of: int = Query(..., ge=1, le=-(-MAX_BYTES // PART))):
    """One part of the file, in order; the last part reads the file and answers with the preview."""
    if not _ID.fullmatch(upload) or n >= of:
        raise HTTPException(422, detail="Bad upload part.")
    got = bytearray()
    async for chunk in request.stream():
        got += chunk
        if len(got) > PART:
            raise HTTPException(413, detail="An upload part is over 768 KB.")
    r = _redis()
    if r is None:
        raise HTTPException(503, detail="Imports need Redis.")
    key, slots = f"assetup:{current_user.id}:{upload}", f"assetup_n:{current_user.id}"
    try:
        if n == 0:   # at most 2 uploads at once per person, counted atomically so parallel starts can't slip past
            if await r.incr(slots) > MAX_UPLOADS:
                await r.decr(slots)
                return {"ok": False, "error": "Another upload is still in progress. Wait a few minutes and try again."}
            await r.expire(slots, 900)
        if await r.llen(key) != n:
            await r.delete(key)
            await r.decr(slots)
            return {"ok": False, "error": "The upload was interrupted. Try again."}
        await r.rpush(key, bytes(got))
        await r.expire(key, 900)
        if n < of - 1:
            return {"ok": True, "part": n}
        data = b"".join(await r.lrange(key, 0, -1))
        await r.delete(key)
        await r.decr(slots)
    finally:
        await r.aclose()
    name = re.sub(r"[^\w .()-]", "_", request.headers.get("x-file-name") or "import.csv")[:120]
    try:
        header, rows = await asyncio.to_thread(read, name, data)
        plan = await ai.build_plan(db, header, rows)
    except (FileError, ValueError) as e:
        return {"ok": False, "error": str(e)[:200]}
    plan["file"] = name
    plan_id = secrets.token_urlsafe(18)
    r = _redis()
    try:   # one live plan per person: a new upload drops the last one
        cur = f"assetplan_cur:{current_user.id}"
        old = await r.get(cur)
        if old:
            await r.delete(f"assetplan:{current_user.id}:{old.decode() if isinstance(old, bytes) else old}")
        await r.set(f"assetplan:{current_user.id}:{plan_id}", _seal(str(current_user.id), plan), ex=PLAN_TTL)
        await r.set(cur, plan_id, ex=PLAN_TTL)
    finally:
        await r.aclose()
    rows_now = await _evaluate(db, plan)
    return {"ok": True, "plan": plan_id, "file": name, "summary": _summary(rows_now, plan["columns"])}


@router.get("/{plan_id}/rows")
async def plan_rows(plan_id: str, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session),
                    kind: Literal["changes", "issues", "kept", "all"] = "changes",
                    offset: int = Query(0, ge=0, le=1_000_000), limit: int = Query(100, ge=1, le=500)):
    rows = await _evaluate(db, await _plan(str(current_user.id), plan_id))
    pick = {"changes": lambda r: r["kind"] in ("create", "update"), "issues": lambda r: bool(r["issues"]),
            "kept": lambda r: bool(r["kept"]), "all": lambda r: True}[kind]
    rows = [r for r in rows if pick(r)]
    page = rows[offset:offset + limit]
    people = await _labels(db, page)
    return {"total": len(rows), "rows": [_view(r, people) for r in page]}


@router.get("/{plan_id}/issues.csv")
async def plan_issues_csv(plan_id: str, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    """Rows that need a person: no device, no or several matching people, values not understood, or kept on purpose."""
    from api.core.csv_export import csv_response
    rows = await _evaluate(db, await _plan(str(current_user.id), plan_id))
    return csv_response("asset-import-review", ["File row", "Name", "Result", "Problems", "Kept"],
                        ([r["row"], r["host"], r["kind"], "; ".join(r["issues"]), "; ".join(r["kept"])]
                         for r in rows if r["issues"] or r["kept"]))


class ApplyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]


@router.post("/{plan_id}/apply")
async def apply(plan_id: str, body: ApplyBody, current_user: User = Depends(inventory),
                db: AsyncSession = Depends(get_session)):
    """Write the plan's changes, re-checked against what's stored now. Snapshot first, so it can be undone."""
    uid = str(current_user.id)
    plan = await _plan(uid, plan_id)
    r = _redis()
    try:   # one apply per plan, even when clicked twice
        if not await r.delete(f"assetplan:{uid}:{plan_id}"):
            raise HTTPException(404, detail="That import has expired; upload the file again.")
    finally:
        await r.aclose()
    return await apply_plan(db, plan, current_user)


async def apply_plan(db: AsyncSession, plan: dict, current_user: User) -> dict:
    """Apply a plan as this person: snapshot, re-checked changes, one audit entry. Commits."""
    from api.core import asset_snapshot
    from api.models.device import Device
    rows = [x for x in await _evaluate(db, plan) if x["kind"] in ("create", "update")]
    ids = [x["device_id"] for x in rows]
    alive = set()
    for i in range(0, len(ids), 5000):
        alive |= {str(d) for d in (await db.execute(select(Device.id).where(Device.id.in_(ids[i:i + 5000])))).scalars()}
    rows = [x for x in rows if x["device_id"] in alive]
    users = {x["changes"]["user_id"][1] for x in rows if x["changes"].get("user_id")}
    from api.core.accounts import directory_person
    ok_users = set()
    ul = list(users)
    for i in range(0, len(ul), 5000):   # still directory people: never a sign-in account (an assignment grants access)
        ok_users |= {str(u) for u in (await db.execute(select(User.id).where(User.id.in_(ul[i:i + 5000]), directory_person()))).scalars()}
    snap = await asset_snapshot.take(db, "import", current_user.username, [x["device_id"] for x in rows])
    recs = await _records(db, [x["device_id"] for x in rows])
    now = datetime.now(timezone.utc)
    created = updated = 0
    for x in rows:
        ch = dict(x["changes"])
        if "user_id" in ch and ch["user_id"][1] not in ok_users:
            ch.pop("user_id")
        if not ch:
            continue
        rec = recs.get(x["device_id"])
        if rec is None:
            rec = DeviceAssignment(device_id=x["device_id"])
            db.add(rec)
            created += 1
        else:
            updated += 1
        ai.apply_changes(rec, ch, current_user.username, now)
    audit(db, current_user, "asset.import", snap.id,
          f"{plan.get('file')}: {created} new, {updated} updated; undo snapshot {snap.id}")
    await db.commit()
    return {"ok": True, "created": created, "updated": updated, "snapshot": snap.id}
