"""Admin > Tag mapping: which of a customer's tags mean executive owner, application, environment and so on.

Anyone signed in reads the roles and the filter options (tag names are already readable by every user);
only admins change them, and every change is audited. User-facing refusals answer 200 with ok: false
because the load balancer replaces 4xx bodies."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.middleware import get_current_user
from api.auth.rbac import require
from api.core import tag_roles as tr
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.tag_role import TagRole
from api.models.user import User

router = APIRouter(prefix="/api/v1/tag-roles", tags=["tag-roles"])
_NAME_RE = re.compile(r"^[A-Za-z0-9 .,&()/'_-]{1,60}$")


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    match: str = Field(pattern="^(prefix|exact)$")
    value: str = Field(min_length=1, max_length=128)


class RoleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=60)
    show_filter: bool = True
    title_case: bool = False
    rules: list[Rule] = Field(default_factory=list, max_length=tr.MAX_RULES)


class NewRole(RoleIn):
    key: str = Field(min_length=2, max_length=40)


class PreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[Rule] = Field(default_factory=list, max_length=tr.MAX_RULES)
    title_case: bool = False
    key: str | None = Field(None, max_length=40)   # judge alongside the other roles (longest match wins)


class ResolveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tags: list[str] = Field(default_factory=list, max_length=10)   # a value may join alternatives with "|"


def _out(r: TagRole) -> dict:
    return {"key": r.key, "name": r.name, "builtin": r.builtin, "show_filter": r.show_filter, "title_case": r.title_case,
            "position": r.position, "rules": r.rules or [], "version": r.version, "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None}


def _audit(db: AsyncSession, actor: User, action: str, r: TagRole, detail: str) -> None:
    db.add(AuditLog(actor_user_id=str(actor.id), actor_username=actor.username, action=action,
                    resource_type="tag_role", resource_id=r.key, detail=detail[:500]))


def _refuse(msg: str) -> dict:
    return {"ok": False, "error": msg}


def _check(body: RoleIn) -> tuple[list[dict] | None, str | None]:
    if not _NAME_RE.match(body.name.strip()):
        return None, "Use letters, digits, spaces and . , & ( ) / ' _ - in the name."
    try:
        return tr.clean_rules([r.model_dump() for r in body.rules]), None
    except ValueError as e:
        return None, str(e).capitalize() + "."


@router.get("")
async def list_roles(_: User = Depends(get_current_user), db: AsyncSession = Depends(get_session)):
    await tr.ensure(db)
    rows = (await db.execute(select(TagRole).order_by(TagRole.position, TagRole.name))).scalars().all()
    return {"roles": [_out(r) for r in rows]}


@router.get("/filters")
async def filters(me: User = Depends(get_current_user), db: AsyncSession = Depends(get_session),
                  asset: str | None = Query(None, pattern="^(hosts|repositories|sites)$"),
                  tag: list[str] | None = Query(None, max_length=10),
                  device_type: str | None = Query(None, max_length=40)):
    """The dashboard dropdowns: each role marked as a filter, with the tags in use that map to it, on the devices the
    viewer may see. asset: only hosts, repositories or sites (the Security Overview's tabs). tag and device_type:
    the current picks; each dropdown then lists only what's on the devices the other picks leave
    (api/core/tag_role_filters.py), and device_types the types left."""
    from sqlalchemy import and_

    from api.auth.device_scope import device_scope
    from api.core.tag_role_filters import faceted
    from api.routes.device_query import card_filters
    roles = await tr.ensure(db)
    conds = [c for c in [*(card_filters({"asset": asset}) if asset else []), await device_scope(me, db)] if c is not None]
    got = await faceted(db, roles, and_(*conds) if conds else None, tag or [], device_type)
    return {"filters": [{"key": r.key, "name": r.name, "options": merged(got["options"].get(r.key, []))}
                        for r in roles if r.show_filter], "device_types": got["device_types"]}


def merged(options: list[dict]) -> list[dict]:
    """One choice per value: the same application or owner tagged by two tools ("app:MuleSoft" and
    "r7:app:MuleSoft", or a different case) is one entry whose tag lists both, joined by "|"."""
    groups: dict[str, dict] = {}
    for o in options:
        key = " ".join(str(o["value"]).replace("_", " ").lower().split())
        g = groups.setdefault(key, {"value": o["value"], "tags": []})
        if o["tag"] not in g["tags"]:
            g["tags"].append(o["tag"])
    return [{"tag": "|".join(g["tags"][:10]), "value": g["value"]} for g in groups.values()]


@router.post("/resolve")
async def resolve(body: ResolveIn, _: User = Depends(get_current_user), db: AsyncSession = Depends(get_session)):
    """How to show some tag names: role name and value, for the tag-focus chips."""
    roles = await tr.ensure(db)
    out = []
    for t in [t for t in body.tags if isinstance(t, str) and 0 < len(t) <= 1400]:
        m = tr.match(t.split("|")[0][:128], roles)   # alternatives share one meaning: name it by the first
        out.append({"tag": t, "role": m[0] if m else None, "role_name": tr.name_of(m[0]) if m else None,
                    "value": m[1] if m else t})
    return {"tags": out}


@router.get("/suggestions")
async def suggestions(_: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    roles = await tr.ensure(db, fresh=True)
    return {"suggestions": await tr.suggestions(db, roles)}


@router.post("/preview")
async def preview(body: PreviewIn, _: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    try:
        rules = tr.clean_rules([r.model_dump() for r in body.rules])
    except ValueError as e:
        return _refuse(str(e).capitalize() + ".")
    key = body.key if body.key and tr.valid_key(body.key) else None
    others = await tr.ensure(db) if key else None
    return {"ok": True, **await tr.preview(db, rules, body.title_case, key, others)}


class NameRow(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_: str = Field(alias="from", max_length=254)
    to: str = Field(max_length=128)


class NamesIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    names: list[NameRow] = Field(default_factory=list, max_length=1000)


@router.get("/names")
async def get_names(_: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    """Friendly names for tag values, and suggestions for the owner email addresses that have none yet."""
    from api.core import tag_names
    from api.models.device import DeviceTag
    from api.models.tag import Tag
    roles = await tr.ensure(db)
    rows = await tag_names.load(db, fresh=True)
    owner = set(tr.OWNER_ROLES)
    raw, named_vals = [], []
    for (n,) in (await db.execute(select(Tag.name).where(Tag.id.in_(select(DeviceTag.tag_id).distinct())))).all():
        m = tr.match(n, roles, raw=True)
        if m and m[0] in owner:
            raw.append(m[1])
            named_vals.append(tag_names.name(m[1]))
    return {"names": rows, "suggestions": tag_names.suggest(raw, named_vals, {r["from"].lower() for r in rows})}


@router.put("/names")
async def put_names(body: NamesIn, actor: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    from api.core import tag_names, user_access
    before = {r["from"].lower(): r["to"] for r in await tag_names.load(db, fresh=True)}
    try:
        rows = await tag_names.save(db, [{"from": r.from_, "to": r.to} for r in body.names])
    except ValueError as e:
        return _refuse(str(e).capitalize() + ".")
    after = {r["from"].lower(): r["to"] for r in rows}
    changed = [f"{k} -> {after.get(k, '(removed)')}" for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]
    db.add(AuditLog(actor_user_id=str(actor.id), actor_username=actor.username, action="tag_names.update",
                    resource_type="tag_role", resource_id="names", detail=(f"{len(rows)} friendly names; " + "; ".join(changed))[:500]))
    from api.scoring.dirty import mark_app_assets
    await mark_app_assets(db)
    await db.commit()
    tr.forget()
    user_access.forget()   # access rules by owner name read the names too
    return {"ok": True, "names": rows}


@router.put("/{key}")
async def update_role(key: str, body: RoleIn, actor: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    if not tr.valid_key(key):
        raise HTTPException(404)
    await tr.ensure(db)
    r = (await db.execute(select(TagRole).where(TagRole.key == key))).scalar_one_or_none()
    if r is None:
        raise HTTPException(404)
    rules, err = _check(body)
    if err:
        return _refuse(err)
    before = [x["value"] for x in r.rules or []]
    r.name, r.show_filter, r.title_case, r.rules = body.name.strip(), body.show_filter, body.title_case, rules
    r.version, r.updated_by = (r.version or 1) + 1, actor.username
    _audit(db, actor, "tag_role.update", r, f"{r.name}: {before} -> {[x['value'] for x in rules]}")
    from api.scoring.dirty import mark_app_assets
    await mark_app_assets(db)   # repositories' and sites' scores read the mapping
    await db.commit()
    tr.forget()
    return {"ok": True, "role": _out(r)}


@router.post("")
async def create_role(body: NewRole, actor: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    key = body.key.strip().lower()
    if not tr.valid_key(key):
        return _refuse("The key is 2 to 40 lowercase letters, digits or _ and starts with a letter.")
    roles = await tr.ensure(db)
    if len(roles) >= tr.MAX_ROLES:
        return _refuse(f"There can be at most {tr.MAX_ROLES} roles.")
    if any(r.key == key for r in roles):
        return _refuse("A role with that key already exists.")
    rules, err = _check(body)
    if err:
        return _refuse(err)
    r = TagRole(key=key, name=body.name.strip(), builtin=False, show_filter=body.show_filter, title_case=body.title_case,
                position=max((x.position for x in roles), default=0) + 1, rules=rules, updated_by=actor.username)
    db.add(r)
    _audit(db, actor, "tag_role.create", r, f"{r.name}: {[x['value'] for x in rules]}")
    from api.scoring.dirty import mark_app_assets
    await mark_app_assets(db)   # repositories' and sites' scores read the mapping
    await db.commit()
    tr.forget()
    return {"ok": True, "role": _out(r)}


@router.delete("/{key}")
async def delete_role(key: str, actor: User = Depends(require("admin.settings")), db: AsyncSession = Depends(get_session)):
    if not tr.valid_key(key):
        raise HTTPException(404)
    r = (await db.execute(select(TagRole).where(TagRole.key == key))).scalar_one_or_none()
    if r is None:
        raise HTTPException(404)
    if r.builtin:
        return _refuse("Built-in roles can't be deleted; clear their rules instead.")
    _audit(db, actor, "tag_role.delete", r, r.name)
    await db.delete(r)
    from api.scoring.dirty import mark_app_assets
    await mark_app_assets(db)   # repositories' and sites' scores read the mapping
    await db.commit()
    tr.forget()
    return {"ok": True}
