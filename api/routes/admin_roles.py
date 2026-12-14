"""Admin > Roles: built-in roles (read only) and custom roles an admin builds from the permission catalog
(api/auth/permissions.py), who holds each, and deleting a custom role nothing uses.

Server-side rules, whatever the page sends:
- Only the roles permission reaches these routes, and it is admin-only, so a custom role never edits roles.
- An admin-only permission (accounts, roles, settings, maintenance, integrations, shippers) is never given to a
  custom role, and nobody gives a permission they don't hold themselves (identity verification permissions, which
  the admin role is kept from on purpose, are the exception: admins assign the built-in IDV roles already).
- Creating, changing and deleting a role needs step-up (password and code again) and is audited with before/after.
- A custom role's permissions are sealed (api/auth/role_grants.py): changed outside CTEM, the role grants nothing.
"""
from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import step_up
from api.auth.permissions import ADMIN_ONLY, BUILTIN, PERMS, catalog
from api.auth.rbac import require
from api.auth.role_grants import custom_keys, held, role_seal
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.user import Role, RoleGrant, User, UserRole

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
LIMIT = 1000
_NAME = r"^[a-z0-9_]{2,64}$"
RoleName = Annotated[str, Path(min_length=2, max_length=64, pattern=_NAME)]
Key = Annotated[str, StringConstraints(min_length=3, max_length=64, pattern=r"^[a-z_]+\.[a-z_]+$")]


class RoleBody(BaseModel):
    display_name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(None, max_length=512)
    perms: list[Key] = Field(default_factory=list, max_length=len(PERMS))


class NewRoleBody(RoleBody):
    name: str = Field(pattern=_NAME)
    copy_from: str | None = Field(None, pattern=_NAME)   # start from this role's permissions (perms then ignored)


def _builtin(name: str) -> bool:
    return name in BUILTIN


def _checked_keys(keys, me: User) -> list[str]:
    """The permissions as asked, refused whole if any is unknown, admin-only, or more than the editor holds."""
    want = sorted(set(keys))
    unknown = [k for k in want if k not in PERMS]
    if unknown:
        raise HTTPException(400, detail=f"Unknown permission: {unknown[0]}")
    from api.auth.permissions import FLEET_WIDE, WHOLE_FLEET
    fleet = [k for k in want if k in FLEET_WIDE]
    if fleet and WHOLE_FLEET not in want:
        raise HTTPException(400, detail=f"\"{PERMS[fleet[0]].label}\" shows data from every device, so the role also needs "
                                        f"\"{PERMS[WHOLE_FLEET].label}\"")
    locked = [k for k in want if k in ADMIN_ONLY]
    if locked:
        raise HTTPException(400, detail=f"Only the admin role can hold \"{PERMS[locked[0]].label}\"")
    mine = held(me)
    beyond = [k for k in want if k not in mine and PERMS[k].admin]
    if beyond:
        raise HTTPException(403, detail=f"You can't give a permission you don't hold: {PERMS[beyond[0]].label}")
    return want


async def _role(db: AsyncSession, name: str) -> Role:
    role = (await db.execute(select(Role).where(Role.name == name))).scalar_one_or_none()
    if role is None:
        raise HTTPException(404)
    return role


async def _keys(db: AsyncSession, role: Role) -> list[str]:
    if _builtin(role.name):
        return sorted(BUILTIN[role.name])
    return sorted(await custom_keys(db, [role.name]))


async def _members(db: AsyncSession, name: str) -> int:
    return (await db.execute(select(func.count()).select_from(UserRole).where(UserRole.role_name == name))).scalar_one()


async def _write_keys(db: AsyncSession, role: Role, keys: list[str]) -> None:
    await db.execute(delete(RoleGrant).where(RoleGrant.role_name == role.name))
    for k in keys:
        db.add(RoleGrant(role_name=role.name, perm_key=k))
    role.grants_seal = role_seal(role.name, keys)


def _audit(db: AsyncSession, me: User, action: str, name: str, before, after) -> None:
    db.add(AuditLog(actor_user_id=str(me.id), actor_username=me.username, action=action, resource_type="role",
                    resource_id=name[:36], detail=json.dumps({"before": before, "after": after}, sort_keys=True)[:8000]))


def _view(role: Role, keys: list[str], members: int) -> dict:
    return {"name": role.name, "display_name": role.display_name, "description": role.description,
            "builtin": _builtin(role.name), "perms": keys, "members": members}


@router.get("/roles/catalog")
async def role_catalog(_: User = Depends(require("admin.roles"))):
    return {"sections": catalog(), "admin_only": sorted(ADMIN_ONLY)}


@router.get("/roles")
async def list_roles(_: User = Depends(require("admin.roles")), db: AsyncSession = Depends(get_session)):
    counts = dict((await db.execute(select(UserRole.role_name, func.count()).group_by(UserRole.role_name))).all())
    roles = (await db.execute(select(Role).order_by(Role.is_builtin.desc(), Role.display_name))).scalars().all()
    return {"roles": [_view(r, await _keys(db, r), counts.get(r.name, 0)) for r in roles]}


@router.get("/roles/{role_name}")
async def get_role(role_name: RoleName, _: User = Depends(require("admin.roles")), db: AsyncSession = Depends(get_session)):
    role = await _role(db, role_name)
    return _view(role, await _keys(db, role), await _members(db, role.name))


@router.post("/roles", status_code=201)
async def create_role(body: NewRoleBody, request: Request, me: User = Depends(require("admin.roles")),
                      db: AsyncSession = Depends(get_session)):
    step_up.require(request, me)
    if _builtin(body.name) or (await db.execute(select(Role.name).where(Role.name == body.name))).first():
        raise HTTPException(409, detail="A role with that name already exists")
    keys = body.perms
    if body.copy_from:
        src = await _role(db, body.copy_from)
        keys = [k for k in await _keys(db, src) if k not in ADMIN_ONLY]   # a copy of admin: all a custom role can hold
    keys = _checked_keys(keys, me)
    role = Role(name=body.name, display_name=body.display_name.strip(), description=(body.description or "").strip() or None,
                is_builtin=False)
    db.add(role)
    await db.flush()
    await _write_keys(db, role, keys)
    _audit(db, me, "role.create", role.name, None, {"display_name": role.display_name, "perms": keys,
                                                     "copied_from": body.copy_from})
    await db.commit()
    return _view(role, keys, 0)


@router.put("/roles/{role_name}")
async def update_role(role_name: RoleName, body: RoleBody, request: Request, me: User = Depends(require("admin.roles")),
                      db: AsyncSession = Depends(get_session)):
    role = await _role(db, role_name)
    if _builtin(role.name) or role.is_builtin:
        raise HTTPException(400, detail="Built-in roles can't be changed. Copy one to start a custom role.")
    step_up.require(request, me)
    before = {"display_name": role.display_name, "description": role.description, "perms": await _keys(db, role)}
    keys = _checked_keys(body.perms, me)
    role.display_name, role.description = body.display_name.strip(), (body.description or "").strip() or None
    await _write_keys(db, role, keys)
    _audit(db, me, "role.update", role.name, before, {"display_name": role.display_name, "description": role.description,
                                                      "perms": keys})
    await db.commit()
    return _view(role, keys, await _members(db, role.name))


async def _uses(db: AsyncSession, name: str) -> list[str]:
    """What still refers to this role, so deleting it would change someone's access."""
    from api.auth.sso_config import load_raw
    from api.models.dashboard import Dashboard
    from api.models.tag import GroupTagAccess
    out = []
    n = await _members(db, name)
    if n:
        out.append(f"{n} user(s) hold it")
    t = (await db.execute(select(func.count()).select_from(GroupTagAccess).where(GroupTagAccess.role_name == name))).scalar_one()
    if t:
        out.append(f"{t} tag access rule(s) name it")
    if (await load_raw(db)).get("default_role") == name:
        out.append("SSO gives it to new people (Admin > SSO)")
    shared = (await db.execute(select(Dashboard.share_roles).where(Dashboard.share_roles.is_not(None)))).scalars().all()
    d = sum(1 for roles in shared if name in (roles or []))
    if d:
        out.append(f"{d} dashboard(s) are shared with it")
    return out


@router.delete("/roles/{role_name}")
async def delete_role(role_name: RoleName, request: Request, me: User = Depends(require("admin.roles")),
                      db: AsyncSession = Depends(get_session)):
    role = await _role(db, role_name)
    if _builtin(role.name) or role.is_builtin:
        raise HTTPException(400, detail="Built-in roles can't be deleted")
    uses = await _uses(db, role.name)
    if uses:
        raise HTTPException(409, detail="This role is still in use: " + "; ".join(uses) + ".")
    step_up.require(request, me)
    before = {"display_name": role.display_name, "perms": await _keys(db, role)}
    await db.execute(delete(RoleGrant).where(RoleGrant.role_name == role.name))
    await db.delete(role)
    _audit(db, me, "role.delete", role_name, before, None)
    await db.commit()
    return {"deleted": role_name}


@router.get("/roles/{role_name}/members")
async def role_members(role_name: RoleName, _: User = Depends(require("admin.roles")), db: AsyncSession = Depends(get_session)):
    role = await _role(db, role_name)
    rows = (await db.execute(select(User).join(UserRole, UserRole.user_id == User.id).where(UserRole.role_name == role_name)
                             .order_by(User.username).limit(LIMIT + 1))).scalars().all()
    iso = lambda d: d.isoformat() if d else None  # noqa: E731
    return {"role": {"name": role.name, "display_name": role.display_name, "description": role.description},
            "members": [{"id": u.id, "username": u.username, "name": u.display_name, "email": u.email,
                         "kind": "service account" if u.is_service_account else ("local" if u.is_local else "SSO"),
                         "active": bool(u.is_active and not u.is_locked), "last_login": iso(u.last_login)} for u in rows[:LIMIT]],
            "more": len(rows) > LIMIT}
