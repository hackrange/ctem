"""What a user may do: the keys its built-in roles hold (from code) plus those its custom roles were given (from the
database, sealed). A custom role whose keys don't match its seal (changed outside CTEM) gives nothing."""
from __future__ import annotations

import hmac
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.permissions import BUILTIN, PERMS, builtin_keys

log = logging.getLogger("open-ctem.auth")
_ATTR = "_ctem_perms"


def role_seal(name: str, keys) -> str:
    from api.auth.account_seal import _mac
    return _mac(["role", name, sorted(set(keys))])


async def custom_keys(db: AsyncSession, names) -> frozenset[str]:
    from api.models.user import Role, RoleGrant
    custom = sorted({n for n in names or () if n not in BUILTIN})
    if not custom:
        return frozenset()
    roles = {r.name: r for r in (await db.execute(select(Role).where(Role.name.in_(custom),
                                                                     Role.is_builtin.is_(False)))).scalars()}
    held: dict[str, set[str]] = {n: set() for n in roles}
    for name, key in (await db.execute(select(RoleGrant.role_name, RoleGrant.perm_key)
                                       .where(RoleGrant.role_name.in_(list(roles))))).all():
        held[name].add(key)
    out: set[str] = set()
    for name, keys in held.items():
        seal = roles[name].grants_seal or ""
        if not keys:
            continue
        if not hmac.compare_digest(seal, role_seal(name, keys)):
            log.warning("custom role %r refused: its permissions don't match their seal (changed outside CTEM)", name)
            continue
        out |= keys & PERMS.keys()
    return frozenset(out)


async def keys_for(db: AsyncSession, role_names) -> frozenset[str]:
    """Every key the roles give, all together: a fleet-wide key counts only alongside "See every device"
    (permissions.FLEET_WIDE), so a custom role scoped to some devices can't see every alert, person or cloud asset."""
    from api.auth.permissions import fleet_checked
    return fleet_checked(builtin_keys(role_names) | await custom_keys(db, role_names))


async def attach(db: AsyncSession, user) -> frozenset[str]:
    """Load this user's keys once per request (get_current_user does it)."""
    roles = tuple(sorted(user.role_names))
    keys = await keys_for(db, roles)
    setattr(user, _ATTR, (roles, keys))
    return keys


def held(user) -> frozenset[str]:
    """The keys attached to this user for the roles it holds now; a user loaded some other way, or whose roles
    changed since, gets only its built-in roles' (fail closed)."""
    roles = tuple(sorted(user.role_names))
    got = getattr(user, _ATTR, None)
    if got is not None and got[0] == roles:
        return got[1]
    return builtin_keys(roles)


def can(user, key: str) -> bool:
    if key not in PERMS:
        raise KeyError(f"unknown permission {key!r}")
    return key in held(user)
