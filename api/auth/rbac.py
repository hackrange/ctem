"""Role-based access control. Server-side, every handler. UI hiding is not security."""
from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.user import User
from api.auth.middleware import get_current_user


def require(key: str) -> Callable:
    """Dependency: the current user holds this permission (api/auth/permissions.py), else 403."""
    from api.auth.permissions import PERMS
    from api.auth.role_grants import can
    if key not in PERMS:
        raise KeyError(f"unknown permission {key!r}")

    def _check(current_user: User = Depends(get_current_user)) -> User:
        if not can(current_user, key):
            raise HTTPException(403, detail="Insufficient permissions")
        return current_user
    _check.__name__ = f"require_{key.replace('.', '_')}"
    return _check


async def can_access_device(user: User, device: Any, db: AsyncSession) -> bool:
    """
    Object-level authorization for a device.
    Whoever holds devices.all sees everything. Others need an assignment or a matching tag.
    Returns False for no-access (caller should return 404, not 403, to prevent enumeration).
    """
    from api.auth.role_grants import can
    if can(user, "devices.all"):   # every device, not only by tags or assignment
        return True

    # Assigned to this user by a person (the sign-in-detected owner is a hint, never a grant)
    from api.models.device import DeviceAssignment as _Assigned
    if (await db.execute(select(_Assigned.id).where(_Assigned.device_id == device.id,
                                                    _Assigned.user_id == user.id))).first():
        return True

    # Check tag-based group access
    from api.models.tag import GroupTagAccess, Tag
    from api.models.device import DeviceTag

    # Tags assigned to this device
    device_tag_ids = {dt.tag_id for dt in device.tags} if device.tags else set()
    if not device_tag_ids:
        from api.core import user_access
        return await user_access.sees_all(db, user)

    # This person's own rules (Admin > Users > Data access)
    from api.core import user_access
    if await user_access.sees_all(db, user) or {str(t) for t in device_tag_ids} & await user_access.tag_ids(db, user):
        return True

    # Roles this user has that grant tag access
    result = await db.execute(
        select(GroupTagAccess).where(
            GroupTagAccess.role_name.in_(user.role_names),
            GroupTagAccess.tag_id.in_(device_tag_ids),
        )
    )
    return result.first() is not None


async def get_accessible_device_tag_ids(user: User, db: AsyncSession) -> list[uuid.UUID] | None:
    """
    Return tag IDs this user can see, or None if unrestricted (devices.all).
    Used to build WHERE clauses for list endpoints.
    """
    from api.auth.role_grants import can
    if can(user, "devices.all"):
        return None  # None = no filter, see everything
    from api.core import user_access
    if await user_access.sees_all(db, user):
        return None  # an "all" data access rule (a CISO, an audit team)

    from api.models.tag import GroupTagAccess
    result = await db.execute(
        select(GroupTagAccess.tag_id).where(GroupTagAccess.role_name.in_(user.role_names))
    )
    from api.core import user_access
    ids = {str(row[0]) for row in result.all()} | await user_access.tag_ids(db, user)
    return sorted(ids)
