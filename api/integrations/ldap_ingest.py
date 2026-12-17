"""Directory upsert shared by the direct LDAP connector and the on-prem collector push."""
from __future__ import annotations

import re
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

_IN_CHUNK = 500  # keeps IN (...) lists well under every driver's bind limit


# shipper field -> User column; only copied when sent, so an older shipper can't blank them
_AD_STATE = (("last_logon", "ad_last_logon"), ("pwd_last_set", "ad_pwd_last_set"), ("pwd_expires", "ad_pwd_expires"),
             ("pwd_expired", "ad_pwd_expired"), ("pwd_never_expires", "ad_pwd_never_expires"),
             ("locked_out", "ad_locked_out"), ("created", "ad_created"))


def _chunks(items: list, size: int = _IN_CHUNK):
    for i in range(0, len(items), size):
        yield items[i:i + size]


_UPN = re.compile(r"^[^\s@\x00-\x1f]{1,128}@[^\s@\x00-\x1f]{1,127}$")


async def upsert_directory(users: list[dict], computers: list[dict], db: AsyncSession, commit: bool = True) -> int:
    from api.core.device_match import add_source, find_devices, type_from_os
    from api.core.device_ou import ou_keys
    from api.core.config import get_settings
    from api.core.encryption import search_hash
    from api.core.phone import normalize
    from api.core.device_claim import claim_device
    from api.models.device import Device, DeviceType
    from api.core.accounts import directory_person
    from api.models.user import User

    count, region = 0, get_settings().phone_default_region
    users = [u for u in users if u.get("username")]
    # Discovered people only, matched whatever the case: a sign-in account with the same name is someone else's
    # login, never rewritten by the directory and never stopping the person from being listed
    known: dict[str, User] = {}
    for part in _chunks(list({u["username"].lower() for u in users})):
        for row in (await db.execute(select(User).where(func.lower(User.username).in_(part), directory_person()))).scalars():
            known.setdefault(row.username.lower(), row)
    sids: list[tuple[dict, User]] = []
    for u in users:
        user = known.get(u["username"].lower())
        if user is None:
            user = User(username=u["username"], is_local=False)
            db.add(user)
            known[u["username"].lower()] = user
        if user.is_local or user.oidc_sub:
            continue  # belt and braces: never let a directory feed rewrite a sign-in account
        if u.get("email"):
            user.email = u["email"]
            user.email_hash = search_hash(u["email"])
        if u.get("display_name"):
            user.display_name = u["display_name"]
        if u.get("ad_dn"):
            from api.core.manager import set_dn
            user.ad_dn = u["ad_dn"]
            set_dn(user, u["ad_dn"])   # and its key, so the people it manages find it
        user.ad_groups = u.get("groups", [])
        user.ad_disabled = bool(u.get("disabled"))
        for src, dst in _AD_STATE:
            if src in u and u[src] is not None:
                setattr(user, dst, u[src])
        if u.get("pwd_never_expires"):
            user.ad_pwd_expires = None
        if _UPN.match(u.get("upn") or ""):
            from api.core.user_match import set_upn
            set_upn(user, u["upn"])
        for field in ("first_name", "last_name", "title", "office", "city", "state", "postal_code", "department"):
            if u.get(field):
                setattr(user, field, u[field])
        for field in ("phone", "mobile"):
            if u.get(field):
                setattr(user, field, normalize(u[field], u.get("country"), region) or u[field])
        if u.get("sid"):
            sids.append((u, user))
        count += 1
    if sids:   # which person each SID names (api/core/directory_sids.py)
        from api.core import directory_sids
        await db.flush()
        await directory_sids.keep_users(db, sids)

    computers = [c for c in computers if c.get("hostname")]
    devices = await find_devices(db, [(c["hostname"], c.get("fqdn")) for c in computers])
    for c in computers:
        device = devices.get(c["hostname"])
        if device is None:
            device = await claim_device(db, c["hostname"], c.get("fqdn"), device_type=DeviceType.workstation, source="ldap")
            devices[c["hostname"]] = device
        add_source(device, "ldap")
        device.fqdn = c.get("fqdn") or device.fqdn
        device.ad_dn = c.get("ad_dn")
        device.ad_ou_keys = ou_keys(c.get("ad_dn")) or ","
        device.os = c.get("os") or device.os
        device.device_type = type_from_os(device.os, device.device_type)
        device.ad_joined = True
        last = c.get("last_logon")
        if isinstance(last, datetime):
            device.ad_last_logon = last
        count += 1

    if commit:
        await db.commit()
    else:
        await db.flush()
    return count
