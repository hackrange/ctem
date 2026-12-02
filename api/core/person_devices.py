"""The devices one person uses, found from a name typed any way: a UPN (jane.doe@acme.example), a sAMAccountName
(jdoe), or DOMAIN\\jdoe. Exact matches only, never a substring: it answers "this person's machines". A name that
belongs to a directory user also matches by that person's other names (a UPN finds where they signed in as jdoe)."""
from __future__ import annotations

import re

from sqlalchemy import func, or_, select

# letters, digits and the punctuation account names use; anything else is not a name
VALID = re.compile(r"^[\w.@\\' -]{1,200}$")
MAX_PEOPLE = 20   # a name shared by more directory users than this is too vague to widen


async def device_cond(db, name: str):
    """A Device condition: devices where this person signed in (EDR), the directory user seen signing in, the
    person assigned to it, or anyone the identity provider saw sign in on it. None if the name isn't usable."""
    from api.core.encryption import search_hash
    from api.core.user_match import bare, sign_in_names
    from api.models.device import Device, DeviceAssignment
    from api.models.user import User
    raw = (name or "").strip()
    if not raw or not VALID.fullmatch(raw):
        return None
    whole, short = raw.lower(), bare(raw)
    if not short:
        return None
    keys = {search_hash(whole), search_hash(short)}   # a UPN whole or by its first half; ACME\jdoe as jdoe
    people = (await db.execute(select(User.id, User.username, User.upn_hash, User.upn_local_hash).where(
        or_(func.lower(User.username).in_([whole, short]), User.upn_hash.in_(keys), User.upn_local_hash.in_(keys)))
        .limit(MAX_PEOPLE + 1))).all()
    logins = {whole, short, *sign_in_names(raw)}
    if len(people) <= MAX_PEOPLE:
        for _, username, upn_h, local_h in people:   # the same person under their other names
            if username:
                logins.update({bare(username), *sign_in_names(username)})
            keys.update(h for h in (upn_h, local_h) if h)
    ids = [p[0] for p in people] if len(people) <= MAX_PEOPLE else []   # too vague: the typed name alone
    signs = {search_hash(n) for n in logins if n}
    conds = [Device.last_login_user_hash.in_(signs),
             *(Device.idp_login_keys.like(f"%,{h},%") for h in keys)]   # hashes are hex: no pattern characters
    if ids:
        conds += [Device.owner_user_id.in_(ids),
                  Device.id.in_(select(DeviceAssignment.device_id).where(DeviceAssignment.user_id.in_(ids)))]
    return or_(*conds)
