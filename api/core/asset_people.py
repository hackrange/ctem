"""Who an inventory row means, from whatever the file gives: a UPN or email, a sAMAccountName (DOMAIN\\jdoe works), or
a name ("Jane Doe" or "Doe, Jane"). Only directory people, never CTEM sign-in accounts, because an assignment grants
device access. A name shared by several people is settled by the computer's last sign-in, then by who's still active;
anything left is reported, never guessed."""
from __future__ import annotations

import re
import unicodedata
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.accounts import directory_person
from api.core.user_match import bare


def name_key(first: str | None, last: str | None) -> str:
    def squash(s):
        s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
        return re.sub(r"[^a-z]", "", s)
    f = squash((first or "").split()[0] if (first or "").split() else "")
    lst = squash(last)
    return f"{f}|{lst}" if f and lst else ""


def keys_for(typed: str | None) -> list[str]:
    """Name keys a typed name could mean: "Doe, Jane M." and "Jane M. Doe" both give jane|doe."""
    t = re.sub(r"\s+", " ", (typed or "").strip())
    if not t:
        return []
    if "," in t:
        last, given = t.split(",", 1)
        return [k for k in [name_key(given, last)] if k]
    parts = t.split(" ")
    if len(parts) < 2:
        return []
    out = [name_key(parts[0], parts[-1])]
    if len(parts) > 2:   # "Mary Ann Van Dyke": try the last two words as the surname too
        out.append(name_key(parts[0], " ".join(parts[-2:])))
    return [k for k in dict.fromkeys(out) if k]


class People:
    def __init__(self) -> None:
        self.by_user: dict[str, str] = {}
        self.by_upn: dict[str, str] = {}
        self.by_name: dict[str, set[str]] = defaultdict(set)
        self.username: dict[str, str] = {}
        self.label: dict[str, str] = {}
        self.active: set[str] = set()

    @classmethod
    async def load(cls, db: AsyncSession) -> People:
        from api.models.user import User
        p = cls()
        rows = (await db.execute(select(User.id, User.username, User.display_name, User.first_name, User.last_name,
                                        User.upn_hash, User.is_active, User.ad_disabled).where(directory_person()))).all()
        for r in rows:
            uid = str(r.id)
            if r.username:
                p.by_user.setdefault(bare(r.username), uid)
                p.username[uid] = r.username
            if r.upn_hash:
                p.by_upn.setdefault(r.upn_hash, uid)
            p.label[uid] = r.display_name or r.username or ""
            if r.is_active and not r.ad_disabled:
                p.active.add(uid)
            for k in {name_key(r.first_name, r.last_name), *keys_for(r.display_name)}:
                if k:
                    p.by_name[k].add(uid)
        return p

    def resolve(self, name: str | None, username: str | None, upn: str | None, logon: str | None) -> tuple[str | None, str]:
        """(user id or None, how: upn, username, name, name+sign-in, name+active; or not_found, ambiguous)."""
        from api.core.encryption import search_hash
        if upn and "@" in upn:
            uid = self.by_upn.get(search_hash(upn.strip().lower()))
            if uid:
                return uid, "upn"
        if username:
            uid = self.by_user.get(bare(username))
            if uid:
                return uid, "username"
        if not name:
            return None, "not_found" if (username or upn) else "blank"
        t = name.strip()
        if "@" in t:   # an email in the name column
            return self.resolve(None, None, t, logon)
        if " " not in t and "," not in t:   # a bare account name in the name column
            uid = self.by_user.get(bare(t))
            return (uid, "username") if uid else (None, "not_found")
        cands: set[str] = set()
        for k in keys_for(name):
            cands |= self.by_name.get(k, set())
        if not cands:
            return None, "not_found"
        if len(cands) == 1:
            return next(iter(cands)), "name"
        hint = self.by_user.get(bare(logon)) if logon else None
        if hint in cands:
            return hint, "name+sign-in"
        live = cands & self.active
        if len(live) == 1:
            return next(iter(live)), "name+active"
        return None, "ambiguous"
