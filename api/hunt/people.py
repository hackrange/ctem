"""Who the accounts in a Watch alert or hunt finding are: the display name, title and department the directory has for
each account it names (a UPN, DOMAIN\\name or a bare account name), and the user or group behind each domain SID an
event gives alone (api/core/directory_sids.py). A UPN or email matches only on the whole address, so an outside
address (jane@gmail.example) never borrows the name of an employee called jane."""
from __future__ import annotations

import re

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import directory_sids

MAX_PER_ISSUE, MAX_ROWS, MAX_NAMES = 40, 300, 2000
_UPN = re.compile(r"\b[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_DOMAIN_NAME = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9.-]{0,30}\\([A-Za-z0-9._$-]{1,64})\b")
_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_USER_COLUMNS = re.compile(r"^(user|users|account|account_name|src_user|dest_user|targetusername|target_user_name|subjectusername|"
                           r"membername|user_name|username|actor|admin|caller|initiated_by)$", re.I)


def _texts(issue: dict, lookups: list[dict]) -> tuple[list[str], list[str]]:
    """(free text to scan, values from account columns and the involved users)."""
    text = [issue.get("title"), issue.get("what_happened"), issue.get("why_it_matters"),
            *[t.get("what") for t in issue.get("timeline") or [] if isinstance(t, dict)]]
    accounts = list((issue.get("involved") or {}).get("users") or [])
    for n in issue.get("lookups") or []:
        lk = lookups[n - 1] if isinstance(n, int) and 0 < n <= len(lookups) else None
        for row in ((lk or {}).get("rows") or [])[:MAX_ROWS]:
            if not isinstance(row, dict):
                continue
            for k, v in row.items():
                (accounts if _USER_COLUMNS.match(str(k)) else text).append(v)
    return [str(t) for t in text if t], [str(a) for a in accounts if a]


def names_in(issue: dict, lookups: list[dict]) -> list[str]:
    """The accounts and SIDs an issue names, as written, once each."""
    text, accounts = _texts(issue, lookups)
    out: list[str] = []
    for t in text + accounts:
        out += directory_sids.found(t) + _UPN.findall(t) + [m.group(0) for m in _DOMAIN_NAME.finditer(t)]
    out += [a.strip() for a in accounts if _SAM.match(a.strip())]
    return list(dict.fromkeys(out))[:MAX_PER_ISSUE]


def _key(name: str) -> tuple[str, str]:
    """('sid'|'upn'|'sam', the value to match)."""
    n = name.strip()
    if directory_sids.SID.fullmatch(n):
        return "sid", n.upper()
    if "@" in n:
        return "upn", n.lower()
    return "sam", n.split("\\")[-1].lower()


async def _people(db: AsyncSession, upns: set[str], sams: set[str]) -> dict[tuple[str, str], object]:
    from api.core.accounts import directory_person
    from api.core.encryption import search_hash
    from api.models.user import User
    if not upns and not sams:
        return {}
    hashes = {search_hash(u): u for u in upns}
    conds = [User.upn_hash.in_(list(hashes)), User.email_hash.in_(list(hashes))] if hashes else []
    if sams:
        conds.append(func.lower(User.username).in_(list(sams)))
    out: dict[tuple[str, str], object] = {}
    for u in (await db.execute(select(User).where(or_(*conds), directory_person()).limit(MAX_NAMES))).scalars():
        for h, upn in hashes.items():
            if h in (u.upn_hash, u.email_hash):
                out.setdefault(("upn", upn), u)
        if u.username and u.username.lower() in sams:
            out.setdefault(("sam", u.username.lower()), u)
    # The organization's own address, written with a different suffix than the directory's UPN (adm1@corp.example in
    # the event, adm1@corp.local in AD): matched on the account name, only for domains that are the organization's
    left = {upn for upn in upns if ("upn", upn) not in out}
    if left:
        own = await own_domains(db, [u for u in out.values() if u.upn])
        locals_: dict[str, list[str]] = {}   # one account can be written at more than one of the organization's domains
        for upn in left:
            if upn.split("@", 1)[1] in own:
                locals_.setdefault(upn.split("@", 1)[0], []).append(upn)
        if locals_:
            rows = (await db.execute(select(User).where(func.lower(User.username).in_(list(locals_)), directory_person())
                                     .limit(MAX_NAMES))).scalars()
            for u in rows:
                for upn in locals_.get(u.username.lower(), []):
                    out.setdefault(("upn", upn), u)
    return out


async def _by_id(db: AsyncSession, ids: list[str]) -> dict[str, object]:
    from api.models.user import User
    if not ids:
        return {}
    return {u.id: u for u in (await db.execute(select(User).where(User.id.in_(ids[:MAX_NAMES])))).scalars()}


async def own_domains(db: AsyncSession, matched: list) -> set[str]:
    """Email domains of the accounts that sign in through the identity provider (never a local account, whose address
    could be anyone's) and the UPN suffixes of directory people already matched."""
    from api.models.user import User
    rows = (await db.execute(select(User).where(User.oidc_sub.is_not(None), User.email.is_not(None)).limit(500))).scalars()
    own = {str(a).rsplit("@", 1)[1].lower() for a in [*(u.email for u in rows), *(u.upn for u in matched)]
           if a and "@" in str(a)}
    # its Microsoft 365 tenant address (corp.onmicrosoft.com for corp.example): tenant names are unique worldwide
    return own | {f"{d.split('.')[0]}.onmicrosoft.com" for d in own if not d.endswith(".onmicrosoft.com")}


async def annotate(db: AsyncSession, result: dict) -> None:
    """Add issue["people"]: [{account, name, title, department, kind, disabled}] for every account the directory knows,
    and each SID it doesn't (so the page can say so)."""
    issues, lookups = result.get("issues") or [], result.get("lookups") or []
    per = [names_in(i, lookups) for i in issues]
    keys = {_key(n) for names in per for n in names}
    sids = await directory_sids.lookup(db, [v for k, v in keys if k == "sid"])
    people = await _people(db, {v for k, v in keys if k == "upn"}, {v for k, v in keys if k == "sam"})
    sids_people = await _by_id(db, [s.user_id for s in sids.values() if s.user_id])
    for issue, names in zip(issues, per):
        out = []
        for n in names:
            k = _key(n)
            if k[0] == "sid":
                s = sids.get(k[1])
                if s is None:
                    out.append({"account": n, "kind": "sid", "unknown": True})
                elif s.kind == "group":
                    out.append({"account": n, "kind": "group", "name": s.name, "display_name": s.display_name,
                                "members": directory_sids.member_names(s), "member_count": s.member_count})
                else:
                    u = sids_people.get(s.user_id)
                    out.append({"account": n, "kind": "user", "name": s.name, "display_name": s.display_name,
                                "title": getattr(u, "title", None), "department": getattr(u, "department", None),
                                "disabled": bool(getattr(u, "ad_disabled", False))})
                continue
            u = people.get(k)
            if u is not None and (u.display_name or u.title):
                out.append({"account": n, "kind": "user", "display_name": u.display_name, "title": u.title,
                            "department": u.department, "disabled": bool(u.ad_disabled)})
        issue["people"] = out


async def named(db: AsyncSession, result: dict) -> dict:
    """A copy of a hunt result with each issue's people added; the result as it was if the lookup fails."""
    if not isinstance(result, dict) or not isinstance(result.get("issues"), list):
        return result
    out = {**result, "issues": [dict(i) if isinstance(i, dict) else i for i in result["issues"]]}
    out["issues"] = [i for i in out["issues"] if isinstance(i, dict)]
    try:
        await annotate(db, out)
    except Exception as e:  # noqa: BLE001 -- the answer still shows without the names
        import logging
        await db.rollback()
        logging.getLogger("open-ctem.hunt").warning("Hunt people lookup skipped: %s", type(e).__name__)
        return result
    return out
