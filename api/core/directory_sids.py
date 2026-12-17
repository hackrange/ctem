"""Which Active Directory user or group each SID names. The directory read (the shipper, or the direct LDAP connector)
sends each object's objectSid; Watch and hunts put the name next to a SID an event gives alone (api/hunt/people.py)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

SID = re.compile(r"\bS-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}\b", re.I)
_CHUNK = 500
MAX_MEMBERS = 200


def found(text: str) -> list[str]:
    """The domain SIDs in a piece of text, upper case, in order, once each."""
    return list(dict.fromkeys(m.group(0).upper() for m in SID.finditer(str(text or ""))))


async def _put(db: AsyncSession, rows: list[dict]) -> int:
    from api.models.directory_sid import DirectorySid
    rows = [r for r in rows if r.get("sid") and SID.fullmatch(r["sid"]) and r.get("name")]
    now = datetime.now(timezone.utc)
    for i in range(0, len(rows), _CHUNK):
        part = {r["sid"].upper(): r for r in rows[i:i + _CHUNK]}
        have = {x.sid: x for x in (await db.execute(select(DirectorySid).where(DirectorySid.sid.in_(list(part))))).scalars()}
        for sid, r in part.items():
            row = have.get(sid) or DirectorySid(sid=sid)
            row.kind, row.name, row.display_name = r["kind"], str(r["name"])[:256], (str(r.get("display_name") or "")[:256] or None)
            row.dn, row.user_id, row.seen_at = r.get("dn"), r.get("user_id"), now
            if r["kind"] == "group":
                row.members, row.member_count = list(r.get("members") or [])[:MAX_MEMBERS], r.get("member_count")
            db.add(row)
    await db.flush()
    return len(rows)


async def keep_users(db: AsyncSession, pairs: list[tuple[dict, object]]) -> int:
    """pairs: (the directory's record, the CTEM person it updated)."""
    return await _put(db, [{"sid": u["sid"], "kind": "user", "name": u["username"], "display_name": u.get("display_name"),
                            "dn": u.get("ad_dn"), "user_id": str(p.id)} for u, p in pairs])


async def keep_groups(db: AsyncSession, groups: list[dict]) -> int:
    return await _put(db, [{"sid": g["sid"], "kind": "group", "name": g["name"], "display_name": g.get("display_name"),
                            "dn": g.get("ad_dn"), "members": g.get("members") or [],
                            "member_count": g.get("member_count", len(g.get("members") or []))} for g in groups])


def member_names(row, limit: int = 25) -> list[str]:
    """A group's first members by the name in their DN (CN=Jane Doe,OU=... is Jane Doe)."""
    out = []
    for dn in (row.members or [])[:limit]:
        m = re.match(r"^CN=((?:\\.|[^,])+)", str(dn), re.I)
        out.append(re.sub(r"\\(.)", r"\1", m.group(1)) if m else str(dn)[:256])
    return out


async def lookup(db: AsyncSession, sids: list[str]) -> dict[str, object]:
    """{SID: DirectorySid} for the ones the directory has named."""
    from api.models.directory_sid import DirectorySid
    want = list(dict.fromkeys(s.upper() for s in sids if SID.fullmatch(str(s))))[:_CHUNK]
    if not want:
        return {}
    return {r.sid: r for r in (await db.execute(select(DirectorySid).where(DirectorySid.sid.in_(want)))).scalars()}


def text(v) -> str | None:
    """A SID as text from ldap3's text or AD's binary form; None when it isn't a domain account's or group's."""
    if isinstance(v, list):
        v = v[0] if v else None
    if isinstance(v, (bytes, bytearray)) and len(v) >= 8 and v[0] == 1 and len(v) == 8 + 4 * v[1]:
        subs = [int.from_bytes(v[8 + 4 * i:12 + 4 * i], "little") for i in range(v[1])]
        v = "S-1-" + "-".join(str(x) for x in [int.from_bytes(v[2:8], "big"), *subs])
    v = str(v or "").strip().upper()
    return v if SID.fullmatch(v) else None
