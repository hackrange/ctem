"""Threat Hunt > IP Address Usage History (admin, cyber): who held an address, and when (GMT).

Search by an address (exactly, or anything in its /24, IPv6 /64), optionally at a moment or within a window, or by
an asset or a person to see every address they held. One box takes any of these: an address, a hostname (as it is
now or was then), a MAC in any spelling, a sAMAccountName (DOMAIN\\ optional) or a UPN. Each answer says how the address was tied to the asset and how
the person was tied to it. Times are GMT; the page shows them in another time zone on request. Every search is
audited. The address is encrypted at rest; it is found by its keyed hash, never by text."""
from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.ip_history import IpSighting
from api.models.user import User

router = APIRouter(prefix="/api/v1/ip-history", tags=["hunt"])
SLACK = timedelta(hours=1)
_TERM = r"^[^\x00-\x1f<>%*]+$"
_MAC = re.compile(r"^[0-9a-f]{2}([:.\- ]?[0-9a-f]{2})+$")   # any spelling: 99:00, 99-00, 9900, 9900.aabb
_MAX_IDS = 200


def _ip(v: str):
    try:
        return ipaddress.ip_address(v)
    except ValueError:
        return None


def _when(v: str | None, what: str) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, detail=f"{what} must be a date and time like 2026-03-12T14:00:00Z") from None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)   # no zone given: GMT


def _iso(d: datetime | None) -> str | None:
    if d is None:
        return None
    d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%")


def _mac(t: str) -> str:
    """The hex digits of a MAC, whole or part, in any spelling; "" when it isn't one. Letters only ("cafe") only
    when it's all 12, so a word isn't read as a MAC."""
    digits = "".join(c for c in t if c in "0123456789abcdef")
    if not _MAC.match(t) or len(digits) < 4:
        return ""
    return digits if len(digits) == 12 or any(c.isdigit() or c in ":.- " for c in t) else ""


async def _resolve(db: AsyncSession, term: str) -> tuple[list, dict]:
    """Assets and people a hostname, MAC, sAMAccountName or UPN names: conditions on sightings, and what matched."""
    from sqlalchemy import false, or_

    from api.core.encryption import search_hash
    from api.models.device import Device
    t = term.strip().lower()
    name = t.rsplit("\\", 1)[-1]   # ACME\\jdoe -> jdoe
    shortname = f"{_esc(name)}.%" if "." not in name else None   # a short name finds its FQDN
    by_short = (lambda col: func.lower(col).like(shortname, escape="\\")) if shortname else (lambda col: false())
    devices = select(Device.id).where(or_(func.lower(Device.hostname) == name, func.lower(Device.fqdn) == name,
                                          by_short(Device.hostname), by_short(Device.fqdn)))
    mac = _mac(t)
    dev_ids = [str(i) for i in (await db.execute(devices.limit(_MAX_IDS))).scalars()]
    if mac:   # whole or part, starting on a byte boundary
        bare = func.replace(func.lower(Device.mac_address), ":", "")
        found = (await db.execute(select(Device.id, bare).where(bare.like(f"%{mac}%")).limit(5000))).all()
        dev_ids += [str(i) for i, m in found if any(m.startswith(mac, j) for j in range(0, len(m or ""), 2))]
        dev_ids = list(dict.fromkeys(dev_ids))[:_MAX_IDS]
    key = search_hash(name)
    people = select(User.id).where(or_(func.lower(User.username) == name, User.upn_hash == key, User.upn_local_hash == key))
    user_ids = [str(i) for i in (await db.execute(people.limit(_MAX_IDS))).scalars()]
    conds = [func.lower(IpSighting.hostname) == name, by_short(IpSighting.hostname)]   # the name it had then
    if dev_ids:
        conds.append(IpSighting.device_id.in_(dev_ids))
    if user_ids:
        conds.append(IpSighting.user_id.in_(user_ids))
    return conds, {"assets": len(dev_ids), "people": len(user_ids), "mac": bool(mac)}


@router.get("")
async def search(ip: str | None = Query(None, max_length=45, pattern=r"^[0-9A-Fa-f:.]+$"),
                 q: str | None = Query(None, min_length=2, max_length=255, pattern=_TERM,
                                       description="An address, hostname, MAC, sAMAccountName or UPN"),
                 scope: str = Query("exact", pattern="^(exact|net)$"),
                 at: str | None = Query(None, max_length=40), since: str | None = Query(None, alias="from", max_length=40),
                 until: str | None = Query(None, alias="to", max_length=40),
                 device: uuid.UUID | None = None, user: uuid.UUID | None = None,
                 limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=100_000),
                 me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    from api.core.encryption import search_hash
    from api.core.ip_history import net
    from api.models.settings import AuditLog
    where, what, matched = [], [], None
    if q and q.strip() and _ip(q.strip()) is not None:
        ip, q = q.strip(), None
    if q and q.strip():
        from sqlalchemy import or_
        conds, matched = await _resolve(db, q)
        where.append(or_(*conds))
        what.append(f"name {q.strip()[:120]}")
    if ip:
        try:
            a = ipaddress.ip_address(ip.strip())
        except ValueError:
            raise HTTPException(400, detail="That isn't an IP address") from None
        where.append(IpSighting.net_hash == search_hash(net(str(a))) if scope == "net" else IpSighting.ip_hash == search_hash(str(a)))
        what.append(f"{a}{'/net' if scope == 'net' else ''}")
    if device:
        where.append(IpSighting.device_id == str(device))
        what.append(f"device {device}")
    if user:
        where.append(IpSighting.user_id == str(user))
        what.append(f"person {user}")
    if not where:
        raise HTTPException(400, detail="Search by an IP address, hostname, MAC address, account or UPN")
    moment, start, end = _when(at, "at"), _when(since, "from"), _when(until, "to")
    if moment:
        where += [IpSighting.first_seen <= moment + SLACK, IpSighting.last_seen >= moment - SLACK]
        what.append(f"at {_iso(moment)}")
    if start:
        where.append(IpSighting.last_seen >= start)
    if end:
        where.append(IpSighting.first_seen <= end)
    total = (await db.execute(select(func.count()).select_from(IpSighting).where(*where))).scalar_one()
    rows = (await db.execute(select(IpSighting).where(*where).order_by(IpSighting.last_seen.desc(), IpSighting.id)
                             .limit(limit).offset(offset))).scalars().all()
    from api.models.device import Device
    devs = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_({r.device_id for r in rows if r.device_id})))).scalars()} if rows else {}
    people = {u.id: u for u in (await db.execute(select(User).where(User.id.in_({r.user_id for r in rows if r.user_id})))).scalars()} if rows else {}
    oldest = (await db.execute(select(func.min(IpSighting.first_seen)))).scalar_one_or_none()
    db.add(AuditLog(actor_user_id=str(me.id), actor_username=me.username, action="hunt.ip_history", resource_type="ip_history",
                    detail=("searched " + ", ".join(what))[:300]))
    await db.commit()
    out = []
    for r in rows:
        d, p = devs.get(r.device_id), people.get(r.user_id)
        out.append({"ip": r.ip, "kind": r.kind, "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen), "sources": r.sources,
                    "asset": {"id": r.device_id, "hostname_then": r.hostname, "hostname_now": d.hostname if d else None,
                              "type": d.device_type.value if d is not None and d.device_type else None, "exists": d is not None},
                    "person": {"id": r.user_id, "name_then": r.username, "name_now": (p.display_name or p.username) if p else None,
                               "upn": p.upn if p else None},
                    "address_how": r.address_how, "person_how": r.person_how})
    return {"sightings": out, "total": total, "limit": limit, "offset": offset, "history_since": _iso(oldest), "matched": matched}
