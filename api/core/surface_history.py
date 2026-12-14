"""History of our public addresses (api/models/attack_surface.py SurfaceSeen): each hour, every address the External
Attack Surface lists as ours is recorded with when it was first and last seen. An address that drops off keeps its
row, so "was this ever ours?" has an answer after it moves on (a DHCP, LTE or Starlink address, a closed office).

Alongside, SurfaceAssignment keeps who held each address and when, one row per period (assigned from, assigned to),
for attribution: "whose was 198.51.100.7 on the night of the incident?" A period ends at the last hour the address was
seen ours. When a whole source reports nothing (its integration down), its open periods stay open rather than end on
a gap. An address back with the same holder within GAP continues its period. Kept two years after a period ends."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash
from api.models.attack_surface import SurfaceAssignment, SurfaceSeen

KEEP = timedelta(days=730)
GAP = timedelta(hours=3)   # a missed hourly run or two doesn't split a period
DETAIL = ("hostname", "provider", "account", "region", "kind", "isp", "asn", "link", "owner", "netname", "block", "country",
          "people", "devices", "tags")


async def record(db: AsyncSession, items: list[dict] | None = None, now: datetime | None = None) -> int:
    from api.core import attack_surface as surf
    now = now or datetime.now(timezone.utc)
    items = items if items is not None else await surf.build(db)
    cur: dict[str, dict] = {}
    for i in items:
        if i.get("ours") and i.get("address"):
            cur.setdefault(search_hash(str(i["address"])), i)
    have = {r.ip_hash: r for r in (await db.execute(select(SurfaceSeen).where(SurfaceSeen.ip_hash.in_(list(cur))))).scalars()} if cur else {}
    for h, i in cur.items():
        r = have.get(h)
        if r is None:
            db.add(SurfaceSeen(ip=str(i["address"]), ip_hash=h, source=str(i.get("source") or "")[:12],
                               name=(i.get("name") or None), first_seen=now, last_seen=now))
        else:
            r.last_seen, r.source, r.name = now, str(i.get("source") or "")[:12], (i.get("name") or r.name)
    await db.execute(delete(SurfaceSeen).where(SurfaceSeen.last_seen < now - KEEP))
    await _periods(db, cur, now)
    return len(cur)


def _holder(i: dict) -> tuple[str, str]:
    return str(i.get("source") or "")[:12], str(i.get("name") or i.get("hostname") or i.get("account") or "")[:300]


def _detail(i: dict) -> str:
    return json.dumps({k: i.get(k) for k in DETAIL if i.get(k) not in (None, "", [])}, default=str)[:4000]


async def _periods(db: AsyncSession, cur: dict[str, dict], now: datetime) -> None:
    rows = list((await db.execute(select(SurfaceAssignment).where(
        (SurfaceAssignment.assigned_to.is_(None)) | (SurfaceAssignment.assigned_to >= now - GAP)))).scalars())
    if not rows and not (await db.execute(select(SurfaceAssignment.id).limit(1))).first():
        rows = await _seed(db, now)
    open_ = {r.ip_hash: r for r in rows if r.assigned_to is None}
    recent = {}
    for r in sorted((r for r in rows if r.assigned_to is not None), key=lambda r: _utc(r.assigned_to)):
        recent[r.ip_hash] = r
    reporting = {str(i.get("source") or "")[:12] for i in cur.values()}
    for h, i in cur.items():
        src, name = _holder(i)
        r = open_.pop(h, None)
        if r is not None and (r.source, r.name or "") != (src, name):
            r.assigned_to = r.last_seen   # changed hands: the old holder's period ends at its last sighting
            r = None
        if r is None:
            back = recent.get(h)
            if back is not None and (back.source, back.name or "") == (src, name):
                back.assigned_to, r = None, back   # back after a short gap: the same period continues
        if r is None:
            r = SurfaceAssignment(ip=str(i["address"]), ip_hash=h, source=src, name=name or None, assigned_from=now)
            db.add(r)
        r.last_seen, r.detail = now, _detail(i)
    for r in open_.values():   # no longer ours; a source that reported nothing at all keeps its periods open
        if r.source in reporting:
            r.assigned_to = r.last_seen
    await db.execute(delete(SurfaceAssignment).where(SurfaceAssignment.assigned_to < now - KEEP)
                     .execution_options(synchronize_session=False))


async def _seed(db: AsyncSession, now: datetime) -> list[SurfaceAssignment]:
    """The first run: one period per address already in the history, from its first to its last sighting."""
    out = []
    for s in await seen(db):
        r = SurfaceAssignment(ip=s.ip, ip_hash=s.ip_hash, source=s.source, name=s.name, assigned_from=s.first_seen,
                              last_seen=s.last_seen, assigned_to=None if _utc(s.last_seen) >= now - GAP else s.last_seen)
        db.add(r)
        out.append(r)
    return out


def _utc(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _net(v: str):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def _iso(d: datetime | None) -> str | None:
    if d is None:
        return None
    return _utc(d).isoformat()


async def periods(db: AsyncSession, q: str | None = None, at: datetime | None = None, held: str = "all") -> list[dict]:
    """Assignment periods, newest first. `q`: an address or range matches every period whose address is inside it or
    contains it; other text matches the holder and details. `at`: only periods that covered that moment.
    `held`: all, past (ended) or current."""
    rows = list((await db.execute(select(SurfaceAssignment))).scalars())
    want = _net(q) if q else None
    needle = (q or "").strip().lower()
    out = []
    for r in rows:
        if (held == "past" and r.assigned_to is None) or (held == "current" and r.assigned_to is not None):
            continue
        if at is not None:
            if not (_utc(r.assigned_from) <= at <= _utc(r.assigned_to or datetime.now(timezone.utc))):
                continue
        if want is not None:
            n = _net(r.ip)
            if n is None or n.version != want.version or not (n.subnet_of(want) or want.subnet_of(n)):
                continue
        elif needle and needle not in " ".join([r.ip, r.source, r.name or "", r.detail or ""]).lower():
            continue
        try:
            d = json.loads(r.detail) if r.detail else {}
        except ValueError:
            d = {}
        out.append({"address": r.ip, "source": r.source, "name": r.name, "assigned_from": _iso(r.assigned_from),
                    "assigned_to": _iso(r.assigned_to), "last_seen": _iso(r.last_seen), "current": r.assigned_to is None,
                    **{k: d.get(k) for k in DETAIL}})
    out.sort(key=lambda x: x["assigned_to"] or "9999", reverse=True)
    return out


async def seen(db: AsyncSession) -> list[SurfaceSeen]:
    return list((await db.execute(select(SurfaceSeen))).scalars())
