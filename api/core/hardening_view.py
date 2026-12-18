"""Reading benchmark results: a device's failing rules with the critical ones marked, and the fleet's critical gaps
after posture exceptions (the same exceptions an EDR posture check takes: api/models/posture_exception.py)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import hardening as h


def check_name(title: str) -> str:
    """What an exception names a rule by: its title, as short as an exception's check may be."""
    return h.clean(title)[:200]


async def titles(db: AsyncSession, keys=None) -> dict[str, str]:
    from api.models.hardening import HardeningRule
    stmt = select(HardeningRule.key, HardeningRule.title)
    if keys is not None:
        stmt = stmt.where(HardeningRule.key.in_(list(keys) or ["-"]))
    return dict((await db.execute(stmt)).all())


def rule_view(key: str, title: str, add: set[str], remove: set[str]) -> dict:
    g = h.group_of(title)
    crit = h.is_critical(key, title, add, remove)
    return {"key": key, "name": check_name(title), "title": title, "critical": crit, "builtin": g is not None,
            "group": g[0] if g else ("Added here" if crit else None), "why": g[1] if g else None}


class Excepted:
    """Every posture exception in force, answered per device without a query each."""

    def __init__(self, everywhere: set[str], by_type: dict[str, set[str]], by_device: dict[str, set[str]]):
        self.everywhere, self.by_type, self.by_device = everywhere, by_type, by_device

    def names(self, device_id: str, device_type: str | None) -> set[str]:
        return self.everywhere | self.by_type.get(device_type or "", set()) | self.by_device.get(str(device_id), set())


async def excepted(db: AsyncSession) -> Excepted:
    from api.models.device import DeviceTag
    from api.models.posture_exception import PostureException
    now = datetime.now(timezone.utc)
    rows = [e for e in (await db.execute(select(PostureException).where(PostureException.enabled == True))).scalars()  # noqa: E712
            if (e.expires_at if e.expires_at.tzinfo else e.expires_at.replace(tzinfo=timezone.utc)) > now]
    everywhere, by_type, by_device, by_tag = set(), {}, {}, {}
    for e in rows:
        name = e.check.strip().lower()
        if e.scope == "all":
            everywhere.add(name)
        elif e.scope == "type" and e.device_type:
            by_type.setdefault(e.device_type, set()).add(name)
        elif e.scope == "device" and e.device_id:
            by_device.setdefault(str(e.device_id), set()).add(name)
        elif e.scope == "tag" and e.tag_id:
            by_tag.setdefault(str(e.tag_id), set()).add(name)
    if by_tag:
        for dev, tag in (await db.execute(select(DeviceTag.device_id, DeviceTag.tag_id).where(DeviceTag.tag_id.in_(list(by_tag))))).all():
            by_device.setdefault(str(dev), set()).update(by_tag[str(tag)])
    return Excepted(everywhere, by_type, by_device)


async def fleet(db: AsyncSession, *where) -> list[dict]:
    """Each assessed device (inside `where`) with its counts and the critical rules it fails that nothing excepts."""
    from api.models.device import Device
    from api.models.hardening import DeviceHardening
    crit = await h.critical_keys(db)
    name = {k: check_name(t).lower() for k, t in (await titles(db, crit)).items()}
    exc = await excepted(db)
    H = DeviceHardening   # columns only: thousands of rows, and no session bookkeeping for them
    rows = (await db.execute(select(H.device_id, H.failed_keys, H.benchmark, H.total, H.passed, H.failed, H.updated_at, H.scanned_at,
                                    Device.hostname, Device.device_type, Device.os, Device.last_seen)
                             .join(Device, Device.id == H.device_id).where(*where))).all()
    out = []
    for r in rows:
        hostname, dtype, os_, seen = r.hostname, r.device_type, r.os, r.last_seen
        dt = dtype.value if dtype is not None else None
        skip = exc.names(r.device_id, dt)
        gaps = [k for k in (r.failed_keys or []) if k in crit and name.get(k) not in skip]
        out.append({"device_id": str(r.device_id), "hostname": hostname, "device_type": dt or "", "os": os_ or "",
                    "last_seen": seen.isoformat() if seen else "", "benchmark": r.benchmark, "total": r.total, "passed": r.passed,
                    "failed": r.failed, "pct": round(r.passed * 100.0 / r.total, 1) if r.total else 0.0,
                    "updated_at": r.updated_at, "scanned_at": r.scanned_at, "critical": gaps})
    return out
