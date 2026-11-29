"""Create a host's device row once, even when several syncs meet the same new host at the same moment.

Each sync used to find-or-create in its own long transaction, so two of them could both miss and both insert.
Here the miss is re-checked and the row inserted in a short transaction of its own, under a per-host lock, and
committed at once, so the next sync to look finds it (and adopts it) instead of making a second one."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from api.core.device_match import find_devices, host_key

_LOCK_SPACE = 7243107   # pg_advisory_xact_lock(space, hashtext(host_key)); 7243105/6 are the schema locks


async def claim_devices(db: AsyncSession, wanted: list[tuple[str, str | None, dict]]) -> dict:
    """wanted: [(hostname, fqdn or None, Device fields)]. Returns {hostname: Device in db}, existing or new."""
    from api.models.device import Device

    wanted = [w for w in wanted if host_key(w[0]) or host_key(w[1])]
    if not wanted:
        return {}
    bind = db.bind
    if not isinstance(bind, AsyncEngine) or bind.dialect.name != "postgresql":
        return await _in_session(db, wanted)   # SQLite (tests, development): one writer, nothing to race
    keys = sorted({host_key(n) or host_key(f) for n, f, _ in wanted})
    async with AsyncSession(bind, expire_on_commit=False) as side:
        # sorted, so two claims over overlapping hosts can't wait on each other in a circle
        for k in keys:
            await side.execute(text("SELECT pg_advisory_xact_lock(:s, hashtext(:k))"), {"s": _LOCK_SPACE, "k": k})
        got = await _in_session(side, wanted)
        await side.commit()   # releases the locks; the rows are visible to every sync from here on
        ids = {name: dev.id for name, dev in got.items()}
    out = {}
    for name, did in ids.items():
        dev = await db.get(Device, did)
        if dev is not None:
            out[name] = dev
    return out


async def claim_device(db: AsyncSession, hostname: str, fqdn: str | None = None, **fields):
    """The device for hostname: the one already there (another sync may have just made it), else a new one."""
    fields.setdefault("hostname", hostname)
    return (await claim_devices(db, [(hostname, fqdn, fields)])).get(hostname)


async def _in_session(s: AsyncSession, wanted) -> dict:
    from api.models.device import Device

    hit = await find_devices(s, [(n, f) for n, f, _ in wanted])
    out, made = {}, {}
    for name, fqdn, fields in wanted:
        dev = hit.get(name) or made.get(host_key(name) or host_key(fqdn), {}).get((name or "").lower())
        if dev is None:
            dev = Device(**{"hostname": name, **fields})
            s.add(dev)
            made.setdefault(host_key(name) or host_key(fqdn), {})[(name or "").lower()] = dev
        out[name] = dev
    return out
