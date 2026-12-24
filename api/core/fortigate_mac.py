"""MAC addresses from the firewalls: what each FortiGate sees behind an inside address (its ARP table, DHCP leases
and detected devices, through the shipper) fills in the MAC of an asset that has none.

A MAC is only filled in when it can't be someone else's:
  - the asset has no MAC from any tool (an endpoint agent's own word always wins, and is never overwritten);
  - a tool saw the asset at that address within ADDRESS_AGE, so the address is still its own;
  - every FortiGate that reports the address in the latest run reports the same MAC. The same private range behind
    two offices (a guest network, say) gives two answers, and then nobody gets one.

The row that filled an asset keeps its device_id. While that asset keeps the address, a later run that sees another
MAC there (a swapped NIC, a replaced device) corrects it: only ever a MAC this module wrote."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash
from api.models.device import NON_HOST_TYPES, Device
from api.models.fortigate import FortiGate, FortiGateNeighbor

log = logging.getLogger("open-ctem.fortigate")
ADDRESS_AGE = timedelta(days=7)   # how recently a tool must have seen the asset at the address
FRESH = timedelta(hours=6)        # another FortiManager's rows count as "now" for this long
CHUNK = 500
HOW = {"arp": "ARP table", "dhcp": "DHCP lease", "device": "detected device"}
_RANK = {"arp": 0, "dhcp": 1, "device": 2}

N = FortiGateNeighbor


async def apply(db: AsyncSession, integration_id: str, run_id: str, neighbors: list[dict]) -> int:
    """Store one message's address and MAC pairs under the FortiGates this integration already reported."""
    if not neighbors:
        return 0
    now = datetime.now(timezone.utc)
    serials = {n["serial"] for n in neighbors}
    gates = dict((await db.execute(select(FortiGate.serial, FortiGate.id).where(
        FortiGate.integration_id == integration_id, FortiGate.serial.in_(serials)))).all())
    want: dict[tuple, dict] = {}
    for n in neighbors:
        g = gates.get(n["serial"])
        if g is None:
            continue   # a FortiGate this integration never reported: not ours to file under
        key = (str(g), search_hash(n["ip"]), n["mac"])
        old = want.get(key)
        if old is None or _RANK[n["how"]] < _RANK[old["how"]]:
            want[key] = {**n, "hostname": n.get("hostname") or (old or {}).get("hostname")}
        elif not old.get("hostname"):
            old["hostname"] = n.get("hostname")
    keys = list(want)
    have: dict[tuple, FortiGateNeighbor] = {}
    for i in range(0, len(keys), CHUNK):
        part = keys[i:i + CHUNK]
        for r in (await db.execute(select(N).where(N.integration_id == integration_id,
                                                   N.fortigate_id.in_({k[0] for k in part}),
                                                   N.ip_hash.in_({k[1] for k in part})))).scalars():
            have[(str(r.fortigate_id), r.ip_hash, r.mac)] = r
    for key, n in want.items():
        r = have.get(key)
        if r is None:
            r = N(integration_id=integration_id, fortigate_id=key[0], ip=n["ip"], ip_hash=key[1], mac=n["mac"],
                  how=n["how"], run_id=run_id, seen_at=now)
            db.add(r)
        r.how, r.interface, r.hostname, r.run_id, r.seen_at = n["how"], n.get("interface") or None, n.get("hostname") or None, run_id, now
    await db.flush()
    return len(want)


def _agreed(integration_id: str, run_id: str):
    """ip_hash -> the one MAC every FortiGate reporting that address now agrees on (addresses with two answers drop out)."""
    since = datetime.now(timezone.utc) - FRESH
    return (select(N.ip_hash.label("ip_hash"), func.min(N.mac).label("mac"))
            .where(or_(N.run_id == run_id, (N.integration_id != integration_id) & (N.seen_at >= since)))
            .group_by(N.ip_hash).having(func.count(func.distinct(N.mac)) == 1).subquery())


async def finish(db: AsyncSession, integration_id: str, run_id: str) -> int:
    """The run's end: correct what this module filled in earlier, drop what the run didn't report, fill in the rest."""
    one = _agreed(integration_id, run_id)
    fixed = await _correct(db, integration_id, run_id, one)
    await db.execute(delete(N).where(N.integration_id == integration_id, N.run_id != run_id, N.device_id.is_(None)))
    filled = await _fill(db, integration_id, run_id, one)
    if filled or fixed:
        log.info("FortiGate MAC addresses: %d filled in, %d corrected", filled, fixed)
    return filled + fixed


def _recent(since: datetime):
    """A scanner, an endpoint agent or network discovery saw the asset (at its address) since then."""
    return func.coalesce(or_(Device.last_seen >= since, Device.edr_last_seen >= since, Device.alive_at >= since), False)


async def _correct(db: AsyncSession, integration_id: str, run_id: str, one) -> int:
    """Rows from earlier runs that filled an asset: gone if the asset moved on or a tool named its MAC since; and if
    the address now answers with another MAC, the asset takes that one."""
    since = datetime.now(timezone.utc) - ADDRESS_AGE
    rows = (await db.execute(select(N, Device.mac_address, Device.ip_hash, one.c.mac, _recent(since).label("recent"))
                             .outerjoin(Device, Device.id == N.device_id).outerjoin(one, one.c.ip_hash == N.ip_hash)
                             .where(N.integration_id == integration_id, N.run_id != run_id, N.device_id.is_not(None)))).all()
    fixed = 0
    for r, dev_mac, dev_ip_hash, now_mac, recent in rows:
        if dev_mac != r.mac or dev_ip_hash != r.ip_hash:
            await db.delete(r)   # the asset has another MAC or address now: this row vouches for nothing
        elif now_mac and now_mac != r.mac and recent:   # an asset no tool has seen lately may have lost the address
            await db.execute(update(Device).where(Device.id == r.device_id, Device.mac_address == r.mac)
                             .values(mac_address=now_mac).execution_options(synchronize_session=False))
            await db.execute(update(N).where(N.integration_id == integration_id, N.run_id == run_id, N.ip_hash == r.ip_hash,
                                             N.mac == now_mac).values(device_id=r.device_id).execution_options(synchronize_session=False))
            await db.delete(r)
            fixed += 1
    await db.flush()
    return fixed


async def _fill(db: AsyncSession, integration_id: str, run_id: str, one) -> int:
    since = datetime.now(timezone.utc) - ADDRESS_AGE
    ids = [i for (i,) in (await db.execute(
        select(Device.id).join(one, one.c.ip_hash == Device.ip_hash)
        .where(or_(Device.mac_address.is_(None), Device.mac_address == ""),
               Device.device_type.not_in(NON_HOST_TYPES), _recent(since)))).all()]
    ids.sort()   # one lock order, whatever else is writing assets
    for i in range(0, len(ids), CHUNK):
        part = ids[i:i + CHUNK]
        await db.execute(update(Device).where(Device.id.in_(part), or_(Device.mac_address.is_(None), Device.mac_address == ""))
                         .values(mac_address=select(one.c.mac).where(one.c.ip_hash == Device.ip_hash).scalar_subquery())
                         .execution_options(synchronize_session=False))
        owner = (select(func.min(Device.id)).where(Device.id.in_(part), Device.ip_hash == N.ip_hash, Device.mac_address == N.mac)
                 .scalar_subquery())
        await db.execute(update(N).where(N.integration_id == integration_id, N.run_id == run_id, N.device_id.is_(None),
                                         N.ip_hash.in_(select(Device.ip_hash).where(Device.id.in_(part))))
                         .values(device_id=owner).execution_options(synchronize_session=False))
    return len(ids)


async def source_for(db: AsyncSession, device: Device) -> dict | None:
    """Which FortiGate an asset's MAC came from, when this module filled it in (for the asset page)."""
    if not device.mac_address:
        return None
    row = (await db.execute(select(N, FortiGate.name).join(FortiGate, FortiGate.id == N.fortigate_id)
                            .where(N.device_id == str(device.id), N.mac == device.mac_address)
                            .order_by(N.seen_at.desc()).limit(1))).first()
    if row is None:
        return None
    n, name = row
    return {"firewall": name, "interface": n.interface, "how": HOW.get(n.how, n.how),
            "seen_at": n.seen_at.isoformat() if n.seen_at else None}
