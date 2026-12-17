"""Which of our exposed external addresses NodeZero hasn't picked up (External IP Addresses' "Not in NodeZero" marker).

NodeZero scans what's in its inventory, and an address CTEM puts in its scopes only reaches the inventory once
NodeZero's own discovery finds it. Each CTEM group sync reads that inventory anyway (to authorize what's ours), so the
list of addresses it held is kept here. An address of ours that answers from outside (CTEM's check, Shodan, a cloud
rule open to anyone, admin access on a WAN link), that CTEM has known for more than GRACE, and that the inventory
still lacks is marked: it isn't being tested. Nothing here talks to NodeZero."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

KEY = "nodezero_inventory_seen"
GRACE = timedelta(days=1)       # one daily discovery run to find a new address first
STALE = timedelta(days=3)       # an older list says nothing: no marker rather than a wrong one
MAX_IPS = 50_000


def _canon(ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(str(ip).strip().split("/")[0]))
    except ValueError:
        return None


async def remember(db: AsyncSession, ips: list[str]) -> None:
    """Keep the addresses NodeZero's inventory held just now (called by the group sync)."""
    from api.models.settings import AppSetting
    held = sorted({c for c in (_canon(x) for x in ips[:MAX_IPS]) if c})
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    row = row or AppSetting(key=KEY, is_sensitive=False)
    row.value = json.dumps({"at": datetime.now(timezone.utc).isoformat(), "ips": held})
    db.add(row)


async def _held(db: AsyncSession, now: datetime) -> tuple[set[str], datetime] | None:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        got = json.loads(row.value) if row and row.value else None
        at = datetime.fromisoformat(got["at"])
    except (ValueError, KeyError, TypeError):
        return None
    if now - at > STALE:
        return None
    return {str(x) for x in got.get("ips") or []}, at


def _exposed(i) -> bool:
    return bool(i.internet_ports or i.admin_access or i.outside or i.shodan_ports or i.site_ports or i.web_live)


async def _first_seen(db: AsyncSession) -> dict[str, datetime]:
    from api.core import surface_history
    out: dict[str, datetime] = {}
    for r in await surface_history.seen(db):
        c, f = _canon(r.ip), r.first_seen
        if c and f:
            f = f if f.tzinfo else f.replace(tzinfo=timezone.utc)
            out[c] = min(out.get(c, f), f)
    return out


async def mark(db: AsyncSession, items: list) -> None:
    """Set i.nodezero = "missing" on our exposed rows NodeZero's inventory lacks (only while Horizon3 is on)."""
    from api.core import nodezero_sync as nz
    now = datetime.now(timezone.utc)
    if not await nz.available(db):
        return
    got = await _held(db, now)
    if got is None:
        return
    held, at = got
    first = await _first_seen(db)
    for i in items:
        if not i.ours or not i.address or i.cdn or not _exposed(i):   # a CDN edge: NodeZero tests its sites by name
            continue
        try:
            net = ipaddress.ip_network(i.address, strict=False)
        except ValueError:
            continue
        if not (net.is_global or nz._doc_ok(net)):   # public only (documentation ranges as the sync allows them)
            continue
        if net.num_addresses == 1:
            if str(net.network_address) in held:
                continue
        elif any(ipaddress.ip_address(h) in net for h in held):   # a range: picked up when any of it is
            continue
        known = first.get(str(net.network_address))
        if known is None or at - known < GRACE:
            continue   # CTEM hasn't known it a whole day before NodeZero's list was read: discovery may not have run
        i.nodezero = "missing"
