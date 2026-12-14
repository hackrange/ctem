"""FortiManager batches from the shipper (api/collector/agent/collector_fortimanager.py) into FortiGates and their
live WAN links (api/models/fortigate.py), for the External Attack Surface.

apply() replaces each reported FortiGate's links with the ones it reported now; finish() (the run's last message)
deletes FortiGates FortiManager no longer lists and every link this run didn't report. A run that never finishes
leaves the previous links, and the Attack Surface lists only links seen within FRESH anyway."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash
from api.models.fortigate import FortiGate, FortiGateLink

FRESH = timedelta(hours=6)   # older than this, a link isn't listed: its address may have moved on
# Admin access that matters when it's allowed on an internet-facing link
ADMIN = ("https", "http", "ssh", "telnet", "fgfm", "snmp", "radius-acct")


async def apply(db: AsyncSession, integration_id: str, run_id: str, devices: list[dict]) -> int:
    now = datetime.now(timezone.utc)
    serials = [d["serial"] for d in devices]
    have = {g.serial: g for g in (await db.execute(select(FortiGate).where(
        FortiGate.integration_id == integration_id, FortiGate.serial.in_(serials)))).scalars()} if serials else {}
    n = 0
    for d in devices:
        g = have.get(d["serial"])
        if g is None:
            g = FortiGate(integration_id=integration_id, serial=d["serial"], live=d["live"], run_id=run_id, seen_at=now)
            db.add(g)
        for k in ("name", "adom", "hostname", "platform", "os_version", "conn_status", "ha_mode", "latitude", "longitude",
                  "live", "live_error"):
            setattr(g, k, d.get(k))
        g.ha_members = [m for m in d.get("ha_members") or []]
        g.admin_ports = d.get("admin_ports") or {}
        g.run_id, g.seen_at = run_id, now
        r = d.get("routing")
        if r is not None and r.get("read") == "ok":   # an older shipper or a failed read keeps the last good one
            g.routing, g.routing_at = {k: r.get(k) or [] for k in ("bgp_neighbors", "bgp_groups", "bgp_ranges", "local_in")}, now
        if d["live"] == "ok":
            g.live_at, g.live_error = now, None
        await db.flush()
        await db.execute(delete(FortiGateLink).where(FortiGateLink.fortigate_id == g.id))
        if d["live"] != "ok":
            continue   # no answer: no addresses, never the old ones
        for ln in d.get("links") or []:
            a = ipaddress.ip_address(ln["address"])
            db.add(FortiGateLink(integration_id=integration_id, fortigate_id=g.id, name=ln["name"], alias=ln.get("alias"),
                                 role=ln.get("role"), type=ln.get("type"), mode=ln.get("mode"), vdom=ln.get("vdom"),
                                 address=str(a), address_hash=search_hash(str(a)), prefix=ln.get("prefix"),
                                 public=a.is_global, link_up=ln.get("link"),
                                 allowaccess=[x for x in ln.get("allowaccess") or [] if x], run_id=run_id, seen_at=now))
            n += 1
    return len(devices) + n


async def finish(db: AsyncSession, integration_id: str, run_id: str) -> None:
    await db.execute(delete(FortiGateLink).where(FortiGateLink.integration_id == integration_id, FortiGateLink.run_id != run_id))
    await db.execute(delete(FortiGate).where(FortiGate.integration_id == integration_id, FortiGate.run_id != run_id))


async def live_links(db: AsyncSession) -> list[tuple[FortiGate, FortiGateLink]]:
    """Public WAN links reported within FRESH, with their FortiGate."""
    since = datetime.now(timezone.utc) - FRESH
    return list((await db.execute(select(FortiGate, FortiGateLink).join(FortiGateLink, FortiGateLink.fortigate_id == FortiGate.id)
                                  .where(FortiGateLink.public.is_(True), FortiGateLink.seen_at >= since))).all())


async def counts(db: AsyncSession) -> dict:
    rows = (await db.execute(select(FortiGate.live))).scalars().all()
    return {"fortigates": len(rows), "fortigates_unanswered": sum(1 for r in rows if r != "ok")}


def _wide(names: list) -> bool:
    return not names or any(str(n).lower() in ("all", "any", "0.0.0.0/0", "all_ipv4") for n in names)


def bgp_view(g: FortiGate, iface: str | None = None) -> dict | None:
    """What a FortiGate's routing read says about BGP on one interface: its neighbors, and whether a local-in policy
    stops BGP (or everything) from anywhere on that interface. None until a shipper 1.11.0+ has read it."""
    r = g.routing
    if not isinstance(r, dict):
        return None
    peers = [n.get("ip") for n in r.get("bgp_neighbors") or [] if n.get("ip")]
    ranges = [x.get("prefix") for x in r.get("bgp_ranges") or [] if x.get("prefix")]
    limited = False
    for p in r.get("local_in") or []:
        if (p.get("status") or "enable") != "enable" or (p.get("action") or "deny") != "deny":
            continue
        on = [str(x).lower() for x in p.get("intf") or []]
        svc = [str(x).upper() for x in p.get("service") or []]
        if (iface is None or "any" in on or iface.lower() in on) and _wide(p.get("src")) and (
                not svc or any(s in ("ALL", "BGP", "ALL_TCP") for s in svc)):
            limited = True
            break
    return {"runs_bgp": bool(peers or ranges or r.get("bgp_groups")), "neighbors": peers[:64], "ranges": ranges[:32],
            "groups": len(r.get("bgp_groups") or []), "local_in": len(r.get("local_in") or []), "bgp_blocked_here": limited,
            "read_at": g.routing_at.isoformat() if g.routing_at else None}


def admin_on(link: FortiGateLink) -> list[str]:
    return [a for a in (link.allowaccess or []) if a in ADMIN]
