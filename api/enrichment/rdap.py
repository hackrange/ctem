"""Who a public address is registered to, from RDAP (the regional internet registries' public registration data):
the network block, its name, the organization it's assigned to (the ISP, or the customer an ISP reassigned it
to) and the country. For the External Attack Surface (api/core/attack_surface.py).

One GET per network block; the answer covers every address in the block and is kept 30 days. Only the five
registries' RDAP hosts are ever called, through the SSRF-safe client, with every redirect hop checked against
that list (ARIN answers for any address by redirecting to the registry that holds it). Nothing but the public
address is sent. Off with the other public feeds (threat_feeds_enabled)."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client

log = logging.getLogger("open-ctem.rdap")
START = "https://rdap.arin.net/registry/ip/"
REGISTRY = {"rdap.arin.net": "ARIN", "rdap.db.ripe.net": "RIPE", "rdap.apnic.net": "APNIC", "rdap.lacnic.net": "LACNIC",
            "rdap.afrinic.net": "AFRINIC"}
HOSTS = frozenset(REGISTRY)
KEEP = timedelta(days=30)
RETRY_MISS = timedelta(days=7)
PER_RUN = 400            # lookups in one run; the rest wait for the next
PACE = 1.5               # seconds between lookups: the registries rate-limit
MAX_BODY = 512 * 1024


async def _only_registries(request: httpx.Request) -> None:
    if request.url.scheme != "https" or request.url.host not in HOSTS:
        raise httpx.RequestError(f"RDAP lookup refused a host outside the registries: {request.url.host}")


def _text(v, n: int) -> str | None:
    s = " ".join(str(v or "").split())[:n]
    return s or None


def _vcard_name(entity: dict) -> str | None:
    for item in ((entity.get("vcardArray") or [None, []])[1] or []):
        if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
            return _text(item[3] if not isinstance(item[3], list) else " ".join(map(str, item[3])), 200)
    return None


def parse(body: dict) -> dict | None:
    """The block and who holds it, from one RDAP ip network answer; None when it isn't one."""
    try:
        first = ipaddress.ip_address(str(body.get("startAddress", "")).strip())
        last = ipaddress.ip_address(str(body.get("endAddress", "")).strip())
    except ValueError:
        return None
    if first.version != last.version or int(last) < int(first):
        return None
    owner = None
    ents = [e for e in body.get("entities") or [] if isinstance(e, dict)]
    for role in ("registrant", "administrative", "technical"):
        for e in ents:
            if role in (e.get("roles") or []):
                owner = owner or _vcard_name(e)
    if not owner:
        for r in body.get("remarks") or []:
            desc = (r or {}).get("description") or []
            if desc:
                owner = _text(desc[0], 200)
                break
    return {"first": str(first), "last": str(last), "netname": _text(body.get("name"), 120),
            "owner": owner, "country": _text(body.get("country"), 8)}


async def lookup(client: httpx.AsyncClient, ip: str) -> dict | None:
    r = await client.get(START + str(ipaddress.ip_address(ip)), headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        return None
    r.raise_for_status()
    if len(r.content) > MAX_BODY:
        return None
    found = parse(r.json())
    if found:
        found["registry"] = REGISTRY.get(str(r.url.host))
    return found


def covering(rows: list, ip: str):
    """The smallest known block holding the address (a customer's reassignment over the ISP's allocation)."""
    try:
        a = int(ipaddress.ip_address(ip))
    except ValueError:
        return None
    best = None
    for r in rows:
        lo, hi = r["lo"], r["hi"]
        if lo <= a <= hi and (best is None or hi - lo < best["hi"] - best["lo"]):
            best = r
    return best


async def known(db: AsyncSession) -> list[dict]:
    from api.models.attack_surface import SurfaceNetwork
    out = []
    for n in (await db.execute(select(SurfaceNetwork))).scalars():
        try:
            out.append({"lo": int(ipaddress.ip_address(n.first)), "hi": int(ipaddress.ip_address(n.last)), "owner": n.owner,
                        "netname": n.netname, "country": n.country, "block": f"{n.first} - {n.last}", "at": n.looked_up_at})
        except ValueError:
            continue
    return out


async def enrich(db: AsyncSession, addresses: list[str]) -> int:
    """Look up the addresses no fresh block covers yet, at most PER_RUN, paced. Returns how many were looked up."""
    from api.models.attack_surface import SurfaceNetwork
    now = datetime.now(timezone.utc)
    await db.execute(delete(SurfaceNetwork).where(SurfaceNetwork.looked_up_at < now - KEEP))
    rows = await known(db)
    done = 0
    async with safe_client(timeout=20.0, event_hooks={"request": [_only_registries]}) as client:
        for ip in addresses:
            if done >= PER_RUN:
                break
            hit = covering(rows, ip)
            if hit and (hit["owner"] or hit["at"] > now - RETRY_MISS):
                continue
            try:
                found = await lookup(client, ip)
            except (httpx.HTTPError, ValueError) as e:
                log.info("RDAP lookup failed (%s); later runs try again", type(e).__name__)
                found = None
            done += 1
            row = SurfaceNetwork(**(found or {"first": ip, "last": ip}), looked_up_at=now)
            db.add(row)
            await db.flush()
            rows.append({"lo": int(ipaddress.ip_address(row.first)), "hi": int(ipaddress.ip_address(row.last)),
                         "owner": row.owner, "netname": row.netname, "country": row.country,
                         "block": f"{row.first} - {row.last}", "at": now})
            await asyncio.sleep(PACE)
    await db.commit()
    return done
