"""Who a public address is registered to, from RDAP (the regional internet registries' public registration data):
the network block, its name, the organization it's assigned to (the ISP, or the customer an ISP reassigned it
to), the country, and the ISP. When an ISP has registered a block in its customer's name (ARIN REASSIGNED, RIPE
ASSIGNED PA, APNIC ASSIGNED NON-PORTABLE), the ISP is the holder of the block above it: the registries' standard
"up" search (RFC 9910, rirSearch1 rdap-up) gives that parent, at most two steps, and a parent already looked up is
reused. A block a company holds on its own (provider independent) names no ISP: that's left blank, never guessed.

One GET per network block; the answer covers every address in the block and is kept 30 days. Only the five
registries' RDAP hosts are ever called, through the SSRF-safe client, with every redirect hop checked against
that list (ARIN answers for any address by redirecting to the registry that holds it). Nothing but the public
address is sent. Off with the other public feeds (threat_feeds_enabled)."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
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
UP_STEPS = 2
# Registered in the customer's name by its ISP: the ISP is the holder of the block above
CUSTOMER = re.compile(r"^(reassigned|reassignment|assigned pa|sub-allocated pa|assigned non-portable|assigned)$", re.I)
# Held by the ISP (or an ISP's downstream ISP): the holder is the ISP
PROVIDER = re.compile(r"^(allocation|allocated|reallocated|reallocation|direct allocation|allocated pa|allocated portable|"
                      r"allocated non-portable|allocated unspecified|lir-partitioned pa)$", re.I)
_REGISTRY_ITSELF = re.compile(r"american registry for internet numbers|ripe network coordination|asia pacific network "
                              r"information|latin american and caribbean|african network information|^(arin|ripe ncc|apnic|lacnic|afrinic)$", re.I)
_UP_BASE = {"rdap.arin.net": "https://rdap.arin.net/registry/ips/rirSearch1/rdap-up/",
            "rdap.db.ripe.net": "https://rdap.db.ripe.net/ips/rirSearch1/rdap-up/",
            "rdap.apnic.net": "https://rdap.apnic.net/ips/rirSearch1/rdap-up/"}
# What kind of link an ISP's name says it is; anything else from a known ISP is wired
CELLULAR = re.compile(r"t-mobile|verizon wireless|cellco|at&t mobility|att-mobility|new cingular wireless|united states cellular|"
                      r"\bus cellular|sprint|dish wireless|rogers wireless|bell mobility|telus mobility|vodafone (?:mobile|libertel)|"
                      r"telcel|\bmovistar|claro (?:movil|móvil)", re.I)
SATELLITE = re.compile(r"spacex|space exploration tech|starlink|hughes network|viasat|echostar|oneweb|inmarsat|iridium", re.I)


def link_type(isp: str | None) -> str | None:
    """Cellular, Satellite or Wired from the ISP's name; None when the ISP isn't known."""
    if not isp:
        return None
    return "Cellular" if CELLULAR.search(isp) else "Satellite" if SATELLITE.search(isp) else "Wired"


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
    up = None
    for link in body.get("links") or []:
        rel = str((link or {}).get("rel") or "").split()
        if rel == ["rdap-up"]:
            up = str(link.get("href") or "") or None
    return {"first": str(first), "last": str(last), "netname": _text(body.get("name"), 120),
            "owner": owner, "country": _text(body.get("country"), 8), "net_type": _text(body.get("type"), 40), "up": up}


def _up_url(found: dict, host: str) -> str | None:
    """Where the block above this one is: the answer's own rdap-up link on the same registry, else the standard
    search built from the block (a single CIDR) at a registry that offers it."""
    up = found.get("up")
    if up:
        u = httpx.URL(up)
        return up if u.scheme == "https" and u.host == host else None
    base = _UP_BASE.get(host)
    if not base:
        return None
    try:
        nets = list(ipaddress.summarize_address_range(ipaddress.ip_address(found["first"]), ipaddress.ip_address(found["last"])))
    except (TypeError, ValueError):
        return None
    return base + str(nets[0]) if len(nets) == 1 else None


def provider(found: dict) -> bool:
    return bool(found.get("owner") and PROVIDER.match(found.get("net_type") or "") and not _REGISTRY_ITSELF.search(found["owner"]))


async def _get(client: httpx.AsyncClient, url: str) -> dict | None:
    r = await client.get(url, headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        return None
    r.raise_for_status()
    if len(r.content) > MAX_BODY:
        return None
    body = r.json()
    if isinstance(body, dict) and isinstance(body.get("ipSearchResults"), list):   # the up search answers a list
        body = (body["ipSearchResults"] or [None])[0]
    found = parse(body) if isinstance(body, dict) else None
    if found:
        found["registry"] = REGISTRY.get(str(r.url.host))
        found["host"] = str(r.url.host)
    return found


async def lookup(client: httpx.AsyncClient, ip: str) -> dict | None:
    return await _get(client, START + str(ipaddress.ip_address(ip)))


def _span(r: dict) -> tuple[int, int]:
    return int(ipaddress.ip_address(r["first"])), int(ipaddress.ip_address(r["last"]))


def cached_isp(rows: list, lo: int, hi: int) -> str | None:
    """The ISP from a provider block already known that holds this whole block, the nearest one."""
    best = None
    for r in rows:
        if r.get("provider") and r["lo"] <= lo and hi <= r["hi"] and (r["lo"], r["hi"]) != (lo, hi) \
                and (best is None or r["hi"] - r["lo"] < best["hi"] - best["lo"]):
            best = r
    return best["owner"] if best else None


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


def _row(n, at=None) -> dict:
    lo, hi = int(ipaddress.ip_address(n.first)), int(ipaddress.ip_address(n.last))
    return {"lo": lo, "hi": hi, "owner": n.owner, "netname": n.netname, "country": n.country, "isp": n.isp,
            "net_type": n.net_type, "provider": provider({"owner": n.owner, "net_type": n.net_type}), "from_up": bool(n.from_up),
            "block": f"{n.first} - {n.last}", "at": at or n.looked_up_at}


async def known(db: AsyncSession) -> list[dict]:
    from api.models.attack_surface import SurfaceNetwork
    out = []
    for n in (await db.execute(select(SurfaceNetwork))).scalars():
        try:
            out.append(_row(n))
        except ValueError:
            continue
    return out


async def enrich(db: AsyncSession, addresses: list[str]) -> int:
    """Look up the addresses no fresh block covers yet, and the ISP above a customer's block, at most PER_RUN
    lookups in all, paced. Returns how many lookups were made."""
    from api.models.attack_surface import SurfaceNetwork
    now = datetime.now(timezone.utc)
    await db.execute(delete(SurfaceNetwork).where(SurfaceNetwork.looked_up_at < now - KEEP))
    rows = await known(db)
    done = 0

    async def keep(found: dict | None, ip: str | None = None, isp: str | None = None, from_up: bool = False) -> None:
        fields = {k: found.get(k) for k in ("first", "last", "netname", "owner", "country", "registry", "net_type")} \
            if found else {"first": ip, "last": ip}
        row = SurfaceNetwork(**fields, isp=isp, from_up=from_up, looked_up_at=now)
        db.add(row)
        await db.flush()
        rows.append(_row(row, now))

    async with safe_client(timeout=20.0, event_hooks={"request": [_only_registries]}) as client:
        async def fetch(get) -> dict | None:
            nonlocal done
            try:
                return await get()
            except (httpx.HTTPError, ValueError) as e:
                log.info("RDAP lookup failed (%s); later runs try again", type(e).__name__)
                return None
            finally:
                done += 1
                await asyncio.sleep(PACE)

        for ip in addresses:
            if done >= PER_RUN:
                break
            # a block fetched walking up holds many customers' blocks: an address in it still gets its own lookup
            hit = covering([r for r in rows if not r["from_up"]], ip)
            if hit and (hit["owner"] or hit["at"] > now - RETRY_MISS):
                continue
            found = await fetch(lambda: lookup(client, ip))
            if not found:
                await keep(None, ip)
                continue
            isp = found["owner"] if provider(found) else None
            if isp is None and CUSTOMER.match(found.get("net_type") or ""):
                lo, hi = _span(found)
                isp = cached_isp(rows, lo, hi)
                cur, steps = found, 0
                while isp is None and steps < UP_STEPS and done < PER_RUN:
                    url = _up_url(cur, cur.get("host") or "")
                    if not url:
                        break
                    parent = await fetch(lambda: _get(client, url))
                    steps += 1
                    if not parent or _span(parent) == _span(cur):
                        break
                    await keep(parent, isp=parent["owner"] if provider(parent) else None, from_up=True)
                    if provider(parent):
                        isp = parent["owner"]
                    elif not CUSTOMER.match(parent.get("net_type") or ""):
                        break   # the registry's own block, or one held independently: no ISP to name
                    cur = parent
            await keep(found, isp=isp)
    await db.commit()
    return done
