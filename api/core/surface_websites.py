"""Web sites an admin lists on External IP Addresses, and Shodan's names under a domain.

An admin pastes sites in any form (URLs, "host:port/path", one per line or comma-separated); each is cut down to its
fully qualified name and kept. CTEM looks their addresses up in DNS when they're added and every hour after, keeping
public addresses only, and lists them as Web site rows next to the web scanner's. Shodan discovery reads the names
Shodan's DNS data has under one domain (GET /dns/domain, a query credit per page, a few pages at most) and shows them
for the admin to pick: nothing is added until they do. CTEM only resolves names; it never connects to them here."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

KEY = "surface_websites"
MAX_SITES = 2000
MAX_IPS = 20
DISCOVER_PAGES = 3          # Shodan charges a query credit per page of a domain's names
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


def fqdn(text: str) -> str | None:
    """A site's fully qualified name from a URL or a bare name; None for an address or anything that isn't a name."""
    t = str(text or "").strip().strip("'\"<>").lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)       # the scheme
    t = re.split(r"[/?#\\]", t, maxsplit=1)[0]         # the path, query and fragment
    t = t.rsplit("@", 1)[-1]                           # any user:password@
    t = re.sub(r":\d{1,5}$", "", t).rstrip(".")        # the port, a trailing dot
    if t.startswith("*."):
        t = t[2:]                                      # a wildcard certificate name: its domain
    if not t or len(t) > 253 or "." not in t:
        return None
    try:
        ipaddress.ip_address(t)
        return None                                    # an address belongs in the ranges list
    except ValueError:
        pass
    try:
        t = t.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = t.split(".")
    return t if all(_LABEL.match(x) for x in labels) and _TLD.match(labels[-1]) else None


def parse(text: str) -> tuple[list[str], list[str]]:
    """(names, what couldn't be read) from a paste: one per line, or separated by commas, semicolons or spaces."""
    names, bad = [], []
    for tok in re.split(r"[\s,;]+", str(text or "")):
        if not tok:
            continue
        n = fqdn(tok)
        if n:
            names.append(n)
        else:
            bad.append(tok[:80])
    return list(dict.fromkeys(names)), bad


def _public(ip: str) -> bool:
    from api.core.nodezero_sync import _doc_ok
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global or _doc_ok(ipaddress.ip_network(a))


async def resolve(host: str, timeout: float = 5.0) -> list[str] | None:
    """The name's public addresses in DNS; None when the lookup failed (kept as they were)."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout)
    except socket.gaierror:
        return []          # no such name (any more)
    except (asyncio.TimeoutError, OSError, UnicodeError):
        return None
    return list(dict.fromkeys(i[4][0] for i in infos if _public(i[4][0])))[:MAX_IPS]


async def listed(db: AsyncSession) -> list[dict]:
    from api.core.nodezero_sync import _get
    return [s for s in (await _get(db, KEY)).get("sites") or [] if isinstance(s, dict) and fqdn(s.get("host") or "")]


async def _save(db: AsyncSession, sites: list[dict]) -> None:
    from api.core.nodezero_sync import _put
    await _put(db, KEY, {"sites": sites[:MAX_SITES]})


async def add(db: AsyncSession, names: list[str], by: str, via: str = "manual") -> tuple[int, int]:
    """(added, already listed). Each new name is looked up in DNS straight away."""
    sites = await listed(db)
    have = {s["host"] for s in sites}
    new = [n for n in names if n not in have][:max(0, MAX_SITES - len(sites))]
    found = await asyncio.gather(*(resolve(n) for n in new))
    now = datetime.now(timezone.utc).isoformat()
    sites += [{"host": n, "ips": ips or [], "resolved_at": now if ips is not None else None, "added_by": by[:128],
               "added_at": now, "via": via} for n, ips in zip(new, found)]
    await _save(db, sites)
    return len(new), len(names) - len(new)


async def remove(db: AsyncSession, host: str) -> bool:
    sites = await listed(db)
    kept = [s for s in sites if s["host"] != host]
    if len(kept) == len(sites):
        return False
    await _save(db, kept)
    return True


async def refresh(db: AsyncSession) -> int:
    """Look every listed site up again (hourly). A failed lookup keeps the addresses it had."""
    sites = await listed(db)
    sem = asyncio.Semaphore(20)

    async def one(s):
        async with sem:
            return await resolve(s["host"])
    found = await asyncio.gather(*(one(s) for s in sites))
    now = datetime.now(timezone.utc).isoformat()
    for s, ips in zip(sites, found):
        if ips is not None:
            s["ips"], s["resolved_at"] = ips, now
    await _save(db, sites)
    return len(sites)


async def discover(db: AsyncSession, domain: str) -> list[dict]:
    """The names Shodan's DNS data has under a domain, with their public addresses: [{host, ips, listed}]."""
    from sqlalchemy import select

    from api.integrations.shodan import ShodanConnector
    from api.models.integration import IntegrationConfig, Vendor
    cfg = (await db.execute(select(IntegrationConfig).where(IntegrationConfig.vendor == Vendor.shodan,
                                                            IntegrationConfig.is_enabled.is_(True)).limit(1))).scalar_one_or_none()
    if cfg is None:
        raise LookupError("Turn on the Shodan integration first")
    conn = ShodanConnector(cfg.config)
    found: dict[str, set] = {}
    async with conn._client() as client:
        for page in range(1, DISCOVER_PAGES + 1):
            r = await conn._get(client, f"/dns/domain/{domain}", page=str(page))
            if r.status_code in (401, 403):
                raise PermissionError("Shodan refused the API key, or the plan has no query credits left")
            if r.status_code == 404:
                break
            if r.status_code != 200 or len(r.content) > 4 * 1024 * 1024:
                raise RuntimeError(f"Shodan answered HTTP {r.status_code}")
            body = r.json()
            for sub in body.get("subdomains") or []:
                h = fqdn(f"{sub}.{domain}" if sub else domain)
                if h:
                    found.setdefault(h, set())
            for rec in body.get("data") or []:
                sub = str(rec.get("subdomain") or "")
                h = fqdn(f"{sub}.{domain}" if sub else domain)
                if h and rec.get("type") in ("A", "AAAA") and _public(str(rec.get("value") or "")):
                    found.setdefault(h, set()).add(str(ipaddress.ip_address(str(rec["value"]))))
            if not body.get("more"):
                break
    have = {s["host"] for s in await listed(db)}
    return [{"host": h, "ips": sorted(ips)[:MAX_IPS], "listed": h in have} for h, ips in sorted(found.items())]
