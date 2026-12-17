"""Web sites in External IP Addresses: every public address the web scanner's external sites, and the sites an admin
listed (api/core/surface_websites.py), answer on.

GitHub Code Review (GCR) lists the organization's external sites with the address it last reached each on
(telemetry.ip) and, for a site with several, all of them (fields.ips). Each sync keeps that list here; while a GCR
integration is on, External IP Addresses shows one Web site row per unique address, naming every site on it. A
Cloudflare or other CDN edge address carries many sites and isn't ours alone: its row says Behind a CDN, CTEM's
NodeZero Web sites group leaves it out (NodeZero tests those sites by name) and so does the Missing from NodeZero
marker. Only reads what the GCR sync already fetched."""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

KEY = "external_sites_seen"
TAG = "Web site"
MAX_SITES = 5000
MAX_IPS = 20   # per site
# The networks whose edge addresses many customers' sites share
CDN = re.compile(r"\b(cloudflare|akamai|fastly|incapsula|imperva|sucuri|stackpath|edgecast|edgio|limelight|cdn77|bunny|"
                 r"cloudfront|azure front ?door|section\.io|gcore|g-core)\b", re.I)


def is_cdn(*names: str | None) -> bool:
    return any(n and CDN.search(str(n)) for n in names)


def _public(v) -> str | None:
    try:
        a = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None
    from api.core.nodezero_sync import _doc_ok
    return str(a) if a.is_global or _doc_ok(ipaddress.ip_network(a)) else None


def _values(v) -> list:
    if isinstance(v, dict):
        v = v.get("value")
    if isinstance(v, (list, tuple)):
        return list(v)
    return re.split(r"[\s,;]+", v) if isinstance(v, str) else []


def addresses(site: dict) -> list[str]:
    """A site's public addresses: what the scanner reached it on, then any listed for it."""
    t, f = site.get("telemetry") or {}, site.get("fields") or {}
    raw = [t.get("ip"), *_values(f.get("ip")), *_values(f.get("ips"))]
    return list(dict.fromkeys(a for a in (_public(x) for x in raw if x) if a))[:MAX_IPS]


def _ports(t: dict) -> list[str]:
    out = []
    for p in t.get("open_ports") or []:
        n = p.get("port") if isinstance(p, dict) else p
        try:
            n = int(n)
        except (TypeError, ValueError):
            continue
        if 0 < n < 65536:
            out.append(f"{n}/tcp")
    return sorted(set(out), key=lambda x: int(x.split("/")[0]))[:30]


def entry(site: dict) -> dict | None:
    host = str(site.get("host") or "").strip().lower()[:253]
    if not host or site.get("status") == "obsolete":
        return None
    t = site.get("telemetry") or {}
    return {"host": host, "ips": addresses(site), "isp": str(t.get("isp") or "")[:120] or None, "ports": _ports(t),
            "app": str(site.get("application") or "")[:120] or None, "env": str(site.get("environment") or "")[:60] or None,
            "live": t.get("category") == "live" or bool(t.get("status_code"))}


async def remember(db: AsyncSession, sites: list[dict] | None) -> None:
    """Keep the sites' addresses (called by the GCR sync; a token without external scope reads None: kept as was)."""
    if sites is None:
        return
    from api.models.settings import AppSetting
    kept = [e for e in (entry(s) for s in sites[:MAX_SITES] if isinstance(s, dict)) if e]
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    row = row or AppSetting(key=KEY, is_sensitive=False)
    row.value = json.dumps({"at": datetime.now(timezone.utc).isoformat(), "sites": kept})
    db.add(row)


async def _on(db: AsyncSession) -> bool:
    from api.models.integration import IntegrationConfig, Vendor
    return (await db.execute(select(IntegrationConfig.id).where(IntegrationConfig.vendor == Vendor.github_code_review,
                                                                IntegrationConfig.is_enabled.is_(True)).limit(1))).first() is not None


async def _scanner_sites(db: AsyncSession) -> list[dict]:
    from api.models.settings import AppSetting
    if not await _on(db):
        return []
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return json.loads(row.value).get("sites") or [] if row and row.value else []
    except (ValueError, AttributeError):
        return []


async def rows(db: AsyncSession) -> list:
    """One Web site row per unique address: the web scanner's sites (while a GCR integration is on) and the ones an
    admin listed (api/core/surface_websites.py)."""
    from api.core import surface_websites
    from api.core.attack_surface import Item
    sites = await _scanner_sites(db) + [{"host": s["host"], "ips": s.get("ips") or [], "live": bool(s.get("ips")), "added": True}
                                         for s in await surface_websites.listed(db)]
    by_ip: dict[str, list[dict]] = {}
    for s in sites:
        for ip in s.get("ips") or []:
            by_ip.setdefault(ip, []).append(s)
    out = []
    for ip, ss in by_ip.items():
        ss = sorted(ss, key=lambda s: s["host"])
        apps = list(dict.fromkeys(s["app"] for s in ss if s.get("app")))
        out.append(Item(key=f"site:{ip}", source="site", address=ip, hostname=ss[0]["host"], kind="website",
                        name=", ".join(apps)[:300] or None, account=", ".join(dict.fromkeys(s["env"] for s in ss if s.get("env")))[:120] or None,
                        isp=next((s["isp"] for s in ss if s.get("isp")), None), tags=[TAG] + (["Added"] if any(s.get("added") for s in ss) else []),
                        sites=list(dict.fromkeys(s["host"] for s in ss))[:50],
                        site_ports=sorted({p for s in ss for p in s.get("ports") or []}, key=lambda x: int(x.split("/")[0])),
                        web_live=any(s.get("live") for s in ss)))
    return out


def attach(items: list, sites: list) -> list:
    """A site address that is already a row (a cloud instance, a WAN link) adds its sites to that row; the rest are rows."""
    by_ip = {i.address: i for i in items if i.address and "/" not in i.address and i.ours}
    for s in sites:
        have = by_ip.get(s.address)
        if have is None:
            items.append(s)
            continue
        have.sites = sorted(set(have.sites) | set(s.sites))[:50]
        have.hostname = have.hostname or s.hostname
        have.site_ports = sorted(set(have.site_ports) | set(s.site_ports), key=lambda x: int(x.split("/")[0]))
        have.web_live = have.web_live or s.web_live
        if TAG not in have.tags:
            have.tags.append(TAG)
    return items
