"""External Attack Surface: every public address and internet-facing name the organization has, in one list.

  cloud     the cloud connectors' public addresses and endpoints (cloud_assets): instances, load balancers, NAT
            gateways, gateways, CloudFront, API gateways, web apps. Their internet-open ports come from the cloud's
            own firewall rules where CTEM reads them.
  range     public ranges an admin adds (an office's internet line, a firewall's WAN address), one by one or pasted.
  office    shared egress: a public address 3 or more people go out from now (the EDR's view of each device's
            public address, and Zscaler's real client ISP address). Several people behind one address is an office, so
            it is listed. An address registered to a cloud security proxy (its users' traffic, not an office) is left
            out, and an admin can mark any other address not ours (a hotel, a carrier); that keeps it off the list.
  fortigate a FortiGate's WAN link with the public address it reports now (FortiManager, api/core/fortigate.py).
Read-only here: changes come from api/routes/attack_surface.py, audited."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

SHARED_MIN = 3          # people behind one public address before it counts as an office
FRESH = timedelta(hours=24)   # public addresses change often: only a device the EDR saw this recently says where it is now
MAX_RANGES = 5000
MAX_PASTE = 2000        # lines in one paste
MIN_PREFIX = {4: 22, 6: 48}   # the widest range accepted: an office or a firewall's, never a provider's block

# Cloud security proxies and secure web gateways, by who the registries say holds the address (RDAP): traffic from
# them is the proxy's cloud, not an office's line. Names, not address lists: a provider's new ranges are known too.
PROXY_OWNERS = re.compile(r"zscaler|netskope|cloudflare|palo alto networks|cisco umbrella|opendns|iboss|forcepoint|"
                          r"menlo security|skyhigh|cato networks|versa networks|island technology", re.I)


@dataclass
class Item:
    key: str                         # stable row id: "cloud:<asset id>:<ip>", "range:<id>", "office:<hash>", "fg:<link id>"
    source: str                      # cloud, range, office, fortigate
    address: str | None = None       # an address or a range
    hostname: str | None = None      # an internet-facing name (a website, an API endpoint)
    name: str | None = None
    provider: str | None = None
    account: str | None = None
    region: str | None = None
    kind: str | None = None          # instance, resource, website, range, office
    internet_ports: list[str] = field(default_factory=list)
    people: int | None = None        # people whose devices go out from it (offices; ranges too when known)
    devices: int | None = None
    ours: bool = True                # False: an admin marked a shared address not ours
    ref: str | None = None           # what a change acts on: the range id, or the egress address hash
    owner: str | None = None         # who the block is registered to (RDAP): the ISP, or the customer it reassigned it to
    netname: str | None = None
    block: str | None = None
    country: str | None = None
    isp: str | None = None           # the ISP: the network that carries it (GeoLite2 ASN), else from the registries (RDAP)
    asn: int | None = None           # that network's AS number (GeoLite2 ASN)
    link: str | None = None          # Cellular, Satellite or Wired, from the ISP's name
    seen: str | None = None          # an office: when the EDR last saw a device behind it; a WAN link: when it was reported
    tags: list[str] = field(default_factory=list)          # which sources saw it: CS, ZS, FG, AWS, AZ, OCI, Added
    admin_access: list[str] = field(default_factory=list)  # a FortiGate WAN link: admin access allowed on it (https, ssh, fgfm...)
    outside: list[str] = field(default_factory=list)        # what answered CTEM's outside check ("tcp/443"; "a.b.c.d tcp/443" in a range)
    outside_at: str | None = None
    shodan_ports: list[str] = field(default_factory=list)   # what Shodan has seen open (same form)
    shodan_vulns: list[str] = field(default_factory=list)   # CVEs Shodan lists for it
    shodan_at: str | None = None
    bgp: dict | None = None   # a FortiGate WAN link: its BGP neighbors and whether a local-in policy blocks BGP here
    nodezero: str | None = None   # "missing": exposed, known a day, and NodeZero's inventory lacks it (nodezero_seen.py)
    sites: list[str] = field(default_factory=list)       # the web sites answering on it (api/core/external_sites.py)
    site_ports: list[str] = field(default_factory=list)  # what the web scanner saw open on it
    web_live: bool = False                               # a site on it answered the web scanner
    cdn: bool = False                                    # a CDN's edge address: shared with other customers' sites


def proxy_owner(owner: str | None) -> bool:
    """A block registered to a cloud security proxy: its users' traffic, not an office."""
    return bool(owner and PROXY_OWNERS.search(owner))


def check_range(text: str) -> str:
    """One public address or range, normalized ("203.0.113.8/29"); ValueError says why it isn't accepted."""
    raw = str(text or "").strip()
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise ValueError(f"{raw[:60]!r} isn't an address or a range") from None
    if not net.is_global or net.is_multicast:
        raise ValueError(f"{net} isn't a public range")
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError(f"{net} is wider than /{MIN_PREFIX[net.version]}: add an office's or a firewall's own range")
    return str(net)


def parse_paste(text: str) -> tuple[list[tuple[str, str | None]], list[str]]:
    """Ranges from pasted text: one per line, "range[, label]", or a firewall export of
    "device","interface","address","mask" (the interface's own address is added, labeled device and interface).
    Returns (ranges, problems); private and too-wide entries are problems, not errors."""
    out, bad, seen = [], [], set()
    for row in list(csv.reader(io.StringIO(str(text or ""))))[:MAX_PASTE]:
        row = [c.strip() for c in row if c is not None]
        if not row or not any(row) or row[0].startswith("#"):
            continue
        if len(row) >= 4 and _is_ip(row[2]):
            cand, label = row[2], f"{row[0]} {row[1]}".strip()
        else:
            cand, label = row[0], (", ".join(row[1:]) or None)
        try:
            cidr = check_range(cand)
        except ValueError as e:
            bad.append(str(e))
            continue
        if cidr not in seen:
            seen.add(cidr)
            out.append((cidr, (label or None) and label[:120]))
    return out, bad


def first_address(address: str | None) -> str:
    """An address, or a range's first address (what a registration lookup asks about)."""
    try:
        return str(ipaddress.ip_network(str(address), strict=False).network_address)
    except ValueError:
        return ""


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


async def _cloud(db: AsyncSession) -> list[Item]:
    from api.models.cloud import CloudAsset
    from api.models.device import Device
    out = []
    # every cloud resource with a public address, including ones only another tool reports (the cloud security
    # posture tool, the provider's threat detections): those carry no firewall rules, so no ports are claimed for them
    rows = (await db.execute(select(CloudAsset, Device.hostname).outerjoin(Device, Device.id == CloudAsset.device_id))).all()
    for a, host in rows:
        ports = [] if a.reported else sorted({f"{p.get('from')}/{p.get('proto')}" if p.get("from") == p.get("to") else
                        f"{p.get('from') or 'all'}-{p.get('to') or ''}/{p.get('proto')}"
                        for p in a.ports or [] if p.get("reach") == "internet"})
        base = dict(source="cloud", name=a.name, provider=a.provider, account=a.account, region=a.region,
                    kind=_kind(a), internet_ports=ports)
        for ip in a.public_ips or []:
            out.append(Item(key=f"cloud:{a.id}:{ip}", address=str(ip), **base))
        if not a.public_ips and base["kind"] == "website" and host:
            out.append(Item(key=f"cloud:{a.id}", hostname=str(host)[:253], **base))
    return out


def _kind(a) -> str:
    rid = str(a.resource_id or "").lower()
    if "/cloudfront/" in rid or "/apigateway/" in rid or "microsoft.web/sites" in rid or "microsoft.apimanagement" in rid:
        return "website"
    if rid.startswith(("i-", "ocid1.instance")) or "/virtualmachines/" in rid:
        return "instance"
    return "resource"


async def _ranges(db: AsyncSession) -> list[Item]:
    from api.models.attack_surface import SurfaceRange
    rows = (await db.execute(select(SurfaceRange).order_by(SurfaceRange.created_at))).scalars().all()
    return [Item(key=f"range:{r.id}", source="range", address=r.cidr, name=r.label, kind="range", ref=r.id) for r in rows]


async def _offices(db: AsyncSession) -> list[Item]:
    """Public addresses 3 or more people go out from now: the EDR's view of each device's public address (devices it
    saw in the last FRESH: an older address may belong to someone else by now), and Zscaler's real client ISP address
    (api/core/surface_sources.py, last 24 hours)."""
    from api.models.attack_surface import EgressDecision
    from api.models.device import Device
    now_on = (Device.public_ip_hash.is_not(None), Device.edr_last_seen >= datetime.now(timezone.utc) - FRESH)
    groups = (await db.execute(
        select(Device.public_ip_hash, func.count(func.distinct(Device.last_login_user_hash)), func.count(), func.max(Device.edr_last_seen))
        .where(*now_on).group_by(Device.public_ip_hash)
        .having(func.count(func.distinct(Device.last_login_user_hash)) >= SHARED_MIN))).all()
    from api.core import surface_sources
    zs = {z.ip_hash: z for z in await surface_sources.current(db)}
    if not groups and not zs:
        return []
    hashes = list({g[0] for g in groups} | set(zs))
    ips = dict((await db.execute(select(Device.public_ip_hash, func.min(Device.public_ip))
                                 .where(*now_on, Device.public_ip_hash.in_(hashes)).group_by(Device.public_ip_hash))).all())
    decided = dict((await db.execute(select(EgressDecision.ip_hash, EgressDecision.ours)
                                     .where(EgressDecision.ip_hash.in_(hashes)))).all())
    out = {}
    for h, people, devices, seen in groups:
        ip = ips.get(h)
        if not ip:
            continue
        out[h] = Item(key=f"office:{h}", source="office", address=str(ip), name="Shared by people's devices (an office)",
                      kind="office", people=int(people), devices=int(devices), ours=decided.get(h, True), ref=h, tags=["CS"],
                      seen=seen.isoformat() if seen else None)
    for h, z in zs.items():   # Zscaler's real client ISP address: the same people may be counted by both, so the larger count
        seen = z.seen_at.isoformat() if z.seen_at else None
        if h in out:
            o = out[h]
            o.people, o.seen = max(o.people or 0, z.people), max(filter(None, [o.seen, seen]), default=None)
            _tag(o, "ZS")
        else:
            out[h] = Item(key=f"office:{h}", source="office", address=str(z.ip), name="Shared by people's devices (an office)",
                          kind="office", people=z.people, ours=decided.get(h, True), ref=h, tags=["ZS"], seen=seen)
    return list(out.values())


CLOUD_TAG = {"aws": "AWS", "azure": "AZ", "oci": "OCI", "gcp": "GCP"}
TAGS = ("CS", "ZS", "FG", "AWS", "AZ", "OCI", "GCP", "Added")


def _tag(i: Item, t: str) -> None:
    if t not in i.tags:
        i.tags.append(t)


async def _fortigates(db: AsyncSession) -> list[Item]:
    """FortiGate WAN links with a public address the FortiGate reported recently (live only, api/core/fortigate.py)."""
    from api.core import fortigate
    out = []
    for g, ln in await fortigate.live_links(db):
        what = " ".join(filter(None, [ln.type if ln.type not in (None, "physical") else None, ln.mode]))
        out.append(Item(key=f"fg:{ln.id}", source="fortigate", address=ln.address, kind="wan", tags=["FG"],
                        name=f"{g.name or g.serial} {ln.name}" + (f" ({ln.alias})" if ln.alias else ""),
                        provider="fortigate", account=g.adom, region=what or None,
                        admin_access=fortigate.admin_on(ln), seen=ln.seen_at.isoformat() if ln.seen_at else None,
                        bgp=fortigate.bgp_view(g, ln.name)))
    return out


def _merge(cloud: list[Item], ranges: list[Item], offices: list[Item], wans: list[Item] | None = None) -> list[Item]:
    """An office address that is a FortiGate link, a cloud address or inside a listed range adds its people (and its
    sources' tags) to that row instead of a row of its own; a FortiGate link inside a listed range keeps its own row
    and is tagged Added."""
    wans = wans or []
    for c in cloud:
        _tag(c, CLOUD_TAG.get(c.provider or "", (c.provider or "cloud").upper()))
    for r in ranges:
        _tag(r, "Added")
    nets = [(ipaddress.ip_network(r.address, strict=False), r) for r in ranges if r.address]
    for w in wans:
        if any(ipaddress.ip_address(w.address) in n for n, _ in nets):
            _tag(w, "Added")
    by_ip = {**{c.address: c for c in cloud if c.address}, **{w.address: w for w in wans}}
    out = list(cloud) + list(wans) + list(ranges)
    for o in offices:
        a = ipaddress.ip_address(o.address)
        host = by_ip.get(o.address) or next((r for n, r in nets if a in n), None)
        if host is not None and o.ours:
            host.people, host.devices = (host.people or 0) + (o.people or 0), (host.devices or 0) + (o.devices or 0)
            host.seen = max(filter(None, [host.seen, o.seen]), default=None)
            for t in o.tags:
                _tag(host, t)
            continue
        out.append(o)
    return out


def _exposed(items: list[Item], seen: dict[str, dict]) -> None:
    """What answered from outside (CTEM's check) and what Shodan saw, on each row's address (each address in a range)."""
    if not seen:
        return
    for i in items:
        if not i.address:
            continue
        try:
            net = ipaddress.ip_network(i.address, strict=False)
        except ValueError:
            continue
        one = net.num_addresses == 1
        addrs = [str(net.network_address)] if one else ([str(h) for h in net.hosts()] if net.prefixlen >= 28 else [])
        for a in addrs:
            got = seen.get(a) or {}
            pre = "" if one else f"{a} "
            if "check" in got:
                i.outside += [pre + p for p in got["check"]["ports"]]
                i.outside_at = max(filter(None, [i.outside_at, got["check"]["at"]]), default=None)
            if "shodan" in got:
                i.shodan_ports += [pre + p for p in got["shodan"]["ports"]]
                i.shodan_vulns += [v for v in (got["shodan"]["detail"].get("vulns") or []) if v not in i.shodan_vulns]
                i.shodan_at = max(filter(None, [i.shodan_at, got["shodan"]["at"]]), default=None)


async def build(db: AsyncSession) -> list[dict]:
    """The whole list, monitored first (most people, then internet-open ports), then what was marked not ours."""
    from api.core import outside_check
    from api.enrichment import asn, rdap
    from api.core import external_sites
    items = _merge(await _cloud(db), await _ranges(db), await _offices(db), await _fortigates(db))
    items = external_sites.attach(items, await external_sites.rows(db))
    nets = await rdap.known(db)
    networks = await asn.reader(db)
    for i in items:
        first = first_address(i.address) if i.address else None
        hit = rdap.covering(nets, first) if first else None
        if hit and hit["owner"]:
            i.owner, i.netname, i.block, i.country = hit["owner"], hit["netname"], hit["block"], hit["country"]
            i.isp = hit["isp"]
        carrier = asn.lookup(networks, first)   # the network that carries it: the ISP, even on a block in our name
        if carrier and carrier[1]:
            i.asn, i.isp = carrier
        i.link = rdap.link_type(i.isp)
        i.cdn = bool(i.address and "/" not in i.address and external_sites.is_cdn(i.isp, i.owner))
    _exposed(items, await outside_check.exposures(db))
    from api.core import nodezero_seen
    await nodezero_seen.mark(db, items)
    # an "office" behind a cloud security proxy is the proxy's egress (the EDR often reports it for tunneled devices)
    items = [i for i in items if not (i.source == "office" and (proxy_owner(i.owner) or proxy_owner(i.isp)))]
    items.sort(key=lambda i: (not i.ours, -len(i.admin_access), -(i.people or 0), -len(i.internet_ports), i.source,
                              i.address or i.hostname or ""))
    return [asdict(i) for i in items]


def summary(items: list[dict]) -> dict:
    ours = [i for i in items if i["ours"]]
    return {"total": len(ours), "cloud": sum(1 for i in ours if i["source"] == "cloud"),
            "sites": sum(1 for i in ours if i.get("sites")),
            "ranges": sum(1 for i in ours if i["source"] == "range"), "offices": sum(1 for i in ours if i["source"] == "office"),
            "internet_ports": sum(1 for i in ours if i["internet_ports"] or i["admin_access"]), "not_ours": len(items) - len(ours),
            "wan_links": sum(1 for i in ours if i["source"] == "fortigate"),
            "admin_on_wan": sum(1 for i in ours if i["admin_access"]),
            "not_in_nodezero": sum(1 for i in ours if i.get("nodezero") == "missing")}
